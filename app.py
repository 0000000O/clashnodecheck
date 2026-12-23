"""ip.cx 节点出口记录器 —— 本地 Web 界面。

运行：python app.py   然后浏览器打开 http://127.0.0.1:8866
只依赖 Python 标准库。
"""
from __future__ import annotations

import csv
from datetime import datetime
import io
import json
import os
import re
import sys
import threading
import time
import traceback
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import cloudflare
import gemini
import github_raw
import youtube
from clash import ClashAPI, ClashError
from runner import Runner
from store import COLUMNS, INT_COLUMNS, Store

MAX_IMPORT_BYTES = 20 * 1024 * 1024
JSON_COLUMNS = ("fields_json", "geo_json", "gemini_json", "yt_translate_json", "cf_trace_json", "gh_raw_json")
_GEM_LABEL_TO_KEY = {
    **{v: k for k, v in gemini.LEVEL_LABELS.items()},
    "仅网页": "web_only",
    "不支持": "unsupported",
    "失败": "error",
}
_YT_LABEL_TO_KEY = {**{v: k for k, v in youtube.STATUS_LABELS.items()}, "失败": "error"}
_CF_LABEL_TO_KEY = {**{v: k for k, v in cloudflare.STATUS_LABELS.items()}, "失败": "error"}
_GH_LABEL_TO_KEY = {**{v: k for k, v in github_raw.STATUS_LABELS.items()}, "失败": "error"}

BASE = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE, "config.json")
STATIC = os.path.join(BASE, "static")

DEFAULT_CONFIG = {
    "clash_api": "http://127.0.0.1:9097",
    "secret": "123",
    "proxy_url": "",               # 留空则自动使用 Clash 的 mixed-port
    "test_group": "GLOBAL",        # 用来切换节点的策略组
    "force_global_mode": True,     # 测试期间临时切到 global 模式
    "precheck_delay": True,        # 先用 Clash 延迟测试，不通的节点直接跳过
    "delay_url": "https://www.gstatic.com/generate_204",
    "delay_timeout_ms": 5000,
    "timeout_sec": 15,
    "retries": 1,
    "switch_wait_sec": 0.3,
    "interval_sec": 0.5,
    "with_geo_api": False,         # 额外请求 ip.cx 的多库定位接口
    "check_gemini": True,          # 同时检测 Gemini 支持程度
    "gemini_timeout_sec": 12,      # Gemini 检测超时 (秒)
    "gemini_api_key": "",          # 可选：填入 Gemini API Key 实测 API 调用（留空仅探测网关）
    "gemini_api_model": gemini.DEFAULT_API_MODEL,
    "check_yt_translate": True,    # 同时检测 YouTube 自动字幕翻译（简体中文）可用性
    "yt_video_id": youtube.DEFAULT_VIDEO_ID,  # 测试视频 ID（需带英文 ASR 自动字幕）
    "yt_timeout_sec": 12,          # YouTube 字幕检测超时 (秒)
    "check_cf_trace": True,        # 同时检测 Cloudflare Trace (one.one.one.one/cdn-cgi/trace)
    "cf_trace_url": cloudflare.DEFAULT_URL,
    "cf_trace_timeout_sec": 10,    # Cloudflare Trace 检测超时 (秒)
    "check_gh_raw": True,          # 同时检测 GitHub Raw 下载可用性
    "gh_raw_url": github_raw.DEFAULT_URL,
    "gh_raw_timeout_sec": 12,      # GitHub Raw 检测超时 (秒)
    "auto_interval_min": 0,        # >0 时每隔 N 分钟自动测试一次
    "auto_nodes": [],              # 自动测试的节点；空 = 全部节点
    "listen_host": "127.0.0.1",
    "listen_port": 8866,
}

_cfg_lock = threading.Lock()


def load_config() -> dict:
    cfg = dict(DEFAULT_CONFIG)
    if os.path.exists(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, encoding="utf-8") as f:
                cfg.update(json.load(f))
        except Exception as e:
            print("config.json 读取失败，使用默认值：", e)
    return cfg


CONFIG = load_config()


def get_config() -> dict:
    with _cfg_lock:
        return dict(CONFIG)


def save_config(patch: dict) -> dict:
    with _cfg_lock:
        for k, v in patch.items():
            if k in DEFAULT_CONFIG:
                CONFIG[k] = v
        with open(CONFIG_PATH, "w", encoding="utf-8") as f:
            json.dump(CONFIG, f, ensure_ascii=False, indent=2)
        return dict(CONFIG)


store = Store(os.path.join(BASE, "ipcx_records.db"))
runner = Runner(store, get_config)


def clash() -> ClashAPI:
    c = get_config()
    return ClashAPI(c["clash_api"], c.get("secret", ""))


def all_node_names() -> list[str]:
    return clash().nodes_and_groups()[0]


# ---------------------------------------------------------------------- CSV 导入解析
def _clean_str(val) -> str | None:
    if val is None:
        return None
    s = str(val).strip()
    return s if s else None


def _parse_int(val) -> int | None:
    s = _clean_str(val)
    if s is None:
        return None
    if s.lower().endswith("ms"):
        s = s[:-2].strip()
    try:
        return int(round(float(s)))
    except (ValueError, OverflowError):
        return None


def _parse_tested_at(val, fallback_ts: float) -> float:
    s = _clean_str(val)
    if not s:
        return fallback_ts
    try:
        num = float(s)
        if num > 1e12:  # 毫秒时间戳
            num /= 1000.0
        if num > 0:
            return num
    except ValueError:
        pass
    for fmt in (
        "%Y-%m-%d %H:%M:%S",
        "%Y/%m/%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y/%m/%d %H:%M",
        "%Y-%m-%d",
        "%Y/%m/%d",
    ):
        try:
            return datetime.strptime(s, fmt).timestamp()
        except ValueError:
            continue
    try:
        iso = s[:-1] + "+00:00" if s.endswith("Z") else s
        return datetime.fromisoformat(iso).timestamp()
    except ValueError:
        return fallback_ts


def _parse_ok(val, ip: str | None, error: str | None) -> int:
    s = _clean_str(val)
    if s is not None:
        low = s.lower()
        if low in ("1", "true", "yes", "ok", "成功"):
            return 1
        if low in ("0", "false", "no", "fail", "失败"):
            return 0
    return 1 if (ip and not error) else 0


def _decode_csv_bytes(raw: bytes) -> str:
    for enc in ("utf-8-sig", "gb18030"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    raise ValueError("无法识别文件编码，请使用 UTF-8 或 GBK 编码的 CSV 文件")


def _sanitize_filename(name: str | None) -> str:
    raw = (name or "").replace("\\", "/").split("/")[-1]
    clean = re.sub(r"[\x00-\x1f\x7f]+", "", raw).strip()
    return clean[:120]


def _parse_csv_rows(text: str, fallback_ts: float) -> tuple[list[dict], int]:
    reader = csv.DictReader(io.StringIO(text, newline=""))
    if not reader.fieldnames:
        raise ValueError("CSV 缺少表头")
    fieldnames = [f.strip().lstrip("\ufeff") if f else "" for f in reader.fieldnames]
    reader.fieldnames = fieldnames
    if "node" not in fieldnames:
        raise ValueError("CSV 缺少必需的 node 列，请导入本工具导出的 CSV 文件")

    rows: list[dict] = []
    skipped = 0
    for raw_row in reader:
        if not raw_row or all(_clean_str(v) is None for k, v in raw_row.items() if k is not None):
            skipped += 1
            continue
        node = _clean_str(raw_row.get("node"))
        if not node:
            skipped += 1
            continue

        item: dict = {
            "node": node,
            "tested_at": _parse_tested_at(raw_row.get("tested_at"), fallback_ts),
            "error": _clean_str(raw_row.get("error")),
            "delay_ms": _parse_int(raw_row.get("delay_ms")),
            "latency_ms": _parse_int(raw_row.get("latency_ms")),
        }
        for col in COLUMNS:
            if col in INT_COLUMNS:
                item[col] = _parse_int(raw_row.get(col))
            else:
                item[col] = _clean_str(raw_row.get(col))

        # 仅含中文标签列时的兜底反查
        if not item.get("gemini_level"):
            lbl = _clean_str(raw_row.get("gemini_label"))
            if lbl and lbl in _GEM_LABEL_TO_KEY:
                item["gemini_level"] = _GEM_LABEL_TO_KEY[lbl]
        if not item.get("yt_translate_status"):
            lbl = _clean_str(raw_row.get("yt_translate_label"))
            if lbl and lbl in _YT_LABEL_TO_KEY:
                item["yt_translate_status"] = _YT_LABEL_TO_KEY[lbl]
        if not item.get("cf_trace_status"):
            lbl = _clean_str(raw_row.get("cf_trace_label"))
            if lbl and lbl in _CF_LABEL_TO_KEY:
                item["cf_trace_status"] = _CF_LABEL_TO_KEY[lbl]
        if not item.get("gh_raw_status"):
            lbl = _clean_str(raw_row.get("gh_raw_label"))
            if lbl and lbl in _GH_LABEL_TO_KEY:
                item["gh_raw_status"] = _GH_LABEL_TO_KEY[lbl]

        item["ok"] = _parse_ok(raw_row.get("ok"), item.get("ip"), item.get("error"))

        for jcol in JSON_COLUMNS:
            jval = _clean_str(raw_row.get(jcol))
            if jval:
                try:
                    json.loads(jval)
                    item[jcol] = jval
                except ValueError:
                    item[jcol] = None
            else:
                item[jcol] = None

        rows.append(item)

    if not rows:
        raise ValueError("CSV 中没有可导入的有效记录")
    return rows, skipped


# ---------------------------------------------------------------------- 定时任务
def scheduler():
    last = time.time()
    while True:
        time.sleep(15)
        try:
            cfg = get_config()
            minutes = float(cfg.get("auto_interval_min") or 0)
            if minutes <= 0:
                last = time.time()
                continue
            if runner.state["running"] or time.time() - last < minutes * 60:
                continue
            last = time.time()
            nodes = cfg.get("auto_nodes") or all_node_names()
            runner.start(nodes, trigger="auto")
        except Exception as e:
            print("定时任务出错：", e)


# ---------------------------------------------------------------------- HTTP
class Handler(BaseHTTPRequestHandler):
    server_version = "ipcx-recorder/1.0"

    def log_message(self, fmt, *args):  # 安静一点
        pass

    def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"),
                   "application/json; charset=utf-8")

    def _body(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        if not n:
            return {}
        return json.loads(self.rfile.read(n).decode("utf-8"))

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def _dispatch(self, method: str):
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        try:
            route = ROUTES.get((method, u.path))
            if route:
                return route(self, q)
            if method == "GET" and u.path in ("/", "/index.html"):
                with open(os.path.join(STATIC, "index.html"), "rb") as f:
                    return self._send(200, f.read(), "text/html; charset=utf-8")
            self._json({"error": "not found"}, 404)
        except ClashError as e:
            self._json({"error": str(e)}, 502)
        except Exception as e:
            traceback.print_exc()
            self._json({"error": f"{type(e).__name__}: {e}"}, 500)

    # ---- API
    def api_overview(self, q):
        c = clash()
        info = {"config": get_config()}
        try:
            info["version"] = c.version()
            cc = c.configs()
            info["clash"] = {k: cc.get(k) for k in ("mode", "mixed-port", "port", "socks-port")}
            nodes, node_info, groups = c.nodes_and_groups()
            info["nodes"] = nodes
            info["node_info"] = node_info
            # 只把「直接包含节点」的策略组拿来做筛选
            ns = set(nodes)
            info["groups"] = {g: [n for n in v["all"] if n in ns] for g, v in groups.items()
                              if g != "GLOBAL" and any(n in ns for n in v["all"])}
            info["selectors"] = [g for g, v in groups.items() if v["type"] == "Selector"]
            info["clash_ok"] = True
        except ClashError as e:
            info["clash_ok"] = False
            info["clash_error"] = str(e)
            info["nodes"], info["groups"], info["node_info"], info["selectors"] = [], {}, {}, []
        self._json(info)

    def api_status(self, q):
        self._json(runner.status())

    def api_latest(self, q):
        self._json(store.latest_per_node())

    def api_runs(self, q):
        self._json(store.runs(int(q.get("limit", 100))))

    def api_run_results(self, q):
        self._json(store.results_of_run(int(q["id"])))

    def api_history(self, q):
        self._json(store.history(q["node"]))

    def api_ip(self, q):
        self._json(store.ip_lookup(q["ip"]))

    def api_start(self, q):
        body = self._body()
        nodes = body.get("nodes") or all_node_names()
        try:
            run_id = runner.start(nodes, trigger="manual")
        except RuntimeError as e:
            return self._json({"error": str(e)}, 409)
        self._json({"run_id": run_id})

    def api_stop(self, q):
        runner.stop()
        self._json({"ok": True})

    def api_config(self, q):
        self._json(save_config(self._body()))

    def api_delete_run(self, q):
        store.delete_run(int(self._body()["id"]))
        self._json({"ok": True})

    def api_toggle_run(self, q):
        body = self._body()
        if "id" not in body or "enabled" not in body:
            return self._json({"error": "缺少 id 或 enabled 参数"}, 400)
        try:
            run_id = int(body["id"])
        except (TypeError, ValueError):
            return self._json({"error": "无效的记录 id"}, 400)
        enabled = bool(body["enabled"])
        if not store.set_run_enabled(run_id, enabled):
            return self._json({"error": f"测试记录 #{run_id} 不存在"}, 404)
        self._json({"ok": True, "id": run_id, "enabled": enabled})

    def api_toggle_all_runs(self, q):
        body = self._body()
        if "enabled" not in body:
            return self._json({"error": "缺少 enabled 参数"}, 400)
        enabled = bool(body["enabled"])
        updated = store.set_all_runs_enabled(enabled)
        self._json({"ok": True, "enabled": enabled, "updated": updated})

    def api_import_csv(self, q):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return self._json({"error": "无效的 Content-Length"}, 400)
        if n <= 0:
            return self._json({"error": "上传的 CSV 文件为空"}, 400)
        if n > MAX_IMPORT_BYTES:
            return self._json({"error": f"CSV 文件过大（上限 {MAX_IMPORT_BYTES // (1024 * 1024)} MB）"}, 413)
        raw = self.rfile.read(n)
        try:
            text = _decode_csv_bytes(raw)
            imported_at = time.time()
            rows, skipped = _parse_csv_rows(text, imported_at)
        except ValueError as e:
            return self._json({"error": str(e)}, 400)
        filename = _sanitize_filename(q.get("filename"))
        note = f"import:{filename}" if filename else "import"
        res = store.import_run(rows, note=note, imported_at=imported_at)
        res["skipped"] = skipped
        res["filename"] = filename or "未命名.csv"
        self._json(res)

    def api_export(self, q):
        run_id = int(q["run_id"]) if q.get("run_id") else None
        rows = store.latest_per_node() if q.get("latest") else store.all_results(run_id)
        cols = ["run_id", "node", "tested_at", "ok", "error", "delay_ms", "latency_ms",
                *COLUMNS, "gemini_label", "yt_translate_label", "cf_trace_label", "gh_raw_label"]
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(cols)
        for r in rows:
            r = dict(r)
            r["tested_at"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["tested_at"]))
            r["gemini_label"] = gemini.LEVEL_LABELS.get(r.get("gemini_level") or "", "")
            r["yt_translate_label"] = youtube.STATUS_LABELS.get(r.get("yt_translate_status") or "", "")
            r["cf_trace_label"] = cloudflare.STATUS_LABELS.get(r.get("cf_trace_status") or "", "")
            r["gh_raw_label"] = github_raw.STATUS_LABELS.get(r.get("gh_raw_status") or "", "")
            w.writerow([r.get(c, "") for c in cols])
        name = f"ipcx_{'latest' if q.get('latest') else ('run' + str(run_id) if run_id else 'all')}.csv"
        # 带 BOM，Excel 直接打开不乱码
        self._send(200, ("\ufeff" + buf.getvalue()).encode("utf-8"), "text/csv; charset=utf-8",
                   {"Content-Disposition": f'attachment; filename="{name}"'})


ROUTES = {
    ("GET", "/api/overview"): Handler.api_overview,
    ("GET", "/api/status"): Handler.api_status,
    ("GET", "/api/latest"): Handler.api_latest,
    ("GET", "/api/runs"): Handler.api_runs,
    ("GET", "/api/run"): Handler.api_run_results,
    ("GET", "/api/history"): Handler.api_history,
    ("GET", "/api/ip"): Handler.api_ip,
    ("GET", "/api/export.csv"): Handler.api_export,
    ("POST", "/api/start"): Handler.api_start,
    ("POST", "/api/stop"): Handler.api_stop,
    ("POST", "/api/config"): Handler.api_config,
    ("POST", "/api/run/delete"): Handler.api_delete_run,
    ("POST", "/api/run/toggle"): Handler.api_toggle_run,
    ("POST", "/api/runs/toggle_all"): Handler.api_toggle_all_runs,
    ("POST", "/api/import.csv"): Handler.api_import_csv,
}


def main():
    if not os.path.exists(CONFIG_PATH):
        save_config({})
    cfg = get_config()
    host, port = cfg["listen_host"], int(cfg["listen_port"])
    srv = ThreadingHTTPServer((host, port), Handler)
    threading.Thread(target=scheduler, daemon=True).start()
    url = f"http://{host}:{port}/"
    print(f"ip.cx 节点出口记录器已启动：{url}  （Ctrl+C 退出）")
    if "--no-browser" not in sys.argv:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if runner.state["running"]:
            print("正在停止测试并恢复 Clash 状态…")
            runner.stop()
            if runner._thread:
                runner._thread.join(timeout=60)


if __name__ == "__main__":
    main()

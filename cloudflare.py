"""经由指定 HTTP 代理探测 Cloudflare Trace (one.one.one.one/cdn-cgi/trace)。

检测内容（纯 Python 标准库，每次请求新建独立连接）：
  1. 向 https://one.one.one.one/cdn-cgi/trace（可配置）发起轻量 GET 请求；
  2. 解析 key=value 文本，提取：
     - ip：Cloudflare 看到的出口 IP（可与 ip.cx 对比发现双栈 IPv6 或分流/WARP 出口差异）
     - colo：命中的 Cloudflare 边缘机房三字码（如 NRT / HKG / SJC，用于判断路由是否绕路）
     - loc：Cloudflare GeoIP 识别的国家/地区码（可与 ip.cx / Google 地区三方交叉校验）
     - warp：出口是否套用 Cloudflare WARP（off / on / plus）
     - tls / http / sni / kex 等传输信息
  3. 状态分类 (`cf_trace_status`)：
     - ok      可用（HTTP 200 且成功解析出 trace 字段）
     - blocked 被拦截（HTTP 403/451/429 或命中 Cloudflare 质询页）
     - error   检测失败（网络超时、代理错误、异常响应或页面劫持）

可单独运行：
  python cloudflare.py http://127.0.0.1:7897 [可选_URL]
"""
from __future__ import annotations

import functools
import gzip
import http.cookiejar
import json
import ssl
import time
import urllib.error
import urllib.request
import zlib

DEFAULT_URL = "https://one.one.one.one/cdn-cgi/trace"

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"
)

STATUS_LABELS = {
    "ok": "可用",
    "blocked": "被拦截",
    "error": "检测失败",
}

_CHALLENGE_MARKERS = (
    "just a moment",
    "cf-chl",
    "challenge-platform",
    "attention required! | cloudflare",
)


@functools.lru_cache(maxsize=1)
def _ssl_context() -> ssl.SSLContext:
    """构建 TLS 校验上下文：在系统根证书基础上叠加 certifi（若已安装），
    避免 Windows 根证书库惰性缓存缺失 SSL.com 等 CA 导致校验失败。"""
    ctx = ssl.create_default_context()
    try:
        import certifi
        ctx.load_verify_locations(cafile=certifi.where())
        return ctx
    except Exception:
        pass
    try:
        import truststore
        return truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    except Exception:
        pass
    return ctx


def _opener(proxy_url: str | None):
    handlers = [
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
        urllib.request.ProxyHandler(
            {"http": proxy_url, "https": proxy_url} if proxy_url else {}
        ),
        urllib.request.HTTPSHandler(context=_ssl_context()),
    ]
    return urllib.request.build_opener(*handlers)


def _decode_body(resp) -> str:
    raw = resp.read(65536)
    enc = (resp.headers.get("Content-Encoding") or "").lower()
    if enc == "gzip":
        raw = gzip.decompress(raw)
    elif enc == "deflate":
        raw = zlib.decompress(raw)
    return raw.decode("utf-8", "replace")


def parse_trace(text: str) -> dict[str, str]:
    """解析 Cloudflare /cdn-cgi/trace 的 key=value 文本。"""
    fields: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip()
        if k and len(k) <= 32 and k.replace("_", "").isalnum():
            fields[k] = v
    return fields


def _result(
    status: str,
    ms: int,
    detail: str,
    extra: dict,
    *,
    ip: str = "",
    colo: str = "",
    loc: str = "",
    warp: str = "",
) -> dict:
    extra["status"] = status
    extra["label"] = STATUS_LABELS.get(status, status)
    extra["latency_ms"] = ms
    extra["detail"] = detail
    extra["ip"] = ip
    extra["colo"] = colo
    extra["loc"] = loc
    extra["warp"] = warp
    extra["ip_version"] = "IPv6" if ":" in ip else ("IPv4" if ip else "")
    return {
        "cf_trace_status": status,
        "cf_trace_ip": ip,
        "cf_trace_colo": colo,
        "cf_trace_loc": loc,
        "cf_trace_warp": warp,
        "cf_trace_ms": ms,
        "cf_trace_detail": detail,
        "cf_trace_extra": extra,
    }


def check(
    proxy_url: str | None,
    timeout: float = 10.0,
    url: str = DEFAULT_URL,
) -> dict:
    """经由 proxy_url 探测 Cloudflare Trace，返回扁平字段 + cf_trace_extra 字典。"""
    target = (url or "").strip() or DEFAULT_URL
    opener = _opener(proxy_url)
    headers = {
        "User-Agent": UA,
        "Accept": "text/plain,*/*;q=0.8",
        "Accept-Encoding": "gzip, deflate",
        "Cache-Control": "no-cache",
    }
    req = urllib.request.Request(target, headers=headers, method="GET")
    t0 = time.perf_counter()
    code = 0
    final_url = target
    body = ""
    err = None
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = _decode_body(resp)
            code = resp.status
            final_url = resp.geturl()
    except urllib.error.HTTPError as e:
        code = e.code
        final_url = e.geturl()
        try:
            body = _decode_body(e)
        except Exception:
            body = ""
    except Exception as e:
        err = f"{type(e).__name__}: {e}"

    ms = int((time.perf_counter() - t0) * 1000)
    extra: dict = {
        "url": target,
        "final_url": final_url[:200],
        "http_status": code,
        "fields": {},
        "ipcx_ip": "",
        "ipcx_country": "",
        "ip_diff": False,
        "loc_diff": "",
    }

    if err:
        return _result("error", ms, err, extra)

    body_lower = body.lower()
    if any(m in body_lower for m in _CHALLENGE_MARKERS):
        return _result("blocked", ms, f"触发 Cloudflare 质询拦截 (HTTP {code})", extra)

    if code in (403, 429, 451):
        return _result("blocked", ms, f"Cloudflare 拒绝/限流 (HTTP {code})", extra)

    if code != 200:
        return _result("error", ms, f"异常 HTTP {code}", extra)

    stripped = body_lower.lstrip()
    if stripped.startswith("<html") or stripped.startswith("<!doctype html"):
        return _result("error", ms, "返回了异常 HTML 页面（可能被劫持或拦截）", extra)

    fields = parse_trace(body)
    extra["fields"] = fields
    ip = fields.get("ip", "")
    colo = fields.get("colo", "").upper()
    loc = fields.get("loc", "").upper()
    warp = fields.get("warp", "").lower()

    for k in ("tls", "http", "sni", "kex", "fl", "h", "gateway", "rbi", "sliver", "ts"):
        if k in fields:
            extra[k] = fields[k]

    if not ip and not colo and not loc:
        snippet = body.strip().replace("\n", " ")[:120]
        return _result("error", ms, f"未解析到有效 trace 字段：{snippet or '空响应'}", extra)

    parts = []
    if colo:
        parts.append(f"Colo={colo}")
    if loc:
        parts.append(f"Loc={loc}")
    if warp and warp != "off":
        parts.append(f"WARP={warp}")
    if extra.get("tls"):
        parts.append(extra["tls"])
    detail = " · ".join(parts) if parts else "可用"
    return _result("ok", ms, detail, extra, ip=ip, colo=colo, loc=loc, warp=warp)


def apply_ipcx_info(c: dict, ipcx_ip: str, ipcx_country: str = "") -> dict:
    """结合 ip.cx 出口 IP / 国家码补全对比标记（支持与 ip.cx 并发执行后回填）。"""
    extra = c.get("cf_trace_extra")
    if not isinstance(extra, dict):
        return c
    cf_ip = (c.get("cf_trace_ip") or "").strip()
    cf_loc = (c.get("cf_trace_loc") or "").strip().upper()
    ref_ip = (ipcx_ip or "").strip()
    ref_cc = (ipcx_country or "").strip().upper()

    extra["ipcx_ip"] = ref_ip
    extra["ipcx_country"] = ref_cc
    extra["ip_diff"] = bool(cf_ip and ref_ip and cf_ip != ref_ip)
    if cf_loc and ref_cc and cf_loc != ref_cc:
        extra["loc_diff"] = f"{ref_cc}→{cf_loc}"
    else:
        extra["loc_diff"] = ""
    return c


def format_summary(c: dict) -> str:
    """供运行日志使用的单行摘要。"""
    st = c.get("cf_trace_status") or ""
    if not st:
        return ""
    if st == "ok":
        parts = []
        colo = c.get("cf_trace_colo") or ""
        loc = c.get("cf_trace_loc") or ""
        warp = (c.get("cf_trace_warp") or "").lower()
        ms = c.get("cf_trace_ms")
        if colo and loc:
            parts.append(f"{colo}/{loc}")
        elif colo or loc:
            parts.append(colo or loc)
        else:
            parts.append("可用")
        if warp and warp != "off":
            parts.append(f"WARP:{warp}")
        extra = c.get("cf_trace_extra") or {}
        if extra.get("ip_diff"):
            parts.append("IPv6" if extra.get("ip_version") == "IPv6" else "异IP")
        if ms is not None:
            parts.append(f"{ms}ms")
        return " ".join(parts)
    label = STATUS_LABELS.get(st, st)
    code = (c.get("cf_trace_extra") or {}).get("http_status")
    return f"{label}({code})" if code else label


if __name__ == "__main__":
    import sys

    proxy = sys.argv[1] if len(sys.argv) > 1 else None
    target = sys.argv[2] if len(sys.argv) > 2 else DEFAULT_URL
    print(json.dumps(check(proxy, url=target), ensure_ascii=False, indent=2))

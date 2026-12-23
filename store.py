"""SQLite 存储：每次批量测试是一个 run，每个节点的每次结果是一行 result。"""
from __future__ import annotations

import json
import sqlite3
import threading
import time

COLUMNS = [
    "ip", "host", "ip_type", "isp", "org", "asn", "bot_ratio", "domain", "registry",
    "is_dc", "threat", "proxy_status", "score", "country", "country_code", "flag",
    "region", "city", "latlon", "timezone", "continent",
    "gemini_level", "gemini_region", "gemini_web", "gemini_api", "gemini_risk", "gemini_latency_ms",
    "yt_translate_status", "yt_translate_code", "yt_translate_detail", "yt_translate_ms",
    "cf_trace_status", "cf_trace_ip", "cf_trace_colo", "cf_trace_loc", "cf_trace_warp", "cf_trace_ms", "cf_trace_detail",
    "gh_raw_status", "gh_raw_code", "gh_raw_pop", "gh_raw_ms", "gh_raw_detail",
]
INT_COLUMNS = {"score", "gemini_latency_ms", "yt_translate_code", "yt_translate_ms", "cf_trace_ms", "gh_raw_code", "gh_raw_ms"}

SCHEMA = f"""
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at REAL NOT NULL,
    finished_at REAL,
    total INTEGER DEFAULT 0,
    ok INTEGER DEFAULT 0,
    fail INTEGER DEFAULT 0,
    note TEXT,
    enabled INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER,
    node TEXT NOT NULL,
    tested_at REAL NOT NULL,
    ok INTEGER NOT NULL,
    error TEXT,
    delay_ms INTEGER,
    latency_ms INTEGER,
    {", ".join(c + (" INTEGER" if c in INT_COLUMNS else " TEXT") for c in COLUMNS)},
    fields_json TEXT,
    geo_json TEXT,
    gemini_json TEXT,
    yt_translate_json TEXT,
    cf_trace_json TEXT,
    gh_raw_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_results_node ON results(node, tested_at);
CREATE INDEX IF NOT EXISTS idx_results_run ON results(run_id);
CREATE INDEX IF NOT EXISTS idx_results_ip ON results(ip);
"""


class Store:
    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.executescript(SCHEMA)
        self._migrate()
        self._db.commit()

    def _migrate(self):
        run_cols = {r["name"] for r in self._db.execute("PRAGMA table_info(runs)").fetchall()}
        if "enabled" not in run_cols:
            self._db.execute("ALTER TABLE runs ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1")
        existing = {r["name"] for r in self._db.execute("PRAGMA table_info(results)").fetchall()}
        wanted = [
            *((c, "INTEGER" if c in INT_COLUMNS else "TEXT") for c in COLUMNS),
            ("gemini_json", "TEXT"),
            ("yt_translate_json", "TEXT"),
            ("cf_trace_json", "TEXT"),
            ("gh_raw_json", "TEXT"),
        ]
        for col, col_type in wanted:
            if col not in existing:
                self._db.execute(f"ALTER TABLE results ADD COLUMN {col} {col_type}")

    def _rows(self, sql, args=()):
        with self._lock:
            return [dict(r) for r in self._db.execute(sql, args).fetchall()]

    def _exec(self, sql, args=()):
        with self._lock:
            cur = self._db.execute(sql, args)
            self._db.commit()
            return cur.lastrowid

    # ---- runs
    def start_run(self, total: int, note: str = "") -> int:
        return self._exec("INSERT INTO runs(started_at,total,note) VALUES(?,?,?)",
                          (time.time(), total, note))

    def finish_run(self, run_id: int, ok: int, fail: int, note: str | None = None):
        self._exec("UPDATE runs SET finished_at=?, ok=?, fail=?, note=COALESCE(?,note) WHERE id=?",
                   (time.time(), ok, fail, note, run_id))

    def runs(self, limit=100):
        return self._rows("SELECT * FROM runs ORDER BY id DESC LIMIT ?", (limit,))

    def delete_run(self, run_id: int):
        with self._lock:
            with self._db:
                self._db.execute("DELETE FROM results WHERE run_id=?", (run_id,))
                self._db.execute("DELETE FROM runs WHERE id=?", (run_id,))

    def set_run_enabled(self, run_id: int, enabled: bool) -> bool:
        with self._lock:
            cur = self._db.execute("UPDATE runs SET enabled=? WHERE id=?", (1 if enabled else 0, run_id))
            self._db.commit()
            return cur.rowcount > 0

    def set_all_runs_enabled(self, enabled: bool) -> int:
        with self._lock:
            cur = self._db.execute("UPDATE runs SET enabled=?", (1 if enabled else 0,))
            self._db.commit()
            return cur.rowcount

    def import_run(self, rows: list[dict], note: str, imported_at: float | None = None) -> dict:
        ts = time.time() if imported_at is None else float(imported_at)
        total = len(rows)
        ok_cnt = sum(1 for r in rows if r.get("ok"))
        fail_cnt = total - ok_cnt
        cols = ["run_id", "node", "tested_at", "ok", "error", "delay_ms", "latency_ms",
                *COLUMNS, "fields_json", "geo_json", "gemini_json", "yt_translate_json",
                "cf_trace_json", "gh_raw_json"]
        insert_sql = f"INSERT INTO results({','.join(cols)}) VALUES({','.join('?' * len(cols))})"
        with self._lock:
            with self._db:
                cur = self._db.execute(
                    "INSERT INTO runs(started_at, finished_at, total, ok, fail, note, enabled) VALUES(?,?,?,?,?,?,1)",
                    (ts, ts, total, ok_cnt, fail_cnt, note),
                )
                run_id = cur.lastrowid
                params = [
                    [
                        run_id,
                        r["node"],
                        float(r["tested_at"]) if r.get("tested_at") is not None else ts,
                        1 if r.get("ok") else 0,
                        r.get("error"),
                        r.get("delay_ms"),
                        r.get("latency_ms"),
                        *[r.get(c) for c in COLUMNS],
                        r.get("fields_json") if r.get("fields_json") is not None else "{}",
                        r.get("geo_json"),
                        r.get("gemini_json"),
                        r.get("yt_translate_json"),
                        r.get("cf_trace_json"),
                        r.get("gh_raw_json"),
                    ]
                    for r in rows
                ]
                self._db.executemany(insert_sql, params)
        return {"run_id": run_id, "total": total, "ok": ok_cnt, "fail": fail_cnt}

    # ---- results
    def add_result(self, run_id: int | None, node: str, data: dict, delay_ms: int | None):
        cols = ["run_id", "node", "tested_at", "ok", "error", "delay_ms", "latency_ms",
                *COLUMNS, "fields_json", "geo_json", "gemini_json", "yt_translate_json",
                "cf_trace_json", "gh_raw_json"]
        vals = [run_id, node, time.time(), 1 if data.get("ok") else 0, data.get("error"),
                delay_ms, data.get("latency_ms"), *[data.get(c) for c in COLUMNS],
                json.dumps(data.get("fields") or {}, ensure_ascii=False),
                json.dumps(data.get("geo"), ensure_ascii=False) if data.get("geo") else None,
                json.dumps(data.get("gemini_detail"), ensure_ascii=False) if data.get("gemini_detail") else None,
                json.dumps(data.get("yt_translate_extra"), ensure_ascii=False) if data.get("yt_translate_extra") else None,
                json.dumps(data.get("cf_trace_extra"), ensure_ascii=False) if data.get("cf_trace_extra") else None,
                json.dumps(data.get("gh_raw_extra"), ensure_ascii=False) if data.get("gh_raw_extra") else None]
        return self._exec(f"INSERT INTO results({','.join(cols)}) VALUES({','.join('?' * len(cols))})", vals)

    def results_of_run(self, run_id: int):
        return self._rows("""
            SELECT r.*, COALESCE(u.enabled, 1) AS run_enabled
            FROM results r
            LEFT JOIN runs u ON u.id = r.run_id
            WHERE r.run_id=?
            ORDER BY r.id
        """, (run_id,))

    def latest_per_node(self):
        """每个节点在已启用记录中最近一次结果，并附带「上一次成功的 IP」用来标记 IP 变化。"""
        with self._lock:
            rows = [dict(r) for r in self._db.execute("""
                SELECT r.* FROM results r
                JOIN (
                    SELECT id FROM (
                        SELECT r.id,
                               ROW_NUMBER() OVER (
                                   PARTITION BY r.node
                                   ORDER BY r.tested_at DESC, r.id DESC
                               ) AS rn
                        FROM results r
                        LEFT JOIN runs u ON u.id = r.run_id
                        WHERE COALESCE(u.enabled, 1) = 1
                    ) WHERE rn = 1
                ) m ON r.id = m.id
            """).fetchall()]
            prev = self._db.execute("""
                SELECT node, ip FROM (
                    SELECT r.node, r.ip,
                           ROW_NUMBER() OVER (
                               PARTITION BY r.node
                               ORDER BY r.tested_at DESC, r.id DESC
                           ) AS rn
                    FROM results r
                    LEFT JOIN runs u ON u.id = r.run_id
                    WHERE COALESCE(u.enabled, 1) = 1 AND r.ok = 1
                ) WHERE rn = 2
            """).fetchall()
            counts = {r["node"]: dict(r) for r in self._db.execute("""
                SELECT r.node, COUNT(*) AS tests, SUM(r.ok) AS oks,
                       COUNT(DISTINCT NULLIF(r.ip, '')) AS ips
                FROM results r
                LEFT JOIN runs u ON u.id = r.run_id
                WHERE COALESCE(u.enabled, 1) = 1
                GROUP BY r.node
            """).fetchall()}
        prev_ip = {p["node"]: p["ip"] for p in prev}
        for r in rows:
            r["prev_ip"] = prev_ip.get(r["node"])
            c = counts.get(r["node"], {})
            r["tests"], r["oks"], r["distinct_ips"] = c.get("tests"), c.get("oks"), c.get("ips")
        return rows

    def history(self, node: str, limit=500):
        return self._rows("""
            SELECT r.*, COALESCE(u.enabled, 1) AS run_enabled
            FROM results r
            LEFT JOIN runs u ON u.id = r.run_id
            WHERE r.node=?
            ORDER BY r.tested_at DESC, r.id DESC
            LIMIT ?
        """, (node, limit))

    def ip_lookup(self, ip: str):
        return self._rows("""
            SELECT r.*, COALESCE(u.enabled, 1) AS run_enabled
            FROM results r
            LEFT JOIN runs u ON u.id = r.run_id
            WHERE r.ip=?
            ORDER BY r.tested_at DESC, r.id DESC
        """, (ip,))

    def all_results(self, run_id: int | None = None):
        if run_id:
            return self.results_of_run(run_id)
        return self._rows("SELECT * FROM results ORDER BY id")

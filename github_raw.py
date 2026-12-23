"""经由指定 HTTP 代理探测 GitHub Raw (raw.githubusercontent.com) 可用性与延迟。

检测内容（纯 Python 标准库，每次请求新建独立连接）：
  1. GET https://raw.githubusercontent.com/github/gitignore/main/README.md（可配置）；
  2. 校验 HTTP 状态码、响应头与正文（过滤空响应、HTML 劫持/拦截页，默认地址额外校验内容特征），
     同时提取 Fastly CDN 响应头 `x-served-by` 中的边缘机房三字码（POP）与 `x-cache` 命中状态；
  3. 状态分类 (`gh_raw_status`)：
     - ok           可用（HTTP 200 且返回有效文件内容）
     - rate_limited 429 限流
     - blocked      被拦截（HTTP 403/451 或命中风控/验证页）
     - error        检测失败（网络超时、连接重置、代理异常、非预期状态码或内容异常）

可单独运行：
  python github_raw.py http://127.0.0.1:7897 [可选_URL]
"""
from __future__ import annotations

import functools
import gzip
import http.cookiejar
import json
import re
import ssl
import time
import urllib.error
import urllib.request
import zlib

DEFAULT_URL = "https://raw.githubusercontent.com/github/gitignore/main/README.md"
_MAX_READ_BYTES = 512 * 1024

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"
)

STATUS_LABELS = {
    "ok": "可用",
    "rate_limited": "429 限流",
    "blocked": "被拦截",
    "error": "检测失败",
}

_FASTLY_POP_RE = re.compile(r"-([A-Z]{3})\b")
_BLOCK_MARKERS = (
    "just a moment",
    "cf-chl",
    "challenge-platform",
    "access denied",
    "forbidden",
    "too many requests",
)


@functools.lru_cache(maxsize=1)
def _ssl_context() -> ssl.SSLContext:
    """构建 TLS 校验上下文：在系统根证书基础上叠加 certifi（若已安装）。"""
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


def _decode_bytes(resp) -> bytes:
    raw = resp.read(_MAX_READ_BYTES)
    enc = (resp.headers.get("Content-Encoding") or "").lower()
    if enc == "gzip":
        raw = gzip.decompress(raw)
    elif enc == "deflate":
        raw = zlib.decompress(raw)
    return raw


def _extract_pop(served_by: str) -> str:
    """从 Fastly x-served-by（如 cache-tyo11940-TYO）提取末尾边缘机房三字码。"""
    if not served_by:
        return ""
    matches = _FASTLY_POP_RE.findall(served_by)
    return matches[-1] if matches else ""


def _result(
    status: str,
    code: int,
    pop: str,
    ms: int,
    detail: str,
    extra: dict,
) -> dict:
    extra["status"] = status
    extra["label"] = STATUS_LABELS.get(status, status)
    extra["http_status"] = code
    extra["pop"] = pop
    extra["latency_ms"] = ms
    extra["detail"] = detail
    return {
        "gh_raw_status": status,
        "gh_raw_code": code,
        "gh_raw_pop": pop,
        "gh_raw_ms": ms,
        "gh_raw_detail": detail,
        "gh_raw_extra": extra,
    }


def check(
    proxy_url: str | None,
    timeout: float = 12.0,
    url: str = DEFAULT_URL,
) -> dict:
    """经由 proxy_url 探测 GitHub Raw 文件下载可用性，返回扁平字段 + gh_raw_extra 字典。"""
    target = (url or "").strip() or DEFAULT_URL
    opener = _opener(proxy_url)
    headers = {
        "User-Agent": UA,
        "Accept": "text/plain,text/markdown,*/*;q=0.8",
        "Accept-Encoding": "gzip, deflate",
        "Cache-Control": "no-cache",
    }
    req = urllib.request.Request(target, headers=headers, method="GET")
    t0 = time.perf_counter()
    code = 0
    final_url = target
    hdrs: dict[str, str] = {}
    raw = b""
    err = None
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = _decode_bytes(resp)
            code = resp.status
            final_url = resp.geturl()
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as e:
        code = e.code
        final_url = e.geturl()
        hdrs = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
        try:
            raw = _decode_bytes(e)
        except Exception:
            raw = b""
    except Exception as e:
        err = f"{type(e).__name__}: {e}"

    ms = int((time.perf_counter() - t0) * 1000)
    served_by = hdrs.get("x-served-by", "")
    pop = _extract_pop(served_by)
    x_cache = hdrs.get("x-cache", "")
    content_type = hdrs.get("content-type", "")
    body_len = len(raw)

    extra: dict = {
        "url": target,
        "final_url": final_url[:240],
        "body_len": body_len,
        "content_type": content_type,
        "served_by": served_by,
        "x_cache": x_cache,
        "x_cache_hits": hdrs.get("x-cache-hits", ""),
        "via": hdrs.get("via", ""),
        "etag": hdrs.get("etag", ""),
    }

    if err:
        return _result("error", 0, pop, ms, err, extra)

    text = raw.decode("utf-8", "replace") if body_len else ""
    lower = text.lower()

    if code == 429:
        return _result("rate_limited", code, pop, ms, "HTTP 429 限流", extra)

    if code in (403, 451):
        return _result("blocked", code, pop, ms, f"HTTP {code} 拒绝访问", extra)

    if code != 200:
        return _result("error", code, pop, ms, f"异常 HTTP {code}", extra)

    if body_len == 0:
        return _result("error", code, pop, ms, "HTTP 200 但响应体为空", extra)

    # 校验是否被劫持/返回了 HTML 拦截页（用户自定义 .html/.htm 目标除外）
    expect_html = target.lower().split("?", 1)[0].endswith((".html", ".htm"))
    stripped = lower.lstrip()
    is_html = ("text/html" in content_type.lower()) or stripped.startswith("<html") or stripped.startswith("<!doctype html")
    if is_html and not expect_html:
        if any(m in lower for m in _BLOCK_MARKERS):
            return _result("blocked", code, pop, ms, f"返回 HTML 拦截/质询页 ({body_len}B)", extra)
        return _result("error", code, pop, ms, f"返回异常 HTML 页面（疑似劫持，{body_len}B）", extra)

    # 默认目标文件做一次轻量内容特征校验，避免空壳/错页误判
    if target == DEFAULT_URL and "gitignore" not in lower:
        return _result("error", code, pop, ms, f"内容校验失败（未匹配 gitignore，{body_len}B）", extra)

    parts = [f"HTTP 200 ({body_len}B)"]
    if pop:
        parts.append(f"POP={pop}")
    if x_cache:
        parts.append(x_cache)
    return _result("ok", code, pop, ms, " · ".join(parts), extra)


def format_summary(g: dict) -> str:
    """供运行日志使用的单行摘要。"""
    st = g.get("gh_raw_status") or ""
    if not st:
        return ""
    if st == "ok":
        pop = g.get("gh_raw_pop") or ""
        ms = g.get("gh_raw_ms")
        parts = [f"可用({pop})" if pop else "可用"]
        if ms is not None:
            parts.append(f"{ms}ms")
        return " ".join(parts)
    label = STATUS_LABELS.get(st, st)
    code = g.get("gh_raw_code")
    if st == "rate_limited" and code == 429:
        return label
    return f"{label}({code})" if code else label


if __name__ == "__main__":
    import sys

    proxy = sys.argv[1] if len(sys.argv) > 1 else None
    target = sys.argv[2] if len(sys.argv) > 2 else DEFAULT_URL
    print(json.dumps(check(proxy, url=target), ensure_ascii=False, indent=2))

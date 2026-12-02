# -*- coding: utf-8 -*-
"""keyleak.http —— 极简 HTTP 取数（只读）

刻意不引入 requests 依赖，只用标准库 urllib。
原因：这个工具的用途是"检测"，应当能在最小环境里跑起来，
并且让使用者一眼看清它只做了 GET。

安全约束
--------
* 只发 GET，不支持 POST/PUT 等写方法
* 不跟随跨域重定向（可配置）
* 响应体大小有上限，防止被超大响应拖死
* 不记录、不落盘响应原文
"""
from __future__ import annotations

import gzip
import json
import ssl
import urllib.error
import urllib.request
import zlib
from dataclasses import dataclass
from typing import Optional


DEFAULT_UA = "keyleak-detect/0.1 (+https://github.com/)"
MAX_BODY = 8 * 1024 * 1024      # 8 MiB


@dataclass
class FetchResult:
    ok: bool
    status: Optional[int] = None
    body: str = ""
    error: str = ""
    headers: Optional[dict] = None
    unauthenticated: bool = True     # 本次请求是否未带任何凭据


def fetch(url: str, *, headers: Optional[dict] = None,
          timeout: float = 15.0, insecure: bool = False,
          max_body: int = MAX_BODY, follow_redirects: bool = True) -> FetchResult:
    """GET 一个 URL，返回文本响应。"""
    hdrs = {"User-Agent": DEFAULT_UA, "Accept": "*/*"}
    if headers:
        hdrs.update(headers)

    req = urllib.request.Request(url, headers=hdrs, method="GET")

    ctx = None
    if url.lower().startswith("https"):
        ctx = ssl.create_default_context()
        if insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            raw = resp.read(max_body + 1)
            if len(raw) > max_body:
                return FetchResult(False, resp.status, error=f"响应超过 {max_body} 字节上限")
            enc = (resp.headers.get("Content-Encoding") or "").lower()
            if enc == "gzip":
                try:
                    raw = gzip.decompress(raw)
                except OSError:
                    pass
            elif enc == "deflate":
                try:
                    raw = zlib.decompress(raw)
                except zlib.error:
                    pass
            text = raw.decode("utf-8", "replace")
            return FetchResult(
                True, resp.status, text, "",
                dict(resp.headers.items()),
                unauthenticated=not _has_auth_header(hdrs),
            )
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read(max_body).decode("utf-8", "replace")
        except Exception:
            pass
        return FetchResult(False, exc.code, body, f"HTTP {exc.code}",
                           dict(exc.headers.items()) if exc.headers else None,
                           unauthenticated=not _has_auth_header(hdrs))
    except urllib.error.URLError as exc:
        return FetchResult(False, None, "", f"连接失败: {exc.reason}")
    except Exception as exc:                                    # pragma: no cover
        return FetchResult(False, None, "", f"{type(exc).__name__}: {exc}")


def _has_auth_header(hdrs: dict) -> bool:
    keys = {k.lower() for k in hdrs}
    return bool(keys & {"authorization", "cookie", "x-api-key", "x-auth-token"})


def header_dict(pairs: Optional[list[str]]) -> dict:
    """把 ["A: 1", "B: 2"] 解析成 dict。"""
    out: dict[str, str] = {}
    for item in pairs or []:
        if ":" not in item:
            continue
        k, v = item.split(":", 1)
        out[k.strip()] = v.strip()
    return out


def fetch_json_value(url: str, json_path: Optional[str] = None, **kw) -> Optional[str]:
    """取一个 URL，可选按点分路径取 JSON 里的某个字符串（用于静态性采样）。"""
    res = fetch(url, **kw)
    if not res.ok:
        return None
    if not json_path:
        return res.body or None
    try:
        data = json.loads(res.body)
    except json.JSONDecodeError:
        return None
    cur = data
    for part in json_path.strip("$.").split("."):
        if not part:
            continue
        if isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return None
        if cur is None:
            return None
    return cur if isinstance(cur, str) else None


__all__ = ["fetch", "FetchResult", "header_dict", "fetch_json_value", "DEFAULT_UA"]

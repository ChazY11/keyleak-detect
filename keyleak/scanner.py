# -*- coding: utf-8 -*-
"""keyleak.scanner —— 遍历 JSON / 文本，找出所有候选密钥

设计要点
--------
* 不假设字段名。`publicKey` 里可能是私钥，`data` 里可能是证书。
  所以只看值的长相，不看键名。
* 递归深度可配，默认 12 层，防止病态嵌套。
* 单个字符串过短（<20）直接跳过，避免噪音。
* 支持 JSON、JSON 字符串（被当成字面量存的）、纯文本（PEM）。
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Iterator

from .detector import KeyFinding, inspect_blob, inspect_jwk_value
from .formats import scan_pem


@dataclass
class ScanResult:
    findings: list[KeyFinding] = field(default_factory=list)
    scanned_nodes: int = 0
    skipped: list[str] = field(default_factory=list)

    @property
    def private_keys(self) -> list[KeyFinding]:
        return [f for f in self.findings if f.is_private]

    @property
    def has_leak(self) -> bool:
        return bool(self.private_keys)


def _iter_strings(obj: Any, path: str = "$", depth: int = 0,
                  max_depth: int = 12) -> Iterator[tuple[str, str]]:
    """递归产出 (JSON 路径, 字符串值)。"""
    if depth > max_depth:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            child = f"{path}.{k}"
            yield from _iter_strings(v, child, depth + 1, max_depth)
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            yield from _iter_strings(v, f"{path}[{i}]", depth + 1, max_depth)
    elif isinstance(obj, str):
        yield path, obj


def _iter_objects(obj: Any, path: str = "$", depth: int = 0,
                  max_depth: int = 12) -> Iterator[tuple[str, dict]]:
    """递归产出所有 dict（用于 JWK 检测）。"""
    if depth > max_depth:
        return
    if isinstance(obj, dict):
        yield path, obj
        for k, v in obj.items():
            yield from _iter_objects(v, f"{path}.{k}", depth + 1, max_depth)
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            yield from _iter_objects(v, f"{path}[{i}]", depth + 1, max_depth)


def scan_text(text: str, unauthenticated: bool = True) -> ScanResult:
    """扫描任意文本：先试 JSON，失败就当纯文本找 PEM。"""
    res = ScanResult()

    # PEM 块（纯文本形式）
    for guess in scan_pem(text):
        from .detector import KeyFinding as KF
        import hashlib
        res.findings.append(KF(
            where="$",
            raw_length=len(text),
            encoding="pem",
            guess=guess,
            severity="critical" if guess.is_private and unauthenticated
                      else "high" if guess.is_private else "info",
        ))

    # JSON
    parsed = None
    stripped = text.strip()
    if stripped[:1] in ("{", "["):
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            res.skipped.append("JSON 解析失败，按纯文本处理")

    if parsed is not None:
        _scan_obj(parsed, res, unauthenticated)
    elif not res.findings and stripped and stripped[0] in ("{", "["):
        res.skipped.append("JSON 不完整，无法解析")

    res.scanned_nodes = sum(1 for _ in _iter_strings(parsed)) if parsed is not None else 0
    return res


def scan_json_value(data: Any, unauthenticated: bool = True) -> ScanResult:
    """扫描已经解析好的 Python 对象。"""
    res = ScanResult()
    _scan_obj(data, res, unauthenticated)
    res.scanned_nodes = sum(1 for _ in _iter_strings(data))
    return res


def _scan_obj(data: Any, res: ScanResult, unauthenticated: bool) -> None:
    # 先看 JWK
    for path, obj in _iter_objects(data):
        jwk = inspect_jwk_value(obj, path, unauthenticated)
        if jwk is not None:
            res.findings.append(jwk)

    # 再看字符串
    for path, value in _iter_strings(data):
        f = inspect_blob(value, path, unauthenticated)
        if f is not None:
            res.findings.append(f)


__all__ = ["ScanResult", "scan_text", "scan_json_value"]

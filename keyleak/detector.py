# -*- coding: utf-8 -*-
"""keyleak.detector —— 权威判定：这段字节是不是密钥

两套判断并行：
  1. formats.guess_der()   —— 只看 ASN.1 骨架，不依赖任何库，能给出结构标签
  2. cryptography 反序列化 —— 能真正解析出来的才算数

两者都指向"私钥"时才报 critical；只有其中一个命中时降级并标注不确定。
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
from dataclasses import dataclass, field
from typing import Optional

from .formats import FormatGuess, guess_der, guess_jwk, looks_like_der, severity_for

try:
    from cryptography.hazmat.primitives import serialization
    _HAS_CRYPTO = True
except ImportError:                                        # pragma: no cover
    _HAS_CRYPTO = False


# ---------------------------------------------------------------- 数据结构

@dataclass
class KeyFinding:
    """一条密钥泄露发现。"""

    where: str                       # JSON 路径，例如 $.data.publicKey
    raw_length: int                  # 原始字符串长度
    encoding: str                    # base64 / hex / pem / jwk
    guess: FormatGuess               # 结构判断
    parsed_as: Optional[str] = None  # cryptography 实际解析出的类型
    key_size: Optional[int] = None   # 位长
    sha256: Optional[str] = None     # 密钥字节的 SHA-256（用于静态判定）
    severity: str = "info"
    notes: list[str] = field(default_factory=list)

    @property
    def is_private(self) -> bool:
        return self.guess.is_private

    def summary(self) -> str:
        bits = [self.guess.label]
        if self.guess.algorithm:
            bits.append(self.guess.algorithm)
        if self.key_size:
            bits.append(f"{self.key_size}bit")
        if self.parsed_as:
            bits.append(f"→{self.parsed_as}")
        return " ".join(bits)


# ---------------------------------------------------------------- 编码识别

_B64_RE = re.compile(r"^[A-Za-z0-9+/_\-]+={0,2}$")
_HEX_RE = re.compile(r"^(?:[0-9a-fA-F]{2})+$")

# 私钥 DER 的常见长度范围（字节）
_PRIVATE_KEY_SIZE_RANGE = (100, 8192)
_PUBLIC_KEY_SIZE_RANGE = (44, 2048)


def _try_b64(text: str) -> Optional[bytes]:
    """尝试 base64 / base64url 解码。要求解码后长度合理。"""
    s = text.strip().replace("\n", "").replace("\r", "").replace(" ", "")
    if not s or not _B64_RE.match(s):
        return None
    # 补齐 padding
    pad = (-len(s)) % 4
    s2 = s + ("=" * pad)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw = decoder(s2)
        except (binascii.Error, ValueError):
            continue
        if _PRIVATE_KEY_SIZE_RANGE[0] <= len(raw) <= _PRIVATE_KEY_SIZE_RANGE[1]:
            return raw
    return None


def _try_hex(text: str) -> Optional[bytes]:
    s = text.strip().replace(" ", "").replace(":", "").replace("\n", "")
    if not s or not _HEX_RE.match(s):
        return None
    if len(s) % 2:
        return None
    try:
        raw = bytes.fromhex(s)
    except ValueError:
        return None
    if _PRIVATE_KEY_SIZE_RANGE[0] <= len(raw) <= _PRIVATE_KEY_SIZE_RANGE[1]:
        return raw
    return None


def _try_b64_public(text: str) -> Optional[bytes]:
    """公钥长度更短，单独放宽范围。"""
    s = text.strip().replace("\n", "").replace("\r", "").replace(" ", "")
    if not s or not _B64_RE.match(s):
        return None
    pad = (-len(s)) % 4
    s2 = s + ("=" * pad)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw = decoder(s2)
        except (binascii.Error, ValueError):
            continue
        if _PUBLIC_KEY_SIZE_RANGE[0] <= len(raw) <= _PUBLIC_KEY_SIZE_RANGE[1]:
            return raw
    return None


# ---------------------------------------------------------------- cryptography 解析

def _parse_with_crypto(raw: bytes) -> tuple[Optional[str], Optional[int], list[str]]:
    """用 cryptography 尝试反序列化。返回 (类型, 位长, 备注)。"""
    notes: list[str] = []
    if not _HAS_CRYPTO:
        notes.append("未安装 cryptography，跳过权威解析")
        return None, None, notes

    # 私钥：load_der_private_key 支持 PKCS#8 / PKCS#1 / SEC1
    try:
        key = serialization.load_der_private_key(raw, password=None)
        size = getattr(key, "key_size", None)
        return "private", size, notes
    except Exception:
        pass

    # 公钥：load_der_public_key 支持 SPKI / PKCS#1 RSA public
    try:
        key = serialization.load_der_public_key(raw)
        size = getattr(key, "key_size", None)
        return "public", size, notes
    except Exception:
        pass

    # 证书
    try:
        from cryptography import x509
        cert = x509.load_der_x509_certificate(raw)
        size = cert.public_key().key_size if hasattr(cert.public_key(), "key_size") else None
        return "cert", size, notes
    except Exception:
        pass

    return None, None, notes


# ---------------------------------------------------------------- 主判定

def inspect_blob(text: str, where: str = "$", unauthenticated: bool = True) -> Optional[KeyFinding]:
    """检查一个字符串值，判断它是不是密钥。

    返回 None 表示"不是密钥"，不产生噪音。
    """
    if not text or len(text) < 20:
        return None

    candidates: list[tuple[str, bytes]] = []

    raw_b64 = _try_b64(text)
    if raw_b64:
        candidates.append(("base64", raw_b64))

    raw_hex = _try_hex(text)
    if raw_hex:
        candidates.append(("hex", raw_hex))

    # 公钥（长度较短的 base64）
    if not candidates:
        raw_pub = _try_b64_public(text)
        if raw_pub:
            candidates.append(("base64", raw_pub))

    for encoding, raw in candidates:
        if not looks_like_der(raw):
            continue
        guess = guess_der(raw)
        if guess.kind == "unknown":
            continue

        parsed_as, key_size, notes = _parse_with_crypto(raw)

        # 两套判断可能不一致 —— 若 cryptography 说是私钥但骨架没看出来，以 crypto 为准
        if parsed_as == "private" and not guess.is_private:
            guess.kind = "private"
            guess.note += " (crypto 判定为私钥，DER 骨架未识别)"
        if parsed_as and parsed_as != guess.kind and parsed_as != "cert":
            notes.append(f"结构判断={guess.kind} 但 crypto 解析为 {parsed_as}")

        return KeyFinding(
            where=where,
            raw_length=len(text),
            encoding=encoding,
            guess=guess,
            parsed_as=parsed_as,
            key_size=key_size,
            sha256=hashlib.sha256(raw).hexdigest(),
            severity=severity_for(guess, unauthenticated),
            notes=notes,
        )

    return None


def inspect_jwk_value(obj: dict, where: str = "$", unauthenticated: bool = True) -> Optional[KeyFinding]:
    """检查一个 JSON 对象是不是 JWK 且含私钥字段。"""
    guess = guess_jwk(obj)
    if guess is None:
        return None
    return KeyFinding(
        where=where,
        raw_length=len(str(obj)),
        encoding="jwk",
        guess=guess,
        parsed_as=None,
        key_size=None,
        sha256=hashlib.sha256(str(obj).encode()).hexdigest(),
        severity=severity_for(guess, unauthenticated),
    )


__all__ = ["KeyFinding", "inspect_blob", "inspect_jwk_value"]

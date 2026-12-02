# -*- coding: utf-8 -*-
"""keyleak.formats —— 密钥格式识别

不做任何密码学验证，只判断"这段 DER 是什么结构"。
用于给检测结果一个可读的标签，以及在不依赖 cryptography 时提供后备判断。

DER 编码速查
------------
每段以 0x30 (SEQUENCE) 或 0x02 (INTEGER) 等 tag 开头，
紧跟长度：长度 < 0x80 时直接是长度值；>= 0x80 时低 7 位表示长度字段的字节数。
例如 30 82 04 BE = SEQUENCE, 长度占 2 字节, 值 0x04BE = 1214。
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

# ---------------------------------------------------------------- 常量
#
# 说明：这里刻意不维护"固定头部签名表"。
# 各密钥格式的头部前两字节都是 30 82（SEQUENCE + 2 字节长度），
# 长度部分随密钥大小变化，靠前缀匹配反而会误判。
# 真正的区分在 guess_der() 里按 ASN.1 骨架逐个字段判断。

# OID（内容字节，不含 tag/length）
OID_RSA_ENCRYPTION = bytes.fromhex("2a864886f70d010101")          # 1.2.840.113549.1.1.1
OID_EC_PUBLIC_KEY = bytes.fromhex("2a8648ce3d0201")               # 1.2.840.10045.2.1
OID_ED25519 = bytes.fromhex("2b6570")                              # 1.3.101.112
OID_ED448 = bytes.fromhex("2b6571")                                # 1.3.101.113
OID_X25519 = bytes.fromhex("2b656e")                               # 1.3.101.110
OID_X448 = bytes.fromhex("2b656f")                                 # 1.3.101.111
OID_DSA = bytes.fromhex("2a8648ce380401")                          # 1.2.840.10040.4.1

ALGORITHM_NAMES: dict[bytes, str] = {
    OID_RSA_ENCRYPTION: "RSA",
    OID_EC_PUBLIC_KEY: "EC",
    OID_ED25519: "Ed25519",
    OID_ED448: "Ed448",
    OID_X25519: "X25519",
    OID_X448: "X448",
    OID_DSA: "DSA",
}

# PEM 头标志（大小写不敏感）
PEM_MARKERS = {
    "PRIVATE KEY": "pkcs8-private",
    "RSA PRIVATE KEY": "pkcs1-rsa-private",
    "EC PRIVATE KEY": "sec1-ec-private",
    "DSA PRIVATE KEY": "dsa-private",
    "ENCRYPTED PRIVATE KEY": "encrypted-private",
    "OPENSSH PRIVATE KEY": "openssh-private",
    "PUBLIC KEY": "spki-public",
    "RSA PUBLIC KEY": "pkcs1-rsa-public",
    "CERTIFICATE": "x509-cert",
    "CERTIFICATE REQUEST": "csr",
}

# 严重程度
SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


@dataclass
class FormatGuess:
    """一个 base64/hex 字段的结构判断结果（未经密码学验证）。"""

    kind: str                 # private / public / cert / unknown
    label: str                # 具体格式名，例如 pkcs8-private
    algorithm: Optional[str]  # RSA / EC / Ed25519 / ...
    size_bytes: int
    note: str = ""

    @property
    def is_private(self) -> bool:
        return self.kind == "private"

    def describe(self) -> str:
        parts = [self.label]
        if self.algorithm:
            parts.append(self.algorithm)
        parts.append(f"{self.size_bytes}B")
        return " / ".join(parts)


# ---------------------------------------------------------------- DER 解析

def read_der_length(buf: bytes, offset: int) -> tuple[int, int]:
    """读 DER 长度字段。返回 (长度值, 长度字段占用字节数)。

    长度字段本身不含 tag。
    """
    if offset >= len(buf):
        raise ValueError("长度字段越界")
    first = buf[offset]
    if first < 0x80:
        return first, 1
    nbytes = first & 0x7F
    if nbytes == 0 or nbytes > 4:
        raise ValueError(f"不支持的 DER 长度编码: 0x{first:02x}")
    if offset + 1 + nbytes > len(buf):
        raise ValueError("长度字段越界")
    value = int.from_bytes(buf[offset + 1 : offset + 1 + nbytes], "big")
    return value, 1 + nbytes


def read_tlv(buf: bytes, offset: int = 0) -> tuple[int, int, bytes, int]:
    """读一个 TLV。返回 (tag, length, content, next_offset)。"""
    if offset >= len(buf):
        raise ValueError("TLV 越界")
    tag = buf[offset]
    length, len_size = read_der_length(buf, offset + 1)
    content_start = offset + 1 + len_size
    content_end = content_start + length
    if content_end > len(buf):
        raise ValueError("TLV 内容越界")
    return tag, length, buf[content_start:content_end], content_end


def looks_like_der(buf: bytes) -> bool:
    """粗判：是否是合法的 DER 序列（顶层必须是 SEQUENCE 且长度自洽）。"""
    if len(buf) < 8 or buf[0] != 0x30:
        return False
    try:
        _, length, _, end = read_tlv(buf, 0)
    except ValueError:
        return False
    # 允许末尾有少量填充
    return abs(end - len(buf)) <= 4


def find_oid(buf: bytes) -> Optional[str]:
    """在 DER 里找已知算法 OID。"""
    for oid, name in ALGORITHM_NAMES.items():
        if oid in buf:
            return name
    return None


def guess_der(buf: bytes) -> FormatGuess:
    """判断一段 DER 的结构类型。不做密码学验证，只看 ASN.1 骨架。"""
    if not looks_like_der(buf):
        return FormatGuess("unknown", "not-der", None, len(buf), "不像合法 DER 序列")

    algo = find_oid(buf)
    size = len(buf)

    try:
        tag, length, content, _ = read_tlv(buf, 0)          # 顶层 SEQUENCE
        # 取第一个子元素
        tag1, len1, c1, next1 = read_tlv(content, 0)
    except ValueError as exc:
        return FormatGuess("unknown", "malformed-der", algo, size, str(exc))

    # ---- PKCS#8 PrivateKeyInfo: SEQUENCE { INTEGER 0, AlgorithmIdentifier, OCTET STRING }
    if tag1 == 0x02 and len1 == 1 and c1 == b"\x00":
        try:
            tag2, len2, c2, next2 = read_tlv(content, next1)
            if tag2 == 0x30:                                 # AlgorithmIdentifier
                tag3, len3, _, _ = read_tlv(content, next2)
                if tag3 == 0x04 and len3 >= 32:              # OCTET STRING 私钥本体
                    return FormatGuess("private", "pkcs8-private", algo, size,
                                       f"内层私钥 {len3}B")
        except ValueError:
            pass
        # 也可能是 PKCS#1 RSAPrivateKey: SEQUENCE { INTEGER 0, INTEGER n, INTEGER e, ... }
        try:
            tag2, len2, c2, _ = read_tlv(content, next1)
            if tag2 == 0x02 and len2 >= 64:                  # n 至少 512 位
                return FormatGuess("private", "pkcs1-rsa-private", "RSA", size,
                                   f"n={len2}B")
        except ValueError:
            pass

    # ---- SEC1 ECPrivateKey: SEQUENCE { INTEGER 1, OCTET STRING, [0] OID }
    if tag1 == 0x02 and len1 == 1 and c1 == b"\x01":
        try:
            tag2, len2, _, _ = read_tlv(content, next1)
            if tag2 == 0x04 and len2 in (32, 48, 57, 66, 121):
                return FormatGuess("private", "sec1-ec-private", "EC", size,
                                   f"私钥标量 {len2}B")
        except ValueError:
            pass

    # ---- SubjectPublicKeyInfo: SEQUENCE { SEQUENCE{OID,...}, BIT STRING }
    if tag1 == 0x30:
        try:
            tag2, len2, c2, _ = read_tlv(content, next1)
            if tag2 == 0x03 and len2 >= 33:                  # BIT STRING
                return FormatGuess("public", "spki-public", algo, size,
                                   f"位串 {len2}B")
        except ValueError:
            pass

    # ---- X.509 Certificate: SEQUENCE { SEQUENCE{tbs}, SEQUENCE{alg}, BIT STRING }
    if tag1 == 0x30:
        try:
            tag2, len2, _, next2 = read_tlv(content, next1)
            tag3, len3, _, _ = read_tlv(content, next2)
            if tag2 == 0x30 and tag3 == 0x30:
                return FormatGuess("cert", "x509-cert", algo, size)
        except ValueError:
            pass

    # ---- PKCS#1 RSAPublicKey: SEQUENCE { INTEGER n, INTEGER e }
    if tag1 == 0x02 and len1 >= 64:
        try:
            tag2, len2, c2, _ = read_tlv(content, next1)
            if tag2 == 0x02 and len2 <= 8:                   # e 很小
                return FormatGuess("public", "pkcs1-rsa-public", "RSA", size,
                                   f"n={len1}B")
        except ValueError:
            pass

    return FormatGuess("unknown", "unrecognized-der", algo, size)


# ---------------------------------------------------------------- PEM

_PEM_RE = re.compile(
    r"-----BEGIN ([A-Z0-9 ]+)-----\s*(.*?)\s*-----END \1-----",
    re.DOTALL,
)


def scan_pem(text: str) -> list[FormatGuess]:
    """在任意文本里找 PEM 块。"""
    out: list[FormatGuess] = []
    for m in _PEM_RE.finditer(text):
        header = m.group(1).upper().strip()
        label = PEM_MARKERS.get(header, "pem-unknown")
        label_upper = label.upper()

        if "PRIVATE" in label_upper:
            kind = "private"
        elif "PUBLIC" in label_upper:
            kind = "public"
        elif label in ("x509-cert", "csr"):
            kind = "cert" if label == "x509-cert" else "unknown"
        else:
            kind = "unknown"

        out.append(FormatGuess(kind, label, None, len(m.group(0)), f"PEM {header}"))
    return out


# ---------------------------------------------------------------- JWK

_JWK_PRIVATE_FIELDS = {
    "RSA": {"d", "p", "q", "dp", "dq", "qi"},
    "EC": {"d"},
    "OKP": {"d"},
    "oct": {"k"},
}


def guess_jwk(obj: dict) -> Optional[FormatGuess]:
    """判断一个 JSON 对象是否是 JWK，以及是否含私钥字段。"""
    kty = obj.get("kty")
    if not isinstance(kty, str):
        return None
    private_fields = _JWK_PRIVATE_FIELDS.get(kty, set())
    present = private_fields & set(obj.keys())
    if present:
        return FormatGuess("private", f"jwk-{kty.lower()}", kty, len(str(obj)),
                           f"含私钥字段 {sorted(present)}")
    if kty in ("RSA", "EC", "OKP") and any(k in obj for k in ("n", "x")):
        return FormatGuess("public", f"jwk-{kty.lower()}", kty, len(str(obj)),
                           "仅公开字段")
    return None


# ---------------------------------------------------------------- 工具

def severity_for(fmt: FormatGuess, unauthenticated: bool) -> str:
    """按"是不是私钥 + 是否需要认证"给严重级。"""
    if fmt.is_private:
        return "critical" if unauthenticated else "high"
    if fmt.kind == "cert":
        return "info"
    if fmt.kind == "public":
        return "info"
    return "low"


__all__ = [
    "FormatGuess",
    "guess_der",
    "guess_jwk",
    "scan_pem",
    "looks_like_der",
    "read_tlv",
    "severity_for",
    "SEVERITY_ORDER",
]

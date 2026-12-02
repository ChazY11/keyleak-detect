# -*- coding: utf-8 -*-
"""识别能力测试

关键点：这套测试不依赖任何真实目标产生的材料。
所有密钥都在测试运行时现场生成。
"""
from __future__ import annotations

import base64
import json

import pytest

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from keyleak.formats import guess_der, guess_jwk, looks_like_der, scan_pem
from keyleak.detector import inspect_blob
from keyleak.scanner import scan_text


# ---------------------------------------------------------------- 夹具

@pytest.fixture(scope="module")
def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="module")
def ec_key():
    return ec.generate_private_key(ec.SECP256R1())


@pytest.fixture(scope="module")
def ed_key():
    return ed25519.Ed25519PrivateKey.generate()


def _der(key, fmt, enc=serialization.Encoding.DER):
    if hasattr(key, "private_bytes") and fmt in (
        serialization.PrivateFormat.PKCS8,
        serialization.PrivateFormat.TraditionalOpenSSL,
    ):
        return key.private_bytes(enc, fmt, serialization.NoEncryption())
    return key.public_bytes(enc, fmt)


# ---------------------------------------------------------------- DER 骨架

def test_looks_like_der_accepts_sequence(rsa_key):
    der = _der(rsa_key, serialization.PrivateFormat.PKCS8)
    assert looks_like_der(der)


def test_looks_like_der_rejects_garbage():
    assert not looks_like_der(b"not a der at all, just text")
    assert not looks_like_der(b"")
    assert not looks_like_der(b"\x30\x03\x02\x01\x00")


# ---------------------------------------------------------------- 私钥识别

def test_pkcs8_private_identified(rsa_key):
    der = _der(rsa_key, serialization.PrivateFormat.PKCS8)
    g = guess_der(der)
    assert g.kind == "private"
    assert g.label == "pkcs8-private"
    assert g.algorithm == "RSA"


def test_pkcs1_private_identified(rsa_key):
    der = _der(rsa_key, serialization.PrivateFormat.TraditionalOpenSSL)
    g = guess_der(der)
    assert g.kind == "private"
    assert g.label in ("pkcs1-rsa-private", "pkcs8-private")


def test_ec_sec1_private_identified(ec_key):
    der = _der(ec_key, serialization.PrivateFormat.TraditionalOpenSSL)
    g = guess_der(der)
    assert g.kind == "private"
    assert g.algorithm == "EC"


# ---------------------------------------------------------------- 公钥识别

def test_spki_public_not_private(rsa_key):
    der = _der(rsa_key.public_key(), serialization.PublicFormat.SubjectPublicKeyInfo)
    g = guess_der(der)
    assert g.kind == "public"
    assert not g.is_private


def test_pkcs1_rsa_public_not_private(rsa_key):
    der = _der(rsa_key.public_key(), serialization.PublicFormat.PKCS1)
    g = guess_der(der)
    assert not g.is_private


# ---------------------------------------------------------------- 端到端

def test_scan_finds_private_key_in_json(rsa_key):
    der = _der(rsa_key, serialization.PrivateFormat.PKCS8)
    payload = json.dumps({"data": {"someField": base64.b64encode(der).decode()}})
    res = scan_text(payload)
    assert res.has_leak
    assert res.private_keys[0].where == "$.data.someField"


def test_scan_ignores_public_key(rsa_key):
    der = _der(rsa_key.public_key(), serialization.PublicFormat.SubjectPublicKeyInfo)
    payload = json.dumps({"publicKey": base64.b64encode(der).decode()})
    res = scan_text(payload)
    assert not res.has_leak
    assert len(res.findings) == 1
    assert not res.findings[0].is_private


def test_scan_returns_nothing_for_plain_json():
    payload = json.dumps({"name": "hello", "count": 3, "ok": True})
    res = scan_text(payload)
    assert not res.findings


def test_scan_deep_nesting(rsa_key):
    der = _der(rsa_key, serialization.PrivateFormat.PKCS8)
    node = {"k": base64.b64encode(der).decode()}
    for _ in range(6):
        node = {"nested": node}
    res = scan_text(json.dumps(node))
    assert res.has_leak


# ---------------------------------------------------------------- PEM

def test_scan_pem_block(rsa_key):
    pem = rsa_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    blocks = scan_pem(pem)
    assert len(blocks) == 1
    assert blocks[0].is_private

    res = scan_text("配置内容如下：\n" + pem + "\n结束")
    assert res.has_leak


# ---------------------------------------------------------------- JWK

def test_jwk_private_detected():
    jwk = {"kty": "RSA", "n": "abc", "e": "AQAB", "d": "secret-exponent"}
    g = guess_jwk(jwk)
    assert g is not None and g.is_private


def test_jwk_public_not_private():
    jwk = {"kty": "RSA", "n": "abc", "e": "AQAB"}
    g = guess_jwk(jwk)
    assert g is not None and not g.is_private


def test_jwk_ignores_non_jwk():
    assert guess_jwk({"foo": "bar"}) is None
    assert guess_jwk({"kty": "unknown-type"}) is None


# ---------------------------------------------------------------- 负样本

@pytest.mark.parametrize("text", [
    "",
    "short",
    base64.b64encode(b"hello world, definitely not a key").decode(),
    "a" * 400,
    "{\"x\": 1}",
])
def test_negative_samples_produce_no_finding(text):
    assert inspect_blob(text) is None


# ---------------------------------------------------------------- 编码

def test_hex_encoded_private_key(rsa_key):
    der = _der(rsa_key, serialization.PrivateFormat.PKCS8)
    payload = json.dumps({"blob": der.hex()})
    res = scan_text(payload)
    assert res.has_leak
    assert res.private_keys[0].encoding == "hex"


def test_base64_with_newlines(rsa_key):
    der = _der(rsa_key, serialization.PrivateFormat.PKCS8)
    b64 = base64.b64encode(der).decode()
    wrapped = "\n".join(b64[i:i + 76] for i in range(0, len(b64), 76))
    payload = json.dumps({"key": wrapped})
    res = scan_text(payload)
    assert res.has_leak


# ---------------------------------------------------------------- 稳定性

def test_same_key_same_hash(rsa_key):
    der = _der(rsa_key, serialization.PrivateFormat.PKCS8)
    b64 = base64.b64encode(der).decode()
    f1 = inspect_blob(b64, "$.a")
    f2 = inspect_blob(b64, "$.b")
    assert f1 is not None and f2 is not None
    assert f1.sha256 == f2.sha256


def test_different_keys_different_hash(rsa_key, ec_key):
    out = []
    for k in (rsa_key, ec_key):
        der = _der(k, serialization.PrivateFormat.PKCS8)
        f = inspect_blob(base64.b64encode(der).decode())
        assert f is not None
        out.append(f.sha256)
    assert out[0] != out[1]

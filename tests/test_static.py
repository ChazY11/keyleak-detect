# -*- coding: utf-8 -*-
"""静态性判定测试 —— 全部使用合成哈希，不涉及任何真实系统。"""
from __future__ import annotations

import pytest

from keyleak.static_check import analyze_hashes, StaticVerdict


def test_all_same_is_static():
    v = analyze_hashes(["a" * 64] * 5)
    assert v.label == "static"
    assert v.is_static
    assert v.samples_ok == 5
    assert v.distinct == 1


def test_all_different_is_rotated():
    v = analyze_hashes([f"{i:064x}" for i in range(5)])
    assert v.label == "rotated"
    assert not v.is_static
    assert v.distinct == 5


def test_partial_overlap_is_rotated_partial():
    v = analyze_hashes(["a" * 64, "a" * 64, "b" * 64, "c" * 64])
    assert v.label == "rotated-partial"
    assert v.distinct == 3


def test_insufficient_samples_is_inconclusive():
    assert analyze_hashes([]).label == "inconclusive"
    assert analyze_hashes(["a" * 64]).label == "inconclusive"


def test_failures_counted():
    v = analyze_hashes(["a" * 64, "a" * 64], failed=3)
    assert v.label == "static"
    assert v.samples_ok == 2
    assert v.samples_failed == 3


def test_none_entries_ignored():
    v = analyze_hashes([None, "a" * 64, None, "a" * 64])
    assert v.label == "static"
    assert v.samples_ok == 2


def test_severity_boost():
    assert analyze_hashes(["a" * 64] * 3).severity_boost == "escalate"
    assert analyze_hashes([f"{i:064x}" for i in range(3)]).severity_boost == "none"
    assert analyze_hashes(["a" * 64, "a" * 64, "b" * 64]).severity_boost == "note"


def test_sample_endpoint_uses_fetch(monkeypatch):
    """确认采样函数会按次数调用，且不吞异常。"""
    calls = {"n": 0}
    values = ["x", "x", "x"]

    def fake_fetch():
        i = calls["n"]
        calls["n"] += 1
        return values[i] if i < len(values) else None

    from keyleak.static_check import sample_endpoint
    v = sample_endpoint(fake_fetch, times=3, delay=0)
    assert calls["n"] == 3
    assert v.label == "static"


def test_sample_endpoint_survives_exceptions(monkeypatch):
    def boom():
        raise RuntimeError("network down")

    from keyleak.static_check import sample_endpoint
    v = sample_endpoint(boom, times=3, delay=0)
    assert v.label == "inconclusive"
    assert v.samples_failed == 3

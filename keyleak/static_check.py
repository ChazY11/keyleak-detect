# -*- coding: utf-8 -*-
"""keyleak.static_check —— 判定密钥是否全站静态

为什么重要
----------
同样是私钥泄露，"每次会话生成不同密钥"和"全站同一把密钥"危害差一个量级：

* 按会话轮换 —— 泄露的只是某一次会话，影响受限
* 全站静态   —— 泄露的是所有历史与未来会话，等于该系统加密层全线失效

判定方法
--------
对同一端点连续采样 N 次，比较密钥字节的 SHA-256：

* 全部一致       → static（静态）
* 部分一致       → rotated-partial（可能按小时/按进程轮换）
* 全部不同       → rotated（按会话轮换，正常）
* 采样失败过多   → inconclusive（无法判定）
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Callable, Optional


@dataclass
class StaticVerdict:
    """静态性判定结果。"""

    label: str                       # static / rotated / rotated-partial / inconclusive
    samples_ok: int                  # 成功取到密钥的次数
    samples_failed: int              # 失败次数
    distinct: int                    # 不同的密钥数量
    hashes: dict[str, int] = field(default_factory=dict)   # sha256 -> 出现次数
    note: str = ""

    @property
    def is_static(self) -> bool:
        return self.label == "static"

    @property
    def severity_boost(self) -> str:
        """静态密钥应把严重级往上提。"""
        if self.label == "static":
            return "escalate"
        if self.label == "rotated-partial":
            return "note"
        return "none"

    def describe(self) -> str:
        if self.label == "static":
            return f"静态密钥（{self.samples_ok} 次采样全部相同）"
        if self.label == "rotated":
            return f"按会话轮换（{self.samples_ok} 次采样得到 {self.distinct} 个不同密钥）"
        if self.label == "rotated-partial":
            return f"部分轮换（{self.samples_ok} 次采样得到 {self.distinct} 个密钥）"
        return f"无法判定（成功 {self.samples_ok} / 失败 {self.samples_failed}）"


def analyze_hashes(hashes: list[Optional[str]], failed: int = 0) -> StaticVerdict:
    """给定一批 SHA-256（None 表示该次没拿到），判定静态性。"""
    ok = [h for h in hashes if h]
    total = len(ok) + failed

    if len(ok) < 2:
        return StaticVerdict(
            label="inconclusive",
            samples_ok=len(ok),
            samples_failed=failed,
            distinct=len(set(ok)),
            note=f"成功采样 {len(ok)} 次，不足以判定（需要 ≥2 次）",
        )

    counter = Counter(ok)
    distinct = len(counter)

    if distinct == 1:
        return StaticVerdict("static", len(ok), failed, 1, dict(counter),
                             "所有采样返回同一把密钥")
    if distinct == len(ok):
        return StaticVerdict("rotated", len(ok), failed, distinct, dict(counter),
                             "每次采样都不同，按会话轮换")
    return StaticVerdict("rotated-partial", len(ok), failed, distinct, dict(counter),
                         "存在重复但不全同，可能按时间/进程轮换")


def sample_endpoint(fetch: Callable[[], Optional[str]], times: int = 5,
                    delay: float = 0.4) -> StaticVerdict:
    """连续采样一个端点 N 次。

    参数
    ----
    fetch : 无参可调用，返回该次取到的密钥字符串（或 None）
    times : 采样次数，默认 5
    delay : 每次之间的间隔秒数，默认 0.4（对生产系统保持礼貌）

    注意
    ----
    本函数只读取，不提交任何数据。间隔不宜过短，避免对目标造成压力。
    """
    import hashlib
    import time

    hashes: list[Optional[str]] = []
    failed = 0
    for i in range(max(1, times)):
        try:
            value = fetch()
        except Exception:
            value = None
        if not value:
            failed += 1
        else:
            hashes.append(hashlib.sha256(value.encode()).hexdigest())
        if i < times - 1 and delay > 0:
            time.sleep(delay)

    return analyze_hashes(hashes, failed)


__all__ = ["StaticVerdict", "analyze_hashes", "sample_endpoint"]

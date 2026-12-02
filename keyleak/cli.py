# -*- coding: utf-8 -*-
"""keyleak.cli —— 命令行入口

用法示例
--------
# 扫一个 JSON 文件
keyleak scan response.json

# 直接扫一个 URL（无需认证）
keyleak scan https://example.com/api/config

# 带认证头扫
keyleak scan https://example.com/api/config -H "Authorization: Bearer xxx"

# 判定密钥是否全站静态（连续采样 5 次）
keyleak static https://example.com/api/key --path publicKey --times 5

# 从 stdin 读
curl -s https://example.com/api/x | keyleak scan -

退出码
------
0  未发现私钥
1  发现私钥泄露（可用于 CI 卡口）
2  运行错误
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .detector import KeyFinding
from .formats import SEVERITY_ORDER
from .http import fetch, fetch_json_value, header_dict
from .scanner import scan_text
from .static_check import sample_endpoint

# 终端着色（无 colorama 依赖）
_COLORS = {
    "critical": "\033[97;41m",   # 白字红底
    "high": "\033[91m",
    "medium": "\033[93m",
    "low": "\033[94m",
    "info": "\033[90m",
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
}


def _c(text: str, key: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"{_COLORS.get(key, '')}{text}{_COLORS['reset']}"


# ---------------------------------------------------------------- 输出

def render_text(findings: list[KeyFinding], color: bool = True,
                verbose: bool = False) -> str:
    if not findings:
        return _c("未发现密钥泄露。", "info", color)

    findings = sorted(findings,
                      key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.where))
    lines: list[str] = []
    shown = findings if verbose else [f for f in findings if f.is_private]

    if not shown:
        lines.append(_c("未发现私钥。以下是识别到的公钥/证书（如需查看加 --verbose）：", "info", color))
        for f in findings[:10]:
            lines.append(f"  {_c('[info]', 'info', color)} {f.where}  {f.summary()}")
        return "\n".join(lines)

    for f in shown:
        tag = _c(f"[{f.severity.upper()}]", f.severity, color)
        lines.append(f"{tag} {_c(f.where, 'bold', color)}")
        lines.append(f"    {f.summary()}")
        if f.encoding != "pem":
            lines.append(f"    编码={f.encoding}  原始长度={f.raw_length}")
        if f.sha256:
            lines.append(f"    sha256={f.sha256[:32]}…")
        for n in f.notes:
            lines.append(f"    {_c('note: ' + n, 'dim', color)}")
        lines.append("")

    n_priv = sum(1 for f in findings if f.is_private)
    lines.append(_c(f"共 {n_priv} 处私钥泄露 / {len(findings)} 个密钥对象。", "bold", color))
    return "\n".join(lines)


def render_json(findings: list[KeyFinding], extra: dict | None = None) -> str:
    payload = {
        "tool": "keyleak-detect",
        "version": __version__,
        "findings": [
            {
                "where": f.where,
                "severity": f.severity,
                "is_private": f.is_private,
                "format": f.guess.label,
                "kind": f.guess.kind,
                "algorithm": f.guess.algorithm,
                "parsed_as": f.parsed_as,
                "key_size": f.key_size,
                "encoding": f.encoding,
                "raw_length": f.raw_length,
                "sha256": f.sha256,
                "notes": f.notes,
            }
            for f in findings
        ],
        "summary": {
            "total": len(findings),
            "private": sum(1 for f in findings if f.is_private),
            "has_leak": any(f.is_private for f in findings),
        },
    }
    if extra:
        payload.update(extra)
    return json.dumps(payload, ensure_ascii=False, indent=2)


# ---------------------------------------------------------------- 子命令

def cmd_scan(args: argparse.Namespace) -> int:
    color = sys.stdout.isatty() and not args.no_color
    headers = header_dict(args.header)

    if args.target == "-":
        text = sys.stdin.read()
        unauthenticated = True
    elif Path(args.target).exists():
        text = Path(args.target).read_text(encoding="utf-8", errors="replace")
        unauthenticated = True
    elif args.target.startswith(("http://", "https://")):
        res = fetch(args.target, headers=headers, timeout=args.timeout,
                    insecure=args.insecure)
        if not res.ok:
            print(f"取数失败: {res.error}", file=sys.stderr)
            return 2
        text = res.body
        unauthenticated = res.unauthenticated
    else:
        print(f"目标不存在且不是 URL: {args.target}", file=sys.stderr)
        return 2

    result = scan_text(text, unauthenticated=unauthenticated)

    if args.format == "json":
        print(render_json(result.findings))
    else:
        print(render_text(result.findings, color, verbose=args.verbose))
        if args.verbose and result.skipped:
            for s in result.skipped:
                print(_c(f"  skip: {s}", "dim", color))

    return 1 if result.has_leak else 0


def cmd_static(args: argparse.Namespace) -> int:
    color = sys.stdout.isatty() and not args.no_color
    headers = header_dict(args.header)

    def one_sample() -> str | None:
        return fetch_json_value(args.url, args.path, headers=headers,
                                timeout=args.timeout, insecure=args.insecure)

    verdict = sample_endpoint(one_sample, times=args.times, delay=args.delay)

    if args.format == "json":
        print(json.dumps({
            "label": verdict.label,
            "samples_ok": verdict.samples_ok,
            "samples_failed": verdict.samples_failed,
            "distinct": verdict.distinct,
            "note": verdict.note,
        }, ensure_ascii=False, indent=2))
    else:
        sev = "critical" if verdict.is_static else "info"
        print(f"{_c('[' + verdict.label + ']', sev, color)} {verdict.describe()}")
        if verdict.is_static:
            print(_c("  静态密钥意味着该系统所有会话共用一把密钥，"
                     "一次泄露即等同于全部历史与未来会话失守。", "high", color))
        elif verdict.label == "rotated":
            print(_c("  按会话轮换属正常设计。", "info", color))

    return 1 if verdict.is_static else 0


def cmd_self_test(args: argparse.Namespace) -> int:
    """自检：生成一对密钥，验证工具能认出来。"""
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec, rsa
    except ImportError:
        print("需要 cryptography 才能自检：pip install cryptography", file=sys.stderr)
        return 2

    import base64

    print("生成测试密钥对…")
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ec_key = ec.generate_private_key(ec.SECP256R1())

    cases = {
        "rsa 私钥 PKCS#8": rsa_key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()),
        "rsa 私钥 PKCS#1": rsa_key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption()),
        "rsa 公钥 SPKI": rsa_key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo),
        "ec 私钥 SEC1": ec_key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption()),
        "ec 公钥 SPKI": ec_key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo),
    }

    expect_private = {"rsa 私钥 PKCS#8", "rsa 私钥 PKCS#1", "ec 私钥 SEC1"}
    ok = True
    for name, der in cases.items():
        b64 = base64.b64encode(der).decode()
        payload = json.dumps({"data": {"key": b64}})
        res = scan_text(payload)
        got = [f for f in res.findings]
        is_priv = bool(got and got[0].is_private)
        want_priv = name in expect_private
        mark = "✓" if is_priv == want_priv else "✗"
        if is_priv != want_priv:
            ok = False
        label = got[0].guess.label if got else "未识别"
        print(f"  {mark} {name:<18} 识别为 {label:<20} "
              f"{'私钥' if is_priv else '非私钥'}")

    print()
    print("自检通过。" if ok else "自检失败：有格式未被正确识别。")
    return 0 if ok else 1


# ---------------------------------------------------------------- 入口

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="keyleak",
        description="检测 API / 配置文件是否泄露私钥（防御性自查工具）",
        epilog="发现泄露后请立即轮换密钥，并检查历史流量是否被留存。",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    # scan
    s = sub.add_parser("scan", help="扫描文件 / URL / stdin 中的密钥")
    s.add_argument("target", help="文件路径、http(s) URL，或 - 表示 stdin")
    s.add_argument("-H", "--header", action="append", metavar="K: V",
                   help="自定义请求头，可重复")
    s.add_argument("--format", choices=["text", "json"], default="text")
    s.add_argument("--verbose", action="store_true", help="同时显示公钥与证书")
    s.add_argument("--no-color", action="store_true")
    s.add_argument("--timeout", type=float, default=15.0)
    s.add_argument("--insecure", action="store_true", help="跳过 TLS 证书校验")
    s.set_defaults(func=cmd_scan)

    # static
    st = sub.add_parser("static", help="判定密钥是否全站静态（连续采样）")
    st.add_argument("url")
    st.add_argument("--path", default="",
                    help="JSON 点分路径，例如 publicKey 或 data.key")
    st.add_argument("--times", type=int, default=5, help="采样次数，默认 5")
    st.add_argument("--delay", type=float, default=0.4, help="采样间隔秒，默认 0.4")
    st.add_argument("-H", "--header", action="append", metavar="K: V")
    st.add_argument("--format", choices=["text", "json"], default="text")
    st.add_argument("--no-color", action="store_true")
    st.add_argument("--timeout", type=float, default=15.0)
    st.add_argument("--insecure", action="store_true")
    st.set_defaults(func=cmd_static)

    # self-test
    t = sub.add_parser("self-test", help="用生成的密钥验证识别能力")
    t.set_defaults(func=cmd_self_test)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

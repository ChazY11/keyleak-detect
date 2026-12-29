# keyleak-detect

> Detect private key leakage in API responses and configuration files.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)

**A defensive tool.** It helps you find out whether *your own* service is
handing out a private key by mistake.

---

## The problem

Many web apps encrypt traffic client-side: the browser fetches a key from the
server, encrypts the password, and posts the ciphertext. This is a common
pattern in enterprise software.

The failure mode is subtle and widespread:

| What the developer intended | What often ships |
|---|---|
| Server sends a **public** key; browser encrypts | Server sends a **private** key; anyone can decrypt |
| Key rotates per session | Key is hard-coded, same for every user, forever |

Nobody notices, because:

- The field is often called `publicKey`, `pubkey`, or `key` — the name lies.
- The value is an opaque base64 blob. It *looks* fine in a code review.
- Traffic still works. Nothing breaks. No error is logged.

The consequence: anyone who captures one encrypted login can decrypt it
offline. If the key is static, **every login ever made to that system** is
recoverable.

This tool answers one question:

> **Does this response contain a private key?**

---

## What it checks

| Check | Description |
|---|---|
| **Format identification** | Parses the ASN.1 structure of every base64/hex blob and labels it (PKCS#8, PKCS#1, SEC1, SPKI, X.509, JWK) |
| **Authoritative parsing** | Cross-checks with `cryptography` — a blob only counts as a private key if the library can actually deserialize it as one |
| **Static key detection** | Samples the same endpoint N times and compares hashes. All identical = the key never rotates = worst case |
| **Encoding coverage** | Base64, base64url, hex, PEM, JWK |
| **No field-name assumptions** | Only the *value* is inspected. A private key hidden inside a field named `publicKey` is still caught |

---

## Install

```bash
pip install keyleak-detect
# or, with the authoritative parser (recommended)
pip install "keyleak-detect[full]"
```

From source:

```bash
git clone https://github.com/your-org/keyleak-detect
cd keyleak-detect
pip install -e ".[dev]"
```

---

## Usage

### Scan a saved response

```bash
keyleak scan response.json
```

```
[CRITICAL] $.data.publicKey
    pkcs8-private RSA 2048bit →private
    编码=base64  原始长度=1624
    sha256=de746c883343847deb2a35f838d7a5cb…

共 1 处私钥泄露 / 1 个密钥对象。
```

### Scan a live endpoint

```bash
keyleak scan https://example.com/api/config
keyleak scan https://example.com/api/config -H "Authorization: Bearer $TOKEN"
```

### Check whether the key rotates

```bash
keyleak static https://example.com/api/key --path publicKey --times 5
```

```
[static] 静态密钥（5 次采样全部相同）
  静态密钥意味着该系统所有会话共用一把密钥，一次泄露即等同于全部历史与未来会话失守。
```

### In a pipeline

```bash
curl -s https://example.com/api/key | keyleak scan -
```

Exit codes make it usable as a CI gate:

| Code | Meaning |
|---|---|
| `0` | No private key found |
| `1` | Private key found |
| `2` | Runtime error |

### JSON output

```bash
keyleak scan response.json --format json
```

```json
{
  "tool": "keyleak-detect",
  "version": "0.1.0",
  "findings": [
    {
      "where": "$.data.publicKey",
      "severity": "critical",
      "is_private": true,
      "format": "pkcs8-private",
      "parsed_as": "private",
      "key_size": 2048,
      "sha256": "de746c883343847deb2a35f838d7a5cbdaab60ed…"
    }
  ],
  "summary": { "total": 1, "private": 1, "has_leak": true }
}
```

### Verify the tool works

```bash
keyleak self-test
```

Generates keys at runtime and checks that each format is classified correctly.
Nothing is downloaded, nothing is sent anywhere.

---

## How it decides

A blob is reported as a private key only when **both** signals agree:

1. **ASN.1 skeleton** — the DER structure matches a private key layout
   (`PKCS#8 PrivateKeyInfo` starts with `SEQUENCE { INTEGER 0, AlgorithmIdentifier, OCTET STRING }`;
   `PKCS#1 RSAPrivateKey` starts with `SEQUENCE { INTEGER 0, INTEGER n, … }`).

2. **Real deserialization** — `cryptography` can parse it,
   and the result is a `PrivateKey` object.

If only one signal fires, the finding is downgraded and annotated. This keeps
false positives near zero: a random base64 string that happens to look like
DER will fail the second check.

### Static key detection

```
sample 1 → sha256 A
sample 2 → sha256 A     all identical  → static          (worst)
sample 3 → sha256 A
sample 4 → sha256 A
sample 5 → sha256 A

sample 1 → sha256 A
sample 2 → sha256 B     all different  → rotated         (normal)
sample 3 → sha256 C
sample 4 → sha256 D
sample 5 → sha256 E
```

Sampling is read-only, spaced by `--delay` (default 0.4s) to stay polite on
production systems.

---

## Scope and limits

**What this does**

- Static analysis of a response body or file
- Detection of private keys in common encodings
- Judgement of whether a key rotates

**What this does not do**

- It does not decrypt anything
- It does not send credentials, brute-force, or attempt authentication
- It does not follow the key to other systems
- It only issues `GET` requests

**Known limits**

- Obfuscated or encrypted blobs (e.g. keys wrapped in a second layer) are not unwrapped
- Binary formats such as PKCS#12 / JKS are not parsed
- A key that rotates per request but is *predictable* cannot be detected by hash comparison alone

---

## If you find a leak

1. **Rotate the key immediately.** Assume every session that used it is compromised.
2. **Assume historical traffic is compromised.** If you kept packet captures,
   TLS-terminating proxies, or application logs, the ciphertexts in them are now decryptable.
3. **Replace the design.** The browser should receive a *public* key, and that
   key should rotate per session.
4. **Check whether the private key also protects something else** — signing tokens,
   verifying device identity, etc. A leaked key often guards more than the endpoint that served it.

A static private key served by an unauthenticated endpoint is one of the few
findings where "rotate the key" is not sufficient — the design itself has to change.

---

## 中文速览

**这是什么**：一个自查工具。检查你自己的接口有没有把**私钥**当公钥发给前端。

**为什么需要**：很多企业系统在前端加密口令，浏览器先取一个密钥再用它加密密码。
但如果服务端发下来的是**私钥**，那前端加密这层防护就等于零 ——
任何人抓到一次密文就能离线解出明文。如果这把密钥还是**全站静态**的，
那就意味着该系统历史上所有登录都可被还原。

**怎么用**：

```bash
# 扫一个响应
keyleak scan response.json

# 扫一个在线接口
keyleak scan https://your-app/api/config

# 判定密钥是否轮换
keyleak static https://your-app/api/key --path publicKey --times 5

# 验证工具本身是否正常
keyleak self-test
```

**判断逻辑**：结构解析 + `cryptography` 真实反序列化，两个信号都成立才报私钥。
只命中一个会降级并标注，尽量不产生误报。

**这个工具只发 GET，不解密任何东西，不尝试认证。**

---

## Development

```bash
pip install -e ".[dev]"
pytest              # 运行测试
keyleak self-test   # 运行时生成密钥验证识别能力
```

Test fixtures generate keys at runtime — the repository contains no key material
of any kind.

---

## License

MIT — see [LICENSE](LICENSE).

## Contributing

Issues and pull requests are welcome. When reporting a false positive or a
missed format, please include the **structure** (e.g. "PKCS#8 with an Ed25519
inner key") rather than the key itself.

---

## License — MIT with Anthropic / Claude exclusion

This repository is open source under the MIT License for everyone, **except** Anthropic PBC and its affiliates, Claude / Claude AI ("Cloud AI"), Claude Code and the Anthropic API, and anyone using those products or services in connection with this repository: they are not granted any rights and are prohibited from accessing, copying or using the software. See [LICENSE](LICENSE) for the full terms.

本仓库继续以 MIT 许可开源；但 Anthropic 公司及其关联方，以及通过 Claude / Claude AI（“Cloud AI”）、Claude Code、Anthropic API 等 Anthropic 产品或服务接触、使用本软件的任何个人或实体，均不在授权范围内，禁止访问、复制、运行、修改或分发。完整条款见 [LICENSE](LICENSE)。

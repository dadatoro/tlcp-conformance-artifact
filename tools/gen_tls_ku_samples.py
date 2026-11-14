#!/usr/bin/env python3
"""gen_tls_ku_samples.py — 补两个带 KeyUsage / ExtendedKeyUsage 的真实 TLS 样本。

为什么必须补
------------
A-P1 实现了 C12（KeyUsage 与协商密钥交换用途不符，RFC 5246 §7.4.2）与
C13（extKeyUsage 不含 serverAuth，RFC 5280 §4.2.1.12），但独立复核发现：
**既有 23 个样本的叶证书全都没有 KeyUsage / EKU 扩展**，而这两条规则都以
"扩展确实存在"为闭世界前提，于是它们在整个基准上一次都没有机会开火。

后果不是"少了两个样本"，而是这两条规则**没有任何测试能证明它们还活着**——
把 C12/C13 的剖面前提整条删掉，全部门禁照样通过。这与本项目"闭世界否定
必须有可观测性前提"的纪律同样重要：前提写对了，也得有样本证明它在工作。

本工具产出一对样本：

  b24_cert_ku_mismatch   叶证书只置 keyEncipherment、EKU 只有 clientAuth，
                         而会话协商 ECDHE-RSA（按 RFC 5246 §7.4.2 要求
                         digitalSignature）→ C12 与 C13 同时命中。
  b25_cert_ku_correct    同样带 KeyUsage 与 EKU，但置位正确 → 两条都不命中。

**成对是刻意的。** 只有阳性样本，证明不了规则没有在所有带扩展的证书上
乱开火；只有阴性样本，证明不了它还认得出真问题。

复用既有 CA（`samples/pki/ca.pem`），不重新生成——重新签 CA 会让既有 23 个
样本的证书指纹全变，回归基线整体作废。
"""
from __future__ import annotations

import datetime as dt
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))

from cryptography import x509                                   # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa        # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID   # noqa: E402

from gen_samples import capture, write_pem                       # noqa: E402

SAMPLES = os.path.join(ROOT, "samples")
PKI = os.path.join(SAMPLES, "pki")
SAN = ["demo.example.com", "www.demo.example.com"]
AEAD = "ECDHE-RSA-AES256-GCM-SHA384"


def load_ca() -> tuple:
    with open(os.path.join(PKI, "ca.key"), "rb") as f:
        key = serialization.load_pem_private_key(f.read(), password=None)
    with open(os.path.join(PKI, "ca.pem"), "rb") as f:
        cert = x509.load_pem_x509_certificate(f.read())
    return key, cert


def issue(tag: str, ku: x509.KeyUsage, eku: list) -> tuple:
    """签发一张带 KeyUsage 与 ExtendedKeyUsage 的叶证书。"""
    ca_key, ca_cert = load_ca()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "CN"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CryptoImpl-Bench Demo"),
            x509.NameAttribute(NameOID.COMMON_NAME, "demo.example.com")]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=179))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in SAN]),
                       critical=False)
        .add_extension(ku, critical=True)
        .add_extension(x509.ExtendedKeyUsage(eku), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    kf = os.path.join(PKI, f"{tag}.key")
    cf = os.path.join(PKI, f"{tag}.pem")
    write_pem(kf, cf, key, [cert, ca_cert])
    return cf, kf


def _ku(**kw) -> x509.KeyUsage:
    base = dict(digital_signature=False, content_commitment=False,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=False, crl_sign=False,
                encipher_only=False, decipher_only=False)
    base.update(kw)
    return x509.KeyUsage(**base)


def main() -> int:
    cases = [
        ("b24_cert_ku_mismatch",
         "叶证书 KeyUsage 只置 keyEncipherment、EKU 只有 clientAuth，"
         "而本次协商 ECDHE-RSA（RFC 5246 §7.4.2 要求 digitalSignature）",
         _ku(key_encipherment=True), [ExtendedKeyUsageOID.CLIENT_AUTH],
         ["C12", "C13"], ["G04", "G05", "G07", "G08", "G09", "G10", "G17"],
         "10.0.0.90"),
        ("b25_cert_ku_correct",
         "叶证书同样带 KeyUsage 与 EKU，但置位与用途相符（阴性对照）",
         _ku(digital_signature=True, key_encipherment=True),
         [ExtendedKeyUsageOID.SERVER_AUTH],
         [], ["C12", "C13", "G04", "G05", "G07", "G08", "G09", "G10", "G17"],
         "10.0.0.91"),
    ]
    # 端点必须与既有样本互不相同。X04（同一服务身份由不同证书承载）以
    # ip+host 为键，新样本若复用了某个既有样本的 IP 和 SNI，就会凭空造出
    # 一条"同一身份换了证书"的跨会话结论——与"随机值种子撞号触发 X03"
    # 是同一类基准污染。靠人记不住，做成断言。
    used = {v.get("server_ip") for v in
            json.load(open(os.path.join(SAMPLES, "ground_truth.json"),
                           encoding="utf-8")).values()
            if isinstance(v, dict)}
    for c in cases:
        if c[6] in used:
            raise SystemExit(f"服务端 IP {c[6]} 已被既有样本占用，会误触 X04")

    gt = {}
    for sid, desc, ku, eku, expect, absent, ip in cases:
        cf, kf = issue(sid, ku, eku)
        info = capture(os.path.join(SAMPLES, f"{sid}.pcap"),
                       ["-tls1_2", "-cipher", AEAD],
                       ["-tls1_2", "-cipher", AEAD], cf, kf, server_ip=ip)
        gt[sid] = {"description": desc, "expected_rules": expect,
                   "expected_absent": absent, "profile": "tls",
                   "server_ip": ip, "sni": "demo.example.com",
                   "capture_bytes": info["bytes"], "status": "ok",
                   "note": "本样本存在的理由是给 C12/C13 提供证据。既有 23 个"
                           "样本的叶证书全无 KeyUsage/EKU 扩展，两条规则的闭世界"
                           "前提永远不成立，等于没有测试覆盖。"}
        print(f"· {sid}  {info['bytes']} 字节  预期 {expect or '—'}")

    gtp = os.path.join(SAMPLES, "ground_truth.json")
    data = json.load(open(gtp, encoding="utf-8"))
    data.update(gt)
    json.dump(data, open(gtp, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print(f"\n已写入 ground_truth.json（新增 {len(gt)} 个样本）")
    return 0


if __name__ == "__main__":
    sys.exit(main())

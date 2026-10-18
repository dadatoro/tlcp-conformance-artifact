#!/usr/bin/env python3
"""gen_g22_oracle_sample.py — G22（验签预言机）的"真实链 VALID"回归样本。

为什么不能用 gs 系列现成的样本
------------------------------
gs01–gs11 的证书由 **stock OpenSSL** 签发（见 `gen_gm_cert_samples.py`
顶部说明）。实测（2026-09-28，Tongsuo 8.4.0 / GmSSL 3.1.1 / openHiTLS
0.4.0 三后端交叉核对，结论一致）发现：这批证书的 SM2 签名**在假设默认
签名者 ID "1234567812345678" 下三个后端全部判 invalid**，包括从未被
字节注入过的 gs01 基线。这与 `实现进度与待办.md` 早先记录的
"stock OpenSSL 3.0.2 用 -sm3 签的 SM2 证书，gmsm 报 SM2 verification
failure" 是同一类问题的再次印证——stock OpenSSL 对 SM2 签名的处理与
Tongsuo/GmSSL/openHiTLS 这三个更贴近 GB/T 32918 实现的库不兼容，
不是本次改动引入的缺陷，而是 gs 系列证书生成方式本身的既有局限
（该局限此前没有被验签动作触发过，因为在这次接入之前从来没有人验过签）。

这意味着 G22 的三项门禁里"真实链 VALID → confirmed"无法用任何现有 gs*
样本满足——它们全部只能演示 invalid 分支。故需要一份证书来源不同的样本。

样本从哪来
----------
`samples/_raw_tlcp/t840_ecc_cbc/pki/{ssign,senc,sca}.crt` 是 A-P2 用
Tongsuo 生成 TLCP 真实握手时签发的一套真实 PKI，`sca` 是签发 `ssign`/
`senc` 的根 CA。`docs/oracle-integration-design.md` 的实测表已确认这一
组"真实链，三方一致"判 VALID（该表是直接拿裸证书文件喂给三个后端，
不经过 pcap/facts.py）。本脚本把同一组证书，按 gs 系列的合成握手方法
（`gen_gm_cert_samples.build_pcap` / `certificate()`），拼进一份新的
TLCP 握手 pcap，产出链 [sign, enc, ca] 三张证书——这样 facts.py 里新增的
"按 subject==issuer 找签发者"逻辑才有 CA 证书可匹配，走的是与 gs08 完全
相同的三证书布局，唯一区别是证书由 Tongsuo（而非 stock OpenSSL）签发。

样本 ID 特意不用 gs 前缀：这批证书**不是**本脚本新签发的，是复用
A-P2 已有的真实 PKI；命名为 gv01（gm-verify）以避免与"gs = 合成握手 +
stock OpenSSL 证书"的既有含义混淆。
"""
from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from tools import gen_gm_cert_samples as G          # noqa: E402

SAMPLES = os.path.join(ROOT, "samples")
PKI = os.path.join(ROOT, "samples", "_raw_tlcp", "t840_ecc_cbc", "pki")


def main() -> int:
    ssign = os.path.join(PKI, "ssign.crt")
    senc = os.path.join(PKI, "senc.crt")
    sca = os.path.join(PKI, "sca.crt")
    for p in (ssign, senc, sca):
        if not os.path.exists(p):
            raise SystemExit(f"缺少 PKI 文件：{p}（先跑 A-P2 的 Tongsuo 采集流程）")

    ders = [G.der_of(ssign), G.der_of(senc), G.der_of(sca)]
    path = os.path.join(SAMPLES, "gv01_cert_sig_oracle_valid.pcap")
    ts = __import__("time").time()
    n = G.build_pcap(
        path, ders, suite=G.SUITE_ECC_SM4_GCM_SM3, server_ip="10.0.1.30",
        c_rnd=_rnd(201), s_rnd=_rnd(202), ts=ts)
    print(f"写出 {path}（{n} 字节握手载荷，链长 {len(ders)}）")

    # ground_truth.json 的登记放在 verify.py 的 T21 里直接断言，不写常驻
    # ground_truth 条目——这份样本的用途单一（喂给需要真实网络的 T21），
    # 不参与不需要预言机的常规回归批跑，混进去反而会让"为什么这条样本
    # 平时不检出任何东西"变成一个需要额外解释的谜。
    return 0


def _rnd(seed: int) -> bytes:
    import random
    return bytes(random.Random(seed).randrange(256) for _ in range(32))


if __name__ == "__main__":
    sys.exit(main())

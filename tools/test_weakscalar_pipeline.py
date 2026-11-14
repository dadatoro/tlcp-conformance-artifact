#!/usr/bin/env python3
"""test_weakscalar_pipeline.py —— cryptoimpl/weakscalar（G30/G31 判据核心）的单元测试。全过退出码 0。

覆盖五条曲线（sm2p256v1、P-256/384/521、secp256k1）：区间边界与 n−k 型、区间外、随机强密钥、
压缩点、非法点、表外曲线；独立复验不符时必须降为 undecidable（不报阳性）。
"""
from __future__ import annotations

import os
import secrets
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from cryptoimpl import eccurve as EC  # noqa: E402
from cryptoimpl import weakscalar as WS  # noqa: E402

FAIL = []


def check(ok, msg):
    print(("PASS " if ok else "FAIL ") + msg)
    if not ok:
        FAIL.append(msg)


def enc(key, P, compressed=False):
    nb = EC.CURVES[key]["bytes"]
    if compressed:
        return bytes([2 + (P[1] & 1)]) + P[0].to_bytes(nb, "big")
    return b"\x04" + P[0].to_bytes(nb, "big") + P[1].to_bytes(nb, "big")


B = 1 << WS.PIPELINE_BITS
for key in ("sm2p256v1", "secp256r1", "secp384r1", "secp521r1", "secp256k1"):
    C = EC.CURVES[key]
    G = WS._G(C)
    for d, want in ((4, 4), (B, B), (C["n"] - B, -B), (C["n"] - 3, -3)):
        r = WS.check(key, enc(key, WS._mul(d, G, C)))
        check(r["status"] == WS.SMALL and r.get("d") == want, f"{key} d={want} → small_scalar（{r['status']}）")
    r = WS.check(key, enc(key, WS._mul(B + (1 << WS.BABY_BITS) * 2 + 5, G, C)))
    check(r["status"] == WS.NOT_IN_RANGE, f"{key} d=2^24+2^15+5（区间外）→ not_in_range")
    r = WS.check(key, enc(key, WS._mul(secrets.randbelow(C["n"] - 2 ** 40) + 2 ** 40, G, C)))
    check(r["status"] == WS.NOT_IN_RANGE, f"{key} 随机私钥 → not_in_range")
    if C["p"] % 4 == 3:
        r = WS.check(key, enc(key, WS._mul(99, G, C), compressed=True))
        check(r["status"] == WS.SMALL and r.get("d") == 99, f"{key} 压缩点 d=99 → small_scalar")
    bad = bytearray(enc(key, WS._mul(5, G, C)))
    bad[-1] ^= 1
    check(WS.check(key, bytes(bad))["status"] == WS.UNDECIDABLE, f"{key} 曲线外的点 → undecidable（不越权）")

check(WS.check("1.2.840.10045.3.1.1", b"\x04" + bytes(48))["status"] == WS.UNDECIDABLE, "表外曲线 secp192r1 → undecidable")

# 独立复验不符必须降级：把独立实现换成返回错误公钥
orig = WS.independent_pubkey
WS.independent_pubkey = lambda key, d: (b"\x04" + bytes(2 * EC.CURVES[key]["bytes"]), "fake")
WS._RESULT.clear()
C = EC.CURVES["secp256r1"]
r = WS.check("secp256r1", enc("secp256r1", WS._mul(7, WS._G(C), C)))
check(r["status"] == WS.UNDECIDABLE, "独立复验不一致 → undecidable，不报阳性")
WS.independent_pubkey = orig
WS._RESULT.clear()

check(WS.self_test() == [], "self_test（上电 KAT）通过")
print(f"\n{'ALL PASS' if not FAIL else f'{len(FAIL)} FAIL'}")
sys.exit(1 if FAIL else 0)

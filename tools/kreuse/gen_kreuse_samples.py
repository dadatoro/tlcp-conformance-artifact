#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gen_kreuse_samples — 由 gm02（gotlcp ECDHE，带客户端 CV）与 gm31（gotlcp ECC）真实录制派生
k 复用回归样本，写到 tools/kreuse/samples/（**不进主样本目录**，不影响 ground_truth 与冻结数字）。

做法与 tools/gen_point_encoding_samples.py 相同：重写两个 Hello random（按样本名派生，
避免 X03/X05 误报与"原文相同"），再用 pki_gm02 的真实签名私钥按 GB/T 38636 §6.4.5.4/§6.4.5.9
重签 SKE 与 CV——区别只在 k 由本脚本指定。签名原文在这里独立拼接，不调用扫描器的代码。

样本（每对两份 pcap = 同一服务端的两次握手）：
  kr01a/b  ECDHE，两次 SKE 用同一个 k                    → 阳性：k_reuse_key_recovered（服务端签名私钥）
  kr02a/b  ECC 分支，同上                                 → 阳性（签名原文含加密证书）
  kr03a/b  两次 CV 用同一个 k（SKE 各自独立 k）            → 阳性（客户端签名私钥）
  kr04     一次握手内 SKE 与 CV 用同一个 k（不同公钥）     → k_shared_across_keys，不出私钥
  kr05a/b  两份逐字节相同的握手                            → identical_signature（重放），不得报 k 复用
  kr06     与 kr01 同 k，但 s 翻 1 比特（验签失败）        → 不得入桶；与 kr01 合扫仍只出正确私钥
  kr07     与 kr01 同 k，但用非默认签名者 ID 签             → 默认 ID 下验不过，不入桶（工具的已知盲区）
  kr08a/b  对照：两次握手 k 各自独立                       → 阴性
"""
from __future__ import annotations

import hashlib
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, os.path.join(ROOT, "tools", "msverify"))

import gen_point_encoding_samples as GP     # noqa: E402  复用记录改写原语
import sm2pure as P2                        # noqa: E402
import sm2sig as SG                         # noqa: E402
from cryptoimpl.pcapio import PcapWriter    # noqa: E402

OUT = os.path.join(HERE, "samples")
PKI = os.path.join(ROOT, "samples", "_raw_gotlcp", "pki_gm02")
RAW = os.path.join(ROOT, "samples", "_raw_gotlcp")
HS_CH, HS_SH, HS_CERT, HS_SKE, HS_CV = 1, 2, 11, 12, 15
K_FIXED = int.from_bytes(hashlib.sha256(b"kreuse/fixed-k").digest(), "big") % (P2.N - 1) + 1


def kderive(tag: str) -> int:
    return int.from_bytes(hashlib.sha256(f"kreuse/{tag}".encode()).digest(), "big") % (P2.N - 1) + 1


def der_sig(r: int, s: int) -> bytes:
    def i(x):
        b = x.to_bytes((x.bit_length() + 8) // 8, "big")
        return b"\x02" + bytes([len(b)]) + b
    body = i(r) + i(s)
    return b"\x30" + bytes([len(body)]) + body


def sign(keyfile: str, msg: bytes, k: int, uid: bytes = P2.DEFAULT_ID, flip: bool = False) -> bytes:
    d = P2.load_private_key(os.path.join(PKI, keyfile))
    r, s = SG.sign_with_k(SG.SM2P256V1, d, msg, k, uid)
    if flip:
        s ^= 1
    return der_sig(r, s)


def build(stream: str, out: str, seed: str, k_ske: int, k_cv: int,
          flip_ske: bool = False, uid_ske: bytes = P2.DEFAULT_ID) -> dict:
    recs = json.load(open(os.path.join(RAW, stream), encoding="utf-8"))
    base = recs[0]["ts"]
    w = PcapWriter(out, server_ip="10.0.2.31", server_port=14509)
    w.ts = base
    w.handshake_open()
    enc_c = enc_s = False
    tr, hit = [], {"ske": 0, "cv": 0}

    def fn(mt, body, fc):
        cur = GP.patch_hello_random(mt, body, seed) or body
        if mt == HS_SKE and not fc:
            cr = next(b for t, b in tr if t == HS_CH)[2:34]
            sr = next(b for t, b in tr if t == HS_SH)[2:34]
            if len(cur) > 3 and cur[0] == 3:                       # ECDHE：curve_type=named_curve
                n = 4 + cur[3]
                sig = sign("ssign.key", cr + sr + cur[:n], k_ske, uid_ske, flip_ske)
                cur = cur[:n] + struct.pack("!H", len(sig)) + sig
            else:                                                  # ECC：签 cr‖sr‖u24(加密证书)
                cb = next(b for t, b in tr if t == HS_CERT)
                l0 = int.from_bytes(cb[3:6], "big")
                l1 = int.from_bytes(cb[6 + l0:9 + l0], "big")
                enc = cb[9 + l0:9 + l0 + l1]
                sig = sign("ssign.key", cr + sr + l1.to_bytes(3, "big") + enc, k_ske, uid_ske, flip_ske)
                cur = struct.pack("!H", len(sig)) + sig
            hit["ske"] += 1
        elif mt == HS_CV and fc:
            t = b"".join(bytes([m]) + len(b).to_bytes(3, "big") + b for m, b in tr)
            sig = sign("csign.key", P2.sm3(t), k_cv)
            cur = struct.pack("!H", len(sig)) + sig
            hit["cv"] += 1
        if mt != HS_CV:
            tr.append((mt, cur))
        return None if cur == body else cur

    for r in recs:
        data = bytes.fromhex(r["hex"])
        if not data:
            continue
        fc = bool(r["from_client"])
        if fc:
            data, enc_c, _ = GP.transform_segment(data, enc_c, lambda mt, b: fn(mt, b, True))
        else:
            data, enc_s, _ = GP.transform_segment(data, enc_s, lambda mt, b: fn(mt, b, False))
        w.data(fc, data, r["ts"])
    w.close()
    if hit["ske"] != 1:
        raise SystemExit(f"{out}: SKE 重签 {hit['ske']} 次（应为 1）")
    return hit


def main() -> int:
    os.makedirs(OUT, exist_ok=True)
    E, C = "gm02_stream.json", "gm31_stream.json"
    jobs = [
        ("kr01a", E, "kr01a", K_FIXED, kderive("kr01a/cv")),
        ("kr01b", E, "kr01b", K_FIXED, kderive("kr01b/cv")),
        ("kr02a", C, "kr02a", kderive("kr02/fixed"), kderive("kr02a/cv")),
        ("kr02b", C, "kr02b", kderive("kr02/fixed"), kderive("kr02b/cv")),
        ("kr03a", E, "kr03a", kderive("kr03a/ske"), kderive("kr03/fixed")),
        ("kr03b", E, "kr03b", kderive("kr03b/ske"), kderive("kr03/fixed")),
        ("kr04", E, "kr04", kderive("kr04/both"), kderive("kr04/both")),
        ("kr05a", E, "kr05", kderive("kr05/ske"), kderive("kr05/cv")),
        ("kr05b", E, "kr05", kderive("kr05/ske"), kderive("kr05/cv")),
        ("kr08a", E, "kr08a", kderive("kr08a/ske"), kderive("kr08a/cv")),
        ("kr08b", E, "kr08b", kderive("kr08b/ske"), kderive("kr08b/cv")),
    ]
    for name, st, seed, ks, kc in jobs:
        h = build(st, os.path.join(OUT, name + ".pcap"), seed, ks, kc)
        print(name, h)
    h = build(E, os.path.join(OUT, "kr06.pcap"), "kr06", K_FIXED, kderive("kr06/cv"), flip_ske=True)
    print("kr06", h)
    h = build(E, os.path.join(OUT, "kr07.pcap"), "kr07", K_FIXED, kderive("kr07/cv"), uid_ske=b"ALICE123@YAHOO.COM")
    print("kr07", h)
    return 0


if __name__ == "__main__":
    sys.exit(main())

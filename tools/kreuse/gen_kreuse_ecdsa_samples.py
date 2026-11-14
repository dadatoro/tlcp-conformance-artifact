#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gen_kreuse_ecdsa_samples — 由真实 OpenSSL TLS 1.2 ECDHE-ECDSA 录制（samples/_raw_msverify_tls/
ossl_tls12_ecdhe_ecdsa_gcm128）派生 ECDSA k 复用回归样本，写到 tools/kreuse/samples_ecdsa/（不进主样本目录）。

做法同 gen_kreuse_samples：重写两个 Hello random（按样本名派生），再用该录制里服务端的真实 P-256 私钥
（server.key）按 RFC 8422 §5.4 重签 ServerKeyExchange——k 由本脚本指定。签名原文在这里独立拼接。
握手其余部分（Finished 等）随 random 改变而失效，但本工具只看明文 SKE 签名，不受影响。

样本（每对两份 pcap = 同一服务端两次握手）：
  ke01a/b  两次 SKE 用同一个 k                  → k_reuse_key_recovered（P-256 私钥）
  ke02a/b  同 k，第二条 s 规范化为 n−s          → 仍恢复（ECDSA 的 s 符号歧义）
  ke03a/b  两份逐字节相同                       → identical_signature
  ke04     与 ke01 同 k，但 s 翻 1 比特          → 不入桶；与 ke01 合扫只出正确私钥
  ke05a/b  对照：k 各自独立                     → 阴性
"""
from __future__ import annotations

import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, HERE)

import gen_point_encoding_samples as GP     # noqa: E402
import kreuse_ecdsa as KE                   # noqa: E402
from cryptoimpl.pcapio import PcapWriter, read_pcap  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402

RAW = os.path.join(ROOT, "samples", "_raw_msverify_tls", "ossl_tls12_ecdhe_ecdsa_gcm128")
OUT = os.path.join(HERE, "samples_ecdsa")
HS_CH, HS_SH, HS_SKE = 1, 2, 12
CK, HN = "secp256r1", "sha256"


def kderive(tag: str) -> int:
    n = KE._curve(CK)["n"]
    return int.from_bytes(hashlib.sha256(b"kreuse-ecdsa-k:" + tag.encode()).digest(), "big") % (n - 1) + 1


def der_sig(r: int, s: int) -> bytes:
    def i(x):
        b = x.to_bytes((x.bit_length() + 8) // 8, "big")
        return b"\x02" + bytes([len(b)]) + b
    body = i(r) + i(s)
    return b"\x30" + bytes([len(body)]) + body


def server_d() -> int:
    k = serialization.load_pem_private_key(open(os.path.join(RAW, "server.key"), "rb").read(), None)
    return k.private_numbers().private_value


def build(out: str, seed: str, k: int, flip: bool = False, neg_s: bool = False) -> None:
    c, s, meta = read_pcap(os.path.join(RAW, "ossl_tls12_ecdhe_ecdsa_gcm128.pcap"))
    d = server_d()
    w = PcapWriter(out, server_ip="10.0.9.1", server_port=meta.get("server_port", 15911))
    w.handshake_open()
    tr = {}

    def fn(mt, body, fc):
        cur = GP.patch_hello_random(mt, body, seed) or body
        if mt in (HS_CH, HS_SH):
            tr[mt] = cur
        if mt == HS_SKE and not fc:
            plen = cur[3]
            params = cur[:4 + plen]
            p = 4 + plen
            hash_alg, sig_alg = cur[p], cur[p + 1]
            assert (hash_alg, sig_alg) == (4, 3), "源样本 SKE 不是 ecdsa_secp256r1_sha256"
            msg = tr[HS_CH][2:34] + tr[HS_SH][2:34] + params
            r, s_ = KE.sign_with_k(CK, d, HN, msg, k)
            if neg_s:
                s_ = (-s_) % KE._curve(CK)["n"]
            if flip:
                s_ ^= 1
            sig = der_sig(r, s_)
            return params + bytes([hash_alg, sig_alg]) + len(sig).to_bytes(2, "big") + sig
        return cur

    enc_c = enc_s = False
    # read_pcap 给的是两个方向的整段流；按原始顺序重放需要帧序——这里简单地先客户端 Hello、再服务端飞行、再客户端
    cdata, sdata = c.data, s.data
    # 客户端第一飞行（到 CCS 前）= ClientHello 记录；服务端第一飞行 = SH..SHD；其后原样
    c1, enc_c, _ = GP.transform_segment(cdata, False, lambda mt, b: fn(mt, b, True))
    s1, enc_s, _ = GP.transform_segment(sdata, False, lambda mt, b: fn(mt, b, False))
    # 时序：CH | SH…SHD | CKE,CCS,Fin | CCS,Fin,appdata。transform_segment 整段处理，直接按两段写出即可，
    # 解析器按方向流重组，不依赖帧交错顺序
    w.data(True, c1)
    w.data(False, s1)
    w.close()


def main() -> int:
    os.makedirs(OUT, exist_ok=True)
    k1 = kderive("ke01")
    jobs = [("ke01a", k1, {}), ("ke01b", k1, {}),
            ("ke02a", k1, {}), ("ke02b", k1, {"neg_s": True}),
            ("ke04", k1, {"flip": True}),
            ("ke05a", kderive("ke05a"), {}), ("ke05b", kderive("ke05b"), {})]
    for name, k, kw in jobs:
        build(os.path.join(OUT, name + ".pcap"), name, k, **kw)
    # ke03a/b：逐字节相同
    import shutil
    build(os.path.join(OUT, "ke03a.pcap"), "ke03", k1)
    shutil.copy(os.path.join(OUT, "ke03a.pcap"), os.path.join(OUT, "ke03b.pcap"))
    json.dump({"source": "samples/_raw_msverify_tls/ossl_tls12_ecdhe_ecdsa_gcm128", "curve": CK, "hash": HN,
               "k_rule": "sha256('kreuse-ecdsa-k:'+tag) mod (n-1) + 1", "d_fingerprint": KE.fingerprint(server_d(), 32)},
              open(os.path.join(OUT, "manifest.json"), "w"), indent=1)
    print("已生成", sorted(os.listdir(OUT)))
    return 0


if __name__ == "__main__":
    sys.exit(main())

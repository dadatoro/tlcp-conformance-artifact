#!/usr/bin/env python3
"""gen_g05_only_bits.py —— G05b 新增两位（encipherOnly / decipherOnly）的阳性样本（2026-11-03）。

GM/T 0015-2023 表 C.4（PDF 第 42 页）对终端实体加密证书的 encipherOnly、decipherOnly 都写 0；
G05b 此前只列了 digitalSignature / nonRepudiation / keyCertSign / cRLSign 四位。补上后基准里
没有任何证书置这两位，所以各造一份样本隔离一位（"注入什么缺陷，就只应引入什么缺陷"）：

  gs14_enc_cert_encipher_only  加密证书在合规三位之外多置 encipherOnly → 只命中 G05（一条消息）
  gs15_enc_cert_decipher_only  同上，多置 decipherOnly                   → 只命中 G05（一条消息）

复用 gen_gm_cert_samples 的签发与拼包函数（同一条 OpenSSL `req -x509 -CA` 路径），
**不重新生成其它 gs 样本**——那会改掉全部 gs 证书指纹与基准指纹。ground_truth 条目格式与 build() 一致。
"""
from __future__ import annotations
import json
import os
import random
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gen_gm_cert_samples as G  # noqa: E402

ABSENT = ["D01", "D04", "D06", "D09", "D11", "C05", "C06", "C12", "C13",
          "G04", "G06", "G07", "G08", "G09", "G10", "G17"]
JOBS = [
    ("gs14_enc_cert_encipher_only", "gs14", "encipherOnly", "10.0.1.27", 141),
    ("gs15_enc_cert_decipher_only", "gs15", "decipherOnly", "10.0.1.28", 143),
]


# 2026-11-03 第二次撞车才看清的事：gen_gm_cert_samples / gen_gap_samples / gen_g22_oracle_sample 的 rnd() 写成
#   bytes(random.Random(seed).randrange(256) for _ in range(32))
# 每个字节都**新建**一个同种子 Random，32 字节全是同一个值——总共只有 256 种 random，种子不同照样会撞
# （141 与 113 首字节都是 0x0f → gs14 与 gs07 的 ClientHello.random 逐字节相同，X03 被构造伪影点燃）。
# 旧生成器不改：改了会动全部冻结样本；登记在修订记录。本文件用单个 Random 实例，并对照现存全部样本的
# Hello.random 去重——判据是实际字节，不是种子号。
def rnd(seed: int) -> bytes:
    r = random.Random(f"gen_g05_only_bits:{seed}")
    return bytes(r.randrange(256) for _ in range(32))


def existing_randoms(skip: set) -> set:
    sys.path.insert(0, os.path.dirname(HERE))
    from cryptoimpl.pcapio import read_pcap
    from cryptoimpl import tlsparse as T
    out = set()
    for f in os.listdir(G.SAMPLES):
        if not f.endswith(".pcap") or f[:-5] in skip:
            continue
        try:
            c, s, _ = read_pcap(os.path.join(G.SAMPLES, f))
        except Exception:                                   # noqa: BLE001
            continue
        for side in (c, s):
            ps = T.parse_records(side.data); T.reassemble_handshake(ps)
            for m in ps.messages:
                if m.msg_type in (1, 2) and len(m.body) >= 34:
                    out.add(m.body[2:34])
    return out


def main() -> int:
    os.makedirs(G.PKI, exist_ok=True)
    gtp = os.path.join(G.SAMPLES, "ground_truth.json")
    gt = json.load(open(gtp, encoding="utf-8"))
    used_ips = {v.get("server_ip") for v in gt.values() if isinstance(v, dict)}
    taken = existing_randoms({sid for sid, *_ in JOBS})
    for sid, tag, bit, ip, seed in JOBS:
        cr, sr = rnd(seed), rnd(seed + 1)
        assert cr not in taken and sr not in taken and cr != sr, f"{sid}：Hello.random 与现存样本相同"
        taken |= {cr, sr}
        assert ip not in used_ips or gt.get(sid, {}).get("server_ip") == ip, f"{ip} 已被占用"
        ca = G.make_ca(tag)
        sign = G.make_leaf(tag, "sign", ca, ext=G.EXT_SIGN)
        ext = ("basicConstraints=critical,CA:FALSE\n"
               f"keyUsage=critical,keyEncipherment,dataEncipherment,keyAgreement,{bit}\n")
        enc = G.make_leaf(tag, "enc", ca, ext=ext)
        path = os.path.join(G.SAMPLES, f"{sid}.pcap")
        # 与其它 gs 样本一致：本样本的根 CA 进 samples/pki_trust/anchors/，否则 C15（链到不了信任锚）会额外命中
        import shutil
        shutil.copy(ca[1], os.path.join(G.SAMPLES, "pki_trust", "anchors", f"{tag}_ca.crt"))
        n = G.build_pcap(path, [G.der_of(sign), G.der_of(enc), G.der_of(ca[1])],
                         suite=G.SUITE_ECC_SM4_GCM_SM3, server_ip=ip,
                         c_rnd=cr, s_rnd=sr, ts=time.time() + 60.0)
        gt[sid] = {
            "description": f"加密证书 KeyUsage 在合规三位之外多置 {bit}（GM/T 0015-2023 表 C.4 规定该位为 0）",
            "expected_rules": ["G05"],
            "expected_absent": ABSENT,
            "expected_weakness": ["G15"],
            "profile": "tlcp", "server_ip": ip, "capture_bytes": n, "status": "ok",
            "synthetic": "握手报文按 GB/T 38636-2020 线上语法合成；证书为 stock OpenSSL 真实签发的 SM2 证书",
            "note": f"2026-11-03 G05b 补 encipherOnly/decipherOnly 后的阳性样本；只隔离 {bit} 一位，"
                    "签名证书与其余加密证书位均合规。",
        }
        print(f"· {sid}  {n} 字节")
    json.dump(gt, open(gtp, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())

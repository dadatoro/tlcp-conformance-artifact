#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""classify_random.py —— 随机密文探测样本的离线三分类（2026-11-02 外部建议 5 / 代码③）。

analyze_batch.py 只按"填充完全合法 / 非法"二分。本脚本用客户端写密钥（cwk）与写 MAC
密钥（cwm）重放被中继篡改的那条记录，把每次试验分成三类：

  full     完整有效填充：末字节 L，末 L+1 字节全为 L（GB/T 38636 §6.3.3.4.3）
  lenonly  仅长度合法：L < len(pt)，但其余填充字节不全为 L——
           宽松接收方（只读长度字节，如 gotlcp-lax）会照常剥去填充，严格接收方判填充错
  invalid  长度字节越界：L ≥ len(pt)，两类接收方都判填充错

另外对 full / lenonly 两类按"剥去 L+1 字节后的 MAC"逐次复算，统计 MAC 是否碰巧通过
（应为 0：MAC 32 字节随机碰中的概率可忽略）。

只读、不改任何冻结产物；不进 freeze_pipeline。
用法：classify_random.py <pcap> <keylog> <server_port> [<out.json>]
"""
from __future__ import annotations
import collections
import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
sys.path.insert(0, os.path.dirname(os.path.dirname(_HERE)))
import suites as SU
from multi_flow import read_all_flows
from analyze_batch import load_keylog, classify_one, response_label
from cryptoimpl import tlsparse as T


def classify_plaintext(pt: bytes, mac_len: int):
    """返回 (类别, L, 剥填充后够不够放 MAC)。纯函数，单测直接打这里。"""
    if not pt:
        return "invalid", None, False
    L = pt[-1]
    if L >= len(pt):
        return "invalid", L, False
    full = all(b == L for b in pt[-(L + 1):])
    return ("full" if full else "lenonly"), L, len(pt) - (L + 1) >= mac_len


def mac_after_strip(pt: bytes, suite, cwm: bytes, seq: int, ctype: int = 23) -> bool:
    """宽松接收方视角：按长度字节剥去 L+1 字节后，MAC 是否通过。invalid 类恒为 False。"""
    cls, L, room = classify_plaintext(pt, suite.mac_len)
    if cls == "invalid" or not room:
        return False
    content = pt[:-(L + 1)]
    inner, mac = content[:-suite.mac_len], content[-suite.mac_len:]
    return mac == SU.record_mac(suite, cwm, seq, ctype, inner)


def forged_record(cdata: bytes, cs):
    """客户端 CCS 之后第一条 type=23 记录：返回 (payload, 该方向 CCS 后的序号)。"""
    off, seen_ccs, seq = 0, False, 0
    for r in cs.records:
        if r.ctype == 20:
            seen_ccs, seq = True, 0
        elif seen_ccs:
            if r.ctype == 23:
                return cdata[off + 5:off + 5 + r.length], seq
            seq += 1
        off += 5 + r.length
    return None, None


def analyze_flow(cd, sd, ms):
    cs = T.parse_records(cd.data); T.reassemble_handshake(cs)
    ss = T.parse_records(sd.data); T.reassemble_handshake(ss)
    ch = next((m for m in cs.messages if m.msg_type == 1), None)
    sh = next((m for m in ss.messages if m.msg_type == 2), None)
    if ch is None or sh is None:
        return None
    shd = T.parse_server_hello(sh, ss)
    suite = SU.lookup(shd["cipher_suite"], shd["legacy_version"].to_bytes(2, "big"))
    kb = SU.prf(suite, ms, b"key expansion", shd["random"] + ch.body[2:34], suite.key_block_len())
    sl = suite.slice(kb)
    payload, seq = forged_record(cd.data, cs)
    bl = suite.iv_len
    if payload is None or len(payload) <= bl or (len(payload) - bl) % bl:
        return None
    pt = SU.cbc_decrypt(suite, sl["cwk"], payload[:bl], payload[bl:])
    cls, L, _ = classify_plaintext(pt, suite.mac_len)
    mac_ok = mac_after_strip(pt, suite, sl["cwm"], seq)
    resp = response_label(classify_one(cd, sd, ms))
    return {"cls": cls, "L": L, "ptlen": len(pt), "mac_ok": mac_ok, "resp": resp}


def main():
    pcap, keylog_path, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
    keylog = load_keylog(keylog_path)
    n_cls = collections.Counter()
    resp_by_cls = collections.defaultdict(collections.Counter)
    L_full = collections.Counter()
    ptlens = collections.Counter()
    mac_ok = collections.Counter()
    skipped = 0
    for cd, sd, _ in read_all_flows(pcap, port):
        cs = T.parse_records(cd.data); T.reassemble_handshake(cs)
        ch = next((m for m in cs.messages if m.msg_type == 1), None)
        ms = keylog.get(ch.body[2:34].hex()) if ch else None
        r = analyze_flow(cd, sd, ms) if ms else None
        if r is None:
            skipped += 1
            continue
        n_cls[r["cls"]] += 1
        resp_by_cls[r["cls"]][r["resp"]] += 1
        ptlens[r["ptlen"]] += 1
        if r["cls"] == "full":
            L_full[r["L"]] += 1
        if r["mac_ok"]:
            mac_ok[r["cls"]] += 1
    out = {"pcap": os.path.basename(pcap), "n": sum(n_cls.values()), "skipped": skipped,
           "classes": dict(n_cls), "resp_by_class": {k: dict(v) for k, v in resp_by_cls.items()},
           "full_L": dict(sorted(L_full.items())), "ptlen": dict(ptlens), "mac_ok": dict(mac_ok)}
    print(json.dumps(out, ensure_ascii=False))
    if len(sys.argv) > 4:
        with open(sys.argv[4], "w", encoding="utf-8") as f:
            json.dump(out, f, ensure_ascii=False, indent=2)


if __name__ == "__main__":
    main()

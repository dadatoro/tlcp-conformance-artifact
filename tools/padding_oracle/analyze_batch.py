#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""analyze_batch.py —— 批量填充预言机试验的离线分析器。

输入：一份包含 N 次独立 TLCP 连接的 pcap（只抓服务端端口）+ 服务端
keylogfile（每行一次连接的 CLIENT_RANDOM/master_secret）。

输出：每次连接服务端返回的 Alert（level/description）分布，以及
padding/MAC 校验的自检结果（证明解密使用的是真实密钥，不是凑巧）。

方法论说明写这里：这个分析器不关心 relay 是怎么篡改的，只管"服务端
针对某次连接、在 CCS 之后回了什么"，输入是真实密钥（来自 keylog）而
不是猜测，因此它的判定结论是确定性的，不依赖对实现行为的任何假设。
"""
from __future__ import annotations
import sys
import hmac
import hashlib
import collections
import os
_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)                                   # suites.py / multi_flow.py
sys.path.insert(0, os.path.dirname(os.path.dirname(_HERE)))  # 仓库根：cryptoimpl 包
import suites as SU
from multi_flow import read_all_flows
from cryptoimpl import tlsparse as T
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def sm3(b): return hashlib.new("sm3", b).digest()
def hmac_sm3(key, msg): return hmac.new(key, msg, lambda: hashlib.new("sm3")).digest()


def p_hash(secret, seed, length):
    out = b""; a = seed
    while len(out) < length:
        a = hmac_sm3(secret, a)
        out += hmac_sm3(secret, a + seed)
    return out[:length]


def prf(secret, label, seed, length):
    return p_hash(secret, label + seed, length)


ALERT_DESC = {
    0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac",
    21: "decryption_failed", 22: "record_overflow", 30: "decompression_failure",
    40: "handshake_failure", 42: "bad_certificate", 43: "unsupported_certificate",
    44: "certificate_revoked", 45: "certificate_expired", 46: "certificate_unknown",
    47: "illegal_parameter", 48: "unknown_ca", 49: "access_denied", 50: "decode_error",
    51: "decrypt_error", 70: "protocol_version", 71: "insufficient_security",
    80: "internal_error", 90: "user_canceled", 100: "no_renegotiation",
}
ALERT_LEVEL = {1: "warning", 2: "fatal"}


def load_keylog(path):
    """返回 {client_random_hex: master_secret_bytes}。"""
    out = {}
    for line in open(path):
        if line.startswith("CLIENT_RANDOM"):
            _, crand_hex, ms_hex = line.split()
            out[crand_hex] = bytes.fromhex(ms_hex)
    return out


def classify_one(cd, sd, master_secret):
    cs = T.parse_records(cd.data)
    ss = T.parse_records(sd.data)
    T.reassemble_handshake(cs)
    T.reassemble_handshake(ss)
    ch = next((m for m in cs.messages if m.msg_type == 1), None)
    sh = next((m for m in ss.messages if m.msg_type == 2), None)
    if ch is None or sh is None:
        return {"outcome": "incomplete_handshake"}
    crandom = ch.body[2:34]
    shd = T.parse_server_hello(sh, ss)
    srandom = shd["random"]

    # 套件参数由 ServerHello 的协商结果决定（TLCP 0x0101 / TLS 1.2 0x0303），见 suites.py
    try:
        suite = SU.lookup(shd["cipher_suite"], shd["legacy_version"].to_bytes(2, "big"))
    except (KeyError, ValueError) as e:
        return {"outcome": "unsupported_suite", "detail": str(e)}
    key_block = SU.prf(suite, master_secret, b"key expansion", srandom + crandom, suite.key_block_len())
    sl = suite.slice(key_block)
    swm, swk, cwk = sl["swm"], sl["swk"], sl["cwk"]
    gt = ground_truth_padding(cd.data, cs, cwk, suite)

    off = 0
    srecs = []
    for r in ss.records:
        srecs.append((r.ctype, off, r.length))
        off += 5 + r.length
    ccs_positions = [i for i, x in enumerate(srecs) if x[0] == 20]
    if not ccs_positions:
        return {"outcome": "no_server_ccs", "records": [(t, l) for t, o, l in srecs]}
    ccs_off = srecs[ccs_positions[0]][1]

    seq = 0
    results = []
    all_mac_ok = True
    for ctype, o, l in srecs:
        if o < ccs_off:
            continue
        if ctype == 20:
            continue
        payload = sd.data[o + 5:o + 5 + l]
        bl = suite.iv_len
        if len(payload) <= bl:
            results.append({"type": ctype, "len": l, "error": "too_short"})
            seq += 1
            continue
        iv, ct = payload[:bl], payload[bl:]
        try:
            pt = SU.cbc_decrypt(suite, swk, iv, ct)
        except Exception as e:
            results.append({"type": ctype, "len": l, "error": f"decrypt_exc:{e}"})
            seq += 1
            continue
        padlen = pt[-1]
        padok = len(pt) > padlen and all(b == padlen for b in pt[-(padlen + 1):])
        content = pt[:-(padlen + 1)] if padok else pt
        ml = suite.mac_len
        mac, inner = (content[-ml:], content[:-ml]) if len(content) >= ml else (b"", content)
        mac_ok = bool(mac) and mac == SU.record_mac(suite, swm, seq, ctype, inner)
        all_mac_ok = all_mac_ok and mac_ok
        rec = {"type": ctype, "len": l, "pad_ok": padok, "mac_ok": mac_ok}
        if ctype == 21 and len(inner) >= 2:
            rec["alert_level"] = ALERT_LEVEL.get(inner[0], inner[0])
            rec["alert_desc"] = ALERT_DESC.get(inner[1], inner[1])
        results.append(rec)
        seq += 1

    if not results:
        return {"outcome": "no_response_after_corrupt", "self_check_mac_ok": None,
                "gt_pad_ok": gt}
    return {"outcome": "responded", "records": results, "self_check_mac_ok": all_mac_ok,
            "gt_pad_ok": gt}


def tls_padding_ok(pt: bytes) -> bool:
    """GB/T 38636 §6.3.3.4.3 / RFC 2246 §6.2.3.2 的填充合法性：末字节 L，末 L+1 字节均为 L。"""
    if not pt:
        return False
    L = pt[-1]
    return len(pt) > L and all(b == L for b in pt[-(L + 1):])


def ground_truth_padding(cdata: bytes, cs, cwk: bytes, suite):
    """用客户端写密钥解密被中继篡改后的那条 ApplicationData，给出"填充是否恰好合法"的真值。

    这一步只有持有会话密钥才做得到——而现场检查中检查方本就是客户端，天然持有。
    于是阴性结论不必只靠"约 1/256 的先验概率"，而是可以逐次指出：本批试验里
    恰有多少次真的走到了"填充合法、MAC 错"这条分支，服务端在这些次里回了什么。

    返回 True / False；找不到被篡改记录时返回 None（该次不计入混淆矩阵）。
    被篡改的是客户端 CCS 之后的第一条 type=23 记录（relay.py 的 corrupt_last 语义）。
    """
    off, seen_ccs = 0, False
    for r in cs.records:
        if r.ctype == 20:
            seen_ccs = True
        elif seen_ccs and r.ctype == 23:
            payload = cdata[off + 5:off + 5 + r.length]
            bl = suite.iv_len
            if len(payload) <= bl or (len(payload) - bl) % bl:
                return None
            return tls_padding_ok(SU.cbc_decrypt(suite, cwk, payload[:bl], payload[bl:]))
        off += 5 + r.length
    return None


def response_label(r) -> str:
    """把一次试验的服务端响应归约为一个可比较的标签。"""
    if r["outcome"] != "responded":
        return r["outcome"]
    alerts = [(x.get("alert_level"), x.get("alert_desc")) for x in r["records"] if x["type"] == 21]
    return "alert:" + "+".join(f"{lv}/{d}" for lv, d in alerts) if alerts else "no_alert"


def verdict(detail):
    """按真值分组比较服务端响应。

    * distinguishable：两组的响应标签集合不同 —— 存在填充预言机；
    * indistinguishable：两组都非空且响应一致 —— 在本批规模下未观测到；
    * inconclusive：填充合法组为空（没走到过那条分支），不能下阴性结论。
    """
    groups = {True: collections.Counter(), False: collections.Counter()}
    for _, r in detail:
        g = r.get("gt_pad_ok")
        if g is None or r.get("self_check_mac_ok") is False:
            continue
        groups[g][response_label(r)] += 1
    ok, bad = groups[True], groups[False]
    # 以两组的众数响应比较：只看集合是否相同会被个别超时/断连噪声误判为可区分
    if not ok or not bad:
        v = "inconclusive"
    elif ok.most_common(1)[0][0] != bad.most_common(1)[0][0]:
        v = "distinguishable"
    elif set(ok) == set(bad):
        v = "indistinguishable"
    else:
        v = "indistinguishable_with_noise"

    # 第一级判据（条款符合性）：GB/T 38636—2020 §6.3.3.4.3 "如果出错，发送 bad_record_mac"。
    # 只需填充非法组——每次试验约 255/256 落在这一组，所以通常一次试验即可判定；
    # 不依赖填充合法组是否出现。第二级（可区分性）才需要填充合法组。
    expected = "alert:fatal/bad_record_mac"
    if not bad:
        clause = "inconclusive"
    elif bad.most_common(1)[0][0] == expected:
        clause = "conformant"
    else:
        clause = "violation"
    return {"clause_6_3_3_4_3": clause, "verdict": v,
            "pad_ok": dict(ok), "pad_bad": dict(bad),
            "n_pad_ok": sum(ok.values()), "n_pad_bad": sum(bad.values())}


def main():
    pcap_path, keylog_path, server_port = sys.argv[1], sys.argv[2], int(sys.argv[3])
    keylog = load_keylog(keylog_path)
    flows = read_all_flows(pcap_path, server_port)
    print(f"pcap 中匹配 server_port={server_port} 的流：{len(flows)}；keylog 行数：{len(keylog)}")

    outcomes = collections.Counter()
    alert_combo = collections.Counter()
    unmatched = 0
    mac_fail_count = 0
    detail = []
    for cd, sd, meta in flows:
        cs = T.parse_records(cd.data)
        T.reassemble_handshake(cs)
        ch = next((m for m in cs.messages if m.msg_type == 1), None)
        if ch is None:
            outcomes["no_clienthello"] += 1
            continue
        crand_hex = ch.body[2:34].hex()
        ms = keylog.get(crand_hex)
        if ms is None:
            unmatched += 1
            continue
        r = classify_one(cd, sd, ms)
        outcomes[r["outcome"]] += 1
        if r.get("self_check_mac_ok") is False:
            mac_fail_count += 1
        if r["outcome"] == "responded":
            for rec in r["records"]:
                if rec["type"] == 21:
                    alert_combo[(rec.get("alert_level"), rec.get("alert_desc"))] += 1
        detail.append((meta, r))

    print(f"未在 keylog 中找到对应 master_secret 的流：{unmatched}")
    print(f"outcome 分布：{dict(outcomes)}")
    print(f"Alert (level,desc) 分布：{dict(alert_combo)}")
    print(f"self_check_mac_ok 为 False 的连接数（若非 0 需要排查解密管线）：{mac_fail_count}")
    v = verdict(detail)
    print(f"真值分组：填充合法 {v['n_pad_ok']} 次 → {v['pad_ok']}")
    print(f"          填充非法 {v['n_pad_bad']} 次 → {v['pad_bad']}")
    print(f"第一级 §6.3.3.4.3 条款符合性：{v['clause_6_3_3_4_3']}")
    print(f"第二级 填充合法/非法可区分性：{v['verdict']}")
    if len(sys.argv) > 4:
        import json
        with open(sys.argv[4], "w", encoding="utf-8") as f:
            json.dump(v, f, ensure_ascii=False, indent=2)
    return detail


if __name__ == "__main__":
    main()

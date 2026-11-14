#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tls_ms_verify.py —— TLS 1.2 / TLS 1.3 的参与式核验：由检查方自己客户端导出的秘密独立重算密钥派生并用 Finished 闭环。

    python3 tools/msverify/tls_ms_verify.py CAP.pcap --port 4433 --keylog client_keylog.txt [--key server.key] [--json out.json] [-v]

与 tlcp_ms_verify.py 平行（判据 I 的国际侧，2026-11-03）。keylog 为 NSS 格式：

  TLS 1.2：CLIENT_RANDOM <cr> <master_secret>
           → key_block = PRF(ms, "key expansion", SR‖CR)；解双方 CCS 后第一条记录（Finished）；
             verify_data = PRF(ms, "client/server finished", Hash(transcript))[0:12]。
           RSA 密钥传输 + 给了服务端私钥时，另走独立链：RSA 解 CKE 得 PMS（RFC 5246 §7.4.7.1：版本‖46 随机字节）
             → ms = PRF(pms, "master secret", CR‖SR)[0:48]，与 keylog 比对。（EMS 会话用 §4 of RFC 7627 的 session_hash。）
  TLS 1.3：CLIENT_HANDSHAKE_TRAFFIC_SECRET / SERVER_HANDSHAKE_TRAFFIC_SECRET <cr> <secret>
           → 流量密钥 = Expand-Label(secret, "key"/"iv")；解 ServerHello 之后服务端的加密握手记录
             （EE‖Cert‖CV‖Fin，可能分多条）与客户端的 Finished 记录；
             verify_data = HMAC(Expand-Label(secret,"finished"), Hash(transcript))。
           CLIENT/SERVER_TRAFFIC_SECRET_0 若给出，再解第一条应用数据记录做旁证（不作结论）。

结论值域与 TLCP 版相同：VERIFIED_INDEPENDENT_KEYLOG_MATCH / KEYLOG_VERIFIED_BY_FINISHED / KEYLOG_WRONG /
DERIVED_BUT_FINISHED_FAILED / NOTHING_TO_VERIFY / UNSUPPORTED_SUITE / INCOMPLETE。
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [HERE, REPO, os.path.join(REPO, "tools", "padding_oracle")]

import tlskdf as K                       # noqa: E402
from cryptoimpl import tlsparse as T     # noqa: E402
from multi_flow import read_all_flows    # noqa: E402
from tlcp_ms_verify import Report, raw_msg, post_ccs_records, GOOD, VERDICT_TEXT  # noqa: E402

HS_NAMES = {1: "ClientHello", 2: "ServerHello", 4: "NewSessionTicket", 8: "EncryptedExtensions", 11: "Certificate",
            12: "ServerKeyExchange", 13: "CertificateRequest", 14: "ServerHelloDone", 15: "CertificateVerify",
            16: "ClientKeyExchange", 20: "Finished"}


def load_keylog(path: str) -> dict:
    """{client_random_hex: {label: bytes}}"""
    out = {}
    for line in open(path):
        p = line.split()
        if len(p) == 3 and not p[0].startswith("#"):
            out.setdefault(p[1].lower(), {})[p[0]] = bytes.fromhex(p[2])
    return out


def split_handshake(buf: bytes) -> list:
    """把明文握手缓冲切成 (type, raw) 列表。"""
    out, p = [], 0
    while p + 4 <= len(buf):
        ln = int.from_bytes(buf[p + 1:p + 4], "big")
        out.append((buf[p], buf[p:p + 4 + ln]))
        p += 4 + ln
    return out


HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")


def plaintext_handshake(side) -> list:
    """拼接**全部**明文握手记录（type 22，跳过 CCS），切成 (type, raw) 列表。
    TLCP/TLS 1.2 的 reassemble_handshake 在第一个 CCS 处停，TLS 1.3 的兼容模式 CCS 会出现在
    HelloRetryRequest 之后、第二个 ClientHello 之前，所以这里不能复用它。TLS 1.3 下 CCS 后的
    type 22 记录不存在（加密记录都是 type 23），拼接不会混入密文。"""
    buf = b"".join(r.payload for r in side.records if r.ctype == T.CT_HANDSHAKE)
    return split_handshake(buf)


def parse_sh_bytes(body: bytes) -> dict:
    """ServerHello 体的纯字节解析（不依赖记录坐标）：version、random、suite、extensions=[(type, body, 0)]。"""
    p = 0
    d = {"legacy_version": int.from_bytes(body[0:2], "big"), "random": body[2:34]}
    p = 34
    sid_len = body[p]; p += 1 + sid_len
    d["cipher_suite"] = int.from_bytes(body[p:p + 2], "big"); p += 2
    p += 1                                                      # compression
    d["extensions"] = []
    if p + 2 <= len(body):
        total = int.from_bytes(body[p:p + 2], "big"); p += 2
        end = min(p + total, len(body))
        while p + 4 <= end:
            et = int.from_bytes(body[p:p + 2], "big"); el = int.from_bytes(body[p + 2:p + 4], "big")
            d["extensions"].append((et, body[p + 4:p + 4 + el], 0)); p += 4 + el
    return d


def tls13_version(sh) -> bool:
    for et, body, _ in sh["extensions"]:
        if et == 0x002B and len(body) >= 2:
            return body[:2] == b"\x03\x04"
    return False


# ---------------------------------------------------------------- TLS 1.3
def analyze_tls13(rep, cs, ss, ch, shd, suite_code, sec: dict, cr) -> dict:
    s13 = K.SUITES13[suite_code]
    sname, hname, aead, klen = s13
    chs, shs = sec.get("CLIENT_HANDSHAKE_TRAFFIC_SECRET"), sec.get("SERVER_HANDSHAKE_TRAFFIC_SECRET")
    if not (chs and shs):
        rep.add("S1", "keylog 中的握手流量秘密", "FAIL", note="缺 CLIENT/SERVER_HANDSHAKE_TRAFFIC_SECRET")
        return {"verdict": "NOTHING_TO_VERIFY"}
    rep.add("S1", "keylog 握手流量秘密", "INFO", {"client_hs": chs.hex(), "server_hs": shs.hex()})
    # 流量密钥
    tk = {}
    k_s, iv_s = K.traffic_keys13(hname, shs, klen, tk.setdefault("server", {}))
    k_c, iv_c = K.traffic_keys13(hname, chs, klen, tk.setdefault("client", {}))
    rep.add("S2", "握手流量密钥 = HKDF-Expand-Label(secret, \"key\"/\"iv\")（RFC 9846 §7.3）", "INFO", tk)
    # 服务端：ServerHello 之后的加密记录（跳过兼容模式的 CCS），直到解出 Finished
    c_pt, s_pt = plaintext_handshake(cs), plaintext_handshake(ss)
    chs_raw = [raw for t_, raw in c_pt if t_ == 1]
    shs_raw = [raw for t_, raw in s_pt if t_ == 2]
    hrr = [raw for raw in shs_raw if raw[4 + 2:4 + 2 + 32] == HRR_RANDOM]
    if hrr:
        # RFC 9846 §4.1：CH1 用 message_hash 消息替代：{04, 00 00 Hlen, Hash(CH1)} ‖ HRR ‖ CH2 ‖ SH
        mh = b"\xfe\x00\x00" + bytes([K.hlen(hname)]) + hashlib.new(hname, chs_raw[0]).digest()
        sh2 = [raw for raw in shs_raw if raw not in hrr][0]
        transcript = mh + hrr[0] + chs_raw[-1] + sh2
        rep.add("S1b", "HelloRetryRequest：transcript = message_hash(CH1)‖HRR‖CH2‖SH（RFC 9846 §4.1）", "INFO",
                {"message_hash": mh.hex(), "n_client_hello": len(chs_raw)})
    else:
        transcript = chs_raw[-1] + shs_raw[-1]
    # 服务端 ServerHello（最后一条明文握手记录）之后的全部 type 23 记录
    sh_rec_idx = max(i for i, r in enumerate(ss.records) if r.ctype == T.CT_HANDSHAKE)
    srecs = [r for r in ss.records[sh_rec_idx + 1:] if r.ctype == T.CT_APPDATA]
    seq, hs_buf, sfin_vd, s_ok, dec_trace = 0, b"", None, False, []
    for r in srecs:
        hdr = bytes([r.ctype]) + r.version.to_bytes(2, "big") + r.length.to_bytes(2, "big")
        t = {}
        try:
            pt, ict = K.decrypt_record13(s13, k_s, iv_s, seq, hdr, r.payload, t)
        except ValueError as e:
            rep.add("S3", "服务端握手记录解密", "FAIL", {"seq": seq, **t}, str(e))
            return {"verdict": "KEYLOG_WRONG", "finished": {}}
        dec_trace.append({"seq": seq, "inner_type": ict, "len": len(pt)})
        seq += 1
        if ict != T.CT_HANDSHAKE:
            continue
        hs_buf += pt
        msgs = split_handshake(hs_buf)
        if msgs and msgs[-1][0] == 20 and sum(len(m[1]) for m in msgs) == len(hs_buf):
            break
    msgs = split_handshake(hs_buf)
    names = [HS_NAMES.get(t_, t_) for t_, _ in msgs]
    rep.add("S3", "服务端加密握手记录解密（AEAD 标签全部通过）", "PASS" if msgs and msgs[-1][0] == 20 else "FAIL",
            {"records": dec_trace, "messages": names}, "" if msgs and msgs[-1][0] == 20 else "没解到服务端 Finished")
    if not (msgs and msgs[-1][0] == 20):
        return {"verdict": "KEYLOG_WRONG", "finished": {}}
    pre = b"".join(raw for _, raw in msgs[:-1])
    sfin = msgs[-1][1]
    vt = {}
    exp = K.expected_verify_data13(hname, shs, transcript + pre, vt)
    s_ok = sfin[4:] == exp
    rep.add("S4", "server Finished = HMAC(finished_key, Hash(CH‖SH‖EE‖Cert‖CV))", "PASS" if s_ok else "FAIL",
            {**vt, "verify_data_got": sfin[4:].hex()}, "" if s_ok else "verify_data 不一致")
    # 客户端 Finished：最后一条明文握手记录（CH 或 CH2）之后客户端的第一条 type 23 记录
    ch_rec_idx = max(i for i, r in enumerate(cs.records) if r.ctype == T.CT_HANDSHAKE)
    crecs = [r for r in cs.records[ch_rec_idx + 1:] if r.ctype == T.CT_APPDATA]
    c_ok = False
    if crecs:
        r = crecs[0]
        hdr = bytes([r.ctype]) + r.version.to_bytes(2, "big") + r.length.to_bytes(2, "big")
        t = {}
        try:
            pt, ict = K.decrypt_record13(s13, k_c, iv_c, 0, hdr, r.payload, t)
            cm = split_handshake(pt)
            cfin = next((raw for t_, raw in cm if t_ == 20), None)
            if cfin is None:
                rep.add("S5", "client Finished", "FAIL", {"inner_type": ict, "messages": [HS_NAMES.get(t_, t_) for t_, _ in cm]},
                        "客户端第一条加密记录里没有 Finished")
            else:
                vt2 = {}
                exp2 = K.expected_verify_data13(hname, chs, transcript + pre + sfin, vt2)
                c_ok = cfin[4:] == exp2
                rep.add("S5", "client Finished = HMAC(finished_key_c, Hash(…‖server Finished))", "PASS" if c_ok else "FAIL",
                        {**vt2, "verify_data_got": cfin[4:].hex()}, "" if c_ok else "verify_data 不一致")
        except ValueError as e:
            rep.add("S5", "客户端加密握手记录解密", "FAIL", t, str(e))
    else:
        rep.add("S5", "client Finished", "FAIL", note="客户端没有加密记录")
    # 旁证：应用流量秘密
    cats, sats = sec.get("CLIENT_TRAFFIC_SECRET_0"), sec.get("SERVER_TRAFFIC_SECRET_0")
    if sats and len(srecs) > seq:
        k_sa, iv_sa = K.traffic_keys13(hname, sats, klen)
        r = srecs[seq]
        hdr = bytes([r.ctype]) + r.version.to_bytes(2, "big") + r.length.to_bytes(2, "big")
        try:
            pt, ict = K.decrypt_record13(s13, k_sa, iv_sa, 0, hdr, r.payload)
            rep.add("S6", "旁证：SERVER_TRAFFIC_SECRET_0 解出 Finished 后第一条服务端记录", "INFO",
                    {"inner_type": ict, "len": len(pt), "head": pt[:16].hex()})
        except ValueError as e:
            rep.add("S6", "旁证：SERVER_TRAFFIC_SECRET_0 解服务端应用记录", "FAIL", note=str(e))
    both = s_ok and c_ok
    return {"verdict": "KEYLOG_VERIFIED_BY_FINISHED" if both else "KEYLOG_WRONG",
            "finished": {"keylog": both}, "suite": sname}


# ---------------------------------------------------------------- TLS 1.2
def rsa_decrypt_pms(key_path: str, cke_body: bytes) -> bytes | None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    k = serialization.load_pem_private_key(open(key_path, "rb").read(), None)
    n = int.from_bytes(cke_body[:2], "big")
    return k.decrypt(cke_body[2:2 + n], padding.PKCS1v15())


def analyze_tls12(rep, cs, ss, ch, shd, suite_code, sec: dict, cr, sr, cver, server_keys: list,
                  sec_by_rsa: dict | None = None) -> dict:
    s12 = K.SUITES12[suite_code]
    sname, kx, hname, mode = s12[0], s12[1], s12[2], s12[3]
    ms_kl = sec.get("CLIENT_RANDOM")
    cm = {m.msg_type: m for m in reversed(cs.messages)}
    sm = {m.msg_type: m for m in reversed(ss.messages)}
    # 独立链（RSA 密钥传输 + 服务端私钥）。另：OpenSSL 的 keylog 对 RSA 密钥传输多写一行
    # "RSA <EncryptedPreMasterSecret 前 8 字节> <pms>"（NSS 格式的旧标签）——它是客户端自报的 PMS，
    # 与我们用服务端私钥解出的值比对，是现场路径（无服务端私钥）下唯一能核 PMS 结构的来源。
    derived = None
    pms_log = None
    if 16 in cm and len(cm[16].body) >= 10:
        pms_log = (sec_by_rsa or {}).get(cm[16].body[2:10].hex())
    ems = any(et == 0x0017 for et, _, _ in shd["extensions"])
    etm = any(et == 0x0016 for et, _, _ in shd["extensions"])
    rep.add("S1", "ServerHello 协商到的记录层相关扩展", "INFO",
            {"extended_master_secret": ems, "encrypt_then_mac": etm, "suite": sname, "prf_hash": hname})
    if kx == "RSA" and server_keys and 16 in cm:
        try:
            pms = rsa_decrypt_pms(server_keys[0], cm[16].body)
            ok3 = pms is not None and len(pms) == 48 and pms[:2] == cver
            if pms_log is not None:
                rep.add("S2b", "服务端私钥解出的 PMS 与客户端 keylog 自报的 PMS 比对", "PASS" if pms == pms_log else "FAIL",
                        {"pms_from_server_key": pms.hex(), "pms_from_client_log": pms_log.hex()})
            rep.add("S2", "RSA 解 ClientKeyExchange 得 PMS（RFC 5246 §7.4.7.1）", "PASS" if ok3 else "FAIL",
                    {"pms_len": len(pms or b""), "pms[0:2]": (pms or b"")[:2].hex(), "ClientHello.client_version": cver.hex()},
                    "" if ok3 else "PMS 结构（48 字节、前 2 字节 = client_version）不符")
            if ems:
                shd_idx = next(i for i, m in enumerate(ss.messages) if m.msg_type == 14)
                sess = raw_msg(ch) + b"".join(raw_msg(m) for m in ss.messages[:shd_idx + 1]) + \
                    b"".join(raw_msg(m) for m in cs.messages if m.msg_type not in (1, 20) and m.msg_type != 16) + raw_msg(cm[16])
                derived = K.prf12(hname, pms, b"extended master secret", hashlib.new(hname, sess).digest(), 48)
                rep.add("S3", "ms = PRF(pms, \"extended master secret\", session_hash)（RFC 7627 §4）", "INFO", {"master_secret": derived.hex()})
            else:
                derived = K.prf12(hname, pms, b"master secret", cr + sr, 48)
                rep.add("S3", "ms = PRF(pms, \"master secret\", CR‖SR)[0:48]", "INFO", {"master_secret": derived.hex()})
        except Exception as e:
            rep.add("S2", "RSA 解 ClientKeyExchange", "FAIL", note=f"{type(e).__name__}: {e}")
    elif kx == "RSA" and pms_log is not None:
        ok3 = len(pms_log) == 48 and pms_log[:2] == cver
        rep.add("S2c", "PMS 取自我方客户端 keylog 的 RSA 行（现场路径，无服务端私钥）", "PASS" if ok3 else "FAIL",
                {"pms_len": len(pms_log), "pms[0:2]": pms_log[:2].hex(), "ClientHello.client_version": cver.hex()},
                "" if ok3 else "PMS 结构（48 字节、前 2 字节 = client_version）不符")
        if ems:
            shd_idx = next(i for i, m in enumerate(ss.messages) if m.msg_type == 14)
            sess = raw_msg(ch) + b"".join(raw_msg(m) for m in ss.messages[:shd_idx + 1]) + \
                b"".join(raw_msg(m) for m in cs.messages if m.msg_type not in (1, 20, 16)) + raw_msg(cm[16])
            derived = K.prf12(hname, pms_log, b"extended master secret", hashlib.new(hname, sess).digest(), 48)
        else:
            derived = K.prf12(hname, pms_log, b"master secret", cr + sr, 48)
        rep.add("S3c", "ms 由客户端自报 PMS 推导", "INFO", {"master_secret": derived.hex(), "ems": ems})
    elif kx == "ECDHE":
        rep.add("S2", "推导链", "SKIP", note="ECDHE：服务端私钥不够，需我方客户端的临时私钥（OpenSSL keylog 不导出），只能用 keylog 的 ms 经 Finished 检验")
    cands = {}
    if derived is not None:
        cands.setdefault(derived, []).append("derived")
    if ms_kl is not None:
        cands.setdefault(ms_kl, []).append("keylog")
        if derived is not None:
            same = derived == ms_kl
            rep.add("S5", "keylog 的 master_secret 与独立推导值比对", "PASS" if same else "FAIL",
                    {"keylog_master_secret": ms_kl.hex()}, "" if same else "两者不一致")
    if not cands:
        rep.add("S1", "推导链", "SKIP", note="既无 keylog 的 CLIENT_RANDOM 也无法独立推导")
        return {"verdict": "NOTHING_TO_VERIFY", "finished": {}}
    client_pre = [m for m in cs.messages if m.msg_type != 20]
    shd_idx = next(i for i, m in enumerate(ss.messages) if m.msg_type == 14)
    t_client = raw_msg(ch) + b"".join(raw_msg(m) for m in ss.messages[:shd_idx + 1]) + \
        b"".join(raw_msg(m) for m in client_pre if m.msg_type != 1)
    after_shd = b"".join(raw_msg(m) for m in ss.messages[shd_idx + 1:])
    crecs, srecs = post_ccs_records(cs), post_ccs_records(ss)
    results = {}
    for ms, srcs in cands.items():
        tag = "+".join(srcs)
        kb = K.prf12(hname, ms, b"key expansion", sr + cr, K.key_block_len12(s12))
        keys = K.split_key_block12(kb, s12)
        rep.add(f"S4.{tag}", "key_block = PRF(ms, \"key expansion\", SR‖CR)", "INFO", {k: v.hex() for k, v in keys.items()})

        def fin(who, recs, transcript, sid):
            if not recs or recs[0].ctype != T.CT_HANDSHAKE:
                rep.add(sid, f"{who} Finished", "FAIL", note="CCS 之后第一条记录不是握手记录")
                return False, None
            t = {}
            try:
                pt = K.decrypt_record12(s12, keys, who, 0, T.CT_HANDSHAKE, recs[0].payload, t, etm=etm)
            except ValueError as e:
                rep.add(sid, f"{who} Finished 记录解密", "FAIL", t, str(e))
                return False, None
            vt = {}
            exp = K.expected_verify_data12(hname, ms, b"client finished" if who == "client" else b"server finished", transcript, vt)
            okh = len(pt) == 16 and pt[0] == 20 and pt[1:4] == b"\x00\x00\x0c"
            got = pt[4:16] if okh else b""
            vt.update(t); vt.update({"finished_plaintext": pt.hex(), "verify_data_got": got.hex()})
            ok = okh and got == exp
            rep.add(sid, f"{who} Finished（记录完整性 + verify_data）", "PASS" if ok else "FAIL", vt,
                    "" if ok else ("Finished 明文结构不对" if not okh else "verify_data 不一致"))
            return ok, (pt if okh else None)

        okc, cfin = fin("client", crecs, t_client, f"S6.{tag}")
        oks = False
        if cfin is not None:
            oks, _ = fin("server", srecs, t_client + cfin + after_shd, f"S7.{tag}")
        for s_ in srcs:
            results[s_] = okc and oks
    if derived is not None:
        if not results.get("derived"):
            v = "DERIVED_BUT_FINISHED_FAILED"
        elif ms_kl is None:
            v = "VERIFIED_INDEPENDENT"
        else:
            v = "VERIFIED_INDEPENDENT_KEYLOG_MATCH" if ms_kl == derived else "VERIFIED_INDEPENDENT_KEYLOG_WRONG"
    else:
        v = "KEYLOG_VERIFIED_BY_FINISHED" if results.get("keylog") else "KEYLOG_WRONG"
    return {"verdict": v, "finished": results, "suite": sname, "ems": ems}


# ---------------------------------------------------------------- 入口
def analyze_flow(cd, sd, keylog: dict, server_keys: list | None = None) -> dict:
    rep = Report()
    cs, ss = T.parse_records(cd.data), T.parse_records(sd.data)
    T.reassemble_handshake(cs)
    T.reassemble_handshake(ss)
    ch = next((m for m in cs.messages if m.msg_type == 1), None)
    shm = next((m for m in ss.messages if m.msg_type == 2), None)
    # TLS 1.3 HRR 流程：reassemble_handshake 在兼容 CCS 处停，只看到 CH1/HRR；真正的 CH2/SH 在后面的明文记录里
    s_all = plaintext_handshake(ss)
    if shm is not None and shm.body[2:34] == HRR_RANDOM:
        sh2 = [raw for t_, raw in s_all if t_ == 2 and raw[6:38] != HRR_RANDOM]
        ch2 = [raw for t_, raw in plaintext_handshake(cs) if t_ == 1]
        if sh2 and len(ch2) >= 2:
            class _M:                                   # 与 HandshakeMsg 同形的最小替身
                def __init__(self, raw): self.msg_type, self.body = raw[0], raw[4:]
            ch, shm = _M(ch2[-1]), _M(sh2[-1])
    if ch is None or shm is None:
        rep.add("S0", "握手概况", "FAIL", note="缺 ClientHello 或 ServerHello")
        return {"steps": rep.steps, "verdict": "INCOMPLETE"}
    cr, cver = ch.body[2:34], ch.body[0:2]
    shd = parse_sh_bytes(shm.body)
    sr, suite = shd["random"], shd["cipher_suite"]
    is13 = tls13_version(shd)
    sec = keylog.get(cr.hex(), {})
    rep.add("S0", "握手概况", "INFO", {
        "version": "TLS 1.3" if is13 else "TLS 1.2", "cipher_suite": f"0x{suite:04X}",
        "client_random": cr.hex(), "server_random": sr.hex(),
        "client_msgs": [HS_NAMES.get(m.msg_type, m.msg_type) for m in cs.messages],
        "server_msgs": [HS_NAMES.get(m.msg_type, m.msg_type) for m in ss.messages],
        "keylog_labels": sorted(sec)})
    if is13:
        if suite not in K.SUITES13:
            rep.add("S0", "套件", "SKIP", note=f"TLS 1.3 套件 0x{suite:04X} 不在支持表内")
            return {"steps": rep.steps, "verdict": "UNSUPPORTED_SUITE"}
        res = analyze_tls13(rep, cs, ss, ch, shd, suite, sec, cr)
    else:
        if suite not in K.SUITES12:
            rep.add("S0", "套件", "SKIP", note=f"TLS 1.2 套件 0x{suite:04X} 不在支持表内")
            return {"steps": rep.steps, "verdict": "UNSUPPORTED_SUITE"}
        if 14 not in {m.msg_type for m in ss.messages}:
            rep.add("S0", "握手概况", "SKIP", note="无 ServerHelloDone（会话恢复等简化握手），暂不支持")
            return {"steps": rep.steps, "verdict": "UNSUPPORTED_HANDSHAKE"}
        rsa_lines = {k: v["RSA"] for k, v in keylog.items() if "RSA" in v}
        res = analyze_tls12(rep, cs, ss, ch, shd, suite, sec, cr, sr, cver, server_keys or [], rsa_lines)
    struct_fail = [st["id"] for st in rep.steps if st["status"] == "FAIL" and not st["id"].startswith(("S4", "S5", "S6", "S7"))]
    v = res["verdict"]
    if struct_fail and v in GOOD:
        v += "_WITH_STEP_FAILURES"
    return {"steps": rep.steps, "verdict": v, "client_random": cr.hex(), "version": "1.3" if is13 else "1.2",
            "suite": res.get("suite"), "finished": res.get("finished", {})}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("pcap")
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--keylog", required=True, help="我方客户端的 NSS 格式 keylog")
    ap.add_argument("--key", action="append", default=[], help="服务端私钥 PEM（TLS 1.2 RSA 密钥传输时可独立推导）")
    ap.add_argument("--json")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args(argv)
    kl = load_keylog(a.keylog)
    out = []
    for i, (cd, sd, meta) in enumerate(read_all_flows(a.pcap, a.port)):
        r = analyze_flow(cd, sd, kl, a.key)
        r["meta"] = meta
        out.append(r)
        print(f"[{i}] TLS {r.get('version')} {r.get('suite')} → {r['verdict']}：{VERDICT_TEXT.get(r['verdict'].replace('_WITH_STEP_FAILURES', ''), '')}")
        for st in r["steps"]:
            if a.verbose or st["status"] in ("FAIL", "SKIP"):
                print(f"    {st['id']:10s} [{st['status']}] {st['title']} {st['note']}")
    n_ok = sum(r["verdict"] in GOOD for r in out)
    print(f"\n汇总：{len(out)} 条流，{n_ok} 条通过闭环验证")
    if a.json:
        json.dump(out, open(a.json, "w"), ensure_ascii=False, indent=1)
    return 0 if out and n_ok == len(out) else 1


if __name__ == "__main__":
    sys.exit(main())

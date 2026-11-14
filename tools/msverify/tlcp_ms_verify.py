#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tlcp_ms_verify.py —— 从 TLCP 抓包独立推导并验证 master_secret（对标"手算验证"）。

    python3 tools/msverify/tlcp_ms_verify.py CAP.pcap --port 4433 \
        [--key senc.key [--pass PW]] [--keylog keylog.txt] [--json out.json] [-v]

两条相互独立的证据链，最后用 Finished 闭环：

  A. 推导链（仅 ECC 套件，需服务端加密私钥）：
     CKE 中的 SM2Cipher --[纯 Python SM2 解密, 校验 C3]--> PMS(48)
       --[PRF "master secret", CR||SR]--> master_secret
  B. 对照链（可选）：被测端导出的 keylog，按 client_random 查找
  闭环：用 master_secret 展开 key_block，解密双方 Finished 记录，
        HMAC-SM3/GCM 标签必须通过，verify_data 必须等于
        PRF(ms, "client/server finished", SM3(握手消息))[0:12]

为什么 Finished 是必需的：keylog 只是被测端的一面之词，推导链只证明"我算出了一个
48 字节的值"。只有 Finished 同时通过，才证明这个值就是双方真正用过的那个。

ECDHE 套件的 PMS 来自 SM2 密钥交换，需要临时私钥，离线推不出来（前向安全的本意）；
此时只能用 Finished 去检验 keylog 给出的值。
"""
from __future__ import annotations
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [HERE, REPO, os.path.join(REPO, "tools", "padding_oracle")]

import sm2pure as S                      # noqa: E402
import tlcpkdf as K                      # noqa: E402
from cryptoimpl import tlsparse as T     # noqa: E402
from multi_flow import read_all_flows    # noqa: E402

HS_NAMES = {1: "ClientHello", 2: "ServerHello", 11: "Certificate", 12: "ServerKeyExchange",
            13: "CertificateRequest", 14: "ServerHelloDone", 15: "CertificateVerify",
            16: "ClientKeyExchange", 20: "Finished", 4: "NewSessionTicket"}


def raw_msg(m) -> bytes:
    return bytes([m.msg_type]) + len(m.body).to_bytes(3, "big") + m.body


def load_keylog(path: str) -> dict:
    out = {}
    for n, line in enumerate(open(path), 1):
        parts = line.split()
        if len(parts) == 3 and parts[0] == "CLIENT_RANDOM":
            out[parts[1].lower()] = (bytes.fromhex(parts[2]), n)
    return out


def post_ccs_records(side):
    """CCS 之后的记录（写方序列号从 0 开始）。"""
    seen, out = False, []
    for r in side.records:
        if r.ctype == T.CT_CCS:
            seen = True
            continue
        if seen:
            out.append(r)
    return out


class Report:
    def __init__(self):
        self.steps = []

    def add(self, sid, title, status, values=None, note=""):
        self.steps.append({"id": sid, "title": title, "status": status,
                           "values": values or {}, "note": note})
        return status == "PASS"


def check_finished(rep, sid, who, ms, mode, cr, sr, recs, transcript):
    """解密 who 侧第一条 CCS 后记录，验 MAC/tag + verify_data。返回 (ok, 明文Finished)。"""
    if not recs or recs[0].ctype != T.CT_HANDSHAKE:
        rep.add(sid, f"{who} Finished", "FAIL", note="CCS 之后第一条记录不是握手记录")
        return False, None
    kb = K.prf(ms, b"key expansion", sr + cr, K.key_block_len(mode))
    keys = K.split_key_block(kb, mode)
    tr = {}
    try:
        pt = K.decrypt_record(mode, keys, who, 0, T.CT_HANDSHAKE, recs[0].payload, tr)
    except ValueError as e:
        rep.add(sid, f"{who} Finished 记录解密", "FAIL", tr, str(e))
        return False, None
    label = b"client finished" if who == "client" else b"server finished"
    vt = {}
    exp = K.expected_verify_data(ms, label, transcript, vt)
    ok_hdr = len(pt) == 16 and pt[0] == 20 and pt[1:4] == b"\x00\x00\x0c"
    got = pt[4:16] if ok_hdr else b""
    vt.update(tr)
    vt.update({"finished_plaintext": pt.hex(), "verify_data_got": got.hex()})
    ok = ok_hdr and got == exp
    rep.add(sid, f"{who} Finished（记录完整性 + verify_data）", "PASS" if ok else "FAIL", vt,
            "" if ok else ("Finished 明文结构不对" if not ok_hdr else "verify_data 不一致"))
    return ok, (pt if ok_hdr else None)


def analyze_flow(cd, sd, keys: list, keylogs: list | None,
                 client_secrets: dict | None = None, client_keys: list | None = None) -> dict:
    rep = Report()
    cs, ss = T.parse_records(cd.data), T.parse_records(sd.data)
    T.reassemble_handshake(cs)
    T.reassemble_handshake(ss)
    cm = {m.msg_type: m for m in reversed(cs.messages)}
    sm = {m.msg_type: m for m in reversed(ss.messages)}
    if 1 not in cm or 2 not in sm:
        rep.add("S0", "握手概况", "FAIL", note="缺 ClientHello 或 ServerHello")
        return {"steps": rep.steps, "verdict": "INCOMPLETE"}
    ch = cm[1]
    cr, cver = ch.body[2:34], ch.body[0:2]
    shd = T.parse_server_hello(sm[2], ss)
    sr, suite = shd["random"], shd["cipher_suite"]
    if suite not in K.SUITES:
        rep.add("S0", "握手概况", "SKIP", {"cipher_suite": f"0x{suite:04X}"}, "非本工具支持的 TLCP 套件")
        return {"steps": rep.steps, "verdict": "UNSUPPORTED_SUITE"}
    sname, kx, mode = K.SUITES[suite]
    certs = [der for der, _ in T.parse_certificate(sm[11], ss, False)] if 11 in sm else []
    if 14 not in sm:
        rep.add("S0", "握手概况", "SKIP", note="无 ServerHelloDone（会话恢复等简化握手），暂不支持")
        return {"steps": rep.steps, "verdict": "UNSUPPORTED_HANDSHAKE"}
    rep.add("S0", "握手概况", "INFO", {
        "cipher_suite": f"0x{suite:04X} {sname}", "client_random": cr.hex(), "server_random": sr.hex(),
        "ClientHello.client_version": cver.hex(), "server_cert_count": len(certs),
        "client_msgs": [HS_NAMES.get(m.msg_type, m.msg_type) for m in cs.messages],
        "server_msgs": [HS_NAMES.get(m.msg_type, m.msg_type) for m in ss.messages]})

    # ---- 推导链：derived[来源] = master_secret。
    #   derived      —— 服务端加密私钥解 CKE（仅 ECC；考题/实验室）
    #   client_pms   —— 我方客户端自己生成的 PMS（ECC；现场主路径）
    #   client_sm2kx —— 我方静态+临时私钥与服务端两把公钥做 SM2 密钥交换（ECDHE；现场主路径）
    derived = {}
    if kx == "ECC" and keys:
        m = derive_chain(rep, cm, cs, sm, certs, keys, cr, sr, cver)
        if m is not None:
            derived["derived"] = m
    sec = (client_secrets or {}).get(cr.hex())
    if sec is not None:
        m, src = derive_from_client(rep, kx, cm, cs, sm, ss, certs, sec, client_keys or [], cr, sr, cver)
        if m is not None:
            derived[src] = m
    if not derived and not keys and sec is None:
        rep.add("S1", "推导链", "SKIP",
                note="未提供服务端私钥，也没有本流的客户端秘密" + ("（ECDHE 需客户端临时私钥）" if kx == "ECDHE" else ""))
    elif kx == "ECDHE" and keys and sec is None:
        rep.add("S1", "推导链", "SKIP", note="ECDHE：服务端私钥不够，需我方客户端导出的临时私钥")
    ms_ref = next(iter(derived.values()), None)

    # ---- 对照链 B：每份 keylog 单独查、单独比
    kl_vals = {}
    for label, kl in (keylogs or []):
        hit = kl.get(cr.hex())
        if hit is None:
            rep.add(f"S5.{label}", f"keylog[{label}] 查找", "FAIL", note="没有这条流的 client_random")
            kl_vals[label] = None
            continue
        kl_vals[label] = hit[0]
        v = {"keylog_line": hit[1], "keylog_master_secret": hit[0].hex()}
        if ms_ref is not None:
            same = hit[0] == ms_ref
            rep.add(f"S5.{label}", f"keylog[{label}] 与独立推导值比对", "PASS" if same else "FAIL", v,
                    "" if same else "被测端导出的 master_secret 与独立推导值不一致")
        else:
            rep.add(f"S5.{label}", f"keylog[{label}] 查找", "INFO", v)

    # ---- Finished 闭环：推导值与 keylog 值各自单独检验
    client_pre = [m for m in cs.messages if m.msg_type != 20]
    shd_idx = next(i for i, m in enumerate(ss.messages) if m.msg_type == 14)
    t_client = raw_msg(ch) + b"".join(raw_msg(m) for m in ss.messages[:shd_idx + 1]) + \
        b"".join(raw_msg(m) for m in client_pre if m.msg_type != 1)
    after_shd = b"".join(raw_msg(m) for m in ss.messages[shd_idx + 1:])   # 如 NewSessionTicket
    crecs, srecs = post_ccs_records(cs), post_ccs_records(ss)
    # 每个互不相同的候选值只做一次 Finished 检验，结果回填到所有给出该值的来源
    cands = {}
    for src, v in derived.items():
        cands.setdefault(v, []).append(src)
    for label, v in kl_vals.items():
        if v is not None:
            cands.setdefault(v, []).append(label)
    results = {}
    for ms, srcs in cands.items():
        tag = "+".join(srcs)
        okc, cfin = check_finished(rep, f"S6.{tag}", "client", ms, mode, cr, sr, crecs, t_client)
        oks = False
        if cfin is not None:
            t_server = t_client + cfin + after_shd
            oks, _ = check_finished(rep, f"S7.{tag}", "server", ms, mode, cr, sr, srecs, t_server)
        for src in srcs:
            results[src] = okc and oks
    for label, v in kl_vals.items():
        if v is None:
            results[label] = False

    # ---- 角色反转重算（外部建议 2，2026-11-02）
    # GB/T 38636 没有规定 ECDHE 中谁是 SM2 发起方 A；"服务端为 A"是推导（Table 1 假设）。
    # 若被测端与其对端按相反读法实现，二者照样互通，但我方按 B 算必然闭合失败。
    # 这种失败不能判"推导链与目标不一致"：换角色重算，若换后闭合，结论为 undecidable。
    role_conflict = False
    if ROLE_SWAP_RETRY and kx == "ECDHE" and "client_sm2kx" in derived and not results.get("client_sm2kx"):
        pms_sw = sm2kx_client(rep, cm, cs, sm, ss, certs, sec, client_keys or [], is_responder=False, sid="S2r")
        if pms_sw is not None:
            ms_sw = K.prf(pms_sw, b"master secret", cr + sr, 48, [])
            okc, cfin = check_finished(rep, "S6r", "client", ms_sw, mode, cr, sr, crecs, t_client)
            oks = False
            if cfin is not None:
                oks, _ = check_finished(rep, "S7r", "server", ms_sw, mode, cr, sr, srecs, t_client + cfin + after_shd)
            role_conflict = okc and oks
            rep.add("S8r", "角色反转重算结论", "INFO", {"swapped_chain_closes": role_conflict},
                    "按“我方为 A”算出的值闭合：被测端按相反角色实现，标准未规定哪种读法正确" if role_conflict
                    else "换角色后仍不闭合：失败与角色假设无关")

    verdict = verdict_of(derived, kl_vals, results,
                         attempted=(kx == "ECC" and bool(keys)) or sec is not None)
    if role_conflict and verdict == "DERIVED_BUT_FINISHED_FAILED":
        verdict = "UNDECIDABLE_ECDHE_ROLE_CONFLICT"
    # 结构性步骤（S1–S3、S5）任何一项 FAIL 都不能被 Finished 通过"洗白"：
    # 例如 PMS 版本字节不合规时 Finished 照样能过，但那是被测端的合规问题。
    struct_fail = [st["id"] for st in rep.steps if st["status"] == "FAIL" and not st["id"].startswith(("S6", "S7"))]
    if struct_fail and verdict in GOOD:
        verdict += "_WITH_STEP_FAILURES"
    return {"steps": rep.steps, "verdict": verdict, "client_random": cr.hex(),
            "suite": sname, "finished": results, "derivations": sorted(derived)}


def derive_chain(rep, cm, cs, sm, certs, keys, cr, sr, cver):
    if 16 not in cm:
        rep.add("S2", "ClientKeyExchange", "FAIL", note="客户端没有发 CKE")
        return None
    cke = T.parse_tlcp_cke(cm[16], cs, "ECC")
    if cke.get("layout") != "u16_prefixed":
        rep.add("S2", "ClientKeyExchange", "FAIL", {"layout": cke.get("layout")},
                "ECCEncryptedPreMasterSecret 不是 u16 长度前缀 + SM2Cipher")
        return None
    ct = cke["ciphertext"]
    # S1：哪把私钥属于证书链里的哪一张
    chosen = None
    cert_pubs = []
    for c in certs:
        try:
            cert_pubs.append(S.cert_pubkey(c))
        except S.SM2Error:
            cert_pubs.append(None)
    km = []
    for path, d in keys:
        q = S.pubkey_of(d)
        idx = next((i for i, p in enumerate(cert_pubs) if p == q), None)
        km.append({"key": os.path.basename(path), "matches_cert_index": idx})
        if idx == 1 and chosen is None:
            chosen = d
    rep.add("S1", "私钥与证书链匹配（TLCP：第 0 张签名证书、第 1 张加密证书）",
            "PASS" if chosen is not None else "FAIL", {"keys": km},
            "" if chosen is not None else "没有私钥与加密证书（链中第 1 张）的公钥匹配")
    if chosen is None:
        return None
    # S2：SM2 解密（主实现 + 第三方对照）
    tr = {}
    try:
        pms = S.decrypt(chosen, ct, tr)
    except S.SM2Error as e:
        rep.add("S2", "SM2 解密 PMS（GB/T 32918.4 §7）", "FAIL", tr, str(e))
        return None
    alt = S.decrypt_gmssl_python(chosen, ct)
    tr["pms"] = pms.hex()
    tr["backend_gmssl_python"] = "未安装" if alt is None else ("一致" if alt == pms else "不一致")
    rep.add("S2", "SM2 解密 PMS（GB/T 32918.4 §7）", "PASS" if alt in (None, pms) else "FAIL", tr)
    # S3：PMS 结构
    v = {"pms_len": len(pms), "pms[0:2]": pms[:2].hex(), "ClientHello.client_version": cver.hex()}
    ok = len(pms) == 48 and pms[:2] == K.TLCP_VERSION
    note = ""
    if ok and pms[:2] != cver:
        note = "PMS 前两字节与 ClientHello.client_version 不同"
    rep.add("S3", "PMS 结构（48 字节，前 2 字节 = 0x0101）", "PASS" if ok else "FAIL", v, note)
    # S4：master_secret
    tr4 = []
    ms = K.prf(pms, b"master secret", cr + sr, 48, tr4)
    rep.add("S4", "master_secret = PRF(PMS, \"master secret\", CR||SR)[0:48]", "INFO",
            {"seed": (b"master secret" + cr + sr).hex(), "rounds": tr4, "master_secret": ms.hex()})
    return ms


def load_client_secrets(path: str) -> dict:
    """我方客户端导出的额外秘密：{client_random_hex: {"pms": bytes, "ephemeral": bytes}}。"""
    out = {}
    for line in open(path):
        p = line.split()
        if len(p) != 3:
            continue
        key = {"PMS_CLIENT_RANDOM": "pms", "TLCP_SM2KX_CLIENT_EPHEMERAL": "ephemeral"}.get(p[0])
        if key:
            out.setdefault(p[1].lower(), {})[key] = bytes.fromhex(p[2])
    return out


def derive_from_client(rep, kx, cm, cs, sm, ss, certs, sec, client_keys, cr, sr, cver):
    """现场主路径：只用我方客户端自己的秘密 + 线上公开值推 master_secret。返回 (ms, 来源名)。"""
    exported = sec.get("pms")
    if kx == "ECC":
        if exported is None:
            rep.add("S2c", "客户端 PMS", "FAIL", note="客户端秘密文件里没有本流的 PMS_CLIENT_RANDOM")
            return None, None
        pms, src = exported, "client_pms"
        rep.add("S2c", "PMS 取自我方客户端（ECC：PMS 由客户端生成，服务端用加密私钥解出）", "INFO",
                {"pms": pms.hex()})
        ok = len(pms) == 48 and pms[:2] == K.TLCP_VERSION
        rep.add("S3c", "PMS 结构（48 字节，前 2 字节 = 0x0101）", "PASS" if ok else "FAIL",
                {"pms_len": len(pms), "pms[0:2]": pms[:2].hex(), "ClientHello.client_version": cver.hex()})
    else:
        pms = sm2kx_client(rep, cm, cs, sm, ss, certs, sec, client_keys)
        if pms is None:
            return None, None
        src = "client_sm2kx"
        if exported is not None:
            same = exported == pms
            rep.add("S3c", "独立 SM2 密钥交换结果 vs 我方客户端导出的 PMS", "PASS" if same else "FAIL",
                    {"pms_exported": exported.hex()}, "" if same else "两者不一致：验证器或客户端有一方算错")
    tr = []
    ms = K.prf(pms, b"master secret", cr + sr, 48, tr)
    rep.add("S4c", "master_secret = PRF(PMS, \"master secret\", CR||SR)[0..47]（GB/T 38636 §6.5.1）", "INFO",
            {"rounds": tr, "master_secret": ms.hex()})
    return ms, src


def sm2kx_client(rep, cm, cs, sm, ss, certs, sec, client_keys, is_responder=True, sid="S2c"):
    """ECDHE：默认我方为响应方 B（见 spec_clauses GBT35276-2017#9.6-role）。
    输入 d_B（我方加密证书私钥）、r_B（导出的临时私钥）、P_A（服务端加密证书公钥）、R_A（SKE 中的点）。
    is_responder=False 只用于角色反转重算（role_swap_retry）：同一组密钥按"我方为 A"计算，
    即另一种读法下对端会算出的值。标准没有规定哪种读法，所以这条路径只用来判 undecidable。"""
    eph = sec.get("ephemeral")
    v = {}
    if eph is None or len(eph) != 32:
        rep.add(sid, "SM2 密钥交换（GB/T 35276 §9.6 / GB/T 32918.3）", "FAIL",
                note="客户端秘密里没有 32 字节的 TLCP_SM2KX_CLIENT_EPHEMERAL")
        return None
    try:
        ccerts = [d for d, _ in T.parse_certificate(cm[11], cs, False)] if 11 in cm else []
        if len(ccerts) < 2 or len(certs) < 2:
            raise S.SM2Error(f"ECDHE 需要双方各两张证书（客户端 {len(ccerts)}、服务端 {len(certs)}）")
        Q_B = S.cert_pubkey(ccerts[1])
        d_B = next((d for _, d in client_keys if S.pubkey_of(d) == Q_B), None)
        v["client_key_matches_client_enc_cert"] = d_B is not None
        if d_B is None:
            raise S.SM2Error("没有 --client-key 与我方加密证书（客户端证书链第 1 张）公钥匹配")
        r_B = int.from_bytes(eph, "big")
        cke = T.parse_tlcp_cke(cm[16], cs, "ECDHE")
        if cke.get("layout") == "unparsable":
            raise S.SM2Error("CKE 的 ECDHE 参数无法解析")
        R_B = S.parse_point(cke["point"])
        v["CKE_layout"] = cke["layout"]
        v["r_B·G == CKE 中的 R_B"] = S.mul(r_B, S.G) == R_B
        if not v["r_B·G == CKE 中的 R_B"]:
            raise S.SM2Error("导出的临时私钥与本流 CKE 里发出的临时公钥不对应")
        ske = T.parse_tlcp_ske(sm[12], ss, "ECDHE")
        R_A = S.parse_point(ske["point"])
        P_A = S.cert_pubkey(certs[1])
        K_ = S.key_exchange(d_B, r_B, P_A, R_A, is_responder=is_responder, klen=48, trace=v)
    except (S.SM2Error, KeyError, T.Malformed) as e:
        rep.add(sid, "SM2 密钥交换（GB/T 35276 §9.6 / GB/T 32918.3）", "FAIL", v, str(e))
        return None
    v["pms"] = K_.hex()
    role = "我方为 B" if is_responder else "角色反转重算：我方为 A"
    rep.add(sid, f"SM2 密钥交换（GB/T 35276 §9.6 / GB/T 32918.3，{role}）", "PASS", v)
    return K_

def verdict_of(derived, kl_vals, res, attempted=False):
    """derived 可有多个来源；任一来源的 Finished 不过都算失败——两条推导链算出不同的值时，
    至多一个能通过 Finished，所以"互相不一致"必然体现为某一来源 Finished 失败。"""
    kls = list(kl_vals)
    if derived:
        if not all(res.get(src) for src in derived):
            return "DERIVED_BUT_FINISHED_FAILED"
        ms_d = next(iter(derived.values()))
        if not kls:
            return "VERIFIED_INDEPENDENT"
        return ("VERIFIED_INDEPENDENT_KEYLOG_MATCH" if all(kl_vals[k] == ms_d for k in kls)
                else "VERIFIED_INDEPENDENT_KEYLOG_WRONG")
    if kls:
        return "KEYLOG_VERIFIED_BY_FINISHED" if all(res.get(k) for k in kls) else "KEYLOG_WRONG"
    return "DERIVATION_FAILED" if attempted else "NOTHING_TO_VERIFY"

# 角色反转重算开关：只给 test_msverify 的 C11 关掉，用来证明 undecidable 确实来自重算。
ROLE_SWAP_RETRY = True

GOOD = {"VERIFIED_INDEPENDENT", "VERIFIED_INDEPENDENT_KEYLOG_MATCH", "KEYLOG_VERIFIED_BY_FINISHED"}

VERDICT_TEXT = {
    "VERIFIED_INDEPENDENT": "独立推导的 master_secret 经双方 Finished 闭环确认",
    "VERIFIED_INDEPENDENT_KEYLOG_MATCH": "独立推导值经 Finished 确认，且与被测端 keylog 逐字节一致",
    "VERIFIED_INDEPENDENT_KEYLOG_WRONG": "独立推导值经 Finished 确认，但至少一份 keylog 给出的值是错的",
    "DERIVED_BUT_FINISHED_FAILED": "推导出了 48 字节，但 Finished 不通过——推导链某处有误",
    "UNDECIDABLE_ECDHE_ROLE_CONFLICT": "按“服务端为 A”不闭合、按相反角色闭合——属假设冲突，标准未规定发起方，不可判定",
    "KEYLOG_VERIFIED_BY_FINISHED": "无法独立推导（ECDHE 或无私钥），全部 keylog 值经 Finished 闭环确认",
    "KEYLOG_WRONG": "至少一份 keylog 缺条目或未通过 Finished——被测端导出的值不对",
    "NOTHING_TO_VERIFY": "既无私钥可推导也无 keylog 可检验",
    "DERIVATION_FAILED": "给了私钥但推导链中途失败（见上方 FAIL），且无 keylog 可检验",
}


def render(i, meta, res, verbose):
    lines = [f"\n=== 流 #{i}  {meta['client_ip']}:{meta['client_port']} → "
             f"{meta['server_ip']}:{meta['server_port']}  [{res.get('suite', '?')}]"]
    for st in res["steps"]:
        lines.append(f"  [{st['status']:<4}] {st['id']:<10} {st['title']}"
                     + (f" —— {st['note']}" if st["note"] else ""))
        vals = st["values"]
        show = vals if verbose else {k: v for k, v in vals.items()
                                     if k in ("cipher_suite", "client_random", "pms", "master_secret",
                                              "keylog_master_secret", "verify_data_expected",
                                              "verify_data_got", "keys", "pms[0:2]", "pms_exported",
                                              "r_B·G == CKE 中的 R_B", "role")}
        for k, v in show.items():
            if k == "rounds":
                for r in v:
                    lines.append(f"{'':18}A({r['i']}) = {r['A']}")
                    lines.append(f"{'':18}P_SM3 块{r['i']} = {r['block']}")
            else:
                lines.append(f"{'':18}{k} = {v}")
    lines.append(f"  结论：{res['verdict']} —— {VERDICT_TEXT.get(res['verdict'].replace('_WITH_STEP_FAILURES', ''), '')}")
    if res["verdict"].endswith("_WITH_STEP_FAILURES"):
        lines[-1] += "（但有结构性步骤失败，见上方 FAIL）"
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("pcap")
    ap.add_argument("--port", type=int, required=True, help="服务端端口")
    ap.add_argument("--key", action="append", default=[], help="服务端加密证书私钥（可多次给出）")
    ap.add_argument("--pass", dest="password", default=None, help="加密私钥口令")
    ap.add_argument("--keylog", action="append", default=[],
                    help="被测端导出的 NSS keylog，形如 标签=路径 或 路径；可多次给出（如客户端、服务端各一份）")
    ap.add_argument("--client-secrets", help="我方客户端导出的秘密（PMS_CLIENT_RANDOM / TLCP_SM2KX_CLIENT_EPHEMERAL 行）")
    ap.add_argument("--client-key", action="append", default=[], help="我方客户端加密证书私钥（ECDHE 需要）")
    ap.add_argument("--json", help="把完整中间值写成 JSON")
    ap.add_argument("-v", "--verbose", action="store_true", help="打印全部中间值")
    a = ap.parse_args(argv)

    keys = [(p, S.load_private_key(p, a.password)) for p in a.key]
    ckeys = [(p, S.load_private_key(p, a.password)) for p in a.client_key]
    csec = load_client_secrets(a.client_secrets) if a.client_secrets else None
    keylogs = []
    for spec in a.keylog:
        label, _, path = spec.rpartition("=")
        keylogs.append((label or os.path.basename(path), load_keylog(path)))
    flows = read_all_flows(a.pcap, a.port)
    out = []
    for i, (cd, sd, meta) in enumerate(flows):
        res = analyze_flow(cd, sd, keys, keylogs, csec, ckeys)
        res["meta"] = meta
        out.append(res)
        print(render(i, meta, res, a.verbose))
    n_ok = sum(r["verdict"] in GOOD for r in out)
    print(f"\n汇总：{len(out)} 条流，{n_ok} 条通过闭环验证")
    if a.json:
        with open(a.json, "w") as f:
            json.dump(out, f, ensure_ascii=False, indent=1)
    return 0 if out and n_ok == len(out) else 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_msverify.py —— 验证器自身的门禁：正例必须过，每一种变异都必须被抓住。

    python3 tools/msverify/test_msverify.py

"门禁看起来在工作、其实没在工作"是本项目反复踩的坑，所以这里的重点不是正例，
而是变异：如果把推导链上任意一环故意改错，验证器仍然报 VERIFIED，那它就没有价值。
"""
from __future__ import annotations
import json
import os
import secrets
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [HERE, REPO, os.path.join(REPO, "tools", "padding_oracle")]
import sm2pure as S          # noqa: E402
import tlcpkdf as K          # noqa: E402
import tlcp_ms_verify as V   # noqa: E402
from multi_flow import read_all_flows  # noqa: E402
from cryptoimpl import tlsparse as T   # noqa: E402

SAMP = os.path.join(REPO, "samples", "_raw_msverify")
MAN = json.load(open(os.path.join(SAMP, "manifest.json")))
FAILS = []


def check(cond, msg):
    print(("  ok   " if cond else "  FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


def case(tag):
    """返回 (cd, sd, keys, kls, csec, ckeys)：keys=服务端加密私钥（实验室路径），
    csec/ckeys=我方客户端导出的秘密与客户端加密私钥（现场路径）。"""
    m = next(x for x in MAN if x["tag"] == tag)
    d = os.path.join(SAMP, tag)
    cd, sd, _ = read_all_flows(os.path.join(d, f"{tag}.pcap"), m["port"])[0]
    keys = ([(m["enc_key"], S.load_private_key(os.path.join(d, m["enc_key"]), m["key_pass"]))]
            if m.get("enc_key") else [])
    kls = [(lb, V.load_keylog(os.path.join(d, f"{lb}_keylog.txt"))) for lb in ("client", "server")
           if os.path.exists(os.path.join(d, f"{lb}_keylog.txt"))]
    csec = V.load_client_secrets(os.path.join(d, m["client_secrets"])) if m.get("client_secrets") else None
    ckeys = ([(m["client_enc_key"], S.load_private_key(os.path.join(d, m["client_enc_key"])))]
             if m.get("client_enc_key") else [])
    return cd, sd, keys, kls, csec, ckeys


def verdict(cd, sd, keys, kls, csec=None, ckeys=None):
    return V.analyze_flow(cd, sd, keys, kls, csec, ckeys)["verdict"]


# ------------------------------------------------------------------ 单元
def test_sm2_unit():
    print("[SM2 单元]")
    check(S.on_curve(S.G) and S.mul(S.N, S.G) is None, "G 在曲线上且阶为 n")
    from gmssl import sm2 as g
    # gmssl-python 的 encrypt 偶发在内部点加上崩溃（TypeError: NoneType has no len()，
    # 2026-09-29 在一次全量门禁里撞到；单独复现 300 次 0 崩）。它只是互通对照、不是判据，
    # 但它一崩整个脚本退出，后面 19 正例 + 26 变异全部没跑，T23 报"0 个"——
    # 第三方对照的偶发故障不能连带把我方判据的测试一起打掉。换密钥重试，仍失败则只记这一项。
    raw = None
    for _ in range(5):
        d = secrets.randbelow(S.N - 2) + 1
        q = S.pubkey_of(d)
        try:
            raw = g.CryptSM2(private_key=f"{d:064x}", public_key=f"{q[0]:064x}{q[1]:064x}",
                             mode=1).encrypt(b"x" * 48)
            break
        except TypeError:
            continue
    if raw is None:
        check(False, "与第三方加密端 gmssl-python 互通（其 encrypt 连续 5 次崩溃）")
        return

    def L(n): return bytes([n]) if n < 128 else b"\x81" + bytes([n])

    def I(b):
        b = b.lstrip(b"\0") or b"\0"
        b = b"\0" + b if b[0] & 0x80 else b
        return b"\x02" + L(len(b)) + b
    body = I(raw[:32]) + I(raw[32:64]) + b"\x04\x20" + raw[64:96] + b"\x04" + L(48) + raw[96:]
    der = b"\x30" + L(len(body)) + body
    check(S.decrypt(d, der) == b"x" * 48, "与第三方加密端 gmssl-python 互通")
    bad = der[:-1] + bytes([der[-1] ^ 1])
    try:
        S.decrypt(d, bad)
        check(False, "篡改 C2 必须被 C3 校验拒绝")
    except S.SM2Error:
        check(True, "篡改 C2 必须被 C3 校验拒绝")
    check(S.decrypt_gmssl_python(d, bad) not in (None, b"x" * 48),
          "（记录在案）gmssl-python 对篡改密文静默返回错误明文——所以它只能当对照，不能当判据")


# ------------------------------------------------------------------ 正例
def test_all_positive():
    print(f"[正例：{len(MAN)} 个用例（lab=服务端私钥路径，field=客户端秘密路径）]")
    for m in MAN:
        v = verdict(*case(m["tag"]))
        # 只有"被动抓包 + 无客户端秘密"的 ECDHE 才退化为仅 keylog 可验
        want = ("KEYLOG_VERIFIED_BY_FINISHED"
                if "ecdhe" in m["tag"] and not m.get("client_secrets")
                else "VERIFIED_INDEPENDENT_KEYLOG_MATCH")
        check(v == want, f"[{m['mode']:<5}] {m['tag']}: {v}")


# ------------------------------------------------------------------ 变异
class patch:
    """临时替换 obj.name，退出时恢复。"""
    def __init__(self, obj, name, new):
        self.obj, self.name, self.new = obj, name, new

    def __enter__(self):
        self.old = getattr(self.obj, self.name)
        setattr(self.obj, self.name, self.new(self.old))

    def __exit__(self, *a):
        setattr(self.obj, self.name, self.old)


def flip_kl(kls, which="client", rekey=None):
    out = []
    for lb, kl in kls:
        if lb == which:
            kl = {(rekey(k) if rekey else k): ((v[0] if rekey else bytes([v[0][0] ^ 1]) + v[0][1:]), v[1])
                  for k, v in kl.items()}
        out.append((lb, kl))
    return out


def flip_at(direction, off):
    b = bytearray(direction.data)
    b[off] ^= 0x01
    direction.data = bytes(b)


def first_post_ccs_off(side_data):
    side = T.parse_records(side_data)
    seen = False
    for r in side.records:
        if r.ctype == T.CT_CCS:
            seen = True
        elif seen:
            return r.stream_off + 5 + len(r.payload) - 1   # 记录最后一个字节（MAC/tag 区）
    raise AssertionError("没有 CCS 后记录")


def bad(v):
    return v not in V.GOOD


def test_mutations():
    print("[变异：每一条都必须不被判为通过]")
    ecc, ecdhe, gcm = "ts_ts_ecc_sm2_sm4_cbc_sm3", "ts_ts_ecdhe_sm2_sm4_cbc_sm3", "go_srv_ts_cli_GCM"

    cd, sd, keys, kls, _cs, _ck = case(ecc)
    v = verdict(cd, sd, keys, flip_kl(kls))
    check(v == "VERIFIED_INDEPENDENT_KEYLOG_WRONG", f"M1 ECC：keylog master_secret 翻 1 位 → {v}")
    cd, sd, keys, kls, _cs, _ck = case(ecdhe)
    v = verdict(cd, sd, keys, flip_kl(kls, "server"))
    check(v == "KEYLOG_WRONG", f"M2 ECDHE：服务端 keylog 翻 1 位 → {v}")

    cd, sd, keys, kls, _cs, _ck = case(ecc)
    sr = T.parse_server_hello(next(m for m in (lambda s: (T.reassemble_handshake(s), s)[1])(
        T.parse_records(sd.data)).messages if m.msg_type == 2), T.parse_records(sd.data))["random"].hex()
    res = V.analyze_flow(cd, sd, keys, flip_kl(kls, "server", rekey=lambda k: sr))
    s5 = next(st for st in res["steps"] if st["id"] == "S5.server")
    check(res["verdict"] == "VERIFIED_INDEPENDENT_KEYLOG_WRONG" and s5["status"] == "FAIL",
          f"M3 服务端 keylog 用 server_random 做索引（最怕的补丁 bug）→ {res['verdict']} / S5.server={s5['status']}")

    cd, sd, keys, kls, _cs, _ck = case(ecc)
    sign = S.load_private_key(os.path.join(SAMP, ecc, "pki", "ssign.key"))
    v = verdict(cd, sd, [("ssign", sign)], kls)
    check(bad(v) and v.endswith("_WITH_STEP_FAILURES"), f"M4 只给签名私钥（S1 失败，keylog 仍对）→ {v}")
    v = verdict(cd, sd, [("ssign", sign)], [])
    check(v == "DERIVATION_FAILED", f"M4b 只给签名私钥、无 keylog → {v}")

    cd, sd, keys, kls, _cs, _ck = case(ecc)
    cs = T.parse_records(cd.data); T.reassemble_handshake(cs)
    cke = T.parse_tlcp_cke(next(m for m in cs.messages if m.msg_type == 16), cs, "ECC")
    flip_at(cd, cke["ciphertext_off"] + len(cke["ciphertext"]) - 1)
    v = verdict(cd, sd, keys, [])
    check(v == "DERIVATION_FAILED", f"M5 CKE 密文末字节翻转（C3 校验应拒）→ {v}")

    cd, sd, keys, kls, _cs, _ck = case(ecc)
    flip_at(cd, first_post_ccs_off(cd.data))
    v = verdict(cd, sd, keys, [])
    check(v == "DERIVED_BUT_FINISHED_FAILED", f"M6 客户端 Finished 记录翻 1 字节 → {v}")

    cd, sd, keys, kls, _cs, _ck = case(gcm)
    flip_at(sd, first_post_ccs_off(sd.data))
    v = verdict(cd, sd, keys, [])
    check(v == "DERIVED_BUT_FINISHED_FAILED", f"M7 GCM：服务端 Finished 标签翻 1 字节 → {v}")

    cd, sd, keys, kls, _cs, _ck = case(ecc)
    ss = T.parse_records(sd.data); T.reassemble_handshake(ss)
    cert = next(m for m in ss.messages if m.msg_type == 11)
    flip_at(sd, ss.to_stream(cert.buf_off + 4 + 20))      # 只动 transcript，不动推导输入
    res = V.analyze_flow(cd, sd, keys, [])
    notes = [st["note"] for st in res["steps"] if st["id"].startswith("S6")]
    check(res["verdict"] == "DERIVED_BUT_FINISHED_FAILED" and "verify_data 不一致" in notes,
          f"M8 服务端证书字节翻转（记录 MAC 过、verify_data 不过，证明 transcript 真被哈希）→ {res['verdict']} {notes}")

    def swap_mac(old):
        def f(mode):
            lay = old(mode)
            if mode == "CBC":
                lay[0], lay[1] = lay[1], lay[0]
            return lay
        return f
    muts = [
        ("M9  key_block 两侧 MAC 密钥互换", K, "key_block_layout", swap_mac),
        ("M10 PRF 标签写成 master_secret", K, "prf",
         lambda old: lambda s, lb, sd, n, tr=None: old(s, b"master_secret" if lb == b"master secret" else lb, sd, n, tr)),
        ("M11 master_secret 的种子写成 SR||CR", K, "prf",
         lambda old: lambda s, lb, sd, n, tr=None: old(s, lb, sd[32:] + sd[:32] if lb == b"master secret" else sd, n, tr)),
        ("M12 记录序列号从 1 开始", K, "decrypt_record",
         lambda old: lambda mode, keys, side, seq, *a: old(mode, keys, side, seq + 1, *a)),
        ("M13 transcript 误含 CCS", V, "check_finished",
         lambda old: lambda rep, sid, who, ms, mode, cr, sr, recs, tr: old(rep, sid, who, ms, mode, cr, sr, recs, tr + b"\x01")),
        ("M14 transcript 漏掉 ClientHello", V, "check_finished",
         lambda old: lambda rep, sid, who, ms, mode, cr, sr, recs, tr: old(rep, sid, who, ms, mode, cr, sr, recs,
                                                                           tr[4 + int.from_bytes(tr[1:4], "big"):])),
    ]
    for name, obj, attr, fn in muts:
        cd, sd, keys, kls, _cs, _ck = case(ecc)
        with patch(obj, attr, fn):
            v = verdict(cd, sd, keys, [])
        check(bad(v), f"{name} → {v}")

    cd, sd, keys, kls, _cs, _ck = case(ecc)
    with patch(S, "decrypt", lambda old: lambda d, ct, tr=None: b"\x03\x03" + old(d, ct, tr)[2:]):
        res = V.analyze_flow(cd, sd, keys, [])
    s3 = next(st for st in res["steps"] if st["id"] == "S3")
    check(s3["status"] == "FAIL" and bad(res["verdict"]), f"M15 PMS 版本字节被改成 0303 → S3={s3['status']} {res['verdict']}")


def test_sm2kx_unit():
    print("[SM2 密钥交换单元]")
    dA, rA, dB, rB = [secrets.randbelow(S.N - 2) + 1 for _ in range(4)]
    PA, RA, PB, RB = S.pubkey_of(dA), S.mul(rA, S.G), S.pubkey_of(dB), S.mul(rB, S.G)
    KA = S.key_exchange(dA, rA, PB, RB, is_responder=False)
    KB = S.key_exchange(dB, rB, PA, RA, is_responder=True)
    check(KA == KB and len(KA) == 48, "A/B 两侧算出同一个 48 字节共享密钥")
    check(S.key_exchange(dB, rB, PA, RA, is_responder=False) != KB,
          "角色标反（Z_A/Z_B 顺序颠倒）必须得出不同的值")
    check(S.key_exchange(dB, rB, PA, RA, is_responder=True, klen=32) == KB[:32],
          "klen 只截断输出，不改变前缀（KDF 性质）")


def test_client_path_mutations():
    """现场路径（我方客户端秘密）的变异。这条链的输入不在 pcap 里，
    所以更要证明：随便给个值不会被判成通过。"""
    print("[变异：现场客户端推导路径]")
    ecdhe, ecc = "go_cli_ts_srv_ECDHE_CBC", "go_cli_ts_srv_ECC_GCM"

    def flip_sec(csec, field, cr=None):
        out = {}
        for k, v in csec.items():
            v = dict(v)
            if field in v:
                v[field] = bytes([v[field][0] ^ 1]) + v[field][1:]
            out[cr or k] = v
        return out

    cd, sd, keys, kls, csec, ckeys = case(ecdhe)
    v = verdict(cd, sd, keys, [], flip_sec(csec, "ephemeral"), ckeys)
    check(v == "DERIVATION_FAILED", f"C1 ECDHE：临时私钥 r_B 翻 1 位（r_B·G ≠ CKE 里的 R_B）→ {v}")

    cd, sd, keys, kls, csec, ckeys = case(ecdhe)
    other = S.load_private_key(os.path.join(SAMP, ecdhe, "pki", "csign.key"))
    v = verdict(cd, sd, keys, [], csec, [("csign", other)])
    check(v == "DERIVATION_FAILED", f"C2 ECDHE：给客户端签名私钥而非加密私钥 → {v}")

    cd, sd, keys, kls, csec, ckeys = case(ecdhe)
    with patch(S, "key_exchange",
               lambda old: lambda d, r, P, R, is_responder, klen=48, trace=None:
                   old(d, r, P, R, not is_responder, klen, trace)):
        v = verdict(cd, sd, keys, [], csec, ckeys)
    # 2026-11-02：角色标反等价于"被测端按相反读法实现"。换角色重算后闭合 → 假设冲突，不可判定；
    # 不能是 VERIFIED（否则角色错了也放行），也不再是 DERIVED_BUT_FINISHED_FAILED（那会把标准未定的事判成目标错）。
    check(v == "UNDECIDABLE_ECDHE_ROLE_CONFLICT", f"C3 ECDHE：A/B 角色标反 → {v}")

    cd, sd, keys, kls, csec, ckeys = case(ecdhe)
    with patch(S, "key_exchange",
               lambda old: lambda d, r, P, R, is_responder, klen=48, trace=None:
                   old(d, r, P, R, not is_responder, klen, trace)):
        with patch(V, "ROLE_SWAP_RETRY", lambda old: False):
            v = verdict(cd, sd, keys, [], csec, ckeys)
    check(v == "DERIVED_BUT_FINISHED_FAILED",
          f"R1 ECDHE：关掉角色反转重算后，同一角色错误退回 DERIVED_BUT_FINISHED_FAILED（证明 C3 的不可判定来自重算）→ {v}")

    cd, sd, keys, kls, csec, ckeys = case(ecdhe)
    res = V.analyze_flow(cd, sd, keys, [], csec, ckeys)
    check(res["verdict"] == "VERIFIED_INDEPENDENT" and not any(st["id"] in {"S2r", "S6r", "S7r", "S8r"} for st in res["steps"]),
          f"R2 ECDHE 正例：闭合时不触发角色反转重算 → {res['verdict']}")

    cd, sd, keys, kls, csec, ckeys = case(ecdhe)
    with patch(S, "key_exchange",
               lambda old: lambda d, r, P, R, is_responder, klen=48, trace=None:
                   old(d, r, P, S.mul(2, R), is_responder, klen, trace)):
        v = verdict(cd, sd, keys, [], csec, ckeys)
    check(v == "DERIVED_BUT_FINISHED_FAILED", f"C4 ECDHE：服务端临时公钥 R_A 被换成 [2]R_A → {v}")

    cd, sd, keys, kls, csec, ckeys = case(ecdhe)
    with patch(S, "za", lambda old: lambda pub, uid=b"wrong-id-16bytes", C=S.SM2P256V1: old(pub, b"wrong-id-16bytes", C)):
        v = verdict(cd, sd, keys, [], csec, ckeys)
    check(v == "DERIVED_BUT_FINISHED_FAILED", f"C5 ECDHE：用户 ID 不是默认值 → {v}")

    cd, sd, keys, kls, csec, ckeys = case(ecdhe)
    res = V.analyze_flow(cd, sd, keys, [], flip_sec(csec, "pms"), ckeys)
    s3 = next((st for st in res["steps"] if st["id"] == "S3c"), None)
    check(s3 is not None and s3["status"] == "FAIL" and bad(res["verdict"]),
          f"C6 ECDHE：客户端导出的 PMS 与独立算出的不一致 → S3c={s3 and s3['status']} {res['verdict']}")

    cd, sd, keys, kls, csec, ckeys = case(ecc)
    v = verdict(cd, sd, [], [], flip_sec(csec, "pms"), ckeys)
    check(v == "DERIVED_BUT_FINISHED_FAILED", f"C7 ECC：客户端导出的 PMS 翻 1 位 → {v}")

    cd, sd, keys, kls, csec, ckeys = case(ecc)
    v = verdict(cd, sd, [], [], {"00" * 32: list(csec.values())[0]}, ckeys)
    check(v == "NOTHING_TO_VERIFY", f"C8 客户端秘密的 client_random 对不上本流 → {v}")

    cd, sd, keys, kls, csec, ckeys = case(ecc)
    other_cr = list(case(ecdhe)[4].values())[0]
    mixed = {list(csec)[0]: other_cr}
    v = verdict(cd, sd, [], [], mixed, ckeys)
    check(bad(v), f"C9 ECC：张冠李戴用了另一条流的 PMS → {v}")

    cd, sd, keys, kls, csec, ckeys = case(ecc)
    res = V.analyze_flow(cd, sd, keys, [], csec, ckeys)
    check(res["derivations"] == ["client_pms", "derived"] and res["verdict"] == "VERIFIED_INDEPENDENT",
          f"C10 ECC：服务端私钥与客户端 PMS 两条独立链同时启用且一致 → {res['derivations']} {res['verdict']}")


if __name__ == "__main__":
    test_sm2_unit()
    test_sm2kx_unit()
    test_all_positive()
    test_mutations()
    test_client_path_mutations()
    print(f"\n{'全部通过' if not FAILS else f'{len(FAILS)} 项失败'}")
    sys.exit(1 if FAILS else 0)

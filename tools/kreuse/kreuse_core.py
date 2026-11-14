# -*- coding: utf-8 -*-
"""kreuse_core —— SM2 签名随机数 k 复用的判定内核（纯计算，无 I/O）。

判据（GB/T 32918.2—2016 §6.1）：
    r = (e + x1) mod n，(x1, y1) = k·G
    ⟹ x1 ≡ (r − e) mod n 只依赖 k，不依赖消息。
同一把公钥下两条 (r−e) 相同、(r, s) 不同的签名 ⟹ 同一个 k 签了两条不同消息。
ECDSA 那种"r 相同"的筛子在 SM2 上必然漏报（r 含 e），见 tools/verify_sm2_kreuse.py。

恢复式（两条同 k 签名，同一私钥 d）：
    s_i(1+d) = k − r_i·d  ⟹  d = (s2 − s1) / (s1 − s2 + r1 − r2) mod n，k = s1(1+d) + r1·d mod n

入桶前提：签名必须**验签通过**。验签通过 ⟺ e 用了正确的 ID 与原文，此时 (r−e) 才是真的 x1；
验签不过或不可判定的签名 e 不可信，入桶只会制造随机键——漏报，且无人察觉。
"""
from __future__ import annotations

import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "tools", "msverify"))
sys.path.insert(0, os.path.join(ROOT, "tools", "weakkey"))

import sm2pure as P2        # noqa: E402  只读复用
import sm2sig as SG         # noqa: E402

C = SG.SM2P256V1
N = C.n

# 结论取值
REUSE_SAME_KEY = "k_reuse_key_recovered"      # 同公钥同 k：私钥已恢复并独立复核
REUSE_UNCONFIRMED = "k_reuse_unconfirmed"     # 同公钥同 x1，但恢复出的 d 复核不过（理论上不应出现）
SHARED_K_CROSS_KEY = "k_shared_across_keys"   # 不同公钥用了同一个 k：两条签名不足以单独解出各自的 d
REPLAY = "identical_signature"                # 同一 (r,s) 同一原文：重放或会话复用，不是 k 复用


def e_of(pub, msg: bytes, uid: bytes = P2.DEFAULT_ID) -> int:
    return int.from_bytes(SG.sm3(SG.za(C, pub, uid) + msg), "big")


def signature_record(pub, msg: bytes, r: int, s: int, uid: bytes = P2.DEFAULT_ID) -> dict:
    """验签并给出分桶键。valid=False 时 x1 置 None（不得入桶）。"""
    tr: dict = {}
    ok = SG.verify(C, pub, msg, r, s, uid, tr)
    rec = {"valid": bool(ok), "r": r, "s": s,
           "pub": "04%064x%064x" % pub,
           "msg_sha256": hashlib.sha256(msg).hexdigest()}
    if ok:
        e = tr["e"]
        x1 = (r - e) % N
        # 验签 B6 算出的点横坐标与 (r−e) 必须一致（r = e + x1 mod n），否则内核自相矛盾
        if x1 != tr["x1"] % N:
            raise AssertionError("验签轨迹 x1 与 (r−e) mod n 不一致")
        rec["x1"] = x1
    else:
        rec["x1"] = None
        rec["fail_step"] = tr.get("fail_step", "B7")
    return rec


def recover(r1: int, s1: int, r2: int, s2: int):
    """同一私钥、同一 k 的两条签名 → (d, k)；分母为 0 返回 None。"""
    den = (s1 - s2 + r1 - r2) % N
    if den == 0:
        return None
    d = (s2 - s1) * pow(den, -1, N) % N
    k = (s1 * (1 + d) + r1 * d) % N
    return d, k


def check_recovery(pub, d: int, k: int, x1: int) -> dict:
    """两道复核：① d·G == 公钥（本模块点运算）；② 独立实现（openssl）由 d 重算公钥逐字节对账；
    另验 (k·G).x == x1。独立实现拿不到时如实记为 unavailable，不拿自己验自己冒充。"""
    out = {"dG_eq_pub": C.mul(d, C.G) == tuple(pub),
           "kG_x_eq_x1": C.mul(k, C.G)[0] % N == x1}
    try:
        import weakscalar as W
        ind = W.independent_pubkey("sm2p256v1", d, 32)
    except Exception:                                    # noqa: BLE001
        ind = None
    want = bytes.fromhex("04%064x%064x" % tuple(pub))
    out["independent"] = "unavailable" if ind is None else ("match" if ind == want else "mismatch")
    return out


def fingerprint(d: int) -> str:
    """私钥指纹：报告默认只出这个，不出 d 本身。"""
    return hashlib.sha256(b"kreuse-d:" + d.to_bytes(32, "big")).hexdigest()[:16]


def find_reuse(records: list) -> list:
    """records：signature_record() 的结果再附上 where 字段。返回结论列表。"""
    by_x1: dict = {}
    for i, rec in enumerate(records):
        if rec.get("x1") is not None:
            by_x1.setdefault(rec["x1"], []).append(i)
    findings = []
    for x1, idx in by_x1.items():
        if len(idx) < 2:
            continue
        by_pub: dict = {}
        for i in idx:
            by_pub.setdefault(records[i]["pub"], []).append(i)
        for pub_hex, ii in by_pub.items():
            distinct = {}
            for i in ii:
                distinct.setdefault((records[i]["r"], records[i]["s"]), []).append(i)
            sigs = [(rs, js) for rs, js in distinct.items()]
            for (rs, same) in sigs:
                if len(same) > 1:
                    findings.append({"status": REPLAY, "x1": "%064x" % x1, "pub": pub_hex,
                                     "where": [records[i]["where"] for i in same],
                                     "detail": "同一签名值出现多次（重放/会话复用），不构成 k 复用"})
            if len(sigs) < 2:
                continue
            (r1, s1), i1 = sigs[0][0], sigs[0][1][0]
            (r2, s2), i2 = sigs[1][0], sigs[1][1][0]
            got = recover(r1, s1, r2, s2)
            pub = (int(pub_hex[2:66], 16), int(pub_hex[66:], 16))
            f = {"x1": "%064x" % x1, "pub": pub_hex,
                 "where": [records[j]["where"] for _, js in sigs for j in js]}
            if got is None:
                findings.append({**f, "status": REUSE_UNCONFIRMED, "detail": "恢复式分母为 0"})
                continue
            d, k = got
            chk = check_recovery(pub, d, k, x1)
            ok = chk["dG_eq_pub"] and chk["kG_x_eq_x1"] and chk["independent"] != "mismatch"
            findings.append({**f, "status": REUSE_SAME_KEY if ok else REUSE_UNCONFIRMED,
                             "d_fingerprint": fingerprint(d), "_d": d, "check": chk,
                             "detail": ("同一公钥下 %d 条不同签名共用同一 k，私钥已由两条签名解出并复核"
                                        % len(sigs)) if ok else "x1 碰撞但恢复出的私钥复核不过"})
        if len(by_pub) > 1:
            findings.append({"status": SHARED_K_CROSS_KEY, "x1": "%064x" % x1,
                             "pubs": sorted(by_pub), "where": [records[i]["where"] for i in idx],
                             "detail": "%d 把不同公钥用了同一个 k；随机数源失效的强信号，"
                                       "但每把公钥各一条签名时解不出私钥" % len(by_pub)})
    return findings

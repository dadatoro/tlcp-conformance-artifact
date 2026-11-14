# -*- coding: utf-8 -*-
"""kreuse_ecdsa —— ECDSA 签名随机数 k 复用的判定内核（纯计算，无 I/O；2026-11-03，kreuse 的国际侧）。

判据（FIPS 186-4 §6.4 / SEC 1 §4.1.3）：
    r = x1 mod n，(x1, y1) = k·G；s = k⁻¹(e + r·d) mod n
    ⟹ r **只依赖 k**，不依赖消息。同一把公钥下两条 r 相同、s 不同的签名 ⟹ 同一个 k 签了两条不同消息。
这正是 SM2 那把筛子用不了的地方反过来：ECDSA 按 r 分桶就够了，SM2 必须按 (r − e)。

恢复式（两条同 k 签名，同一私钥 d）：
    k = (e1 − e2) / (s1 − s2) mod n，d = (s1·k − e1) / r mod n
    s 的符号歧义：ECDSA 的 (r, s) 与 (r, n−s) 都有效（低 s 规范化），所以同 k 的两条签名里
    s2 可能被规范化成 n − s2'。恢复时对 (s1, ±s2) 两种组合各试一次，以 d·G == 公钥 为准。

入桶前提同 SM2 版：签名必须**验签通过**。ECDSA 的 r 不含 e，验签不过的签名其 r 仍"可能"是真的 x1，
但我们不知道它对应哪把公钥、哪条消息，入桶只会把不可判定的东西混进结论。不验签的 r 碰撞只作 note。

曲线：secp256r1/384r1/521r1、secp256k1（参数取 cryptoimpl/eccurve.py，与 h2c 互校过）。
哈希：由签名算法 OID / TLS SignatureScheme 决定（sha256/384/512）。
"""
from __future__ import annotations

import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools", "weakkey"))

from cryptoimpl import eccurve as EC          # noqa: E402

REUSE_SAME_KEY = "k_reuse_key_recovered"
REUSE_UNCONFIRMED = "k_reuse_unconfirmed"
SHARED_K_CROSS_KEY = "k_shared_across_keys"
REPLAY = "identical_signature"

# TLS 1.2 SignatureAndHashAlgorithm.hash / TLS 1.3 SignatureScheme → (曲线, 哈希)。证书签名用 OID 另查。
SIG_SCHEME = {
    0x0403: ("secp256r1", "sha256"), 0x0503: ("secp384r1", "sha384"), 0x0603: ("secp521r1", "sha512"),
}
HASH_ALG_12 = {2: "sha1", 4: "sha256", 5: "sha384", 6: "sha512"}        # TLS 1.2 HashAlgorithm 枚举
SIG_OID = {                                                             # ecdsa-with-SHA*（RFC 5758）
    "1.2.840.10045.4.3.2": "sha256", "1.2.840.10045.4.3.3": "sha384", "1.2.840.10045.4.3.4": "sha512",
    "1.2.840.10045.4.1": "sha1",
}


def _curve(key: str) -> dict:
    C = EC.CURVES[key]
    return C


def _mul(C: dict, k: int, P):
    return EC._mul(C, k, P)


def _add(C: dict, P, Q):
    p, a = C["p"], C["a"]
    if P is None:
        return Q
    if Q is None:
        return P
    (x1, y1), (x2, y2) = P, Q
    if x1 == x2:
        if (y1 + y2) % p == 0:
            return None
        lam = (3 * x1 * x1 + a) * pow(2 * y1, p - 2, p) % p
    else:
        lam = (y2 - y1) * pow(x2 - x1, p - 2, p) % p
    x3 = (lam * lam - x1 - x2) % p
    return (x3, (lam * (x1 - x3) - y1) % p)


def e_of(hname: str, msg: bytes, n: int) -> int:
    """FIPS 186-4 §6.4：e 取哈希的左 min(bitlen(n), hashlen) 位。"""
    h = hashlib.new(hname, msg).digest()
    e = int.from_bytes(h, "big")
    excess = len(h) * 8 - n.bit_length()
    return e >> excess if excess > 0 else e


def verify(curve_key: str, pub, hname: str, msg: bytes, r: int, s: int, trace: dict | None = None) -> bool:
    """SEC 1 §4.1.4，返回 True/False；trace 记 e、x1。"""
    C = _curve(curve_key)
    n, G = C["n"], (C["gx"], C["gy"])
    t = trace if trace is not None else {}
    if not (1 <= r < n and 1 <= s < n):
        t["fail_step"] = "range"
        return False
    e = e_of(hname, msg, n)
    w = pow(s, -1, n)
    u1, u2 = e * w % n, r * w % n
    R = _add(C, _mul(C, u1, G), _mul(C, u2, pub))
    if R is None:
        t["fail_step"] = "R=O"
        return False
    t.update({"e": e, "x1": R[0]})
    ok = R[0] % n == r
    if not ok:
        t["fail_step"] = "r!=x1"
    return ok


def sign_with_k(curve_key: str, d: int, hname: str, msg: bytes, k: int) -> tuple:
    """只用于造样本与自测。"""
    C = _curve(curve_key)
    n, G = C["n"], (C["gx"], C["gy"])
    R = _mul(C, k, G)
    r = R[0] % n
    e = e_of(hname, msg, n)
    s = pow(k, -1, n) * (e + r * d) % n
    assert r and s
    return r, s


def signature_record(curve_key: str, pub, hname: str, msg: bytes, r: int, s: int) -> dict:
    tr: dict = {}
    ok = verify(curve_key, pub, hname, msg, r, s, tr)
    nb = _curve(curve_key)["bytes"]
    rec = {"valid": bool(ok), "r": r, "s": s, "curve": curve_key, "hash": hname,
           "pub": "04" + pub[0].to_bytes(nb, "big").hex() + pub[1].to_bytes(nb, "big").hex(),
           "msg_sha256": hashlib.sha256(msg).hexdigest()}
    if ok:
        if tr["x1"] % _curve(curve_key)["n"] != r:
            raise AssertionError("验签轨迹 x1 mod n 与 r 不一致")
        rec["x1"] = r                  # ECDSA：r 本身就是分桶键
        rec["e"] = tr["e"]
    else:
        rec["x1"] = None
        rec["fail_step"] = tr.get("fail_step", "?")
    return rec


def recover(curve_key: str, r: int, s1: int, e1: int, s2: int, e2: int, pub):
    """两条同 k、同 d 的 ECDSA 签名 → (d, k)。对 s2 的两种符号都试，以 d·G == 公钥 为准；都不成返回 None。"""
    C = _curve(curve_key)
    n, G = C["n"], (C["gx"], C["gy"])
    for s2x in (s2, (-s2) % n):
        den = (s1 - s2x) % n
        if den == 0:
            continue
        k = (e1 - e2) * pow(den, -1, n) % n
        if k == 0:
            continue
        d = (s1 * k - e1) * pow(r, -1, n) % n
        if _mul(C, d, G) == tuple(pub):
            return d, k
    return None


def check_recovery(curve_key: str, pub, d: int, k: int, r: int) -> dict:
    C = _curve(curve_key)
    out = {"dG_eq_pub": _mul(C, d, (C["gx"], C["gy"])) == tuple(pub),
           "kG_x_eq_r": _mul(C, k, (C["gx"], C["gy"]))[0] % C["n"] == r}
    try:
        import weakscalar as W
        ind = W.independent_pubkey(curve_key, d, C["bytes"])
    except Exception:                                    # noqa: BLE001
        ind = None
    want = bytes.fromhex("04" + pub[0].to_bytes(C["bytes"], "big").hex() + pub[1].to_bytes(C["bytes"], "big").hex())
    out["independent"] = "unavailable" if ind is None else ("match" if ind == want else "mismatch")
    return out


def fingerprint(d: int, nb: int) -> str:
    return hashlib.sha256(b"kreuse-ecdsa-d:" + d.to_bytes(nb, "big")).hexdigest()[:16]


def find_reuse(records: list) -> list:
    """records：signature_record() 的结果再附 where。按 (curve, r) 分桶。"""
    by_key: dict = {}
    for i, rec in enumerate(records):
        if rec.get("x1") is not None:
            by_key.setdefault((rec["curve"], rec["x1"]), []).append(i)
    findings = []
    for (curve_key, r), idx in by_key.items():
        if len(idx) < 2:
            continue
        nb = _curve(curve_key)["bytes"]
        by_pub: dict = {}
        for i in idx:
            by_pub.setdefault(records[i]["pub"], []).append(i)
        for pub_hex, ii in by_pub.items():
            distinct: dict = {}
            for i in ii:
                distinct.setdefault((records[i]["s"], records[i]["msg_sha256"]), []).append(i)
            for (s_, _m), same in distinct.items():
                if len(same) > 1:
                    findings.append({"status": REPLAY, "curve": curve_key, "r": hex(r), "pub": pub_hex,
                                     "where": [records[i]["where"] for i in same],
                                     "detail": "同一签名值签同一原文出现多次（重放/会话复用），不构成 k 复用"})
            sigs = list(distinct.items())
            if len(sigs) < 2:
                continue
            (s1, _), i1 = sigs[0][0], sigs[0][1][0]
            (s2, _), i2 = sigs[1][0], sigs[1][1][0]
            pub = (int(pub_hex[2:2 + 2 * nb], 16), int(pub_hex[2 + 2 * nb:], 16))
            f = {"curve": curve_key, "r": hex(r), "pub": pub_hex,
                 "where": [records[j]["where"] for _, js in sigs for j in js]}
            got = recover(curve_key, r, s1, records[i1]["e"], s2, records[i2]["e"], pub)
            if got is None:
                findings.append({**f, "status": REUSE_UNCONFIRMED, "detail": "r 碰撞但恢复式无解（分母为 0 或 d·G ≠ 公钥）"})
                continue
            d, k = got
            chk = check_recovery(curve_key, pub, d, k, r)
            ok = chk["dG_eq_pub"] and chk["kG_x_eq_r"] and chk["independent"] != "mismatch"
            findings.append({**f, "status": REUSE_SAME_KEY if ok else REUSE_UNCONFIRMED,
                             "d_fingerprint": fingerprint(d, nb), "_d": d, "check": chk,
                             "detail": ("同一公钥下 %d 条不同签名共用同一 k（r 相同），私钥已由两条签名解出并复核"
                                        % len(sigs)) if ok else "r 碰撞但恢复出的私钥复核不过"})
        if len(by_pub) > 1:
            findings.append({"status": SHARED_K_CROSS_KEY, "curve": curve_key, "r": hex(r),
                             "pubs": sorted(by_pub), "where": [records[i]["where"] for i in idx],
                             "detail": "%d 把不同公钥用了同一个 k；随机数源失效的强信号，但每把公钥各一条签名时解不出私钥"
                                       % len(by_pub)})
    return findings

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""weakscalar — EC 公钥的**小标量私钥**判定（eMudhra 2026-10 事件触发）。

要补的缺口
----------
`eccurve.validate_point()` 只回答"这个点在不在曲线上"。eMudhra 的 8 张 P-384
中间 CA 公钥是 d·G（d ∈ {4, 56, 66, 115, 155, 156, 230, 237}），它们是曲线上
**完全合法**的点：编码对、曲线对、在素数阶子群里（h=1）。现有判据全部放绿灯。
"点合法"与"私钥有熵"是两个正交属性，这里另立判定，不并入 eccurve。

判定方法与它能证明什么
----------------------
对公钥 Q 用小步大步法（BSGS）在 |d| ≤ 2^bits 内求离散对数，即覆盖
d ∈ [1, 2^bits] ∪ [n − 2^bits, n − 1]（x(−P) = x(P)，所以靠近 n 的小"负"标量
不用另算）。

* 命中：给出 d，并由**独立实现**（cryptography/OpenSSL）从 d 重算公钥逐字节
  比对。d 本身就是证据，任何人可复验——这是确定性阳性，不是概率推断。
* 未命中：只证明 d 不在上述区间。**不得**表述为"私钥强度合规"。
  2^32 的区间相对 2^384 的密钥空间可以忽略；本判据只抓"灾难性弱"。

不做的事（登记在案）
--------------------
* 其他结构性弱密钥（d 高位全零但低位随机且 > 2^bits、d 落在已知泄露表中、
  同一 d 跨证书复用）——前两类要更大搜索或外部数据，第三类见 SPKI 复用。
* RSA 弱密钥（小因子、ROCA、共享素因子）是另一套判据，不在这里。
* 曲线不在下表内（P-521、brainpool…）一律 undecidable，不套参数。
"""

from __future__ import annotations

import math

# ---------------------------------------------------------------- 曲线表
# 参数出处：SEC 2 v2 §2.4.2/§2.5.1（= FIPS 186-4 D.1.2.3/D.1.2.4）；
# SM2 取自 eccurve（GB/T 32918.5-2017）。三条曲线余因子均为 1。
# 参数正确性不靠"抄对了"：self_test() 用 cryptography 独立重算公钥对账。
CURVES = {
    "secp256r1": {
        "p": 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
        "a": 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
        "b": 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
        "n": 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
        "gx": 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        "gy": 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
        "h": 1, "bytes": 32, "src": "SEC 2 v2 §2.4.2 / FIPS 186-4 D.1.2.3",
    },
    "secp384r1": {
        "p": int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE"
                 "FFFFFFFF0000000000000000FFFFFFFF", 16),
        "a": int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE"
                 "FFFFFFFF0000000000000000FFFFFFFC", 16),
        "b": int("B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875A"
                 "C656398D8A2ED19D2A85C8EDD3EC2AEF", 16),
        "n": int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF"
                 "581A0DB248B0A77AECEC196ACCC52973", 16),
        "gx": int("AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A38"
                  "5502F25DBF55296C3A545E3872760AB7", 16),
        "gy": int("3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C0"
                  "0A60B1CE1D7E819D7A431D7C90EA0E5F", 16),
        "h": 1, "bytes": 48, "src": "SEC 2 v2 §2.5.1 / FIPS 186-4 D.1.2.4",
    },
}


def _load_sm2():
    """SM2 参数只认 eccurve 那一份，避免两处各抄一遍、将来改一处漏一处。"""
    import os
    import sys
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    if root not in sys.path:
        sys.path.insert(0, root)
    from cryptoimpl import eccurve
    return dict(eccurve.CURVES["sm2p256v1"])


CURVES["sm2p256v1"] = _load_sm2()

# 证书 SPKI 参数 OID / 常用名 → 曲线表键
ALIASES = {
    "1.2.840.10045.3.1.7": "secp256r1", "prime256v1": "secp256r1",
    "P-256": "secp256r1", "secp256r1": "secp256r1",
    "1.3.132.0.34": "secp384r1", "P-384": "secp384r1", "secp384r1": "secp384r1",
    "1.2.156.10197.1.301": "sm2p256v1", "sm2p256v1": "sm2p256v1",
    "curveSM2": "sm2p256v1",
}

WEAK = "weak_small_scalar"        # 命中，d 已求出并经独立实现复验
NOT_IN_RANGE = "not_in_range"     # 在声明区间内无解（≠ 强度合规）
UNDECIDABLE = "undecidable"       # 曲线不认识 / 点非法 / 编码无法解析

DEFAULT_BITS = 32


def curve_of(name_or_oid: str):
    key = ALIASES.get((name_or_oid or "").strip())
    return (key, CURVES[key]) if key else (None, None)


# ---------------------------------------------------------------- 仿射点运算
# None 表示无穷远点。只做 BSGS 所需的最少运算；不追求常数时间——
# 这是对**公开**公钥做的检查，不涉及任何秘密。
def _add(P, Q, C):
    if P is None:
        return Q
    if Q is None:
        return P
    p = C["p"]
    x1, y1 = P
    x2, y2 = Q
    if x1 == x2:
        if (y1 + y2) % p == 0:
            return None
        lam = (3 * x1 * x1 + C["a"]) * pow(2 * y1, -1, p) % p
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, p) % p
    x3 = (lam * lam - x1 - x2) % p
    return (x3, (lam * (x1 - x3) - y1) % p)


def _neg(P, C):
    return None if P is None else (P[0], (-P[1]) % C["p"])


def _mul(k, P, C):
    R = None
    while k:
        if k & 1:
            R = _add(R, P, C)
        P = _add(P, P, C)
        k >>= 1
    return R


def _G(C):
    return (C["gx"], C["gy"])


def _on_curve(P, C):
    p = C["p"]
    x, y = P
    return (y * y - (x * x * x + C["a"] * x + C["b"])) % p == 0


def decode_point(pt: bytes, C):
    """X9.62 编码 → (x, y)；无法解析或不在曲线上返回 (None, 理由)。"""
    nb, p = C["bytes"], C["p"]
    if not pt:
        return None, "公钥点为空"
    if pt[0] in (0x04, 0x06, 0x07) and len(pt) == 1 + 2 * nb:
        x = int.from_bytes(pt[1:1 + nb], "big")
        y = int.from_bytes(pt[1 + nb:], "big")
    elif pt[0] in (0x02, 0x03) and len(pt) == 1 + nb:
        x = int.from_bytes(pt[1:], "big")
        if x >= p:
            return None, "x ≥ p"
        rhs = (x * x * x + C["a"] * x + C["b"]) % p
        if p % 4 != 3:                          # 表内三条曲线都满足 p≡3 (mod 4)
            return None, "该曲线的压缩点解压未实现"
        y = pow(rhs, (p + 1) // 4, p)
        if y * y % p != rhs:
            return None, "压缩点无对应 y，不在曲线上"
        if (y & 1) != (pt[0] & 1):
            y = p - y
    else:
        return None, f"编码无法识别（首字节 0x{pt[0]:02X}，长度 {len(pt)}）"
    if x >= p or y >= p:
        return None, "坐标不在基域内"
    if not _on_curve((x, y), C):
        return None, "点不在声称的曲线上（应由 G20/G21 处理，本判据不下结论）"
    return (x, y), ""


# ---------------------------------------------------------------- BSGS
class ComputeFault(RuntimeError):
    """计算结果与独立路径不符——运行环境静默算错（2026-10-22 沙箱实测复现）。"""


def _bsgs_pos(Q, C, m, baby, mG_neg):
    """在 d ∈ [1, m·(m+1)] 内求 Q = d·G。

    未命中时做**终点对账**：迭代累加得到的 R_end 必须等于直接标量乘
    Q − (m+1)·m·G。2026-10-22 沙箱里同一段确定性计算 8 次出现 2 种结果，
    阴性结论若不对账，算错就等于漏报。
    """
    n, G = C["n"], _G(C)
    R = Q
    for i in range(0, m + 1):
        if R is None:                           # Q = i·m·G
            return (i * m) % n or None
        j = baby.get(R[0])
        if j is not None:
            for cand in ((i * m + j) % n, (i * m - j) % n):
                if cand and _mul(cand, G, C) == Q:
                    return cand
        R = _add(R, mG_neg, C)
    if R != _add(Q, _neg(_mul((m + 1) * m % n, G, C), C), C):
        raise ComputeFault("大步终点与直接标量乘不一致")
    return None


_BABY_CACHE: dict = {}


def _baby_table(gx: int, bits: int):
    """baby 表只与曲线和 bits 有关，批量扫描时复用（以基点 x 作曲线键）。"""
    ck = (gx, bits)
    if ck not in _BABY_CACHE:
        C = next(c for c in CURVES.values() if c["gx"] == gx)
        G = _G(C)
        m = math.isqrt(1 << bits)
        if m * m < (1 << bits):
            m += 1
        baby = {}
        P = None
        for j in range(1, m + 1):
            P = _add(P, G, C)
            baby.setdefault(P[0], j)
        _BABY_CACHE[ck] = (m, baby, _neg(_mul(m, G, C), C))
    return _BABY_CACHE[ck]


def _baby_digest(C, bits, rebuild=False) -> str:
    import hashlib
    if rebuild:
        _BABY_CACHE.pop((C["gx"], bits), None)
    m, baby, mn = _baby_table(C["gx"], bits)
    h = hashlib.sha256(repr(mn).encode())
    for x, j in baby.items():
        h.update(x.to_bytes(C["bytes"], "big") + j.to_bytes(4, "big"))
    return h.hexdigest()


def small_scalar_dlog(Q, C, bits: int = DEFAULT_BITS):
    """在 |d| ≤ 2^bits 内求 Q = d·G 的 d（返回 1 ≤ d < n），无解返回 None。

    m = ⌈2^(bits/2)⌉，baby = {x(jG): 0 < j ≤ m}，giant: R_i = Q − i·m·G。
    x 坐标相同 ⇔ R_i = ±jG ⇒ d = i·m ± j，覆盖 d ∈ [1, m(m+1)]。

    ⚠ 大步只朝一个方向走：对 d = n − k（k 小）不会命中——自检实测抓到过。
    所以对 −Q = (n−d)·G 再搜一遍，得 k 后 d = n − k。
    """
    n = C["n"]
    m, baby, mG_neg = _baby_table(C["gx"], bits)
    d = _bsgs_pos(Q, C, m, baby, mG_neg)
    if d is not None:
        return d
    k = _bsgs_pos(_neg(Q, C), C, m, baby, mG_neg)
    return (n - k) if k is not None else None


# ---------------------------------------------------------------- 独立复验
def independent_pubkey(curve_key: str, d: int, nb: int) -> bytes | None:
    """用**非本模块**的实现从 d 重算未压缩公钥，供逐字节对账。

    P-256/P-384 → cryptography（OpenSSL 后端）；SM2 → openssl 命令行
    （cryptography 不支持 SM2 曲线）。拿不到独立结果返回 None，
    调用方据此把结论降级，而不是拿自己的标量乘去"复验"自己。
    """
    _CRV = {"secp256r1": "SECP256R1", "secp384r1": "SECP384R1", "secp521r1": "SECP521R1", "secp256k1": "SECP256K1"}
    if curve_key in _CRV:                      # 2026-11-03 扩到 P-521 与 secp256k1（kreuse ECDSA 用）
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import serialization
        crv = getattr(ec, _CRV[curve_key])()
        k = ec.derive_private_key(d, crv)
        return k.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    if curve_key == "sm2p256v1":
        return _openssl_sm2_pub(d, nb)
    return None


def _openssl_sm2_pub(d: int, nb: int) -> bytes | None:
    """构造只含私钥标量的 PKCS#8(id-ecPublicKey, SM2) DER，让 openssl 自己推公钥。

    ⚠ 实测 OpenSSL 3.0.2：裸 ECPrivateKey 带 [0] SM2 曲线 OID 时
    `openssl ec` 报 "unsupported"，必须包成 PKCS#8 再用 `openssl pkey`。
    """
    import subprocess
    import tempfile
    import os

    def tlv(t, b):
        assert len(b) < 128
        return bytes([t, len(b)]) + b
    sm2 = bytes.fromhex("06082a811ccf5501822d")             # 1.2.156.10197.1.301
    ecpk = bytes.fromhex("06072a8648ce3d0201")              # id-ecPublicKey
    ecpriv = tlv(0x30, b"\x02\x01\x01" + tlv(0x04, d.to_bytes(nb, "big")))
    der = tlv(0x30, b"\x02\x01\x00" + tlv(0x30, ecpk + sm2) + tlv(0x04, ecpriv))
    with tempfile.TemporaryDirectory() as td:
        f = os.path.join(td, "k.der")
        with open(f, "wb") as fh:
            fh.write(der)
        r = subprocess.run(["openssl", "pkey", "-inform", "DER", "-in", f,
                            "-pubout", "-outform", "DER"],
                           capture_output=True)
    if r.returncode != 0 or len(r.stdout) < 1 + 2 * nb:
        return None
    return r.stdout[-(1 + 2 * nb):]                         # SPKI 末尾即 04‖X‖Y


# ---------------------------------------------------------------- 对外入口
def check_point(curve: str, pt: bytes, bits: int = DEFAULT_BITS) -> dict:
    """对一个 X9.62 编码的公钥点下结论。返回字段见各分支。"""
    key, C = curve_of(curve)
    base = {"curve": key or curve, "bits_searched": bits,
            "range": f"d ∈ [1, 2^{bits}] ∪ [n−2^{bits}, n−1]"}
    if not C:
        return {**base, "status": UNDECIDABLE,
                "detail": f"曲线 {curve or '未知'} 不在已核对的曲线表内"}
    Q, why = decode_point(pt, C)
    if Q is None:
        return {**base, "status": UNDECIDABLE, "detail": why}
    faults = []
    for attempt in range(3):
        try:
            d = small_scalar_dlog(Q, C, bits)
            # baby 表也可能被算坏：阴性时重建一张核对摘要
            if d is None and _baby_digest(C, bits) != _baby_digest(C, bits, rebuild=True):
                raise ComputeFault("baby 表与重建结果不一致")
            break
        except Exception as e:      # 2026-10-22 实测出现过逻辑上不可能的 TypeError，一律按环境算错重试
            # 真实代码缺陷会三次都失败 → undecidable，被门禁 W02/W03 的预期结论抓住，不会静默
            faults.append(f"{type(e).__name__}: {e}")
            _BABY_CACHE.pop((C["gx"], bits), None)
    else:
        return {**base, "status": UNDECIDABLE, "compute_faults": faults,
                "detail": "连续 3 次计算对账失败，运行环境不可信，不下结论"}
    base["compute_faults"] = faults                     # 非空 = 重试后才得出，如实记录
    if d is None:
        return {**base, "status": NOT_IN_RANGE,
                "detail": f"在 {base['range']} 内无解。仅排除灾难性弱私钥，"
                          f"不构成私钥强度合规的结论"}
    nb = C["bytes"]
    mine = b"\x04" + Q[0].to_bytes(nb, "big") + Q[1].to_bytes(nb, "big")
    other = independent_pubkey(key, d, nb)
    small = d if d <= C["n"] // 2 else d - C["n"]           # 用带符号的小值表述
    out = {**base, "status": WEAK, "d": d, "d_small": small,
           "d_hex": f"{d:0{2 * nb}x}",
           "independent_check": "match" if other == mine else
                                ("unavailable" if other is None else "MISMATCH")}
    if out["independent_check"] != "match":
        # 独立实现不认可就不报阳性：宁可降级也不给出无法复验的结论
        out["status"] = UNDECIDABLE
        out["detail"] = (f"BSGS 求得 d={small}，但独立实现复验为 "
                         f"{out['independent_check']}，不下阳性结论")
    else:
        out["detail"] = (f"私钥 d = {small}（{abs(small).bit_length()} 比特）；"
                         f"独立实现由 d 重算公钥与证书逐字节一致，任何人可复验")
    return out


def self_test(bits: int = 16) -> list:
    """参数与算法自检，返回失败项。每条都对应一种"会放绿灯"的错误。"""
    bad = []
    for key, C in CURVES.items():
        nb = C["bytes"]
        G = _G(C)
        if not _on_curve(G, C):
            bad.append(f"{key}: 基点不在曲线上（参数抄错）")
            continue
        if _mul(C["n"], G, C) is not None:
            bad.append(f"{key}: n·G ≠ O（阶抄错）")
        # 参数与独立实现对账：d=4 的公钥必须逐字节一致
        Q4 = _mul(4, G, C)
        mine = b"\x04" + Q4[0].to_bytes(nb, "big") + Q4[1].to_bytes(nb, "big")
        if independent_pubkey(key, 4, nb) != mine:
            bad.append(f"{key}: 4·G 与独立实现不一致")
        lim = 1 << bits
        # 区间边界与"负"小标量：每个都必须命中且 d 值正确
        for d in (1, 2, 4, lim - 1, lim, C["n"] - 1, C["n"] - lim):
            got = small_scalar_dlog(_mul(d, G, C), C, bits)
            if got != d:
                bad.append(f"{key}: d={d if d < lim * 2 else 'n-' + str(C['n'] - d)} 未正确求出（得 {got}）")
        # 区间外必须不命中（否则"未命中"的语义就不成立）
        for d in (lim * lim * 4 + 12345, C["n"] // 3):
            if small_scalar_dlog(_mul(d, G, C), C, bits) is not None:
                bad.append(f"{key}: 区间外 d 被误报为小标量")
    if check_point("1.3.132.0.35", b"\x04" + bytes(132))["status"] != UNDECIDABLE:
        bad.append("P-521（不在表内）未判为不可判定")
    return bad


_self_test_body = self_test


def self_test(bits: int = 16) -> list:     # noqa: F811  异常一律记为失败，不让门禁崩掉
    try:
        return _self_test_body(bits)
    except Exception as e:
        _BABY_CACHE.clear()
        return [f"自检抛出异常（疑似运行环境算错）：{type(e).__name__}: {e}"]


if __name__ == "__main__":
    probs = self_test()
    print("\n".join(probs) if probs else f"weakscalar 自检通过（{len(CURVES)} 条曲线）")

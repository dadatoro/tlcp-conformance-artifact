#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""weakscalar —— EC 公钥的**小标量私钥**判定（冻结管线版，2026-11-04 并入判据）。

缘起：eMudhra 2026-10 事件——8 张 P-384 中间 CA 公钥是 d·G，d ∈ {4, 56, 66, 115, 155, 156, 230, 237}。
它们是曲线上完全合法的点（编码对、曲线对、h = 1），点合法性判据（G20/G21/G28）全部放绿灯：
"点合法"与"私钥有熵"是两个正交属性，这里另立判定。

方法：BSGS 在 |d| ≤ 2^bits 内求离散对数，覆盖 d ∈ [1, 2^bits] ∪ [n − 2^bits, n − 1]。
  * baby 表 {x(jG): 1 ≤ j ≤ B}，B = 2^BABY_BITS，每进程每曲线建一次，建好后用独立的标量乘抽查核对；
  * giant 步 R_i = Q − i·B·G（i = 0..⌈2^bits / B⌉），x 相同 ⇔ R_i = ±jG ⇒ d = iB ± j，命中后直接标量乘复核；
  * 对 −Q 再走一遍（大步只朝一个方向，n − k 型的小"负"标量要靠这一遍）；
  * 阴性时做**终点对账**：迭代累加的终点必须等于直接标量乘的结果（防运行环境静默算错，2026-10-22/11-04 实测出现过）。
命中：由**独立实现**从 d 重算公钥并逐字节比对（NIST 曲线 → cryptography；SM2 → gmssl 纯 Python 实现，
      不可用时退到 openssl 命令行）。独立实现不认可就判 undecidable，不报阳性。
未命中：只证明 d 不在区间内，**不得**表述为"私钥强度合规"。

与 tools/weakkey/（现场独立工具，默认 2^32）的关系：同一判据、同一结论语义；管线内取 2^24
（用户 2026-11-04 裁定），使每次全量分析的额外开销可忽略。曲线参数只认 eccurve.CURVES 一份。
"""
from __future__ import annotations

import math
import secrets

from . import eccurve as EC

SMALL = "small_scalar"           # 命中，d 已求出并经独立实现复验
NOT_IN_RANGE = "not_in_range"    # 区间内无解（≠ 强度合规）
UNDECIDABLE = "undecidable"      # 曲线不在表内 / 点非法 / 计算对账失败 / 独立复验不可用或不符

PIPELINE_BITS = 24
BABY_BITS = 14


class ComputeFault(RuntimeError):
    """计算结果与独立路径不符——运行环境静默算错。"""


# ---------------------------------------------------------------- 仿射运算（公开数据上的检查，不需常数时间）
def _add(P, Q, C):
    if P is None:
        return Q
    if Q is None:
        return P
    p = C["p"]
    (x1, y1), (x2, y2) = P, Q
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


# ---------------------------------------------------------------- baby 表
_BABY: dict = {}


def _baby_table(key: str):
    if key in _BABY:
        return _BABY[key]
    C = EC.CURVES[key]
    G = _G(C)
    B = 1 << BABY_BITS
    table, P = {}, None
    for j in range(1, B + 1):
        P = _add(P, G, C)
        table.setdefault(P[0], j)
    # 抽查核对：末项与若干随机项用独立的标量乘重算
    for j in [B, 1, 2] + [secrets.randbelow(B) + 1 for _ in range(6)]:
        Pj = _mul(j, G, C)
        if table.get(Pj[0]) not in (j,):
            raise ComputeFault(f"{key} baby 表第 {j} 项与标量乘不一致")
    BG_neg = _neg(_mul(B, G, C), C)
    _BABY[key] = (B, table, BG_neg)
    return _BABY[key]


def _giant(Q, C, key, steps):
    """在 d ∈ [1, B·(steps+1)] 内求 Q = d·G；无解返回 None（做终点对账）。"""
    B, table, BG_neg = _baby_table(key)
    n, G = C["n"], _G(C)
    R = Q
    for i in range(steps + 1):
        if R is None:
            return (i * B) % n or None
        j = table.get(R[0])
        if j is not None:
            for cand in ((i * B + j) % n, (i * B - j) % n):
                if cand and _mul(cand, G, C) == Q:
                    return cand
        R = _add(R, BG_neg, C)
    if R != _add(Q, _neg(_mul((steps + 1) * B % n, G, C), C), C):
        raise ComputeFault("大步终点与直接标量乘不一致")
    return None


def small_scalar_dlog(Q, key: str, bits: int = PIPELINE_BITS):
    """在 |d| ≤ 2^bits 内求 d（1 ≤ d < n），无解返回 None。"""
    C = EC.CURVES[key]
    B = 1 << BABY_BITS
    steps = max(1, math.ceil((1 << bits) / B))
    d = _giant(Q, C, key, steps)
    if d is not None:
        return d
    k = _giant(_neg(Q, C), C, key, steps)
    return (C["n"] - k) if k is not None else None


# ---------------------------------------------------------------- 独立复验
_CRYPTOGRAPHY = {"secp256r1": "SECP256R1", "secp384r1": "SECP384R1", "secp521r1": "SECP521R1",
                 "secp256k1": "SECP256K1"}


def independent_pubkey(key: str, d: int) -> tuple:
    """返回 (未压缩公钥字节 或 None, 所用独立实现名)。"""
    nb = EC.CURVES[key]["bytes"]
    if key in _CRYPTOGRAPHY:
        try:
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.hazmat.primitives import serialization
            k = ec.derive_private_key(d, getattr(ec, _CRYPTOGRAPHY[key])())
            return (k.public_key().public_bytes(serialization.Encoding.X962,
                                                serialization.PublicFormat.UncompressedPoint), "cryptography")
        except Exception:                                    # noqa: BLE001
            return None, "cryptography（失败）"
    if key == "sm2p256v1":
        try:
            from gmssl import sm2 as GS
            G = f"{EC.CURVES[key]['gx']:064x}{EC.CURVES[key]['gy']:064x}"
            out = GS.CryptSM2(private_key="00" * 32, public_key="")._kg(d, G)
            return b"\x04" + bytes.fromhex(out), "gmssl"
        except Exception:                                    # noqa: BLE001
            pass
        return _openssl_sm2_pub(d, nb), "openssl"
    return None, "无"


def _openssl_sm2_pub(d: int, nb: int):
    """PKCS#8(id-ecPublicKey, SM2) 只含私钥标量，让 openssl 推公钥（OpenSSL 3 对裸 ECPrivateKey(SM2) 报 unsupported）。"""
    import os
    import subprocess
    import tempfile

    def tlv(t, b):
        return bytes([t, len(b)]) + b
    sm2 = bytes.fromhex("06082a811ccf5501822d")
    ecpk = bytes.fromhex("06072a8648ce3d0201")
    der = tlv(0x30, b"\x02\x01\x00" + tlv(0x30, ecpk + sm2)
              + tlv(0x04, tlv(0x30, b"\x02\x01\x01" + tlv(0x04, d.to_bytes(nb, "big")))))
    try:
        with tempfile.TemporaryDirectory() as td:
            f = os.path.join(td, "k.der")
            open(f, "wb").write(der)
            r = subprocess.run(["openssl", "pkey", "-inform", "DER", "-in", f, "-pubout", "-outform", "DER"],
                               capture_output=True, timeout=20)
    except Exception:                                        # noqa: BLE001
        return None
    if r.returncode != 0 or len(r.stdout) < 1 + 2 * nb:
        return None
    return r.stdout[-(1 + 2 * nb):]


# ---------------------------------------------------------------- 对外入口
_RESULT: dict = {}


def check(curve: str, pt: bytes, bits: int = PIPELINE_BITS) -> dict:
    """对 X9.62 未压缩/压缩点下结论。调用方应只在点已判 on_curve 时调用（点非法由 G20/G21/G28 处理）。
    返回 {"status", "detail", "d"?, "independent"?}。进程内按 (曲线, 点, bits) 缓存。"""
    key, C = EC.curve_of(curve)
    ck = (key, bytes(pt), bits)
    if ck in _RESULT:
        return _RESULT[ck]
    rng = f"|d| ≤ 2^{bits}"
    if C is None or key not in EC.CURVES:
        res = {"status": UNDECIDABLE, "detail": f"曲线 {curve} 不在已核对的曲线表内"}
    else:
        Q = _decode(key, pt)
        if Q is None:
            res = {"status": UNDECIDABLE, "detail": "点无法解码或不在曲线上（本判据不处理，见点合法性规则）"}
        else:
            res = _search(key, Q, bits, rng)
    _RESULT[ck] = res
    return res


def _decode(key: str, pt: bytes):
    C = EC.CURVES[key]
    nb, p = C["bytes"], C["p"]
    if len(pt) == 1 + 2 * nb and pt[0] == 0x04:
        x, y = int.from_bytes(pt[1:1 + nb], "big"), int.from_bytes(pt[1 + nb:], "big")
    elif len(pt) == 1 + nb and pt[0] in (2, 3) and p % 4 == 3:
        x = int.from_bytes(pt[1:], "big")
        rhs = (x ** 3 + C["a"] * x + C["b"]) % p
        y = pow(rhs, (p + 1) // 4, p)
        if y * y % p != rhs:
            return None
        if (y & 1) != (pt[0] & 1):
            y = p - y
    else:
        return None
    if x >= p or y >= p or (y * y - (x ** 3 + C["a"] * x + C["b"])) % p:
        return None
    return (x, y)


def _search(key, Q, bits, rng):
    faults = []
    for _ in range(3):
        try:
            d = small_scalar_dlog(Q, key, bits)
            break
        except Exception as e:                               # noqa: BLE001  环境算错按重试处理；三次都错 → undecidable
            faults.append(f"{type(e).__name__}: {e}")
            _BABY.pop(key, None)
    else:
        return {"status": UNDECIDABLE, "detail": "连续 3 次计算对账失败，运行环境不可信，不下结论",
                "faults": faults}
    if d is None:
        return {"status": NOT_IN_RANGE, "detail": f"{rng} 内无解；只排除灾难性弱私钥，不构成私钥强度合规的结论",
                **({"faults": faults} if faults else {})}
    C = EC.CURVES[key]
    nb = C["bytes"]
    mine = b"\x04" + Q[0].to_bytes(nb, "big") + Q[1].to_bytes(nb, "big")
    other, impl = independent_pubkey(key, d)
    small = d if d <= C["n"] // 2 else d - C["n"]
    if other != mine:
        return {"status": UNDECIDABLE, "d": small,
                "detail": f"BSGS 求得 d = {small}，但独立实现（{impl}）复验"
                          f"{'不可用' if other is None else '不一致'}，不下阳性结论"}
    return {"status": SMALL, "d": small, "independent": impl,
            "detail": f"私钥 d = {small}（{abs(small).bit_length()} 比特）；独立实现（{impl}）由 d 重算公钥逐字节一致，任何人可复验"}


def self_test() -> list:
    """上电自检用：已知小私钥必须命中、随机私钥必须不在区间内。返回失败项列表。"""
    fails = []
    for key in ("sm2p256v1", "secp256r1", "secp384r1"):
        C = EC.CURVES[key]
        # n − 5 只需 baby 表的 ±j 就能命中；n − (2^20+7) 必须靠对 −Q 的第二遍——两者都要有（T25 变异实测）
        for d in (1, 237, (1 << 20) + 3, C["n"] - 5, C["n"] - ((1 << 20) + 7)):
            P = _mul(d, _G(C), C)
            r = _search(key, P, PIPELINE_BITS, "")
            want = d if d <= C["n"] // 2 else d - C["n"]
            if r["status"] != SMALL or r.get("d") != want:
                fails.append(f"{key} d={want}: {r['status']}")
        P = _mul(secrets.randbelow(C["n"] - (1 << 30)) + (1 << 30), _G(C), C)
        if _search(key, P, PIPELINE_BITS, "")["status"] != NOT_IN_RANGE:
            fails.append(f"{key} 随机私钥未判 not_in_range")
    return fails

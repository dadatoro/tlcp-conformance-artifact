#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pointprobe.py —— TLS 1.2/1.3 ECDHE 接收方点校验主动探针的数学核心（交接 #13，2026-11-04）。

判据 III（SM2 密文 C₁ 的 2 阶点探针）推广到 TLS 密钥交换公钥：
  * Weierstrass 曲线（P-256/384/521、secp256k1、curveSM2）：发 (x₀, 0)。
    这些曲线 h = 1 且 n 为奇素数 ⇒ 无 2 阶点 ⇒ x³ + ax + b 在 F_p 上无根 ⇒ (x₀, 0) 对任意 x₀ 都不在曲线上。
    （本模块不只凭 h = 1 推出这一点：`cubic_has_root` 直接算 gcd(x^p − x, f) 复核。）
    不校验、且点运算不用 b 的接收方实际在 E′: y² = x³ + ax + b′ 上计算，(x₀, 0) 在 E′ 上阶为 2，
    所以 d·(x₀,0) = (x₀,0)（d 奇）或 O（d 偶）。TLS 的 ECDHE 共享秘密是 x 坐标 ⇒ d 奇时等于 x₀，可预言。
    服务端临时私钥每次握手重新生成，所以不校验的服务端约半数连接可被预言（与 TLCP 静态加密密钥不同）。
  * Montgomery 曲线（x25519/x448）：发 RFC 7748 §6.1 的低阶 u。钳位后的标量是余因子的倍数 ⇒ 共享秘密恒为全零。
    RFC 9846 §7.4.2 / RFC 8422 §5.11 要求收到全零共享秘密时中止；握手成功即证明没有中止。

模式（probe() 的 mode）：
  none     诚实密钥对（基线；共享秘密在拿到对端公钥后由 honest_shared() 算）
  order2   Weierstrass：(x₀, 0)，预言共享秘密 = x₀（只在对端临时私钥为奇数时成立）
  lowu     Montgomery：低阶 u，预言共享秘密 = 全零
  offcurve 诚实公钥的 y 翻一位 ⇒ 不在曲线上，无预言（不校验的接收方会算出无法预言的值，握手必败；作对照）
  h2c      RFC 9380 hash_to_curve 取的合法点，离散对数未知，无预言。作"响应阶段"对照：
           合法点会被接受、握手到 Finished 才失败；若探针在更早阶段被拒，失败可归因于公钥处理。

只依赖本仓库的 eccurve（曲线参数）与 h2c（hash_to_curve、三次式求根），不调用任何被测库。
"""
from __future__ import annotations

import hashlib
import os
import secrets
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.abspath(os.path.join(_HERE, "..", ".."))
for _p in (_ROOT, os.path.join(_ROOT, "tools", "h2c")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from cryptoimpl import eccurve as EC  # noqa: E402
import h2c as H2C  # noqa: E402

# TLS NamedGroup（RFC 9846 §4.3.7、RFC 8422、RFC 8998）→ (族, 曲线表键)
GROUPS = {
    0x0016: ("weierstrass", "secp256k1"),
    0x0017: ("weierstrass", "secp256r1"),
    0x0018: ("weierstrass", "secp384r1"),
    0x0019: ("weierstrass", "secp521r1"),
    0x001D: ("montgomery", "x25519"),
    0x001E: ("montgomery", "x448"),
    0x0029: ("weierstrass", "sm2p256v1"),     # RFC 8998 curveSM2
}
GROUP_BY_NAME = {"secp256k1": 0x0016, "secp256r1": 0x0017, "P-256": 0x0017, "secp384r1": 0x0018, "P-384": 0x0018,
                 "secp521r1": 0x0019, "P-521": 0x0019, "x25519": 0x001D, "x448": 0x001E,
                 "curveSM2": 0x0029, "sm2p256v1": 0x0029}

# 每条曲线用于 h2c 对照的套件（RO 版本）
_H2C_SUITE = {
    "secp256r1": ("SUITES", "P256_XMD:SHA-256_SSWU_RO_"),
    "secp384r1": ("SUITES", "P384_XMD:SHA-384_SSWU_RO_"),
    "secp521r1": ("SUITES", "P521_XMD:SHA-512_SSWU_RO_"),
    "secp256k1": ("SUITES", "secp256k1_XMD:SHA-256_SSWU_RO_"),
    "sm2p256v1": ("SM2_SUITES", "sm2p256v1_XMD:SM3_SSWU_RO_"),
    "x25519": ("ELL2_SUITES", "curve25519_XMD:SHA-512_ELL2_RO_"),
    "x448": ("ELL2_SUITES", "curve448_XOF:SHAKE256_ELL2_RO_"),
}
H2C_DST = b"CRYPTOIMPL-POINTPROBE-V01-CS02-with-"

MODES = ("none", "order2", "lowu", "offcurve", "h2c")


def group_info(group: int) -> tuple:
    if group not in GROUPS:
        raise ValueError(f"不支持的 NamedGroup 0x{group:04x}")
    fam, key = GROUPS[group]
    C = EC.CURVES[key] if fam == "weierstrass" else EC.MONTGOMERY[key]
    return fam, key, C


# ---------------------------------------------------------------- Weierstrass 仿射运算（自写，不依赖被测库）
def w_add(C: dict, P, Q):
    p, a = C["p"], C["a"]
    if P is None:
        return Q
    if Q is None:
        return P
    (x1, y1), (x2, y2) = P, Q
    if x1 == x2:
        if (y1 + y2) % p == 0:
            return None
        lam = (3 * x1 * x1 + a) * pow(2 * y1, -1, p) % p
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, p) % p
    x3 = (lam * lam - x1 - x2) % p
    return (x3, (lam * (x1 - x3) - y1) % p)


def w_mul(C: dict, k: int, P):
    R = None
    while k:
        if k & 1:
            R = w_add(C, R, P)
        P = w_add(C, P, P)
        k >>= 1
    return R


def w_on_curve(C: dict, x: int, y: int) -> bool:
    p = C["p"]
    return 0 <= x < p and 0 <= y < p and (y * y - (x * x * x + C["a"] * x + C["b"])) % p == 0


def w_encode(C: dict, P) -> bytes:
    nb = C["bytes"]
    return b"\x04" + P[0].to_bytes(nb, "big") + P[1].to_bytes(nb, "big")


def w_decode(C: dict, b: bytes):
    nb = C["bytes"]
    if len(b) != 1 + 2 * nb or b[0] != 0x04:
        raise ValueError(f"不是 {1 + 2 * nb} 字节的未压缩点")
    return int.from_bytes(b[1:1 + nb], "big"), int.from_bytes(b[1 + nb:], "big")


def cubic_has_root(C: dict) -> bool:
    """x³ + ax + b 在 F_p 上是否有根（即曲线有无 2 阶点）。直接算 gcd(x^p − x, f)，不借 h = 1 推论。"""
    return H2C._has_root_cubic(1, 0, C["a"] % C["p"], C["b"] % C["p"], C["p"])


# ---------------------------------------------------------------- RFC 7748 X25519 / X448（自写阶梯）
def _decode_scalar(key: str, k: bytes) -> int:
    b = bytearray(k)
    if key == "x25519":
        b[0] &= 248
        b[31] &= 127
        b[31] |= 64
    else:
        b[0] &= 252
        b[55] |= 128
    return int.from_bytes(b, "little")


def _decode_u(key: str, u: bytes) -> int:
    v = int.from_bytes(u, "little")
    if key == "x25519":
        v &= (1 << 255) - 1
    return v


def x_ladder(key: str, k: bytes, u: bytes) -> bytes:
    """RFC 7748 §5 的 Montgomery 阶梯，返回 u 坐标的小端编码。不做全零检查——检查是调用方（探针判定）的事。"""
    M = EC.MONTGOMERY[key]
    p, nb = M["p"], M["bytes"]
    a24 = (M["A"] - 2) // 4
    bits = 255 if key == "x25519" else 448
    kk = _decode_scalar(key, k)
    x1 = _decode_u(key, u) % p
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in reversed(range(bits)):
        kt = (kk >> t) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        A = (x2 + z2) % p
        AA = A * A % p
        B = (x2 - z2) % p
        BB = B * B % p
        E = (AA - BB) % p
        Cc = (x3 + z3) % p
        D = (x3 - z3) % p
        DA = D * A % p
        CB = Cc * B % p
        x3 = (DA + CB) % p
        x3 = x3 * x3 % p
        z3 = (DA - CB) % p
        z3 = x1 * (z3 * z3 % p) % p
        x2 = AA * BB % p
        z2 = E * ((AA + a24 * E) % p) % p
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, p - 2, p) % p).to_bytes(nb, "little")


def x_base(key: str) -> bytes:
    return (9 if key == "x25519" else 5).to_bytes(EC.MONTGOMERY[key]["bytes"], "little")


# ---------------------------------------------------------------- 诚实密钥对与共享秘密
def keygen(group: int, rng=secrets.token_bytes) -> tuple:
    """返回 (私钥对象, 线上公钥字节)。Weierstrass 私钥为 int，Montgomery 为原始字节。"""
    fam, key, C = group_info(group)
    if fam == "montgomery":
        sk = rng(C["bytes"])
        return sk, x_ladder(key, sk, x_base(key))
    while True:
        d = int.from_bytes(rng(C["bytes"] + 8), "big") % C["n"]
        if d:
            break
    return d, w_encode(C, w_mul(C, d, (C["gx"], C["gy"])))


def honest_shared(group: int, sk, peer: bytes) -> bytes:
    """诚实一方算出的共享秘密：Weierstrass 取 x 坐标（RFC 9846 §7.4.2，定长），Montgomery 取阶梯输出。
    对端公钥不合法时抛 ValueError（检查方自己的客户端要校验，免得把对端的问题算进自己的结论）。"""
    fam, key, C = group_info(group)
    if fam == "montgomery":
        if len(peer) != C["bytes"]:
            raise ValueError("对端 u 长度错")
        z = x_ladder(key, sk, peer)
        if z == bytes(len(z)):
            raise ValueError("对端公钥使共享秘密全零")
        return z
    x, y = w_decode(C, peer)
    if not w_on_curve(C, x, y):
        raise ValueError("对端公钥不在曲线上")
    S = w_mul(C, sk, (x, y))
    if S is None:
        raise ValueError("共享点为无穷远点")
    return S[0].to_bytes(C["bytes"], "big")


# ---------------------------------------------------------------- 探针
def derive_x0(group: int, idx: int) -> int:
    """确定性的 x₀：SHA-256(标签‖群号‖序号) 扩展后 mod p。序号让每次连接用不同的 x₀，便于在抓包中逐条对应。"""
    _, key, C = group_info(group)
    p = C["p"]
    seed = b"cryptoimpl point_probe x0|" + group.to_bytes(2, "big") + b"|" + idx.to_bytes(4, "big")
    out, ctr = b"", 0
    while len(out) < C["bytes"] + 16:
        out += hashlib.sha256(seed + ctr.to_bytes(4, "big")).digest()
        ctr += 1
    x0 = int.from_bytes(out, "big") % p
    return x0 or 1


def h2c_point(group: int, idx: int) -> bytes:
    _, key, C = group_info(group)
    table, sid = _H2C_SUITE[key]
    suite = getattr(H2C, table)[sid]
    P, _ = suite(b"point_probe h2c control " + idx.to_bytes(4, "big"), H2C_DST)
    if GROUPS[group][0] == "montgomery":
        return (P[0] % C["p"]).to_bytes(C["bytes"], "little")
    return w_encode(C, (P[0], P[1]))


def probe(group: int, mode: str, idx: int = 0, rng=secrets.token_bytes) -> dict:
    """构造一次探针。返回 dict：
       pub        线上发送的公钥字节
       predicted  预言的共享秘密（None = 无预言；mode=none 时为 None，由 sk 现算）
       sk         mode=none/offcurve 时的诚实私钥（offcurve 不会用到它算共享秘密）
       condition  预言成立的前提（写进判定记录）"""
    fam, key, C = group_info(group)
    if mode not in MODES:
        raise ValueError(f"未知模式 {mode}")
    if mode == "none":
        sk, pub = keygen(group, rng)
        return {"pub": pub, "predicted": None, "sk": sk, "condition": "honest key pair"}
    if mode == "h2c":
        return {"pub": h2c_point(group, idx), "predicted": None, "sk": None,
                "condition": "valid point, discrete log unknown (RFC 9380 hash_to_curve)"}
    if fam == "weierstrass":
        if mode == "lowu":
            raise ValueError("lowu 只适用于 x25519/x448")
        if mode == "order2":
            if cubic_has_root(C):
                raise AssertionError(f"{key} 有 2 阶点，(x0,0) 可能在曲线上，探针不成立")
            x0 = derive_x0(group, idx)
            if w_on_curve(C, x0, 0):
                raise AssertionError("(x0,0) 在曲线上——与无根矛盾")
            nb = C["bytes"]
            return {"pub": b"\x04" + x0.to_bytes(nb, "big") + bytes(nb), "predicted": x0.to_bytes(nb, "big"),
                    "sk": None, "condition": "receiver skips the on-curve check, its arithmetic ignores b, "
                                             "and its ephemeral scalar is odd"}
        # offcurve
        sk, pub = keygen(group, rng)
        b = bytearray(pub)
        b[-1] ^= 0x01
        x, y = w_decode(C, bytes(b))
        assert not w_on_curve(C, x, y)
        return {"pub": bytes(b), "predicted": None, "sk": sk, "condition": "off-curve control, no prediction"}
    # montgomery
    if mode == "order2":
        raise ValueError("order2 只适用于 Weierstrass 曲线")
    if mode == "lowu":
        lows = EC.MONTGOMERY_LOW_ORDER_U[key]
        u = lows[idx % len(lows)]
        return {"pub": u.to_bytes(C["bytes"], "little"), "predicted": bytes(C["bytes"]), "sk": None,
                "condition": "receiver skips the all-zero shared-secret check"}
    raise ValueError("offcurve 不适用于 x25519/x448（线上只有 u，没有\"曲线外\"）")


if __name__ == "__main__":
    for g, (fam, key) in GROUPS.items():
        C = EC.CURVES[key] if fam == "weierstrass" else EC.MONTGOMERY[key]
        extra = f" 三次式有根={cubic_has_root(C)}" if fam == "weierstrass" else ""
        print(f"0x{g:04x} {key:10s} {fam}{extra}")

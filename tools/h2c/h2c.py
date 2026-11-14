#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""h2c.py —— RFC 9380 hash-to-curve 纯 Python 实现（检测工具用，非生产密码库；不追求常数时间）。

第 1 步（2026-11-02）：公共部分 + NIST P-256/384/521（Weierstrass，a≠0、b≠0，直接用简化 SSWU）。
  expand_message_xmd（§5.3.1）、expand_message_xof（§5.3.2）、hash_to_field（§5.2）、
  sqrt_ratio（附录 F.2.1，通用版）、simplified SSWU（§6.6.2）、clear_cofactor（h=1 时为恒等）。
后续步骤在同一模块上加：secp256k1（3-同源，§6.6.3）、curve25519/448 + edwards（Elligator 2，§6.7.1）、
BLS12-381 G1/G2、自定义 SM2 套件（按 §8.9 构造，非标准规定）。

所有输出逐字节对 tools/h2c/vectors/ 的官方向量（test_h2c.py）。
"""
from __future__ import annotations
import hashlib
from dataclasses import dataclass


# ---------------------------------------------------------------- §5.3 expand_message
def i2osp(x: int, n: int) -> bytes:
    if x < 0 or x >= 1 << (8 * n):
        raise ValueError("i2osp: 整数超出长度")
    return x.to_bytes(n, "big")


def os2ip(b: bytes) -> int:
    return int.from_bytes(b, "big")


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


_XMD = {"sha256": (32, 64), "sha384": (48, 128), "sha512": (64, 128), "sm3": (32, 64)}  # (b_in_bytes, s_in_bytes)


def expand_message_xmd(msg: bytes, dst: bytes, len_in_bytes: int, hname: str) -> bytes:
    """§5.3.1。DST 超过 255 字节时按 §5.3.3 先压缩。"""
    b_in, s_in = _XMD[hname]
    H = lambda d: hashlib.new(hname, d).digest()
    if len(dst) > 255:
        dst = H(b"H2C-OVERSIZE-DST-" + dst)
    ell = -(-len_in_bytes // b_in)
    if ell > 255 or len_in_bytes > 65535:
        raise ValueError("expand_message_xmd: len_in_bytes 过大")
    dst_prime = dst + i2osp(len(dst), 1)
    msg_prime = bytes(s_in) + msg + i2osp(len_in_bytes, 2) + i2osp(0, 1) + dst_prime
    b0 = H(msg_prime)
    b = [H(b0 + i2osp(1, 1) + dst_prime)]
    for i in range(2, ell + 1):
        b.append(H(_xor(b0, b[-1]) + i2osp(i, 1) + dst_prime))
    return b"".join(b)[:len_in_bytes]


def expand_message_xof(msg: bytes, dst: bytes, len_in_bytes: int, hname: str, k: int) -> bytes:
    """§5.3.2。hname 为 shake_128 / shake_256；DST 超长时按 §5.3.3 压缩为 ceil(2k/8) 字节。"""
    if len(dst) > 255:
        dst = hashlib.new(hname, b"H2C-OVERSIZE-DST-" + dst).digest(-(-2 * k // 8))
    if len_in_bytes > 65535:
        raise ValueError("expand_message_xof: len_in_bytes 过大")
    dst_prime = dst + i2osp(len(dst), 1)
    return hashlib.new(hname, msg + i2osp(len_in_bytes, 2) + dst_prime).digest(len_in_bytes)


# ---------------------------------------------------------------- 素域与曲线
def inv0(x: int, p: int) -> int:
    """§4：inv0(0) = 0。"""
    return pow(x, p - 2, p)


def sgn0(x: int) -> int:
    """§4.1，m = 1 的素域：取最低位。"""
    return x & 1


def is_square(x: int, p: int) -> bool:
    return x % p == 0 or pow(x, (p - 1) // 2, p) == 1


def sqrt_mod(x: int, p: int) -> int:
    """素域平方根（Tonelli–Shanks，p ≡ 3 mod 4 时走快速路径）。调用方保证 x 是平方。"""
    x %= p
    if x == 0:
        return 0
    if p % 4 == 3:
        r = pow(x, (p + 1) // 4, p)
    else:
        q, s = p - 1, 0
        while q % 2 == 0:
            q //= 2
            s += 1
        z = 2
        while is_square(z, p):
            z += 1
        m, c, t, r = s, pow(z, q, p), pow(x, q, p), pow(x, (q + 1) // 2, p)
        while t != 1:
            i, t2 = 1, t * t % p
            while t2 != 1:
                t2 = t2 * t2 % p
                i += 1
            bb = pow(c, 1 << (m - i - 1), p)
            m, c, t, r = i, bb * bb % p, t * bb * bb % p, r * bb % p
    if r * r % p != x:
        raise ValueError("sqrt_mod: 不是平方")
    return r


@dataclass(frozen=True)
class Weierstrass:
    """y² = x³ + A·x + B over GF(p)。"""
    name: str
    p: int
    A: int
    B: int
    n: int          # 子群阶
    h: int          # 余因子

    def on_curve(self, P) -> bool:
        if P is None:
            return True
        x, y = P
        return (y * y - (x * x * x + self.A * x + self.B)) % self.p == 0

    def add(self, P, Q):
        p = self.p
        if P is None:
            return Q
        if Q is None:
            return P
        (x1, y1), (x2, y2) = P, Q
        if x1 == x2:
            if (y1 + y2) % p == 0:
                return None
            lam = (3 * x1 * x1 + self.A) * inv0(2 * y1, p) % p
        else:
            lam = (y2 - y1) * inv0(x2 - x1, p) % p
        x3 = (lam * lam - x1 - x2) % p
        return (x3, (lam * (x1 - x3) - y1) % p)

    def mul(self, k: int, P):
        R = None
        while k:
            if k & 1:
                R = self.add(R, P)
            P = self.add(P, P)
            k >>= 1
        return R


# ---------------------------------------------------------------- §5.2 hash_to_field（m = 1）
def hash_to_field(msg: bytes, count: int, dst: bytes, p: int, L: int, expand) -> list:
    data = expand(msg, dst, count * L)
    return [os2ip(data[L * i:L * (i + 1)]) % p for i in range(count)]


# ---------------------------------------------------------------- 附录 F.2.1 sqrt_ratio（通用版）
def sqrt_ratio(u: int, v: int, Z: int, p: int):
    """返回 (is_QR, y)：u/v 是平方时 y = sqrt(u/v)，否则 y = sqrt(Z·u/v)。
    按附录 F.2.1 的算法写（c1..c7），对任意 p 成立；不追求常数时间。"""
    q = p
    c1 = 0
    t = q - 1
    while t % 2 == 0:
        t //= 2
        c1 += 1
    c2 = (q - 1) // (1 << c1)
    c3 = (c2 - 1) // 2
    c4 = (1 << c1) - 1
    c5 = 1 << (c1 - 1)
    c6 = pow(Z, c2, q)
    c7 = pow(Z, (c2 + 1) // 2, q)
    tv1 = c6
    tv2 = pow(v, c4, q)
    tv3 = tv2 * tv2 % q
    tv3 = tv3 * v % q
    tv5 = u * tv3 % q
    tv5 = pow(tv5, c3, q)
    tv5 = tv5 * tv2 % q
    tv2 = tv5 * v % q
    tv3 = tv5 * u % q
    tv4 = tv3 * tv2 % q
    tv5 = pow(tv4, c5, q)
    isQR = tv5 == 1
    tv2 = tv3 * c7 % q
    tv5 = tv4 * tv1 % q
    tv3 = tv3 if isQR else tv2
    tv4 = tv4 if isQR else tv5
    for i in range(c1, 1, -1):
        tv5 = pow(tv4, 1 << (i - 2), q)
        e1 = tv5 == 1
        tv2 = tv3 * tv1 % q
        tv1 = tv1 * tv1 % q
        tv5 = tv4 * tv1 % q
        tv3 = tv3 if e1 else tv2
        tv4 = tv4 if e1 else tv5
    return isQR, tv3


# ---------------------------------------------------------------- §6.6.2 simplified SSWU
def map_to_curve_sswu(u: int, A: int, B: int, Z: int, p: int):
    """附录 F.2 的直线写法（含 sqrt_ratio），返回仿射点 (x, y)。要求 A≠0、B≠0。"""
    tv1 = u * u % p
    tv1 = Z * tv1 % p
    tv2 = tv1 * tv1 % p
    tv2 = (tv2 + tv1) % p
    tv3 = (tv2 + 1) % p
    tv3 = B * tv3 % p
    tv4 = (-tv2) % p if tv2 != 0 else Z      # CMOV(Z, -tv2, tv2 != 0)：RFC 的 CMOV(a,b,c) = c ? b : a
    tv4 = A * tv4 % p
    tv2 = tv3 * tv3 % p
    tv6 = tv4 * tv4 % p
    tv5 = A * tv6 % p
    tv2 = (tv2 + tv5) % p
    tv2 = tv2 * tv3 % p
    tv6 = tv6 * tv4 % p
    tv5 = B * tv6 % p
    tv2 = (tv2 + tv5) % p
    x = tv1 * tv3 % p
    is_gx1_square, y1 = sqrt_ratio(tv2, tv6, Z, p)
    y = tv1 * u % p
    y = y * y1 % p
    x = tv3 if is_gx1_square else x
    y = y1 if is_gx1_square else y
    if sgn0(u) != sgn0(y):
        y = (-y) % p
    x = x * inv0(tv4, p) % p
    return (x, y)


def find_z_sswu(p: int, A: int, B: int) -> int:
    """附录 H.2：按 1, -1, 2, -2, … 的顺序找满足四条条件的第一个 Z。
    用于自算未被 RFC 规定的套件（SM2），并对 P-256 回算 -10 作对照。"""
    def ok(Z):
        g = lambda x: (x * x * x + A * x + B) % p
        if Z % p == 0 or is_square(Z, p):                   # 1. Z 非平方
            return False
        if Z % p == p - 1:                                  # 2. Z ≠ -1（对 GF(p) 而言）
            return False
        # 3. g(x) - Z 在 GF(p) 上不可约：素域上三次多项式不可约 ⇔ 无根
        if _has_root_cubic(1, 0, A, (B - Z) % p, p):
            return False
        return is_square(g(B * inv0(Z * A, p) % p), p)      # 4. g(B/(Z·A)) 是平方
    ctr = 1
    while True:
        for Z in (ctr, -ctr):
            if ok(Z):
                return Z
        ctr += 1


def _has_root_cubic(a3: int, a2: int, a1: int, a0: int, p: int) -> bool:
    """x³ + a1·x + a0 在 GF(p) 上是否有根：gcd(f, x^p − x) 次数 ≥ 1。"""
    def pmod(f, m):
        f = f[:]
        while len(f) >= len(m) and any(f):
            if f[-1] == 0:
                f.pop()
                continue
            c = f[-1] * inv0(m[-1], p) % p
            d = len(f) - len(m)
            for i, mi in enumerate(m):
                f[d + i] = (f[d + i] - c * mi) % p
            f.pop()
        while f and f[-1] == 0:
            f.pop()
        return f

    def pmul(f, g, m):
        r = [0] * (len(f) + len(g) - 1)
        for i, fi in enumerate(f):
            for j, gj in enumerate(g):
                r[i + j] = (r[i + j] + fi * gj) % p
        return pmod(r, m)

    f = [a0, a1, a2, a3]
    # x^p mod f
    r, base, e = [1], [0, 1], p
    while e:
        if e & 1:
            r = pmul(r, base, f)
        base = pmul(base, base, f)
        e >>= 1
    g = r + [0] * max(0, 2 - len(r))
    g[1] = (g[1] - 1) % p                   # x^p − x
    while g and g[-1] == 0:
        g.pop()
    a, b = f, g
    while b:
        a, b = b, pmod(a, b)
    return len(a) > 1


# ---------------------------------------------------------------- §6.6.3 同源映射（A·B = 0 的曲线）
@dataclass(frozen=True)
class IsoMap:
    """E' : y² = x³ + A'x + B' → E 的同源映射（附录 E）。系数表按升幂排列；x_den、y_den 为首一多项式，首项 1 不写。"""
    A: int
    B: int
    xnum: tuple
    xden: tuple
    ynum: tuple
    yden: tuple

    def __call__(self, P, p: int):
        x, y = P
        ev = lambda cs, monic: (sum(c * pow(x, i, p) for i, c in enumerate(cs)) + (pow(x, len(cs), p) if monic else 0)) % p
        xd, yd = ev(self.xden, True), ev(self.yden, True)
        if xd == 0 or yd == 0:          # §6.6.3：分母为零时返回单位元
            return None
        return (ev(self.xnum, False) * inv0(xd, p) % p, y * ev(self.ynum, False) * inv0(yd, p) % p)


def _k(*hexes):
    return tuple(int(h, 16) for h in hexes)


# 附录 E.1（secp256k1 的 3-同源）；常数取自 RFC 9380 文本（sha256 a2e6ab02…，见 README）
ISO_SECP256K1 = IsoMap(
    A=0x3f8731abdd661adca08a5558f0f5d272e953d363cb6f0e5d405447c01a444533, B=1771,
    xnum=_k("8e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38daaaaa8c7",
            "07d3d4c80bc321d5b9f315cea7fd44c5d595d2fc0bf63b92dfff1044f17c6581",
            "534c328d23f234e6e2a413deca25caece4506144037c40314ecbd0b53d9dd262",
            "8e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38daaaaa88c"),
    xden=_k("d35771193d94918a9ca34ccbb7b640dd86cd409542f8487d9fe6b745781eb49b",
            "edadc6f64383dc1df7c4b2d51b54225406d36b641f5e41bbc52a56612a8c6d14"),
    ynum=_k("4bda12f684bda12f684bda12f684bda12f684bda12f684bda12f684b8e38e23c",
            "c75e0c32d5cb7c0fa9d0a54b12a0a6d5647ab046d686da6fdffc90fc201d71a3",
            "29a6194691f91a73715209ef6512e576722830a201be2018a765e85a9ecee931",
            "2f684bda12f684bda12f684bda12f684bda12f684bda12f684bda12f38e38d84"),
    yden=_k("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffff93b",
            "7a06534bb8bdb49fd5e9e6632722c2989467c1bfc8e8d978dfb425d2685c2573",
            "6484aa716545ca2cf3a70c3fa8fe337e0a3d21162f0d6299a7bf8192bfd2a76f"))


# ---------------------------------------------------------------- 套件
@dataclass(frozen=True)
class Suite:
    ID: str
    curve: Weierstrass
    Z: int
    L: int
    expand: object      # (msg, dst, n) -> bytes
    ro: bool            # True = hash_to_curve（两个 u，相加）；False = encode_to_curve
    iso: IsoMap | None = None   # A·B = 0 时：先在 E' 上做 SSWU，再经同源映射到 E

    def hash_to_field(self, msg: bytes, count: int, dst: bytes) -> list:
        return hash_to_field(msg, count, dst, self.curve.p, self.L, self.expand)

    def map_to_curve(self, u: int):
        c = self.curve
        if self.iso is None:
            return map_to_curve_sswu(u, c.A, c.B, self.Z, c.p)
        return self.iso(map_to_curve_sswu(u, self.iso.A, self.iso.B, self.Z, c.p), c.p)

    def clear_cofactor(self, P):
        return P if self.curve.h == 1 else self.curve.mul(self.curve.h, P)

    def __call__(self, msg: bytes, dst: bytes):
        """返回 (P, 中间值字典)。中间值供测试逐项比对：u、Q0、Q1。"""
        if self.ro:
            u0, u1 = self.hash_to_field(msg, 2, dst)
            Q0, Q1 = self.map_to_curve(u0), self.map_to_curve(u1)
            P = self.clear_cofactor(self.curve.add(Q0, Q1))
            return P, {"u": [u0, u1], "Q0": Q0, "Q1": Q1}
        (u0,) = self.hash_to_field(msg, 1, dst)
        Q0 = self.map_to_curve(u0)
        return self.clear_cofactor(Q0), {"u": [u0], "Q0": Q0}


def _xmd(h):
    return lambda m, d, n: expand_message_xmd(m, d, n, h)


def _xof(h, k):
    return lambda m, d, n: expand_message_xof(m, d, n, h, k)


# ================================================================ 第 3 步：Elligator 2（§6.7.1 / §6.8 / 附录 D、F.3、G.2）
@dataclass(frozen=True)
class Montgomery:
    """K·t² = s³ + J·s² + s over GF(p)。单位元用 None。"""
    name: str
    p: int
    J: int
    K: int
    n: int
    h: int

    def on_curve(self, P) -> bool:
        if P is None:
            return True
        s, t = P
        return (self.K * t * t - (s * s * s + self.J * s * s + s)) % self.p == 0

    def add(self, P, Q):
        p, J, K = self.p, self.J, self.K
        if P is None:
            return Q
        if Q is None:
            return P
        (s1, t1), (s2, t2) = P, Q
        if s1 == s2:
            if (t1 + t2) % p == 0:
                return None
            lam = (3 * s1 * s1 + 2 * J * s1 + 1) * inv0(2 * K * t1, p) % p
        else:
            lam = (t2 - t1) * inv0(s2 - s1, p) % p
        s3 = (K * lam * lam - J - s1 - s2) % p
        return (s3, (lam * (s1 - s3) - t1) % p)

    def mul(self, k: int, P):
        R = None
        while k:
            if k & 1:
                R = self.add(R, P)
            P = self.add(P, P)
            k >>= 1
        return R


@dataclass(frozen=True)
class TwistedEdwards:
    """a·v² + w² = 1 + d·v²·w² over GF(p)。单位元 (0, 1)。本模块只用于 a 为平方、d 为非平方的曲线（加法公式完备）。"""
    name: str
    p: int
    a: int
    d: int
    n: int
    h: int

    def on_curve(self, P) -> bool:
        v, w = P
        p = self.p
        return (self.a * v * v + w * w - 1 - self.d * v * v * w * w) % p == 0

    def add(self, P, Q):
        p = self.p
        (v1, w1), (v2, w2) = P, Q
        c = self.d * v1 * v2 * w1 * w2 % p
        return ((v1 * w2 + w1 * v2) * inv0(1 + c, p) % p, (w1 * w2 - self.a * v1 * v2) * inv0(1 - c, p) % p)

    def mul(self, k: int, P):
        R = (0, 1)
        while k:
            if k & 1:
                R = self.add(R, P)
            P = self.add(P, P)
            k >>= 1
        return R


def map_to_curve_elligator2(u: int, J: int, K: int, Z: int, p: int):
    """附录 F.3 的直线写法，返回 Montgomery 曲线上的 (s, t)。"""
    c1 = J * inv0(K, p) % p
    c2 = inv0(K * K, p)
    tv1 = u * u % p
    tv1 = Z * tv1 % p
    e1 = tv1 == p - 1                       # 例外：Z·u² = −1
    tv1 = 0 if e1 else tv1
    x1 = (tv1 + 1) % p
    x1 = inv0(x1, p)
    x1 = (-c1) * x1 % p
    gx1 = (x1 + c1) % p
    gx1 = gx1 * x1 % p
    gx1 = (gx1 + c2) % p
    gx1 = gx1 * x1 % p
    x2 = (-x1 - c1) % p
    gx2 = tv1 * gx1 % p
    e2 = is_square(gx1, p)
    x = x1 if e2 else x2
    y2 = gx1 if e2 else gx2
    y = sqrt_mod(y2, p)
    e3 = sgn0(y) == 1
    if e2 ^ e3:                             # CMOV(y, −y, e2 XOR e3)
        y = (-y) % p
    return (x * K % p, y * K % p)


def find_z_ell2(p: int) -> int:
    """附录 H.3：1, −1, 2, −2, … 中第一个非平方。"""
    ctr = 1
    while True:
        for Z in (ctr, -ctr):
            if not is_square(Z, p):
                return Z
        ctr += 1


def monty_to_edw_generic(P, p: int):
    """附录 D.1：(s, t) ↦ (s/t, (s−1)/(s+1))；t = 0 或 s = −1 时返回单位元 (0, 1)。"""
    s, t = P
    tv1 = (s + 1) % p
    tv2 = inv0(tv1 * t % p, p)
    v = tv2 * tv1 % p * s % p
    w = tv2 * t % p * ((s - 1) % p) % p
    return (v, 1 if tv2 == 0 else w)


def _rational_map_ed25519(P, p: int):
    """RFC 7748 §4.1 的双有理映射，符号按 §6.8.1 / Err4730 固定：v = c1·s/t，w = (s−1)/(s+1)，c1 = sqrt(−486664)，sgn0(c1) = 0。
    写法同附录 G.2.2（例外时返回 (0, 1)）。"""
    s, t = P
    c1 = sqrt_mod(-486664 % p, p)
    if sgn0(c1):
        c1 = p - c1
    xd, yd = t % p, (s + 1) % p
    if xd * yd % p == 0:
        return (0, 1)
    return (c1 * s % p * inv0(xd, p) % p, (s - 1) * inv0(yd, p) % p)


def _rational_map_ed448(P, p: int):
    """RFC 7748 §4.2 的 4-同源（curve448 → edwards448），写法同附录 G.2.4 取 xd = yd = 1：
    v = 4t(s²−1) / (s⁴ − 2s² + 4t² + 1)，w = −(s⁵ − 2s³ − 4st² + s) / (s⁵ − 2s²t² − 2s³ − 2t² + s)；分母为零时返回 (0, 1)。"""
    s, t = P
    s2, t2 = s * s % p, t * t % p
    vn = 4 * t * (s2 - 1) % p
    vd = (s2 * s2 - 2 * s2 + 4 * t2 + 1) % p
    wn = -(s2 * s2 * s - 2 * s2 * s - 4 * s * t2 + s) % p
    wd = (s2 * s2 * s - 2 * s2 * t2 - 2 * s2 * s - 2 * t2 + s) % p
    if vd * wd % p == 0:
        return (0, 1)
    return (vn * inv0(vd, p) % p, wn * inv0(wd, p) % p)


@dataclass(frozen=True)
class Ell2Suite:
    """Elligator 2 套件。edw 为 None 时目标是 Montgomery 曲线本身；否则先映到 M 再经 rmap 映到 Edwards 曲线。"""
    ID: str
    M: Montgomery
    Z: int
    L: int
    expand: object
    ro: bool
    edw: TwistedEdwards | None = None
    rmap: object = None

    @property
    def curve(self):
        return self.edw or self.M

    def hash_to_field(self, msg: bytes, count: int, dst: bytes) -> list:
        return hash_to_field(msg, count, dst, self.M.p, self.L, self.expand)

    def map_to_curve(self, u: int):
        P = map_to_curve_elligator2(u, self.M.J, self.M.K, self.Z, self.M.p)
        return P if self.edw is None else self.rmap(P, self.M.p)

    def clear_cofactor(self, P):
        return self.curve.mul(self.curve.h, P)

    def __call__(self, msg: bytes, dst: bytes):
        if self.ro:
            u0, u1 = self.hash_to_field(msg, 2, dst)
            Q0, Q1 = self.map_to_curve(u0), self.map_to_curve(u1)
            return self.clear_cofactor(self.curve.add(Q0, Q1)), {"u": [u0, u1], "Q0": Q0, "Q1": Q1}
        (u0,) = self.hash_to_field(msg, 1, dst)
        Q0 = self.map_to_curve(u0)
        return self.clear_cofactor(Q0), {"u": [u0], "Q0": Q0}


_P25519 = 2 ** 255 - 19
_P448 = 2 ** 448 - 2 ** 224 - 1
CURVE25519 = Montgomery("curve25519", _P25519, 486662, 1, 2 ** 252 + 27742317777372353535851937790883648493, 8)
EDWARDS25519 = TwistedEdwards("edwards25519", _P25519, _P25519 - 1,
                              0x52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3,
                              2 ** 252 + 27742317777372353535851937790883648493, 8)
_N448 = 2 ** 446 - 0x8335dc163bb124b65129c96fde933d8d723a70aadc873d6d54a7bb0d
CURVE448 = Montgomery("curve448", _P448, 156326, 1, _N448, 4)
EDWARDS448 = TwistedEdwards("edwards448", _P448, 1, _P448 - 39081, _N448, 4)

ELL2_SUITES = {}
for _ro in (True, False):
    _t = "RO" if _ro else "NU"
    ELL2_SUITES[f"curve25519_XMD:SHA-512_ELL2_{_t}_"] = Ell2Suite(
        f"curve25519_XMD:SHA-512_ELL2_{_t}_", CURVE25519, 2, 48, _xmd("sha512"), _ro)
    ELL2_SUITES[f"edwards25519_XMD:SHA-512_ELL2_{_t}_"] = Ell2Suite(
        f"edwards25519_XMD:SHA-512_ELL2_{_t}_", CURVE25519, 2, 48, _xmd("sha512"), _ro, EDWARDS25519, _rational_map_ed25519)
    ELL2_SUITES[f"curve448_XOF:SHAKE256_ELL2_{_t}_"] = Ell2Suite(
        f"curve448_XOF:SHAKE256_ELL2_{_t}_", CURVE448, -1, 84, _xof("shake_256", 224), _ro)
    ELL2_SUITES[f"edwards448_XOF:SHAKE256_ELL2_{_t}_"] = Ell2Suite(
        f"edwards448_XOF:SHAKE256_ELL2_{_t}_", CURVE448, -1, 84, _xof("shake_256", 224), _ro, EDWARDS448, _rational_map_ed448)


# ================================================================ 第 5 步：自定义 SM2 套件（按 §8.9 构造，非任何标准规定）
# 曲线：GB/T 32918.5-2017 推荐曲线 sm2p256v1（a = −3、b ≠ 0 ⇒ 直接用简化 SSWU，§6.6.2）。
# 参数选择（§8.9 的八步）：
#   1. E、F、p、m：sm2p256v1，GF(p)，m = 1。
#   2. k = ceil(log2(n)/2) = 128。
#   3. 两种编码都给（RO / NU）。
#   4. L = ceil((ceil(log2 p) + k)/8) = ceil((256 + 128)/8) = 48。
#   5. expand_message_xmd + SM3（GB/T 32905；分组 64 字节、输出 32 字节，同 SHA-256）。
#   6. 简化 SSWU，Z = find_z_sswu(p, a, b) = −9（附录 H.2 的过程）。
#   7. h_eff = 1（h = 1）。
#   8. Suite ID 按 §8.10：CURVE_ID "sm2p256v1"，HASH_ID "XMD:SM3"。
# 没有官方向量：test_h2c.py 只做结构性核对（Z 的四项条件、hash_to_field 对独立 SM3 实现、输出在曲线上、RO 加法一致性）。
SM2P256V1 = Weierstrass("sm2p256v1",
                        0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF,
                        0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC,
                        0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93,
                        0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123, 1)
SM2_SUITES = {
    "sm2p256v1_XMD:SM3_SSWU_RO_": Suite("sm2p256v1_XMD:SM3_SSWU_RO_", SM2P256V1, -9, 48, _xmd("sm3"), True),
    "sm2p256v1_XMD:SM3_SSWU_NU_": Suite("sm2p256v1_XMD:SM3_SSWU_NU_", SM2P256V1, -9, 48, _xmd("sm3"), False),
}


# §8.2 的曲线参数（与 SEC 2 / FIPS 186-4 一致）；L = ceil((ceil(log2 p) + k)/8)
P256 = Weierstrass("P-256",
                   0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff,
                   -3 % 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff,
                   0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b,
                   0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551, 1)
P384 = Weierstrass("P-384",
                   2 ** 384 - 2 ** 128 - 2 ** 96 + 2 ** 32 - 1,
                   -3 % (2 ** 384 - 2 ** 128 - 2 ** 96 + 2 ** 32 - 1),
                   0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef,
                   0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973, 1)
P521 = Weierstrass("P-521",
                   2 ** 521 - 1,
                   -3 % (2 ** 521 - 1),
                   0x0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00,
                   0x01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409, 1)

SECP256K1 = Weierstrass("secp256k1", 2 ** 256 - 2 ** 32 - 977, 0, 7,
                        0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141, 1)

SUITES = {
    "secp256k1_XMD:SHA-256_SSWU_RO_": Suite("secp256k1_XMD:SHA-256_SSWU_RO_", SECP256K1, -11, 48, _xmd("sha256"), True,
                                            ISO_SECP256K1),
    "secp256k1_XMD:SHA-256_SSWU_NU_": Suite("secp256k1_XMD:SHA-256_SSWU_NU_", SECP256K1, -11, 48, _xmd("sha256"), False,
                                            ISO_SECP256K1),
    "P256_XMD:SHA-256_SSWU_RO_": Suite("P256_XMD:SHA-256_SSWU_RO_", P256, -10, 48, _xmd("sha256"), True),
    "P256_XMD:SHA-256_SSWU_NU_": Suite("P256_XMD:SHA-256_SSWU_NU_", P256, -10, 48, _xmd("sha256"), False),
    "P384_XMD:SHA-384_SSWU_RO_": Suite("P384_XMD:SHA-384_SSWU_RO_", P384, -12, 72, _xmd("sha384"), True),
    "P384_XMD:SHA-384_SSWU_NU_": Suite("P384_XMD:SHA-384_SSWU_NU_", P384, -12, 72, _xmd("sha384"), False),
    "P521_XMD:SHA-512_SSWU_RO_": Suite("P521_XMD:SHA-512_SSWU_RO_", P521, -4, 98, _xmd("sha512"), True),
    "P521_XMD:SHA-512_SSWU_NU_": Suite("P521_XMD:SHA-512_SSWU_NU_", P521, -4, 98, _xmd("sha512"), False),
}


# ================================================================ 第 4 步：BLS12-381 G1（GF(p)，11-同源）/ G2（GF(p²)，3-同源）
_P_BLS = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab
_R_BLS = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001     # G1/G2 公共的素数阶 r
H_EFF_G1 = 0xd201000000010001
H_EFF_G2 = 0xbc69f08f2ee75b3584c6a0ea91b352888e2a8e9145ad7689986ff031508ffe1329c2f178731db956d82bf015d1212b02ec0ec69d7477c1ae954cbc06689f6a359894c0adebbf6b4e8020005aaa95551

# 附录 E.2（BLS12-381 G1 的 11-同源）；53 个常数由程序从 RFC 9380 文本提取生成，test_h2c.py 再独立提取一次比对
ISO_BLS12381_G1 = IsoMap(
    A=0x144698a3b8e9433d693a02c96d4982b0ea985383ee66a8d8e8981aefd881ac98936f8da0e0f97f5cf428082d584c1d,
    B=0x12e2908d11688030018b12e8753eee3b2016c1f0f24f4070a0b9c14fcef35ef55a23215a316ceaa5d1cc48e98e172be0,
    xnum=_k(*(
        "11a05f2b1e833340b809101dd99815856b303e88a2d7005ff2627b56cdb4e2c85610c2d5f2e62d6eaeac1662734649b7",
        "17294ed3e943ab2f0588bab22147a81c7c17e75b2f6a8417f565e33c70d1e86b4838f2a6f318c356e834eef1b3cb83bb",
        "d54005db97678ec1d1048c5d10a9a1bce032473295983e56878e501ec68e25c958c3e3d2a09729fe0179f9dac9edcb0",
        "1778e7166fcc6db74e0609d307e55412d7f5e4656a8dbf25f1b33289f1b330835336e25ce3107193c5b388641d9b6861",
        "e99726a3199f4436642b4b3e4118e5499db995a1257fb3f086eeb65982fac18985a286f301e77c451154ce9ac8895d9",
        "1630c3250d7313ff01d1201bf7a74ab5db3cb17dd952799b9ed3ab9097e68f90a0870d2dcae73d19cd13c1c66f652983",
        "d6ed6553fe44d296a3726c38ae652bfb11586264f0f8ce19008e218f9c86b2a8da25128c1052ecaddd7f225a139ed84",
        "17b81e7701abdbe2e8743884d1117e53356de5ab275b4db1a682c62ef0f2753339b7c8f8c8f475af9ccb5618e3f0c88e",
        "80d3cf1f9a78fc47b90b33563be990dc43b756ce79f5574a2c596c928c5d1de4fa295f296b74e956d71986a8497e317",
        "169b1f8e1bcfa7c42e0c37515d138f22dd2ecb803a0c5c99676314baf4bb1b7fa3190b2edc0327797f241067be390c9e",
        "10321da079ce07e272d8ec09d2565b0dfa7dccdde6787f96d50af36003b14866f69b771f8c285decca67df3f1605fb7b",
        "6e08c248e260e70bd1e962381edee3d31d79d7e22c837bc23c0bf1bc24c6b68c24b1b80b64d391fa9c8ba2e8ba2d229",
    )),
    xden=_k(*(
        "8ca8d548cff19ae18b2e62f4bd3fa6f01d5ef4ba35b48ba9c9588617fc8ac62b558d681be343df8993cf9fa40d21b1c",
        "12561a5deb559c4348b4711298e536367041e8ca0cf0800c0126c2588c48bf5713daa8846cb026e9e5c8276ec82b3bff",
        "b2962fe57a3225e8137e629bff2991f6f89416f5a718cd1fca64e00b11aceacd6a3d0967c94fedcfcc239ba5cb83e19",
        "3425581a58ae2fec83aafef7c40eb545b08243f16b1655154cca8abc28d6fd04976d5243eecf5c4130de8938dc62cd8",
        "13a8e162022914a80a6f1d5f43e7a07dffdfc759a12062bb8d6b44e833b306da9bd29ba81f35781d539d395b3532a21e",
        "e7355f8e4e667b955390f7f0506c6e9395735e9ce9cad4d0a43bcef24b8982f7400d24bc4228f11c02df9a29f6304a5",
        "772caacf16936190f3e0c63e0596721570f5799af53a1894e2e073062aede9cea73b3538f0de06cec2574496ee84a3a",
        "14a7ac2a9d64a8b230b3f5b074cf01996e7f63c21bca68a81996e1cdf9822c580fa5b9489d11e2d311f7d99bbdcc5a5e",
        "a10ecf6ada54f825e920b3dafc7a3cce07f8d1d7161366b74100da67f39883503826692abba43704776ec3a79a1d641",
        "95fc13ab9e92ad4476d6e3eb3a56680f682b4ee96f7d03776df533978f31c1593174e4b4b7865002d6384d168ecdd0a",
    )),
    ynum=_k(*(
        "90d97c81ba24ee0259d1f094980dcfa11ad138e48a869522b52af6c956543d3cd0c7aee9b3ba3c2be9845719707bb33",
        "134996a104ee5811d51036d776fb46831223e96c254f383d0f906343eb67ad34d6c56711962fa8bfe097e75a2e41c696",
        "cc786baa966e66f4a384c86a3b49942552e2d658a31ce2c344be4b91400da7d26d521628b00523b8dfe240c72de1f6",
        "1f86376e8981c217898751ad8746757d42aa7b90eeb791c09e4a3ec03251cf9de405aba9ec61deca6355c77b0e5f4cb",
        "8cc03fdefe0ff135caf4fe2a21529c4195536fbe3ce50b879833fd221351adc2ee7f8dc099040a841b6daecf2e8fedb",
        "16603fca40634b6a2211e11db8f0a6a074a7d0d4afadb7bd76505c3d3ad5544e203f6326c95a807299b23ab13633a5f0",
        "4ab0b9bcfac1bbcb2c977d027796b3ce75bb8ca2be184cb5231413c4d634f3747a87ac2460f415ec961f8855fe9d6f2",
        "987c8d5333ab86fde9926bd2ca6c674170a05bfe3bdd81ffd038da6c26c842642f64550fedfe935a15e4ca31870fb29",
        "9fc4018bd96684be88c9e221e4da1bb8f3abd16679dc26c1e8b6e6a1f20cabe69d65201c78607a360370e577bdba587",
        "e1bba7a1186bdb5223abde7ada14a23c42a0ca7915af6fe06985e7ed1e4d43b9b3f7055dd4eba6f2bafaaebca731c30",
        "19713e47937cd1be0dfd0b8f1d43fb93cd2fcbcb6caf493fd1183e416389e61031bf3a5cce3fbafce813711ad011c132",
        "18b46a908f36f6deb918c143fed2edcc523559b8aaf0c2462e6bfe7f911f643249d9cdf41b44d606ce07c8a4d0074d8e",
        "b182cac101b9399d155096004f53f447aa7b12a3426b08ec02710e807b4633f06c851c1919211f20d4c04f00b971ef8",
        "245a394ad1eca9b72fc00ae7be315dc757b3b080d4c158013e6632d3c40659cc6cf90ad1c232a6442d9d3f5db980133",
        "5c129645e44cf1102a159f748c4a3fc5e673d81d7e86568d9ab0f5d396a7ce46ba1049b6579afb7866b1e715475224b",
        "15e6be4e990f03ce4ea50b3b42df2eb5cb181d8f84965a3957add4fa95af01b2b665027efec01c7704b456be69c8b604",
    )),
    yden=_k(*(
        "16112c4c3a9c98b252181140fad0eae9601a6de578980be6eec3232b5be72e7a07f3688ef60c206d01479253b03663c1",
        "1962d75c2381201e1a0cbd6c43c348b885c84ff731c4d59ca4a10356f453e01f78a4260763529e3532f6102c2e49a03d",
        "58df3306640da276faaae7d6e8eb15778c4855551ae7f310c35a5dd279cd2eca6757cd636f96f891e2538b53dbf67f2",
        "16b7d288798e5395f20d23bf89edb4d1d115c5dbddbcd30e123da489e726af41727364f2c28297ada8d26d98445f5416",
        "be0e079545f43e4b00cc912f8228ddcc6d19c9f0f69bbb0542eda0fc9dec916a20b15dc0fd2ededda39142311a5001d",
        "8d9e5297186db2d9fb266eaac783182b70152c65550d881c5ecd87b6f0f5a6449f38db9dfa9cce202c6477faaf9b7ac",
        "166007c08a99db2fc3ba8734ace9824b5eecfdfa8d0cf8ef5dd365bc400a0051d5fa9c01a58b1fb93d1a1399126a775c",
        "16a3ef08be3ea7ea03bcddfabba6ff6ee5a4375efa1f4fd7feb34fd206357132b920f5b00801dee460ee415a15812ed9",
        "1866c8ed336c61231a1be54fd1d74cc4f9fb0ce4c6af5920abc5750c4bf39b4852cfe2f7bb9248836b233d9d55535d4a",
        "167a55cda70a6e1cea820597d94a84903216f763e13d87bb5308592e7ea7d4fbc7385ea3d529b35e346ef48bb8913f55",
        "4d2f259eea405bd48f010a01ad2911d9c6dd039bb61a6290e591b36e636a5c871a5c29f4f83060400f8b49cba8f6aa8",
        "accbb67481d033ff5852c1e48c50c477f94ff8aefce42d28c0f9a88cea7913516f968986f7ebbea9684b529e2561092",
        "ad6b9514c767fe3c3613144b45f1496543346d98adf02267d5ceef9a00d9b8693000763e3b90ac11e99b138573345cc",
        "2660400eb2e4f3b628bdd0d53cd76f2bf565b94e72927c1cb748df27942480e420517bd8714cc80d1fadc1326ed06f7",
        "e0fa1d816ddc03e6b24255e0d7819c171c40f65e273b853324efcd6356caa205ca2f570f13497804415473a1d634b8f",
    )))

# 附录 E.3（BLS12-381 G2 的 3-同源），系数是 GF(p²) 元 (a, b) = a + b·I；同样程序化提取
_ISO_G2_RAW = dict(
    xnum=(
        ("0x5c759507e8e333ebb5b7a9a47d7ed8532c52d39fd3a042a88b58423c50ae15d5c2638e343d9c71c6238aaaaaaaa97d6", "0x5c759507e8e333ebb5b7a9a47d7ed8532c52d39fd3a042a88b58423c50ae15d5c2638e343d9c71c6238aaaaaaaa97d6"),
        ("0", "0x11560bf17baa99bc32126fced787c88f984f87adf7ae0c7f9a208c6b4f20a4181472aaa9cb8d555526a9ffffffffc71a"),
        ("0x11560bf17baa99bc32126fced787c88f984f87adf7ae0c7f9a208c6b4f20a4181472aaa9cb8d555526a9ffffffffc71e", "0x8ab05f8bdd54cde190937e76bc3e447cc27c3d6fbd7063fcd104635a790520c0a395554e5c6aaaa9354ffffffffe38d"),
        ("0x171d6541fa38ccfaed6dea691f5fb614cb14b4e7f4e810aa22d6108f142b85757098e38d0f671c7188e2aaaaaaaa5ed1", "0"),
    ),
    xden=(
        ("0", "0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaa63"),
        ("0xc", "0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaa9f"),
    ),
    ynum=(
        ("0x1530477c7ab4113b59a4c18b076d11930f7da5d4a07f649bf54439d87d27e500fc8c25ebf8c92f6812cfc71c71c6d706", "0x1530477c7ab4113b59a4c18b076d11930f7da5d4a07f649bf54439d87d27e500fc8c25ebf8c92f6812cfc71c71c6d706"),
        ("0", "0x5c759507e8e333ebb5b7a9a47d7ed8532c52d39fd3a042a88b58423c50ae15d5c2638e343d9c71c6238aaaaaaaa97be"),
        ("0x11560bf17baa99bc32126fced787c88f984f87adf7ae0c7f9a208c6b4f20a4181472aaa9cb8d555526a9ffffffffc71c", "0x8ab05f8bdd54cde190937e76bc3e447cc27c3d6fbd7063fcd104635a790520c0a395554e5c6aaaa9354ffffffffe38f"),
        ("0x124c9ad43b6cf79bfbf7043de3811ad0761b0f37a1e26286b0e977c69aa274524e79097a56dc4bd9e1b371c71c718b10", "0"),
    ),
    yden=(
        ("0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffa8fb", "0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffa8fb"),
        ("0", "0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffa9d3"),
        ("0x12", "0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaa99"),
    ))


# ---------------------------------------------------------------- GF(p²) = GF(p)[I]/(I² + 1)，元素为 (a, b) = a + b·I
class Fp2:
    """§2.1 的向量表示；sgn0 按 §4.1 的 m = 2 版；is_square 按 q = p² 的通用判据。"""

    def __init__(self, p: int):
        self.p, self.q = p, p * p
        self.zero, self.one = (0, 0), (1, 0)

    def el(self, a: int, b: int = 0):
        return (a % self.p, b % self.p)

    def add(self, x, y):
        return ((x[0] + y[0]) % self.p, (x[1] + y[1]) % self.p)

    def sub(self, x, y):
        return ((x[0] - y[0]) % self.p, (x[1] - y[1]) % self.p)

    def neg(self, x):
        return ((-x[0]) % self.p, (-x[1]) % self.p)

    def mul(self, x, y):
        p = self.p
        return ((x[0] * y[0] - x[1] * y[1]) % p, (x[0] * y[1] + x[1] * y[0]) % p)

    def sqr(self, x):
        return self.mul(x, x)

    def pow(self, x, e: int):
        r, b = self.one, x
        while e:
            if e & 1:
                r = self.mul(r, b)
            b = self.mul(b, b)
            e >>= 1
        return r

    def inv0(self, x):
        p = self.p
        n = (x[0] * x[0] + x[1] * x[1]) % p
        if n == 0:
            return self.zero
        ni = pow(n, p - 2, p)
        return (x[0] * ni % p, (-x[1]) * ni % p)

    def is_zero(self, x):
        return x[0] == 0 and x[1] == 0

    def sgn0(self, x) -> int:
        s0, z0 = x[0] & 1, x[0] == 0
        return s0 | (int(z0) & (x[1] & 1))

    def is_square(self, x) -> bool:
        return self.is_zero(x) or self.pow(x, (self.q - 1) // 2) == self.one


def sqrt_ratio_F(u, v, Z, F: Fp2):
    """附录 F.2.1 的通用算法，q = |F|，全部运算在 F 内。返回 (is_QR, y)。"""
    q = F.q
    c1, t = 0, q - 1
    while t % 2 == 0:
        t //= 2
        c1 += 1
    c2 = (q - 1) >> c1
    c3 = (c2 - 1) // 2
    c4 = (1 << c1) - 1
    c5 = 1 << (c1 - 1)
    c6 = F.pow(Z, c2)
    c7 = F.pow(Z, (c2 + 1) // 2)
    tv1 = c6
    tv2 = F.pow(v, c4)
    tv3 = F.mul(F.sqr(tv2), v)
    tv5 = F.mul(F.pow(F.mul(u, tv3), c3), tv2)
    tv2 = F.mul(tv5, v)
    tv3 = F.mul(tv5, u)
    tv4 = F.mul(tv3, tv2)
    tv5 = F.pow(tv4, c5)
    isQR = tv5 == F.one
    tv2 = F.mul(tv3, c7)
    tv5 = F.mul(tv4, tv1)
    tv3 = tv3 if isQR else tv2
    tv4 = tv4 if isQR else tv5
    for i in range(c1, 1, -1):
        tv5 = F.pow(tv4, 1 << (i - 2))
        e1 = tv5 == F.one
        tv2 = F.mul(tv3, tv1)
        tv1 = F.sqr(tv1)
        tv5 = F.mul(tv4, tv1)
        tv3 = tv3 if e1 else tv2
        tv4 = tv4 if e1 else tv5
    return isQR, tv3


def map_to_curve_sswu_F(u, A, B, Z, F: Fp2):
    """附录 F.2 的直线写法，全部运算在 F 内（与 GF(p) 版逐行对应）。"""
    tv1 = F.mul(Z, F.sqr(u))
    tv2 = F.add(F.sqr(tv1), tv1)
    tv3 = F.mul(B, F.add(tv2, F.one))
    tv4 = F.neg(tv2) if not F.is_zero(tv2) else Z
    tv4 = F.mul(A, tv4)
    tv2 = F.sqr(tv3)
    tv6 = F.sqr(tv4)
    tv5 = F.mul(A, tv6)
    tv2 = F.mul(F.add(tv2, tv5), tv3)
    tv6 = F.mul(tv6, tv4)
    tv5 = F.mul(B, tv6)
    tv2 = F.add(tv2, tv5)
    x = F.mul(tv1, tv3)
    is_gx1_square, y1 = sqrt_ratio_F(tv2, tv6, Z, F)
    y = F.mul(F.mul(tv1, u), y1)
    x = tv3 if is_gx1_square else x
    y = y1 if is_gx1_square else y
    if F.sgn0(u) != F.sgn0(y):
        y = F.neg(y)
    x = F.mul(x, F.inv0(tv4))
    return (x, y)


class IsoMapF:
    """GF(p²) 上的同源映射；分母首一。"""

    def __init__(self, F: Fp2, A, B, xnum, xden, ynum, yden):
        self.F, self.A, self.B = F, A, B
        self.xnum, self.xden, self.ynum, self.yden = xnum, xden, ynum, yden

    def _ev(self, cs, x, monic):
        F = self.F
        acc, xp = F.zero, F.one
        for c in cs:
            acc = F.add(acc, F.mul(c, xp))
            xp = F.mul(xp, x)
        return F.add(acc, xp) if monic else acc

    def __call__(self, P):
        F = self.F
        x, y = P
        xd, yd = self._ev(self.xden, x, True), self._ev(self.yden, x, True)
        if F.is_zero(xd) or F.is_zero(yd):
            return None
        return (F.mul(self._ev(self.xnum, x, False), F.inv0(xd)),
                F.mul(F.mul(y, self._ev(self.ynum, x, False)), F.inv0(yd)))


class WeierstrassF:
    """y² = x³ + A·x + B over GF(p²)。"""

    def __init__(self, name, F: Fp2, A, B, n, h):
        self.name, self.F, self.A, self.B, self.n, self.h = name, F, A, B, n, h

    def on_curve(self, P):
        if P is None:
            return True
        F = self.F
        x, y = P
        return F.sqr(y) == F.add(F.add(F.mul(F.sqr(x), x), F.mul(self.A, x)), self.B)

    def add(self, P, Q):
        F = self.F
        if P is None:
            return Q
        if Q is None:
            return P
        (x1, y1), (x2, y2) = P, Q
        if x1 == x2:
            if F.is_zero(F.add(y1, y2)):
                return None
            lam = F.mul(F.add(F.mul(F.el(3), F.sqr(x1)), self.A), F.inv0(F.add(y1, y1)))
        else:
            lam = F.mul(F.sub(y2, y1), F.inv0(F.sub(x2, x1)))
        x3 = F.sub(F.sub(F.sqr(lam), x1), x2)
        return (x3, F.sub(F.mul(lam, F.sub(x1, x3)), y1))

    def mul(self, k: int, P):
        R = None
        while k:
            if k & 1:
                R = self.add(R, P)
            P = self.add(P, P)
            k >>= 1
        return R


# ---------------------------------------------------------------- 曲线与套件
BLS12381_G1 = Weierstrass("BLS12-381 G1", _P_BLS, 0, 4, _R_BLS, H_EFF_G1)      # h 字段放 h_eff，clear_cofactor 直接乘
FP2_BLS = Fp2(_P_BLS)
_f2 = lambda ab: FP2_BLS.el(int(ab[0], 16), int(ab[1], 16))
ISO_BLS12381_G2 = IsoMapF(FP2_BLS, FP2_BLS.el(0, 240), FP2_BLS.el(1012, 1012),
                          tuple(map(_f2, _ISO_G2_RAW["xnum"])), tuple(map(_f2, _ISO_G2_RAW["xden"])),
                          tuple(map(_f2, _ISO_G2_RAW["ynum"])), tuple(map(_f2, _ISO_G2_RAW["yden"])))
BLS12381_G2 = WeierstrassF("BLS12-381 G2", FP2_BLS, FP2_BLS.zero, FP2_BLS.el(4, 4), _R_BLS, H_EFF_G2)
Z_G2 = FP2_BLS.el(-2, -1)       # −(2 + I)


def hash_to_field_m2(msg: bytes, count: int, dst: bytes, F: Fp2, L: int, expand) -> list:
    """§5.2，m = 2：每个 u_i 是 (e_0, e_1)，偏移 L·(j + i·m)。"""
    data = expand(msg, dst, count * 2 * L)
    out = []
    for i in range(count):
        e = [os2ip(data[L * (j + 2 * i):L * (j + 2 * i + 1)]) % F.p for j in range(2)]
        out.append((e[0], e[1]))
    return out


@dataclass(frozen=True)
class Fp2Suite:
    ID: str
    curve: WeierstrassF
    iso: IsoMapF
    Z: tuple
    L: int
    expand: object
    ro: bool

    def hash_to_field(self, msg, count, dst):
        return hash_to_field_m2(msg, count, dst, self.curve.F, self.L, self.expand)

    def map_to_curve(self, u):
        return self.iso(map_to_curve_sswu_F(u, self.iso.A, self.iso.B, self.Z, self.curve.F))

    def clear_cofactor(self, P):
        return self.curve.mul(self.curve.h, P)

    def __call__(self, msg: bytes, dst: bytes):
        if self.ro:
            u0, u1 = self.hash_to_field(msg, 2, dst)
            Q0, Q1 = self.map_to_curve(u0), self.map_to_curve(u1)
            return self.clear_cofactor(self.curve.add(Q0, Q1)), {"u": [u0, u1], "Q0": Q0, "Q1": Q1}
        (u0,) = self.hash_to_field(msg, 1, dst)
        Q0 = self.map_to_curve(u0)
        return self.clear_cofactor(Q0), {"u": [u0], "Q0": Q0}


BLS_SUITES = {
    "BLS12381G1_XMD:SHA-256_SSWU_RO_": Suite("BLS12381G1_XMD:SHA-256_SSWU_RO_", BLS12381_G1, 11, 64, _xmd("sha256"), True, ISO_BLS12381_G1),
    "BLS12381G1_XMD:SHA-256_SSWU_NU_": Suite("BLS12381G1_XMD:SHA-256_SSWU_NU_", BLS12381_G1, 11, 64, _xmd("sha256"), False, ISO_BLS12381_G1),
    "BLS12381G2_XMD:SHA-256_SSWU_RO_": Fp2Suite("BLS12381G2_XMD:SHA-256_SSWU_RO_", BLS12381_G2, ISO_BLS12381_G2, Z_G2, 64, _xmd("sha256"), True),
    "BLS12381G2_XMD:SHA-256_SSWU_NU_": Fp2Suite("BLS12381G2_XMD:SHA-256_SSWU_NU_", BLS12381_G2, ISO_BLS12381_G2, Z_G2, 64, _xmd("sha256"), False),
}

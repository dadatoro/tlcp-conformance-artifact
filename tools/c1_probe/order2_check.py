#!/usr/bin/env python3
"""order2_check.py —— 2 阶点构造的**独立演算**（不依赖 gmsm / Tongsuo / GmSSL 任何实现）。

    python3 order2_check.py [d_hex] [pms_hex]      # 不传参数则跑一组内置的 d 与 PMS

它自己实现 SM2 曲线参数、仿射群运算、SM3（hashlib 的 OpenSSL 实现）与 GB/T 32918.4 的 KDF，
把 C₁ 探针依赖的每一步都从定义重算一遍：

  ① 曲线参数自检：G 在曲线上、n·G = O、n 为素数（⇒ E 无 2 阶点 ⇒ x³+ax+b 在 F_p 上无根）
  ② x₀ = SM3("CRYPTOIMPL-C1-ORDER2") 落在 (0, p) 内
  ③ 令 b′ = −(x₀³ + a·x₀) mod p。(x₀,0) 在 E′ : y² = x³ + ax + b′ 上，且**不在** SM2 上
  ④ (x₀,0) 在 E′ 上的阶恰为 2（即 2·P = O）
  ⑤ 对任意 d：d 奇 ⇒ d·P = P；d 偶 ⇒ d·P = O
  ⑥ 由已知共享点独立算出 t = KDF(x₂‖y₂)、C₂ = PMS ⊕ t、C₃ = SM3(x₂‖PMS‖y₂)，打印十六进制，
     与 c1dbg 从 gmsm 密文里导出的那两个字段应当逐字节相同

退出码 0 表示全部断言通过。
"""
import hashlib
import sys

# ---------------------------------------------------------------- SM2 推荐参数（GB/T 32918.5 / GM/T 0003）
P = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF
A = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC
B = 0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93
N = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123
GX = 0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7
GY = 0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0
INF = None  # 无穷远点


def sm3(data: bytes) -> bytes:
    try:
        h = hashlib.new("sm3")
        h.update(data)
        return h.digest()
    except ValueError:  # 极少数环境没有 sm3，退回 gmssl 纯 Python 实现
        from gmssl import sm3 as _sm3, func
        return bytes.fromhex(_sm3.sm3_hash(func.bytes_to_list(data)))


# ---------------------------------------------------------------- 仿射群运算（只用 a，不用 b——这正是探针成立的原因）
def add(P1, P2, a):
    if P1 is INF:
        return P2
    if P2 is INF:
        return P1
    x1, y1 = P1
    x2, y2 = P2
    if x1 == x2 and (y1 + y2) % P == 0:
        return INF  # 互为逆元（含 y = 0 的自逆点）
    if P1 == P2:
        lam = (3 * x1 * x1 + a) * pow(2 * y1, -1, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)


def mul(k, Pt, a):
    R = INF
    while k > 0:
        if k & 1:
            R = add(R, Pt, a)
        Pt = add(Pt, Pt, a)
        k >>= 1
    return R


def is_prime(x):
    if x < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if x % p == 0:
            return x == p
    d, s = x - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        v = pow(a, d, x)
        if v in (1, x - 1):
            continue
        for _ in range(s - 1):
            v = v * v % x
            if v == x - 1:
                break
        else:
            return False
    return True


def kdf(z: bytes, klen: int) -> bytes:
    out, ct = b"", 1
    while len(out) < klen:
        out += sm3(z + ct.to_bytes(4, "big"))
        ct += 1
    return out[:klen]


def cached_c2c3(shared: bytes, pms: bytes):
    """由共享点 x₂‖y₂（无穷远点传空串）算出 C₂、C₃。"""
    t = kdf(shared, len(pms))
    c2 = bytes(a ^ b for a, b in zip(pms, t))
    c3 = sm3(shared[: len(shared) // 2] + pms + shared[len(shared) // 2:])
    return c2, c3


def _asn1_int(v: int) -> bytes:
    b = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + bytes([len(b)]) + b


def _asn1_oct(v: bytes) -> bytes:
    return b"\x04" + bytes([len(v)]) + v


# ---------------------------------------------------------------- 演算
def main():
    ok = True

    def chk(name, cond, extra=""):
        nonlocal ok
        ok = ok and bool(cond)
        print(f"  [{'OK ' if cond else 'FAIL'}] {name}{('  ' + extra) if extra else ''}")

    print("① 曲线参数自检")
    G = (GX, GY)
    chk("G 在 SM2 曲线上", (GY * GY - GX**3 - A * GX - B) % P == 0)
    chk("n·G = O", mul(N, G, A) is INF)
    chk("n 为素数（⇒ E 无 2 阶点 ⇒ x³+ax+b 在 F_p 上无根）", is_prime(N))
    chk("a = p−3", A == P - 3)

    print("② x₀ 的来历与范围")
    x0 = int.from_bytes(sm3(b"CRYPTOIMPL-C1-ORDER2"), "big")
    print(f"     x₀ = SM3(\"CRYPTOIMPL-C1-ORDER2\") = {x0:064x}")
    chk("0 < x₀ < p", 0 < x0 < P)
    chk("x₀³ + a·x₀ + b ≠ 0（x₀ 不是 SM2 的 2 阶点横坐标）", (x0**3 + A * x0 + B) % P != 0)

    print("③ 把 (x₀,0) 看成 E′ 上的点")
    bb = (-(x0**3 + A * x0)) % P
    print(f"     b′ = −(x₀³ + a·x₀) = {bb:064x}")
    chk("b′ ≠ b（E′ 不是 SM2）", bb != B)
    chk("(x₀,0) 满足 E′ : y² = x³ + ax + b′", (0 - x0**3 - A * x0 - bb) % P == 0)
    chk("(x₀,0) 不满足 SM2", (0 - x0**3 - A * x0 - B) % P != 0)

    print("④ (x₀,0) 在 E′ 上的阶为 2")
    T = (x0, 0)
    chk("2·(x₀,0) = O（在 E′ 上，用同一个 a）", mul(2, T, A) is INF)

    print("⑤ 对任意 x₀ 都成立（抽样 8 个）")
    allok = True
    for i in range(8):
        xi = int.from_bytes(sm3(b"probe" + bytes([i])), "big") % P
        bi = (-(xi**3 + A * xi)) % P
        Ti = (xi, 0)
        allok &= (0 - xi**3 - A * xi - bi) % P == 0 and mul(2, Ti, A) is INF and (xi**3 + A * xi + B) % P != 0
    chk("随机 8 个 x₀ 都能构造出 E′ 上的 2 阶点", allok)

    print("⑥ d·(x₀,0) 只取决于 d 的奇偶")
    for d in [1, 2, 3, 5, 0xDEADBEEF, 0xDEADBEE0] + [
            int("a81145e6958782f13e029fa45c5193cf8234dd71c9f65a0316a1e1bc5395ffe3", 16),
            int("f3a94d6f0ac6754df2a7ce1924a20d4b70bffe9c2b53762f28d52202b3e86a32", 16)]:
        R = mul(d, T, A)
        want = T if d % 2 else INF
        chk(f"d = …{d % 1000:03d}({'奇' if d % 2 else '偶'}) ⟹ d·(x₀,0) = {'(x₀,0)' if want else 'O'}",
            R == want, f"实算 {'(x₀,0)' if R is not INF else 'O'}")

    # 可选：对给定的真实私钥 d 重算 C₂、C₃
    if len(sys.argv) > 1:
        d = int(sys.argv[1], 16)
        pms = bytes.fromhex(sys.argv[2]) if len(sys.argv) > 2 else bytes(range(1, 49))
        want = sys.argv[3] if len(sys.argv) > 3 else "auto"
        print(f"⑦ 用真实 d = …{d % 100000:05d} 重算（PMS {len(pms)} 字节，共享点取 {want}）")
        R = mul(d, T, A)
        if want == "empty":
            shared, note = b"", "按实现可能给出的无穷远点（x₂‖y₂ 为空串）"
        elif want == "point":
            shared, note = T[0].to_bytes(32, "big") + bytes(32), "(x₀,0)，即正确的 d·C₁"
        else:
            shared = b"" if R is INF else R[0].to_bytes(32, "big") + R[1].to_bytes(32, "big")
            note = "无穷远点" if R is INF else "(x₀,0)"
        c2, c3 = cached_c2c3(shared, pms)
        print(f"     共享点 = {note}")
        print(f"     C3 = {c3.hex()}")
        print(f"     C2 = {c2.hex()}")
        body = _asn1_int(x0) + b"\x02\x01\x00" + _asn1_oct(c3) + _asn1_oct(c2)
        print(f"     DER_ASN1 = 30{len(body):02x}" + body.hex())
        print(f"     PLAIN_C1C3C2 = 04{x0:064x}{0:064x}{c3.hex()}{c2.hex()}")

    print("\n" + ("全部断言通过（ALL OK）" if ok else "有断言失败（FAILED）"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

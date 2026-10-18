#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SM2 签名随机数复用：公式核验与筛法核验（纯计算，无外部依赖）

起因：2026-09-26 收到的外部专家建议给出的私钥/随机数恢复式与我们推导的不一致。
本脚本在真实 sm2p256v1 曲线上做两件事：

  A. 证伪专家给出的式子，证实我们推导的 d / k 恢复式；
  B. 证明 ECDSA 的 "r 碰撞" 筛法在 SM2 上失效，而 (r - e) mod n 分桶有效。

结论 B 是该方向能否实施的关键：SM2 的 r = (e + x1) mod n 含消息哈希，
同一个 k 签不同消息会给出不同的 r，照搬 ECDSA 筛子会一个都筛不出来——
这是一种静默失效（跑完还会以为生态很健康）。

参考：GB/T 32918.2（SM2 数字签名算法）；标准核对见 标准原文核对清单_A-X.md。
用法：python3 verify_sm2_kreuse.py
"""

import random

# ---- sm2p256v1 域参数（GB/T 32918.5 推荐曲线） ----
P  = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF
A  = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC
B  = 0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93
N  = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123
GX = 0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7
GY = 0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0


def on_curve(pt):
    if pt is None:
        return True
    x, y = pt
    return (y * y - (x * x * x + A * x + B)) % P == 0


def pt_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        lam = (3 * x1 * x1 + A) * pow(2 * y1, -1, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)


def pt_mul(k, pt):
    r, acc = None, pt
    while k:
        if k & 1:
            r = pt_add(r, acc)
        acc = pt_add(acc, acc)
        k >>= 1
    return r


def sm2_sign(d, k, e):
    """r = (e + x1) mod n ; s = (1+d)^-1 (k - r d) mod n"""
    x1, _ = pt_mul(k, (GX, GY))
    r = (e + x1) % N
    if r == 0 or (r + k) % N == 0:
        raise ValueError("degenerate r")
    s = pow(1 + d, -1, N) * (k - r * d) % N
    if s == 0:
        raise ValueError("degenerate s")
    return r, s


def recover_d(r1, s1, r2, s2):
    """我们推导的私钥恢复式（同 d 同 k 的两个签名）"""
    return (s1 - s2) * pow((r2 - r1) - (s1 - s2), -1, N) % N


def recover_k(d, r1, s1):
    return (s1 * (1 + d) + r1 * d) % N


def expert_formula(r1, s1, r2, s2):
    """外部建议给出的式子，原文标记为 k"""
    return (s1 - s2) * pow((s2 - s1) + (r1 - r2), -1, N) % N


def main():
    rng = random.Random(20260926)
    assert on_curve((GX, GY)) and pt_mul(N, (GX, GY)) is None, "曲线参数自检失败"

    d = rng.randrange(1, N - 1)
    k = rng.randrange(1, N - 1)
    e1 = rng.randrange(1, N)           # e = SM3(Z_A || M)，此处取任意值即可
    e2 = rng.randrange(1, N)
    r1, s1 = sm2_sign(d, k, e1)
    r2, s2 = sm2_sign(d, k, e2)        # 同一个 k，故意复用

    print("=== A. 恢复公式核验 ===")
    d_rec = recover_d(r1, s1, r2, s2)
    k_rec = recover_k(d_rec, r1, s1)
    print(f"  d 恢复 : {'MATCH' if d_rec == d else 'FAIL'}")
    print(f"  k 恢复 : {'MATCH' if k_rec == k else 'FAIL'}")
    exp = expert_formula(r1, s1, r2, s2)
    print(f"  外部建议式 == k ? {exp == k}   == d ? {exp == d}   == -d mod n ? {exp == (-d) % N}")
    assert d_rec == d and k_rec == k, "我们的恢复式不成立"
    assert exp not in (k, d, (-d) % N), "外部建议式意外成立，需重新评估"

    print()
    print("=== B. 筛法核验（k 已复用） ===")
    print(f"  ECDSA 式 r 碰撞筛子命中 ? {r1 == r2}        <- SM2 上失效")
    print(f"  (r-e) mod n 分桶筛子命中 ? {(r1 - e1) % N == (r2 - e2) % N}  <- 有效")
    assert r1 != r2, "r 相同，与 SM2 的 r 依赖消息哈希矛盾"
    assert (r1 - e1) % N == (r2 - e2) % N, "(r-e) 分桶失效"

    print()
    print("=== C. 阴性对照（k 不复用，两个筛子都不应命中） ===")
    k2 = rng.randrange(1, N - 1)
    r3, s3 = sm2_sign(d, k2, e2)
    print(f"  r 碰撞 : {r1 == r3}")
    print(f"  (r-e) 碰撞 : {(r1 - e1) % N == (r3 - e2) % N}")
    assert r1 != r3 and (r1 - e1) % N != (r3 - e2) % N, "阴性对照被误报"

    print()
    print("全部断言通过。")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""sm2sig.py —— 独立的 SM2 签名验证（GB/T 32918.2—2016 §7），曲线参数化。

为什么单独成文件、且按曲线参数化：sm2pure.py 的点运算写死了推荐曲线（GB/T 32918.5），
而 32918.2 附录 A 示例 1 用的是另一条 256 位素域测试曲线。参数化之后，同一份验签代码
既能跑标准附录的已知答案测试（KAT），又能在推荐曲线上验握手签名——测的就是用的那份。

签名生成只用于 KAT 与自测（需给定 k），检测路径只调用 verify。
与被测 TLCP 实现零共享代码：只用 Python 整数与本项目的纯 Python SM3。
"""
from __future__ import annotations

import sm2pure as P2

sm3 = P2.sm3


# 点运算与曲线参数化统一用 sm2pure.Curve：签名、解密、密钥交换共用同一份实现，
# 附录 A 各示例因而都在考同一段点运算代码。
Curve = P2.Curve
SM2P256V1 = P2.SM2P256V1


def za(curve: Curve, pub, uid: bytes) -> bytes:
    """§5.5：Z_A = H256(ENTL_A ‖ ID_A ‖ a ‖ b ‖ x_G ‖ y_G ‖ x_A ‖ y_A)；与密钥交换共用 sm2pure.za。"""
    if len(uid) * 8 >= 1 << 16:
        raise ValueError("ID 比特长度超过 ENTL 的 2 字节")
    return P2.za(pub, uid, curve)


def verify(curve: Curve, pub, msg: bytes, r: int, s: int, uid: bytes, trace: dict | None = None) -> bool:
    """§7.1 B1–B7。任何一步失败返回 False；trace 记录各中间值供复核与 KAT 比对。"""
    n = curve.n
    if not 1 <= r <= n - 1:                       # B1
        return _t(trace, "B1", False)
    if not 1 <= s <= n - 1:                       # B2
        return _t(trace, "B2", False)
    if not curve.on_curve(pub):                   # 公钥合法性（§6.2 A1 前提）
        return _t(trace, "pub", False)
    e = int.from_bytes(sm3(za(curve, pub, uid) + msg), "big")   # B3、B4
    t = (r + s) % n                               # B5
    if t == 0:
        return _t(trace, "B5", False)
    pt = curve.add(curve.mul(s, curve.G), curve.mul(t, pub))    # B6
    if pt is None:
        return _t(trace, "B6", False)
    R = (e + pt[0]) % n                           # B7
    if trace is not None:
        trace.update(e=e, t=t, x1=pt[0], y1=pt[1], R=R)
    return R == r


def _t(trace, step, ok):
    if trace is not None:
        trace["fail_step"] = step
    return ok


def sign_with_k(curve: Curve, d: int, msg: bytes, k: int, uid: bytes) -> tuple:
    """§6.1 A1–A7，k 由调用方给定。仅供 KAT 与自测，不进检测路径。"""
    n = curve.n
    pub = curve.mul(d, curve.G)
    e = int.from_bytes(sm3(za(curve, pub, uid) + msg), "big")
    x1 = curve.mul(k, curve.G)[0]
    r = (e + x1) % n
    if r == 0 or r + k == n:
        raise ValueError("A5：r=0 或 r+k=n，须换 k")
    s = pow(1 + d, -1, n) * (k - r * d) % n
    if s == 0:
        raise ValueError("A6：s=0，须换 k")
    return r, s

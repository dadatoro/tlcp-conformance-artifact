#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_pointprobe.py —— pointprobe 数学核心的测试。用法：python3 test_pointprobe.py（全过退出码 0）。

外部参照只用于测试：RFC 7748 §5.2 向量、pyca/cryptography 的 ECDH / X25519 / X448（与自写实现交叉核对）。"""
from __future__ import annotations

import os
import secrets
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pointprobe as PP  # noqa: E402

from cryptography.hazmat.primitives.asymmetric import ec, x25519, x448  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402

FAIL = []


def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond:
        FAIL.append(msg)


# ---- 1. RFC 7748 §5.2 单步向量
V25519 = ("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
          "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
          "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
V448 = ("3d262fddf9ec8e88495266fea19a34d28882acef045104d0d1aae121700a779c984c24f8cdd78fbff44943eba368f54b29259a4f1c600ad3",
        "06fce640fa3487bfda5f6cf2d5263f8aad88334cbd07437f020f08f9814dc031ddbdc38c19c6da2583fa5429db94ada18aa7a7fb4ef8a086",
        "ce3e4ff95a60dc6697da1db1d85e6afbdf79b50a2412d7546d5f239fe14fbaadeb445fc66a01b0779d98223961111e21766282f73dd96b6f")
for key, (k, u, out) in (("x25519", V25519), ("x448", V448)):
    check(PP.x_ladder(key, bytes.fromhex(k), bytes.fromhex(u)).hex() == out, f"RFC 7748 §5.2 向量 {key}")

# ---- 2. 与 cryptography 交叉核对：Montgomery
for key, mod in (("x25519", x25519.X25519PrivateKey), ("x448", x448.X448PrivateKey)):
    ok = True
    for _ in range(5):
        a = mod.generate()
        b = mod.generate()
        raw = a.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
        bpub = b.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        apub = a.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        ok &= PP.x_ladder(key, raw, PP.x_base(key)) == apub
        ok &= PP.honest_shared(PP.GROUP_BY_NAME[key], raw, bpub) == a.exchange(b.public_key())
    check(ok, f"{key} 公钥与共享秘密与 cryptography 一致（5 组）")

# ---- 3. 与 cryptography 交叉核对：Weierstrass（curveSM2 无参照，靠 n·G=O 与曲线方程）
CURVES_PYCA = {"secp256r1": ec.SECP256R1(), "secp384r1": ec.SECP384R1(), "secp521r1": ec.SECP521R1(),
               "secp256k1": ec.SECP256K1()}
for key, cv in CURVES_PYCA.items():
    g = PP.GROUP_BY_NAME[key]
    C = PP.EC.CURVES[key]
    ok = True
    for _ in range(3):
        other = ec.generate_private_key(cv)
        opub = other.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        sk, pub = PP.keygen(g)
        mine = ec.derive_private_key(sk, cv)
        ok &= mine.public_key().public_bytes(serialization.Encoding.X962,
                                             serialization.PublicFormat.UncompressedPoint) == pub
        ok &= PP.honest_shared(g, sk, opub) == other.exchange(ec.ECDH(), mine.public_key())
    check(ok, f"{key} 公钥与 ECDH 共享秘密与 cryptography 一致（3 组）")
Csm2 = PP.EC.CURVES["sm2p256v1"]
check(PP.w_mul(Csm2, Csm2["n"], (Csm2["gx"], Csm2["gy"])) is None, "sm2p256v1：n·G = O（自写标量乘）")
sk1, pub1 = PP.keygen(0x0029)
sk2, pub2 = PP.keygen(0x0029)
check(PP.honest_shared(0x0029, sk1, pub2) == PP.honest_shared(0x0029, sk2, pub1), "curveSM2：双方共享秘密一致")

# ---- 4. 命题 2 推广：表内 Weierstrass 曲线都没有 2 阶点；对照曲线必须测出有根
for key in ("sm2p256v1", "secp256r1", "secp384r1", "secp521r1", "secp256k1"):
    check(not PP.cubic_has_root(PP.EC.CURVES[key]), f"{key}：x³+ax+b 在 F_p 上无根（gcd 法）")
toy = {"p": 23, "a": 22, "b": 0, "bytes": 1}          # y² = x³ − x，x = 0, ±1 是根
check(PP.cubic_has_root(toy), "对照：y² = x³ − x (mod 23) 被测出有根")

# ---- 5. order2：点不在曲线上；模拟"不校验、运算不用 b"的接收方：d 奇得 x₀，d 偶得无穷远
for key in ("sm2p256v1", "secp256r1", "secp384r1", "secp521r1", "secp256k1"):
    g = PP.GROUP_BY_NAME[key]
    C = PP.EC.CURVES[key]
    ok_off, ok_odd, ok_even = True, True, True
    for idx in range(4):
        pr = PP.probe(g, "order2", idx)
        x, y = PP.w_decode(C, pr["pub"])
        ok_off &= (y == 0) and not PP.w_on_curve(C, x, y)
        d = secrets.randbelow(C["n"] - 2) + 1
        d_odd, d_even = d | 1, d & ~1 or 2
        R = PP.w_mul(C, d_odd, (x, 0))
        ok_odd &= R is not None and R[0].to_bytes(C["bytes"], "big") == pr["predicted"]
        ok_even &= PP.w_mul(C, d_even, (x, 0)) is None
    check(ok_off, f"{key} order2：(x₀,0) 均不在曲线上（4 个 x₀）")
    check(ok_odd and ok_even, f"{key} order2：不用 b 的运算下 d 奇得 x₀、d 偶得 O")
check(PP.derive_x0(0x0017, 0) != PP.derive_x0(0x0017, 1) and PP.derive_x0(0x0017, 3) == PP.derive_x0(0x0017, 3),
      "derive_x0 按序号确定、不同序号不同值")

# ---- 6. lowu：任意私钥下共享秘密全零（预言值成立）
for key in ("x25519", "x448"):
    g = PP.GROUP_BY_NAME[key]
    nlow = len(PP.EC.MONTGOMERY_LOW_ORDER_U[key])
    ok = True
    for idx in range(nlow):
        pr = PP.probe(g, "lowu", idx)
        for _ in range(3):
            ok &= PP.x_ladder(key, secrets.token_bytes(PP.EC.MONTGOMERY[key]["bytes"]), pr["pub"]) == pr["predicted"]
        ok &= PP.EC.validate_montgomery_u(key, pr["pub"])["status"] == "low_order"
    check(ok and pr["predicted"] == bytes(PP.EC.MONTGOMERY[key]["bytes"]),
          f"{key} lowu：{nlow} 个低阶 u × 3 把随机私钥，阶梯输出全零；eccurve 判 low_order")
    try:
        PP.honest_shared(g, secrets.token_bytes(PP.EC.MONTGOMERY[key]["bytes"]), PP.probe(g, "lowu", 0)["pub"])
        check(False, f"{key}：检查方自己的 honest_shared 必须拒绝全零")
    except ValueError:
        check(True, f"{key}：检查方自己的 honest_shared 拒绝全零")

# ---- 7. h2c 对照点合法；offcurve 不合法
for key, g in (("secp256r1", 0x0017), ("secp384r1", 0x0018), ("secp521r1", 0x0019), ("secp256k1", 0x0016),
               ("sm2p256v1", 0x0029)):
    C = PP.EC.CURVES[key]
    x, y = PP.w_decode(C, PP.probe(g, "h2c", 7)["pub"])
    check(PP.w_on_curve(C, x, y), f"{key} h2c 对照点在曲线上")
    x, y = PP.w_decode(C, PP.probe(g, "offcurve", 0)["pub"])
    check(not PP.w_on_curve(C, x, y), f"{key} offcurve 不在曲线上")
    try:
        PP.honest_shared(g, PP.keygen(g)[0], PP.probe(g, "offcurve", 0)["pub"])
        check(False, f"{key}：检查方自己的 honest_shared 必须拒绝曲线外的对端公钥")
    except ValueError:
        check(True, f"{key}：检查方自己的 honest_shared 拒绝曲线外的对端公钥")
for key in ("x25519", "x448"):
    u = PP.probe(PP.GROUP_BY_NAME[key], "h2c", 7)["pub"]
    check(PP.EC.validate_montgomery_u(key, u)["status"] == "not_low_order" and len(u) == PP.EC.MONTGOMERY[key]["bytes"],
          f"{key} h2c 对照 u 不是低阶点")

# ---- 8. 模式与曲线族不匹配时拒绝
for g, mode in ((0x0017, "lowu"), (0x001D, "order2"), (0x001E, "offcurve")):
    try:
        PP.probe(g, mode)
        check(False, f"0x{g:04x} {mode} 应被拒绝")
    except ValueError:
        check(True, f"0x{g:04x} {mode} 被拒绝")

print(f"\n{'全部通过' if not FAIL else f'{len(FAIL)} 项失败'}")
sys.exit(1 if FAIL else 0)

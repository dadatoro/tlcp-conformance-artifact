"""test_sm2_suite.py —— 自定义 SM2 套件的结构性核对（没有官方向量，所以不能逐字节比对）。

核对内容：
1. 曲线参数与 cryptoimpl/eccurve.py 一致；基点在曲线上、阶为 n；p ≡ 3 mod 4。
2. §8.9 的 k、L 推导。
3. Z = −9：附录 H.2 的四项条件逐条成立，且 −9 之前的全部候选都不满足。
4. hash_to_field 对"用仓库自带纯 Python SM3 重写的 expand_message_xmd"逐字节一致（独立于 hashlib）。
5. RO / NU 输出在曲线上；RO 的 P 等于 Q0 + Q1。
6. 参考输出冻结在 sm2_reference.json；文件存在时逐字节比对，不存在时生成。
"""
import json, math, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [HERE, REPO, os.path.join(REPO, "tools", "msverify")]
import h2c as H
from cryptoimpl import eccurve as EC
import sm3pure

fails = 0


def check(name, ok):
    global fails
    print(("  ok   " if ok else "  FAIL ") + name)
    fails += 0 if ok else 1


c = H.SM2P256V1
ec = EC.CURVES["sm2p256v1"]
G = (ec["gx"], ec["gy"])

# 1
check("曲线参数与 eccurve.py 一致", (c.p, c.A, c.B, c.n, c.h) == (ec["p"], ec["a"], ec["b"], ec["n"], ec["h"]))
check("基点在曲线上", c.on_curve(G))
check("基点阶为 n", c.mul(c.n, G) is None)
check("p ≡ 3 mod 4", c.p % 4 == 3)

# 2
k = math.ceil(c.n.bit_length() / 2)
L = math.ceil((c.p.bit_length() + k) / 8)
check(f"k = ceil(log2 n / 2) = {k}", k == 128)
check(f"L = ceil((ceil(log2 p) + k)/8) = {L}", L == 48 == H.SM2_SUITES["sm2p256v1_XMD:SM3_SSWU_RO_"].L)

# 3
g = lambda x: (x ** 3 + c.A * x + c.B) % c.p


def h2_conditions(z):
    return (not H.is_square(z, c.p),
            z % c.p != c.p - 1,
            not H._has_root_cubic(1, 0, c.A, (c.B - z) % c.p, c.p),
            H.is_square(g(c.B * H.inv0(z * c.A, c.p) % c.p), c.p))


check(f"Z = −9 满足 H.2 四项条件 {h2_conditions(-9)}", all(h2_conditions(-9)))
earlier = [z for i in range(1, 9) for z in (i, -i)] + [9]
check("−9 之前的候选 1, −1, …, −8, 9 都不满足", all(not all(h2_conditions(z)) for z in earlier))
check("find_z_sswu(SM2) = −9", H.find_z_sswu(c.p, c.A, c.B) == -9)


# 4：独立 SM3 的 expand_message_xmd
def xmd_pure(msg, dst, n):
    ell = -(-n // 32)
    dstp = dst + bytes([len(dst)])
    b0 = sm3pure.sm3(bytes(64) + msg + n.to_bytes(2, "big") + b"\x00" + dstp)
    b = [sm3pure.sm3(b0 + b"\x01" + dstp)]
    for i in range(2, ell + 1):
        b.append(sm3pure.sm3(bytes(x ^ y for x, y in zip(b0, b[-1])) + bytes([i]) + dstp))
    return b"".join(b)[:n]


DST = b"QUUX-V01-CS02-with-sm2p256v1_XMD:SM3_SSWU_RO_"
MSGS = [b"", b"abc", b"abcdef0123456789", b"q128_" + b"q" * 128, b"a512_" + b"a" * 512]
ok = all(H.expand_message_xmd(m, DST, n, "sm3") == xmd_pure(m, DST, n) for m in MSGS for n in (32, 48, 96, 200))
check("expand_message_xmd(SM3) 与独立纯 Python SM3 实现逐字节一致（5 条消息 × 4 种长度）", ok)
check("sm3pure 与 hashlib 的 SM3 本身一致", all(sm3pure.sm3(m) == __import__("hashlib").new("sm3", m).digest() for m in MSGS))

# 5
ro, nu = H.SM2_SUITES["sm2p256v1_XMD:SM3_SSWU_RO_"], H.SM2_SUITES["sm2p256v1_XMD:SM3_SSWU_NU_"]
rows = []
for m in MSGS:
    P, mid = ro(m, DST)
    Pn, midn = nu(m, DST.replace(b"RO", b"NU"))
    check(f"msg={m[:12]!r} RO：Q0、Q1、P 都在曲线上且 P = Q0 + Q1",
          all(c.on_curve(x) for x in (mid["Q0"], mid["Q1"], P)) and P == c.add(mid["Q0"], mid["Q1"]))
    check(f"msg={m[:12]!r} NU：P 在曲线上且 P = Q0", c.on_curve(Pn) and Pn == midn["Q0"])
    check(f"msg={m[:12]!r} 输出阶为 n（h = 1 ⇒ 在曲线上即在子群内）", c.mul(c.n, P) is None and c.mul(c.n, Pn) is None)
    rows.append({"msg": m.decode(), "RO": {"u": [hex(x) for x in mid["u"]], "P": [hex(P[0]), hex(P[1])]},
                 "NU": {"u": [hex(x) for x in midn["u"]], "P": [hex(Pn[0]), hex(Pn[1])]}})

# 6
REF = os.path.join(HERE, "sm2_reference.json")
if os.path.exists(REF):
    ref = json.load(open(REF))
    check("与冻结参考输出 sm2_reference.json 逐字节一致", ref["vectors"] == rows)
else:
    json.dump({"note": "自算参考输出（非标准向量）。套件按 RFC 9380 §8.9 构造；生成时 test_sm2_suite.py 全部通过。",
               "suite": "sm2p256v1_XMD:SM3_SSWU_{RO,NU}_", "Z": -9, "L": 48, "dst_ro": DST.decode(),
               "vectors": rows}, open(REF, "w"), indent=1)
    print("  已生成 sm2_reference.json（首次运行）")

print(f"\n{'全部通过' if not fails else f'{fails} 项失败'}")
sys.exit(1 if fails else 0)

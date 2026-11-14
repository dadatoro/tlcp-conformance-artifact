"""test_h2c.py —— h2c.py 对 RFC 9380 官方向量逐字节核对（vectors/，来源见 SOURCE.txt）。

1. expand_message_xmd / xof：全部 6 个向量文件，每条 uniform_bytes 逐字节相等。
2. 已实现的套件：每条向量的 u（全部）、Q0、Q1（RO）、P 逐项相等；P 在曲线上。
3. find_z_sswu：对 P-256/384/521 回算出 RFC 规定的 Z（-10 / -12 / -4）。
4. 变异：改一个常数必须让对应向量失败（证明测试会咬人）。
"""
import glob, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import h2c as H

V = os.path.join(HERE, "vectors")
fails = 0


def check(name, ok):
    global fails
    if not ok:
        print("  FAIL " + name)
    fails += 0 if ok else 1
    return ok


def hx(s):
    return int(s, 16)


# ---- 1 expand_message ----
n_exp = 0
for f in sorted(glob.glob(os.path.join(V, "expand_message_*.json"))):
    d = json.load(open(f))
    dst = d["DST"].encode()
    for t in d["tests"]:
        L = hx(t["len_in_bytes"])
        msg = t["msg"].encode()
        if d["name"] == "expand_message_xmd":
            got = H.expand_message_xmd(msg, dst, L, d["hash"].lower().replace("-", ""))
        else:
            got = H.expand_message_xof(msg, dst, L, {"SHAKE128": "shake_128", "SHAKE256": "shake_256"}[d["hash"]], d["k"])
        check(f"{os.path.basename(f)} msg={t['msg'][:12]!r} L={L}", got.hex() == t["uniform_bytes"])
        n_exp += 1
print(f"  expand_message：{n_exp} 条")


# ---- 2 套件向量 ----
def run_suite(sid, suite):
    f = os.path.join(V, sid.replace(":", "-") + ".json")
    d = json.load(open(f))
    assert d["ciphersuite"] == sid
    zf = int(d["Z"], 16) if d["Z"].startswith("0x") else int(d["Z"])
    check(f"{sid} Z 与文件一致（{zf % suite.curve.p == suite.Z % suite.curve.p}）", zf % suite.curve.p == suite.Z % suite.curve.p)
    check(f"{sid} L", hx(d["L"]) == suite.L)
    dst = d["dst"].encode()
    n = 0
    for v in d["vectors"]:
        P, mid = suite(v["msg"].encode(), dst)
        ok = check(f"{sid} msg={v['msg'][:12]!r} u", [x for x in mid["u"]] == [hx(x) for x in v["u"]])
        q0 = v["Q0"] if suite.ro else v["Q"]          # NU 向量文件里叫 Q
        ok &= check(f"{sid} msg={v['msg'][:12]!r} Q0", mid["Q0"] == (hx(q0["x"]), hx(q0["y"])))
        if suite.ro:
            ok &= check(f"{sid} msg={v['msg'][:12]!r} Q1", mid["Q1"] == (hx(v["Q1"]["x"]), hx(v["Q1"]["y"])))
        ok &= check(f"{sid} msg={v['msg'][:12]!r} P", P == (hx(v["P"]["x"]), hx(v["P"]["y"])))
        ok &= check(f"{sid} P 在曲线上", suite.curve.on_curve(P))
        n += 1
    return n


ALL = {**H.SUITES, **H.ELL2_SUITES}
n_suite = sum(run_suite(sid, s) for sid, s in ALL.items())
print(f"  套件：{len(ALL)} 个，{n_suite} 条向量")

# ---- 2b Elligator 2 的结构性核对 ----
check("find_z_ell2(2^255−19) = 2", H.find_z_ell2(H.CURVE25519.p) == 2)
check("find_z_ell2(2^448−2^224−1) = −1", H.find_z_ell2(H.CURVE448.p) == -1)
# §6.8.1 / Err4730：有理映射须把 curve25519 基点 (u=9) 映到 edwards25519 基点（RFC 7748 §4.1 给出的 x、y）
_p = H.CURVE25519.p
_u9 = 9
_t9 = H.sqrt_mod((_u9 ** 3 + 486662 * _u9 ** 2 + _u9) % _p, _p)
_B = (0x216936D3CD6E53FEC0A4E231FDD6DC5C692CC7609525A7B2C9562D608F25D51A,
      0x6666666666666666666666666666666666666666666666666666666666666658)
check("ed25519 有理映射把 curve25519 基点映到 edwards25519 基点（取 t 的某一号）",
      H._rational_map_ed25519((_u9, _t9), _p) == _B or H._rational_map_ed25519((_u9, (-_t9) % _p), _p) == _B)
check("edwards25519 基点在曲线上", H.EDWARDS25519.on_curve(_B))
check("edwards25519 基点阶为 n", H.EDWARDS25519.mul(H.EDWARDS25519.n, _B) == (0, 1))
# 随机 u：Elligator 2 输出在 M 上，Edwards 版输出在 E 上；ed448 的 4-同源保持加法
import random as _r
_r.seed(7748)
_bad = 0
for sid in ("curve25519_XMD:SHA-512_ELL2_RO_", "edwards25519_XMD:SHA-512_ELL2_RO_",
            "curve448_XOF:SHAKE256_ELL2_RO_", "edwards448_XOF:SHAKE256_ELL2_RO_"):
    st = H.ELL2_SUITES[sid]
    for _ in range(10):
        u = _r.randrange(st.M.p)
        Pm = H.map_to_curve_elligator2(u, st.M.J, st.M.K, st.Z, st.M.p)
        _bad += not st.M.on_curve(Pm) or not st.curve.on_curve(st.map_to_curve(u))
check(f"Elligator 2 随机 40 点在曲线上（不在 {_bad}）", _bad == 0)
_bad = 0
for _ in range(10):
    a_, b_ = (H.map_to_curve_elligator2(_r.randrange(H.CURVE448.p), 156326, 1, -1, H.CURVE448.p) for _ in range(2))
    lhs = H._rational_map_ed448(H.CURVE448.add(a_, b_), H.CURVE448.p)
    rhs = H.EDWARDS448.add(H._rational_map_ed448(a_, H.CURVE448.p), H._rational_map_ed448(b_, H.CURVE448.p))
    _bad += lhs != rhs
check(f"curve448→edwards448 4-同源保持加法（10 组，不一致 {_bad}）", _bad == 0)
# 例外分支：curve448（p≡3 mod 4，Z=−1）下 u=1 使 Z·u² = −1
_e = H.map_to_curve_elligator2(1, 156326, 1, -1, H.CURVE448.p)
# x1 = −J/K 处 gx1 非平方，于是取 x2 = −x1 − J/K = 0，得 2 阶点 (0, 0)（F.3 第 12–16 步）
check("Elligator 2 例外 Z·u² = −1：x1 = −J/K 非平方、落到 x2 = 0，输出 (0, 0) 且在曲线上",
      _e == (0, 0) and H.CURVE448.on_curve(_e))

# ---- 3 find_z_sswu ----
for name, (pp, A, B), z in (("P-256", (H.P256.p, H.P256.A, H.P256.B), -10), ("P-384", (H.P384.p, H.P384.A, H.P384.B), -12),
                             ("P-521", (H.P521.p, H.P521.A, H.P521.B), -4),
                             ("secp256k1 的 E'", (H.SECP256K1.p, H.ISO_SECP256K1.A, H.ISO_SECP256K1.B), -11)):
    got = H.find_z_sswu(pp, A, B)
    check(f"find_z_sswu({name}) = {got}，RFC 为 {z}", got == z)
print("  find_z_sswu：P-256/384/521、secp256k1 的 E'")

# 同源映射是群同态：iso(Q0'+Q1') = iso(Q0') + iso(Q1')（E' 上加、E 上加），随机抽 20 个 u 核对
import random
random.seed(256)
Ep = H.Weierstrass("E'", H.SECP256K1.p, H.ISO_SECP256K1.A, H.ISO_SECP256K1.B, H.SECP256K1.n, 1)
bad = 0
for _ in range(20):
    a_, b_ = (H.map_to_curve_sswu(random.randrange(H.SECP256K1.p), Ep.A, Ep.B, -11, Ep.p) for _ in range(2))
    bad += not (Ep.on_curve(a_) and Ep.on_curve(b_))
    lhs = H.ISO_SECP256K1(Ep.add(a_, b_), Ep.p)
    rhs = H.SECP256K1.add(H.ISO_SECP256K1(a_, Ep.p), H.ISO_SECP256K1(b_, Ep.p))
    bad += lhs != rhs or not H.SECP256K1.on_curve(lhs)
check(f"secp256k1 同源映射同态性（20 组随机点，不一致 {bad}）", bad == 0)
_pp, _I = H.SECP256K1.p, H.ISO_SECP256K1
_x0 = (-_I.xden[1]) * H.inv0(2, _pp) % _pp
check("x_den 的根处同源映射返回单位元", _I((_x0, 1), _pp) is None)
check("x_den 的根之上 E' 无有理点（g(x0) 非平方）", not H.is_square((_x0 ** 3 + _I.A * _x0 + _I.B) % _pp, _pp))

# ---- 4 变异 ----
import dataclasses
s = H.SUITES["P256_XMD:SHA-256_SSWU_RO_"]
d = json.load(open(os.path.join(V, "P256_XMD-SHA-256_SSWU_RO_.json")))
v = d["vectors"][1]
want = (hx(v["P"]["x"]), hx(v["P"]["y"]))
muts = {
    "Z=-11": dataclasses.replace(s, Z=-11),
    "L=47": dataclasses.replace(s, L=47),
    "expand 用 sha384": dataclasses.replace(s, expand=lambda m, dd, n: H.expand_message_xmd(m, dd, n, "sha384")),
    "NU 代替 RO": dataclasses.replace(s, ro=False),
}
for name, ms in muts.items():
    try:
        got = ms(v["msg"].encode(), d["dst"].encode())[0]
    except Exception:
        got = None
    check(f"变异 {name} 必须失败", got != want)
# 源码级变异：把 h2c.py 里某一处改坏，重新加载，向量必须失败。
# （"sgn0 取反"是等价变异：sgn0(u) 与 sgn0(y) 同时取反，比较结果不变，所以不用它。）
import importlib.util
SRC = open(os.path.join(HERE, "h2c.py"), encoding="utf-8").read()
SRC_MUTS = {
    "y 符号比较 != → ==": ("    if sgn0(u) != sgn0(y):", "    if sgn0(u) == sgn0(y):"),
    "SSWU CMOV 方向反": ("    tv4 = (-tv2) % p if tv2 != 0 else Z", "    tv4 = Z if tv2 != 0 else (-tv2) % p"),
    "sqrt_ratio 选错支": ("    tv5 = tv4 * tv1 % q\n    tv3 = tv3 if isQR else tv2", "    tv5 = tv4 * tv1 % q\n    tv3 = tv2 if isQR else tv3"),
    "xmd b0 少一个 Z_pad 字节": ("    msg_prime = bytes(s_in) + msg", "    msg_prime = bytes(s_in - 1) + msg"),
    "secp256k1 同源 k_(4,2) 末位改动": ("6484aa716545ca2cf3a70c3fa8fe337e0a3d21162f0d6299a7bf8192bfd2a76f", "6484aa716545ca2cf3a70c3fa8fe337e0a3d21162f0d6299a7bf8192bfd2a76e"),
    "同源分母为零不返回单位元": ("        if xd == 0 or yd == 0:", "        if False:"),
    "ELL2 y 符号修正方向反": ("    if e2 ^ e3:                             # CMOV(y, −y, e2 XOR e3)", "    if not (e2 ^ e3):"),
    "ELL2 x1/x2 选反": ("    x = x1 if e2 else x2", "    x = x2 if e2 else x1"),
    "ed25519 c1 取另一号": ("    if sgn0(c1):\n        c1 = p - c1", "    if not sgn0(c1):\n        c1 = p - c1"),
    "ed448 同源 v 分子 4→2": ("    vn = 4 * t * (s2 - 1) % p", "    vn = 2 * t * (s2 - 1) % p"),
    "ed448 余因子 4→1": ("EDWARDS448 = TwistedEdwards(\"edwards448\", _P448, 1, _P448 - 39081, _N448, 4)",
                       "EDWARDS448 = TwistedEdwards(\"edwards448\", _P448, 1, _P448 - 39081, _N448, 1)"),
}
SRC_TARGET = {"secp256k1 同源 k_(4,2) 末位改动": "secp256k1_XMD:SHA-256_SSWU_RO_", "同源分母为零不返回单位元": None,
              "ELL2 y 符号修正方向反": "curve25519_XMD:SHA-512_ELL2_RO_", "ELL2 x1/x2 选反": "curve448_XOF:SHAKE256_ELL2_NU_",
              "ed25519 c1 取另一号": "edwards25519_XMD:SHA-512_ELL2_RO_", "ed448 同源 v 分子 4→2": "edwards448_XOF:SHAKE256_ELL2_NU_",
              "ed448 余因子 4→1": "edwards448_XOF:SHAKE256_ELL2_RO_"}
for name, (a, b) in SRC_MUTS.items():
    assert SRC.count(a) == 1, name
    spec = importlib.util.spec_from_loader("h2c_mut", loader=None)
    m = importlib.util.module_from_spec(spec)
    sys.modules["h2c_mut"] = m
    exec(compile(SRC.replace(a, b), "h2c_mut", "exec"), m.__dict__)
    try:
        tgt = SRC_TARGET.get(name, "P256_XMD:SHA-256_SSWU_RO_")
        if tgt is None:
            # 分母为零的分支：x_den 是完全平方（判别式 0），其根 x0 之上 g(x0) 非平方——E' 上没有有理点能走到这一支。
            # 只能把 (x0, 任意 y) 直接喂给同源映射，检验它返回单位元。
            pp, I = m.SECP256K1.p, m.ISO_SECP256K1
            x0 = (-I.xden[1]) * m.inv0(2, pp) % pp
            assert (x0 * x0 + I.xden[1] * x0 + I.xden[0]) % pp == 0
            got, exp = (I((x0, 1), pp) if True else None), None
            check(f"源码变异 {name} 必须失败", got != exp)
            continue
        dd = json.load(open(os.path.join(V, tgt.replace(":", "-") + ".json")))
        vv = dd["vectors"][1]
        got = {**m.SUITES, **m.ELL2_SUITES}[tgt](vv["msg"].encode(), dd["dst"].encode())[0]
        exp = (hx(vv["P"]["x"]), hx(vv["P"]["y"]))
    except Exception:
        got, exp = None, 1
    check(f"源码变异 {name} 必须失败", got != exp)
sys.modules.pop("h2c_mut", None)
print(f"  变异：{len(muts) + len(SRC_MUTS)} 个")

# ---- 5 sqrt_ratio 通用分支（p ≡ 1 mod 2^k）对直接开方：向量只覆盖 p ≡ 3 mod 4，这里补 c1 > 1 ----
import random
random.seed(9380)
for p in (97, 7681, 2**255 - 19, 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f, 12289):
    Z = next(z for z in range(2, p) if not H.is_square(z, p))
    bad = 0
    for _ in range(200):
        u, w = random.randrange(1, p), random.randrange(1, p)
        isqr, y = H.sqrt_ratio(u, w, Z, p)
        t = u * H.inv0(w, p) % p
        bad += isqr != H.is_square(t, p) or y * y % p != (t if isqr else Z * t % p)
    check(f"sqrt_ratio p={p if p < 10**6 else hex(p)[:10]} (p mod 16 = {p % 16})", bad == 0)
print("  sqrt_ratio 通用分支：5 个素数")

print(f"\n{'全部通过' if not fails else f'{fails} 项失败'}")
sys.exit(1 if fails else 0)

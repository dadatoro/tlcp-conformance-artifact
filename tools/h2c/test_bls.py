"""test_bls.py —— BLS12-381 G1/G2 套件对官方向量逐项核对 + 结构性核对。

1. 官方向量（vectors/BLS12381G{1,2}_*）：u、Q0、Q1、P 逐项相等（G2 的域元按 "a,b" 解析）。
2. 同源常数：从 RFC 9380 文本（可选，/tmp 或 vectors/ 旁的 rfc9380.txt）独立再提取一次，与源码常数逐个比对。
3. 同源映射是群同态（G1、G2 各 10 组随机点）；输出点阶为 r（余因子清除落入素数阶子群）。
4. GF(p²)：sqrt_ratio_F 对直接判据（is_square + 开方验证）随机核对；sgn0 的 m=2 定义。
5. 源码变异：G2 的 Z、sgn0、h_eff 各改一处，官方向量必须失败。
"""
import glob, importlib.util, json, os, random, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import h2c as H

V = os.path.join(HERE, "vectors")
fails = 0


def check(name, ok):
    global fails
    print(("  ok   " if ok else "  FAIL ") + name)
    fails += 0 if ok else 1
    return ok


def fe(s, m):
    """向量文件里的域元：m=1 是 "0x…"，m=2 是 "0x…,0x…"。"""
    parts = s.split(",")
    return int(parts[0], 16) if m == 1 else (int(parts[0], 16), int(parts[1], 16))


def pt(d, m):
    return (fe(d["x"], m), fe(d["y"], m))


# ---- 1 官方向量 ----
n = 0
for sid, suite in H.BLS_SUITES.items():
    d = json.load(open(os.path.join(V, sid.replace(":", "-") + ".json")))
    m = int(d["field"]["m"], 16)
    dst = d["dst"].encode()
    for v in d["vectors"]:
        P, mid = suite(v["msg"].encode(), dst)
        ok = mid["u"] == [fe(x, m) for x in v["u"]]
        ok &= mid["Q0"] == pt(v["Q0"] if suite.ro else v["Q"], m)
        if suite.ro:
            ok &= mid["Q1"] == pt(v["Q1"], m)
        ok &= P == pt(v["P"], m)
        check(f"{sid} msg={v['msg'][:12]!r} u/Q0/Q1/P", ok)
        n += 1
print(f"  向量：4 个套件，{n} 条")

# ---- 2 同源常数独立再提取 ----
RFC = next((p for p in ("/tmp/rfc9380.txt", os.path.join(HERE, "rfc9380.txt")) if os.path.exists(p)), None)
if RFC:
    t = open(RFC, encoding="utf-8", errors="replace").read()

    def body(a, b):
        i = t.index(a, t.index(a) + 1)
        j = t.index(b, i + len(a))
        return "\n".join(l for l in t[i:j].split("\n") if "[Page " not in l and not l.startswith("RFC 9380") and "\x0c" not in l)

    def consts(s):
        out = {}
        for mm in re.finditer(r"k_\((\d+),(\d+)\)\s*=\s*((?:0x)?[0-9a-fA-F]+(?:\s*\n\s*[0-9a-fA-F]+)*(?:\s*\*\s*I)?(?:\s*\+\s*(?:0x)?[0-9a-fA-F]+(?:\s*\n\s*[0-9a-fA-F]+)*\s*\*\s*I)?)", s):
            out[(int(mm.group(1)), int(mm.group(2)))] = re.sub(r"\s", "", mm.group(3))
        return out

    g1 = consts(body("E.2.  11-Isogeny Map for BLS12-381 G1", "E.3.  3-Isogeny Map for BLS12-381 G2"))
    g2 = consts(body("E.3.  3-Isogeny Map for BLS12-381 G2", "Appendix F."))
    I1 = H.ISO_BLS12381_G1
    tab1 = {1: I1.xnum, 2: I1.xden, 3: I1.ynum, 4: I1.yden}
    bad = [k for k, v in g1.items() if tab1[k[0]][k[1]] != int(v, 16)]
    check(f"G1 同源常数 {len(g1)} 个与 RFC 文本一致（不一致 {bad}）", len(g1) == 53 and not bad)

    def parse2(s):
        a = b = "0"
        for term in s.split("+"):
            if term.endswith("*I"):
                b = term[:-2]
            else:
                a = term
        return (int(a, 16) % H._P_BLS, int(b, 16) % H._P_BLS)

    I2 = H.ISO_BLS12381_G2
    tab2 = {1: I2.xnum, 2: I2.xden, 3: I2.ynum, 4: I2.yden}
    bad = [k for k, v in g2.items() if tab2[k[0]][k[1]] != parse2(v)]
    check(f"G2 同源常数 {len(g2)} 个与 RFC 文本一致（不一致 {bad}）", len(g2) == 13 and not bad)
else:
    print("  skip 同源常数再提取（没有 rfc9380.txt）")

# ---- 3 同态性与阶 ----
random.seed(12381)
p = H._P_BLS
Ep1 = H.Weierstrass("E1'", p, H.ISO_BLS12381_G1.A, H.ISO_BLS12381_G1.B, 0, 1)
bad = 0
for _ in range(10):
    a_, b_ = (H.map_to_curve_sswu(random.randrange(p), Ep1.A, Ep1.B, 11, p) for _ in range(2))
    bad += not Ep1.on_curve(a_) or H.ISO_BLS12381_G1(Ep1.add(a_, b_), p) != H.BLS12381_G1.add(H.ISO_BLS12381_G1(a_, p), H.ISO_BLS12381_G1(b_, p))
check(f"G1 11-同源保持加法（10 组，不一致 {bad}）", bad == 0)
F = H.FP2_BLS
Ep2 = H.WeierstrassF("E2'", F, H.ISO_BLS12381_G2.A, H.ISO_BLS12381_G2.B, 0, 1)
bad = 0
for _ in range(10):
    a_, b_ = (H.map_to_curve_sswu_F(F.el(random.randrange(p), random.randrange(p)), Ep2.A, Ep2.B, H.Z_G2, F) for _ in range(2))
    bad += not Ep2.on_curve(a_) or H.ISO_BLS12381_G2(Ep2.add(a_, b_)) != H.BLS12381_G2.add(H.ISO_BLS12381_G2(a_), H.ISO_BLS12381_G2(b_))
check(f"G2 3-同源保持加法（10 组，不一致 {bad}）", bad == 0)
for sid in ("BLS12381G1_XMD:SHA-256_SSWU_RO_", "BLS12381G2_XMD:SHA-256_SSWU_NU_"):
    s = H.BLS_SUITES[sid]
    P, mid = s(b"order-check", b"TEST-DST-order_")
    Q = mid["Q0"]
    check(f"{sid[:10]} 清余因子前 Q0 在曲线上、清后 P 阶为 r", s.curve.on_curve(Q) and s.curve.on_curve(P) and s.curve.mul(H._R_BLS, P) is None)
    check(f"{sid[:10]} 清余因子前 Q0 阶不整除 r（即余因子确实非平凡）", s.curve.mul(H._R_BLS, Q) is not None)

# ---- 4 GF(p²) 原语 ----
bad = 0
for _ in range(40):
    u, v = F.el(random.randrange(p), random.randrange(p)), F.el(random.randrange(1, p), random.randrange(p))
    isqr, y = H.sqrt_ratio_F(u, v, H.Z_G2, F)
    t = F.mul(u, F.inv0(v))
    bad += isqr != F.is_square(t) or F.sqr(y) != (t if isqr else F.mul(H.Z_G2, t))
check(f"GF(p²) sqrt_ratio_F 对直接判据（40 组，不一致 {bad}）", bad == 0)
check("GF(p²) Z = −(2+I) 非平方", not F.is_square(H.Z_G2))
check("GF(p²) p² ≡ 9 mod 16（RFC 对该域给出的特例条件）", F.q % 16 == 9)
check("sgn0 m=2：(0, 1)→1，(2, 1)→0，(1, 0)→1，(0, 0)→0",
      (F.sgn0((0, 1)), F.sgn0((2, 1)), F.sgn0((1, 0)), F.sgn0((0, 0))) == (1, 0, 1, 0))
x = F.el(random.randrange(1, p), random.randrange(p))
check("GF(p²) inv0 正确", F.mul(x, F.inv0(x)) == F.one and F.inv0(F.zero) == F.zero)
check("GF(p²) I² = −1", F.mul((0, 1), (0, 1)) == F.el(-1))

# ---- 5 源码变异 ----
SRC = open(os.path.join(HERE, "h2c.py"), encoding="utf-8").read()
MUTS = {
    "G2 Z = −(2+I) → −(2+2I)": ("Z_G2 = FP2_BLS.el(-2, -1)", "Z_G2 = FP2_BLS.el(-2, -2)", "BLS12381G2_XMD:SHA-256_SSWU_NU_"),
    "sgn0 m=2 忽略第二分量": ("        return s0 | (int(z0) & (x[1] & 1))", "        return s0", "BLS12381G2_XMD:SHA-256_SSWU_RO_"),
    "G2 h_eff 末位改动": ("f6a359894c0adebbf6b4e8020005aaa95551", "f6a359894c0adebbf6b4e8020005aaa95550", "BLS12381G2_XMD:SHA-256_SSWU_RO_"),
    "G1 h_eff 末位改动": ("H_EFF_G1 = 0xd201000000010001", "H_EFF_G1 = 0xd201000000010000", "BLS12381G1_XMD:SHA-256_SSWU_RO_"),
    "G1 Z 11 → 10": ("BLS12381_G1, 11, 64, _xmd(\"sha256\"), True, ISO_BLS12381_G1)", "BLS12381_G1, 10, 64, _xmd(\"sha256\"), True, ISO_BLS12381_G1)", "BLS12381G1_XMD:SHA-256_SSWU_RO_"),
    "G2 同源 x_den 不首一": ("        return F.add(acc, xp) if monic else acc", "        return acc", "BLS12381G2_XMD:SHA-256_SSWU_NU_"),
}
for name, (a, b, sid) in MUTS.items():
    assert SRC.count(a) == 1, name
    spec = importlib.util.spec_from_loader("h2c_mut", loader=None)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["h2c_mut"] = mod
    exec(compile(SRC.replace(a, b), "h2c_mut", "exec"), mod.__dict__)
    d = json.load(open(os.path.join(V, sid.replace(":", "-") + ".json")))
    m = int(d["field"]["m"], 16)
    v = d["vectors"][1]
    if name.startswith("sgn0 m=2"):
        # 该分支只在 x_0 == 0 时起作用，随机向量命中它的概率是 1/p——向量永远测不到，只能用直接单测当预言机
        check(f"源码变异 {name} 必须失败（预言机：sgn0((0,1)) 应为 1）", mod.FP2_BLS.sgn0((0, 1)) != 1)
        continue
    try:
        got = mod.BLS_SUITES[sid](v["msg"].encode(), d["dst"].encode())[0]
    except Exception:
        got = None
    check(f"源码变异 {name} 必须失败", got != pt(v["P"], m))
sys.modules.pop("h2c_mut", None)
print(f"  变异：{len(MUTS)} 个")

print(f"\n{'全部通过' if not fails else f'{fails} 项失败'}")
sys.exit(1 if fails else 0)

"""test_kreuse_ecdsa.py —— kreuse_ecdsa 内核的核对（纯计算，不依赖 pcap）。

1. verify 对 OpenSSL：用 cryptography 在 P-256/384/521、secp256k1 上签真实消息，本模块验签必须全过；
   改一位必须不过；低 s 规范化后的 (r, n−s) 也必须过。
2. sign_with_k 自洽：本模块签的，cryptography（OpenSSL 后端）必须验过（P 曲线）。
3. 复用判定：同 d 同 k 两条不同消息 → k_reuse_key_recovered，恢复出的 d 等于真 d；
   其中一条 s 被规范化为 n−s → 仍恢复成功（符号歧义处理）；
   不同 d 同 k → k_shared_across_keys 且不出私钥；同签名同原文两次 → identical_signature；
   各自独立 k → 无结论；验签失败的签名不入桶。
4. 变异：改恢复式、改分桶键、去掉符号歧义处理，对应用例必须失败。
"""
import importlib.util, os, random, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import kreuse_ecdsa as KE
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.exceptions import InvalidSignature

fails = 0


def check(name, ok):
    global fails
    print(("  ok   " if ok else "  FAIL ") + name)
    fails += 0 if ok else 1


CURVES = {"secp256r1": (ec.SECP256R1(), "sha256"), "secp384r1": (ec.SECP384R1(), "sha384"),
          "secp521r1": (ec.SECP521R1(), "sha512"), "secp256k1": (ec.SECP256K1(), "sha256")}
HASHES = {"sha256": hashes.SHA256(), "sha384": hashes.SHA384(), "sha512": hashes.SHA512()}
random.seed(186)


def pub_of(priv):
    nums = priv.public_key().public_numbers()
    return (nums.x, nums.y)


# ---- 1 verify 对 OpenSSL ----
for ck, (crv, hn) in CURVES.items():
    priv = ec.generate_private_key(crv)
    pub = pub_of(priv)
    n = KE._curve(ck)["n"]
    good = bad = lows = 0
    for _ in range(5):
        msg = random.randbytes(random.randrange(0, 200))
        r, s = decode_dss_signature(priv.sign(msg, ec.ECDSA(HASHES[hn])))
        good += KE.verify(ck, pub, hn, msg, r, s)
        bad += not KE.verify(ck, pub, hn, msg + b"x", r, s)
        lows += KE.verify(ck, pub, hn, msg, r, (-s) % n)
    check(f"{ck}/{hn}：OpenSSL 签的 5 条本模块验过 {good}/5，改原文不过 {bad}/5，(r, n−s) 也过 {lows}/5", good == bad == lows == 5)

# ---- 2 sign_with_k → OpenSSL 验 ----
for ck in ("secp256r1", "secp384r1", "secp521r1", "secp256k1"):
    crv, hn = CURVES[ck]
    C = KE._curve(ck)
    d = random.randrange(1, C["n"])
    priv = ec.derive_private_key(d, crv)
    msg = b"sign_with_k self-check"
    r, s = KE.sign_with_k(ck, d, hn, msg, random.randrange(1, C["n"]))
    try:
        priv.public_key().verify(encode_dss_signature(r, s), msg, ec.ECDSA(HASHES[hn]))
        ok = True
    except InvalidSignature:
        ok = False
    check(f"{ck}：本模块 sign_with_k 的签名 OpenSSL 验过", ok)

# ---- 3 复用判定 ----
ck, hn = "secp256r1", "sha256"
C = KE._curve(ck)
n, G = C["n"], (C["gx"], C["gy"])
d = random.randrange(1, n)
pub = KE._mul(C, d, G)
k = random.randrange(1, n)
m1, m2, m3 = b"ServerKeyExchange #1", b"ServerKeyExchange #2", b"ServerKeyExchange #3"
r1, s1 = KE.sign_with_k(ck, d, hn, m1, k)
r2, s2 = KE.sign_with_k(ck, d, hn, m2, k)
check("同 k 两条签名 r 相同（ECDSA 的 r 不含 e）", r1 == r2)
rec = lambda m, r, s, w: {**KE.signature_record(ck, pub, hn, m, r, s), "where": w}
F = KE.find_reuse([rec(m1, r1, s1, "a"), rec(m2, r2, s2, "b")])
check(f"同 d 同 k → {F[0]['status'] if F else None}，d 恢复正确", F and F[0]["status"] == KE.REUSE_SAME_KEY and F[0]["_d"] == d
      and F[0]["check"]["independent"] == "match")
# 低 s 规范化：第二条用 n − s2
F = KE.find_reuse([rec(m1, r1, s1, "a"), rec(m2, r2, (-s2) % n, "b")])
check(f"第二条 s 被规范化为 n−s → 仍恢复（{F[0]['status'] if F else None}）", F and F[0]["status"] == KE.REUSE_SAME_KEY and F[0]["_d"] == d)
# 不同 d 同 k
d2 = random.randrange(1, n); pub2 = KE._mul(C, d2, G)
r3, s3 = KE.sign_with_k(ck, d2, hn, m3, k)
F = KE.find_reuse([rec(m1, r1, s1, "a"), {**KE.signature_record(ck, pub2, hn, m3, r3, s3), "where": "c"}])
check(f"不同 d 同 k → {[f['status'] for f in F]}，不出私钥", [f["status"] for f in F] == [KE.SHARED_K_CROSS_KEY] and not any("_d" in f for f in F))
# 重放
F = KE.find_reuse([rec(m1, r1, s1, "a"), rec(m1, r1, s1, "a2")])
check(f"同签名同原文两次 → {[f['status'] for f in F]}", [f["status"] for f in F] == [KE.REPLAY])
# 独立 k
r4, s4 = KE.sign_with_k(ck, d, hn, m2, random.randrange(1, n))
F = KE.find_reuse([rec(m1, r1, s1, "a"), rec(m2, r4, s4, "b")])
check("各自独立 k → 无结论", F == [])
# 验签失败不入桶
bad = rec(m2, r2, s2 ^ 1, "b")
check("s 翻一位 → valid=False、x1=None（不入桶）", bad["valid"] is False and bad["x1"] is None)
F = KE.find_reuse([rec(m1, r1, s1, "a"), bad])
check("与验签失败的同 k 签名合扫 → 无结论（不拿不可信的 r 入桶）", F == [])
# P-384 / secp256k1 也走一遍恢复
for ck2, hn2 in (("secp384r1", "sha384"), ("secp256k1", "sha256"), ("secp521r1", "sha512")):
    C2 = KE._curve(ck2); n2 = C2["n"]; G2 = (C2["gx"], C2["gy"])
    dd = random.randrange(1, n2); pp = KE._mul(C2, dd, G2); kk = random.randrange(1, n2)
    ra, sa = KE.sign_with_k(ck2, dd, hn2, m1, kk); rb, sb = KE.sign_with_k(ck2, dd, hn2, m2, kk)
    F = KE.find_reuse([{**KE.signature_record(ck2, pp, hn2, m1, ra, sa), "where": "a"},
                       {**KE.signature_record(ck2, pp, hn2, m2, rb, sb), "where": "b"}])
    check(f"{ck2}：同 k 恢复 d 正确，独立复核 {F[0]['check']['independent'] if F else None}",
          F and F[0]["status"] == KE.REUSE_SAME_KEY and F[0]["_d"] == dd and F[0]["check"]["independent"] == "match")

# ---- 4 变异 ----
SRC = open(os.path.join(HERE, "kreuse_ecdsa.py"), encoding="utf-8").read()
MUTS = {
    "恢复式 d 用 e2": ("        d = (s1 * k - e1) * pow(r, -1, n) % n", "        d = (s1 * k - e2) * pow(r, -1, n) % n"),
    "去掉 s 符号歧义处理": ("    for s2x in (s2, (-s2) % n):", "    for s2x in (s2,):"),
    "分桶键用 s 而非 r": ('        rec["x1"] = r                  # ECDSA：r 本身就是分桶键', '        rec["x1"] = s'),
    "验签不过也入桶": ('        rec["x1"] = None\n        rec["fail_step"]', '        rec["x1"] = r\n        rec["fail_step"]'),
}
cases = {
    "恢复式 d 用 e2": lambda M: (lambda F: not (F and F[0]["status"] == KE.REUSE_SAME_KEY and F[0].get("_d") == d))(
        M.find_reuse([{**M.signature_record(ck, pub, hn, m1, r1, s1), "where": "a"}, {**M.signature_record(ck, pub, hn, m2, r2, s2), "where": "b"}])),
    "去掉 s 符号歧义处理": lambda M: (lambda F: not (F and F[0]["status"] == KE.REUSE_SAME_KEY))(
        M.find_reuse([{**M.signature_record(ck, pub, hn, m1, r1, s1), "where": "a"}, {**M.signature_record(ck, pub, hn, m2, r2, (-s2) % n), "where": "b"}])),
    "分桶键用 s 而非 r": lambda M: M.find_reuse([{**M.signature_record(ck, pub, hn, m1, r1, s1), "where": "a"}, {**M.signature_record(ck, pub, hn, m2, r2, s2), "where": "b"}]) == [],
    "验签不过也入桶": lambda M: M.find_reuse([{**M.signature_record(ck, pub, hn, m1, r1, s1), "where": "a"}, {**M.signature_record(ck, pub, hn, m2, r2, s2 ^ 1), "where": "b"}]) != [],
}
for name, (a, b) in MUTS.items():
    assert SRC.count(a) == 1, name
    spec = importlib.util.spec_from_loader("ke_mut", loader=None)
    M = importlib.util.module_from_spec(spec); sys.modules["ke_mut"] = M
    M.__file__ = os.path.join(HERE, "kreuse_ecdsa.py")
    exec(compile(SRC.replace(a, b), "ke_mut", "exec"), M.__dict__)
    try:
        broken = cases[name](M)
    except Exception:
        broken = True
    check(f"源码变异 {name} 必须改变结论", broken)
sys.modules.pop("ke_mut", None)

print(f"\n{'全部通过' if not fails else f'{fails} 项失败'}")
sys.exit(1 if fails else 0)

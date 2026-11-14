#!/usr/bin/env python3
"""test_cryptopure.py —— 纯 Python SM3/SM4 与后端切换的门禁（verify.py T24 调用）。

    python3 test_cryptopure.py          # 快速（约 2 s）
    python3 test_cryptopure.py --slow   # 另跑 GB/T 32907 附录 A 示例 2（100 万次迭代，约 40 s）

三类断言，证据独立性由强到弱：
  KAT  —— 国标 / RFC 附录的已知答案（外部权威，L2）；
  DIFF —— 与 OpenSSL 随机差分（独立实现比对，L1；只作旁证）；
  MUT  —— 把实现改坏一处，KAT 必须变红（证明 KAT 真的守得住，L3）；
  WIRE —— 验证链默认确实走纯 Python，而不是"写了但没接上"。
"""
from __future__ import annotations
import os
import sys
import hashlib
import hmac

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
os.environ.setdefault("MSVERIFY_CRYPTO", "pure")

import sm3pure as S3   # noqa: E402
import sm4pure as S4   # noqa: E402

FAILS: list = []


def check(cond, msg):
    print(("  ok   " if cond else "  FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


def kat_sm3(mod=S3):
    return all(mod.sm3(m).hex() == h for m, h in S3.KAT)


def kat_sm4(mod=S4):
    c = mod.SM4(S4.KAT_KEY)
    g, H = S4.GCM_KAT, bytes.fromhex
    try:
        gcm = mod.gcm_decrypt(H(g["key"]), H(g["iv"]), H(g["ct"]), H(g["tag"]), H(g["aad"])) == H(g["pt"])
    except ValueError:
        gcm = False
    return (c.encrypt_block(S4.KAT_KEY).hex() == S4.KAT_ONCE
            and c.decrypt_block(bytes.fromhex(S4.KAT_ONCE)) == S4.KAT_KEY and gcm)


def test_kat(slow: bool):
    print("[KAT]")
    check(kat_sm3(), "SM3：GB/T 32905—2016 附录 A 示例 1（abc）与示例 2（512 比特）")
    check(kat_sm4(), "SM4：GB/T 32907—2016 附录 A 示例 1（加密+解密）+ SM4-GCM RFC 8998 附录 A.2")
    g, H = S4.GCM_KAT, bytes.fromhex
    tampered = bytearray(H(g["tag"])); tampered[0] ^= 1
    try:
        S4.gcm_decrypt(H(g["key"]), H(g["iv"]), H(g["ct"]), bytes(tampered), H(g["aad"]))
        rej = False
    except ValueError:
        rej = True
    check(rej, "SM4-GCM：标签翻 1 比特必须拒绝")
    if slow:
        c, x = S4.SM4(S4.KAT_KEY), S4.KAT_KEY
        for _ in range(1_000_000):
            x = c.encrypt_block(x)
        check(x.hex() == S4.KAT_1M, "SM4：GB/T 32907—2016 附录 A 示例 2（迭代 1 000 000 次）")


# ---------------------------------------------------------------- SM2（GB/T 32918.1–.5）
import sm2pure as P2    # noqa: E402
import sm2sig as SG     # noqa: E402
import std_vectors as V  # noqa: E402


def kat_sm2_curve(p2=P2):
    """32918.5 推荐曲线与 .2/.3/.4 附录 A 测试曲线：G 在曲线上、[n]G = O。"""
    cs = [p2.SM2P256V1, p2.Curve(**V.FP256_TEST), p2.Curve(**V.FP192_TEST)]
    return all(c.on_curve(c.G) and c.mul(c.n, c.G) is None for c in cs)


def kat_sm2_sig(sg=SG):
    e = V.SIG_A2
    c = sg.Curve(**e["curve"])
    if c.mul(e["d"], c.G) != e["P"] or sg.za(c, e["P"], e["ID"]) != e["Z"]:
        return False
    if sg.sign_with_k(c, e["d"], e["M"], e["k"], e["ID"]) != (e["r"], e["s"]):
        return False
    tr = {}
    ok = sg.verify(c, e["P"], e["M"], e["r"], e["s"], e["ID"], tr) and tr["t"] == e["t"] and tr["x1"] == e["x1"]
    rej = not any(sg.verify(c, e["P"], *a, e["ID"]) for a in (
        (e["M"], e["r"] ^ 1, e["s"]), (e["M"] + b"x", e["r"], e["s"]),
        (e["M"], e["r"], e["s"] + c.n), (e["M"], e["r"], 0)))
    rej = rej and not sg.verify(c, e["P"], e["M"], e["r"], e["s"], b"1234567812345678")
    return ok and rej


def kat_sm2_enc(p2=P2):
    for e in V.ENC_A:
        c = p2.Curve(**e["curve"])
        if c.mul(e["d"], c.G) != e["P"]:
            return False
        if p2.encrypt_with_k(e["P"], e["M"], e["k"], c) != (e["C1"], e["C3"], e["C2"]):
            return False
        tr = {}
        # 正例与反例必须分开捕获：合在一个 try 里，正例解密抛错会被当成"篡改被拒"吞掉。
        # 2026-10-03 变异"C3 拼接次序"即因此存活一次，据此改正。
        try:
            if p2.decrypt_raw(e["d"], e["C1"], e["C3"], e["C2"], tr, c) != e["M"] or bytes.fromhex(tr["t"]) != e["t"]:
                return False
        except p2.SM2Error:
            return False
        try:
            p2.decrypt_raw(e["d"], e["C1"], e["C3"], bytes([e["C2"][0] ^ 1]) + e["C2"][1:], None, c)
            return False                               # 篡改 C2 必须被 C3 校验拒绝
        except p2.SM2Error:
            pass
    return True


def kat_sm2_kx(p2=P2):
    e = V.KX_A
    c = p2.Curve(**e["curve"])
    if p2.za(e["PA"], e["IDA"], c) != e["ZA"] or p2.za(e["PB"], e["IDB"], c) != e["ZB"]:
        return False
    tr = {}
    kb = p2.key_exchange(e["dB"], e["rB"], e["PA"], e["RA"], True, e["klen"], tr, c, e["IDB"], e["IDA"])
    ka = p2.key_exchange(e["dA"], e["rA"], e["PB"], e["RB"], False, e["klen"], None, c, e["IDA"], e["IDB"])
    v = (int(tr["x_V"], 16), int(tr["y_V"], 16))
    return kb == ka == e["K"] and int(tr["t"], 16) == e["tB"] and v == e["V"]


def kat_sm2_all(p2=P2):
    return kat_sm2_curve(p2) and kat_sm2_enc(p2) and kat_sm2_kx(p2)


def test_kat_sm2():
    print("[KAT-SM2] GB/T 32918 附录示例")
    check(kat_sm2_curve(), "SM2 曲线：GB/T 32918.5 推荐曲线与 32918.2/.3/.4 附录 A 测试曲线（G 在曲线上、[n]G=O）")
    check(kat_sm2_sig(), "SM2 签名：GB/T 32918.2—2016 附录 A 示例 1（Z_A、r、s、t、x1′；篡改 r/M/s+n/ID 均拒）")
    check(kat_sm2_enc(), "SM2 加解密：GB/T 32918.4—2016 附录 A 示例 1（Fp-192）与示例 2（Fp-256）（C1/C2/C3、t、篡改 C2 拒）")
    check(kat_sm2_kx(), "SM2 密钥交换：GB/T 32918.3—2016 附录 A 示例 1（Z_A、Z_B、t_B、V、K_A=K_B）")


def test_diff():
    print("[DIFF] 与 OpenSSL 随机差分（旁证）")
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    rng = __import__("random").Random(20260929)
    rb = lambda n: bytes(rng.getrandbits(8) for _ in range(n))
    bad = 0
    for n in range(0, 130):                       # 覆盖 SM3 的全部填充边界（55/56/64 附近）
        m, k = rb(n), rb(n % 97)
        bad += S3.sm3(m) != hashlib.new("sm3", m).digest()
        bad += S3.hmac_sm3(k, m) != hmac.new(k, m, "sm3").digest()
    for n in range(1, 33):
        k, iv, d = rb(16), rb(16), rb(16 * n)
        bad += S4.cbc_decrypt(k, iv, d) != Cipher(algorithms.SM4(k), modes.CBC(iv)).decryptor().update(d)
        nc, a, p = rb(12), rb(n), rb(n * 7)
        e = Cipher(algorithms.SM4(k), modes.GCM(nc)).encryptor()
        e.authenticate_additional_data(a)
        cc = e.update(p) + e.finalize()
        bad += S4.gcm_decrypt(k, nc, cc, e.tag, a) != p
    check(bad == 0, f"SM3/HMAC 260 次 + SM4-CBC/GCM 64 次，不一致 {bad} 次")


def _mutant(mod, old, new):
    """以源码替换方式构造变异模块；替换未生效视为变异失败（防止空转）。"""
    import types, inspect
    src = inspect.getsource(mod)
    if src.count(old) < 1:
        return None
    m = types.ModuleType(mod.__name__ + "_mut")
    # dataclass（sm2pure.Curve）在类定义时要从 sys.modules 取所在模块，变异模块须先登记
    sys.modules[m.__name__] = m
    try:
        exec(src.replace(old, new, 1), m.__dict__)
    finally:
        sys.modules.pop(m.__name__, None)
    return m


def test_mutations():
    print("[MUT] 把实现改坏一处，KAT 必须变红")
    cases = [
        (S3, kat_sm3, "_rotl(a, 12)", "_rotl(a, 11)", "SM3 轮函数移位量"),
        (S3, kat_sm3, "0x79CC4519", "0x79CC4518", "SM3 常量 T_j"),
        (S3, kat_sm3, "((55 - len(msg)) % 64)", "((56 - len(msg)) % 64)", "SM3 填充长度"),
        (S3, kat_sm3, "gg = (e & f) | (~e & g & _M)", "gg = e ^ f ^ g", "SM3 布尔函数 GG"),
        (S4, kat_sm4, '"d690e9fe', '"d690e9ff', "SM4 S 盒改一字节（破坏置换性）"),
        # 上一条会被 S 盒置换性断言先拦住，KAT 本身没被考到；交换两字节仍是置换，只有 KAT 能抓
        (S4, kat_sm4, '"d690e9fe', '"90d6e9fe', "SM4 S 盒交换两字节（仍是置换）"),
        (S4, kat_sm4, "_rotl(b, 13) ^ _rotl(b, 23)", "_rotl(b, 13) ^ _rotl(b, 24)", "SM4 密钥扩展 L'"),
        (S4, kat_sm4, "0xA3B1BAC6", "0xA3B1BAC7", "SM4 系统参数 FK"),
        (S4, kat_sm4, "reversed(x)", "x", "SM4 反序变换 R"),
        (S4, kat_sm4, "(len(aad) * 8 << 64) | (len(ct) * 8)", "(len(ct) * 8 << 64) | (len(aad) * 8)",
         "GCM 长度块顺序"),
    ]
    cases += [
        (P2, kat_sm2_all, "lam = (3 * x1 * x1 + self.a)", "lam = (3 * x1 * x1 - self.a)", "SM2 倍点公式"),
        (P2, kat_sm2_all, "x3 = (lam * lam - x1 - x2)", "x3 = (lam * lam - x1 + x2)", "SM2 点加 x3"),
        (P2, kat_sm2_all, "out, ct = b\"\", 1", "out, ct = b\"\", 0", "SM2 KDF 计数器初值"),
        (P2, kat_sm2_all, "u = sm3(x2 + M + y2)", "u = sm3(x2 + y2 + M)", "SM2 解密 C3 拼接次序"),
        (P2, kat_sm2_all, "entl = (len(uid) * 8)", "entl = (len(uid))", "SM2 Z 值 ENTL 单位"),
        (P2, kat_sm2_all, "return (self.n.bit_length() + 1) // 2 - 1", "return (self.n.bit_length() + 1) // 2",
         "SM2 密钥交换 w"),
        (P2, kat_sm2_all, "zA, zB = (z_peer, z_self) if is_responder", "zA, zB = (z_self, z_peer) if is_responder",
         "SM2 密钥交换 Z_A/Z_B 角色"),
        (SG, kat_sm2_sig, "t = (r + s) % n", "t = (r * s) % n", "SM2 验签 t"),
        (SG, kat_sm2_sig, "R = (e + pt[0]) % n", "R = (e + pt[1]) % n", "SM2 验签 R 取 y 坐标"),
        # B1 的上界去掉是等价变异：r ≥ n 时 R = (e+x1) mod n < n 必不等于 r，验签照样失败。
        # B2 不同：s+n 与 s 给出同一个 [s]G 与同一个 t，去掉上界会接受伪造签名 (r, s+n)。
        (SG, kat_sm2_sig, "if not 1 <= s <= n - 1:", "if not 1 <= s:", "SM2 验签 B2 上界检查"),
        (SG, kat_sm2_sig, "s = pow(1 + d, -1, n) * (k - r * d) % n", "s = pow(d, -1, n) * (k - r * d) % n",
         "SM2 签名 (1+d)⁻¹"),
    ]
    for mod, kat, old, new, name in cases:
        try:
            m = _mutant(mod, old, new)
        except AssertionError:
            # S 盒改一字节会破坏置换性，被模块自带的 assert 当场拦住——同样算"变红"
            check(True, f"{name}：被模块加载期断言拦截")
            continue
        if m is None:
            check(False, f"{name}：替换锚点不存在（变异未生效）")
            continue
        check(not kat(m), f"{name}：KAT 变红")


def test_wiring():
    print("[WIRE] 验证链默认确实走纯 Python")
    import cryptobackend as CB
    import tlcpkdf as K
    check(CB.MODE == "pure", f"cryptobackend 默认后端 = {CB.MODE}")
    # 把纯 Python 的 SM3 临时换成恒错的函数：若 tlcpkdf 仍走 hashlib，结果不会变
    orig = CB._IMPL["hmac_sm3"]
    CB._IMPL["hmac_sm3"] = (lambda k, m: b"\x00" * 32, orig[1])
    try:
        routed = K.hmac_sm3(b"k", b"m") == b"\x00" * 32
    finally:
        CB._IMPL["hmac_sm3"] = orig
    check(routed, "tlcpkdf.hmac_sm3 经由 cryptobackend 纯 Python 分支")
    import tlcpkdf, sm2pure
    for modname, mod in (("tlcpkdf", tlcpkdf), ("sm2pure", sm2pure)):
        import inspect
        src = inspect.getsource(mod)
        # 证据链函数里不得再直接调 OpenSSL 的 SM3/SM4（PBES2 私钥装载除外，见 cryptobackend 说明）
        body = src.split("def _decrypt_pbes2")[0] if modname == "sm2pure" else src
        import re
        # 任何把字面量 "sm3" 交给库函数的写法（hashlib.new / hmac.new / hmac.digest）都算泄漏；
        # 只查 'hashlib.new("sm3"' 会漏掉 _hmac.new(k, m, 'sm3')——变异测试当场实测到的漏网
        leaks = re.findall(r"""\w+\.(?:new|digest)\([^)]*['"]sm3['"]""", body)
        leaks += [t for t in ("algorithms.SM4(",) if t in body]
        check(not leaks, f"{modname}：复算链上无直接 OpenSSL 调用 {leaks or ''}")


if __name__ == "__main__":
    test_kat("--slow" in sys.argv)
    test_kat_sm2()
    test_diff()
    test_mutations()
    test_wiring()
    print(f"\n{'全部通过' if not FAILS else f'{len(FAILS)} 项失败'}")
    sys.exit(1 if FAILS else 0)

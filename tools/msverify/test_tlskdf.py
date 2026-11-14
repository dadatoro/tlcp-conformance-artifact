"""test_tlskdf.py —— tlskdf.py 的核对（独立运行；接入 msverify 后再进 verify.py 门禁）。

1. TLS 1.3 对 RFC 8448 §3 的完整轨迹逐字节：x25519 共享秘密 → 全部 secret → 流量密钥/iv →
   解出轨迹里真实的加密记录（EncryptedExtensions…Finished、NewSessionTicket、应用数据、alert）→
   双方 Finished 的 verify_data 与轨迹一致。
2. TLS 1.2 PRF 对 OpenSSL `kdf TLS1-PRF`（独立实现）：SHA-256 与 SHA-384 各若干组随机输入。
3. TLS 1.2 记录：AES-CBC+HMAC 与 AES-GCM 自造记录能解回、改一位必失败。
4. 变异：改 schedule 的标签、HkdfLabel 的前缀、nonce 异或、PRF 的 A(i) 链，RFC 8448 向量必须失败。
"""
import json, os, random, subprocess, sys, importlib.util

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import tlskdf as K
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

fails = 0


def check(name, ok):
    global fails
    print(("  ok   " if ok else "  FAIL ") + name)
    fails += 0 if ok else 1
    return ok


V = json.load(open(os.path.join(HERE, "vectors", "rfc8448_s3.json")))["blocks"]


def blk(who, title_prefix, nth=0):
    hits = [b for b in V if b["who"] == who and b["title"].startswith(title_prefix) and b["fields"]]
    return hits[nth]["fields"]


hx = bytes.fromhex


def run_rfc8448(mod):
    """返回 (全部通过?, 失败项列表)。mod 可以是变异后的模块。"""
    bad = []
    hname = "sha256"
    ch = hx(blk("client", "construct a ClientHello")["ClientHello"])
    sh = hx(blk("server", "construct a ServerHello")["ServerHello"])
    cpriv = hx(blk("client", "create an ephemeral x25519")["private key"])
    spub = hx(blk("server", "create an ephemeral x25519")["public key"])
    ecdhe = X25519PrivateKey.from_private_bytes(cpriv).exchange(
        __import__("cryptography.hazmat.primitives.asymmetric.x25519", fromlist=["X25519PublicKey"]).X25519PublicKey.from_public_bytes(spub))
    if ecdhe != hx(blk("server", 'extract secret "handshake"')["IKM"]):
        bad.append("ECDHE 共享秘密")
    ee = hx(blk("server", "construct an EncryptedExtensions")["EncryptedExtensions"])
    cert = hx(blk("server", "construct a Certificate ")["Certificate"])
    cv = hx(blk("server", "construct a CertificateVerify")["CertificateVerify"])
    sfin = hx(blk("server", "construct a Finished")["Finished"])
    cfin = hx(blk("client", "construct a Finished")["Finished"])
    t_sh = ch + sh
    t_cv = t_sh + ee + cert + cv
    t_sfin = t_cv + sfin
    t_cfin = t_sfin + cfin
    S = mod.schedule13(hname, ecdhe, t_sh, t_sfin)
    exp = {
        "early_secret": blk("server", 'extract secret "early"')["secret"],
        "handshake_secret": blk("server", 'extract secret "handshake"')["secret"],
        "client_handshake_traffic_secret": blk("server", 'derive secret "tls13 c hs traffic"')["expanded"],
        "server_handshake_traffic_secret": blk("server", 'derive secret "tls13 s hs traffic"')["expanded"],
        "master_secret": blk("server", 'extract secret "master"')["secret"],
        "client_application_traffic_secret_0": blk("server", 'derive secret "tls13 c ap traffic"')["expanded"],
        "server_application_traffic_secret_0": blk("server", 'derive secret "tls13 s ap traffic"')["expanded"],
        "exporter_master_secret": blk("server", 'derive secret "tls13 exp master"')["expanded"],
    }
    for k, v in exp.items():
        if S[k].hex() != v:
            bad.append(k)
    # 流量密钥
    k_s, iv_s = mod.traffic_keys13(hname, S["server_handshake_traffic_secret"], 16)
    w = blk("server", "derive write traffic keys for handshake")
    if (k_s.hex(), iv_s.hex()) != (w["key expanded"], w["iv expanded"]):
        bad.append("server hs traffic keys")
    k_c, iv_c = mod.traffic_keys13(hname, S["client_handshake_traffic_secret"], 16)
    w = blk("server", "derive read traffic keys for handshake")
    if (k_c.hex(), iv_c.hex()) != (w["key expanded"], w["iv expanded"]):
        bad.append("client hs traffic keys")
    # 解出服务端那条 657 字节的加密握手记录 → 应等于 EE‖Cert‖CV‖Fin ‖ 0x16
    rec = hx(blk("server", "send handshake record", 1)["complete record"])
    pt, ct = mod.decrypt_record13(mod.SUITES13[0x1301], k_s, iv_s, 0, rec[:5], rec[5:])
    if (pt, ct) != (ee + cert + cv + sfin, 0x16):
        bad.append("解密服务端握手记录")
    # 客户端 Finished 记录
    rec = hx(blk("client", "send handshake record", 1)["complete record"])
    pt, ct = mod.decrypt_record13(mod.SUITES13[0x1301], k_c, iv_c, 0, rec[:5], rec[5:])
    if (pt, ct) != (cfin, 0x16):
        bad.append("解密客户端 Finished 记录")
    # 双方 verify_data
    if mod.expected_verify_data13(hname, S["server_handshake_traffic_secret"], t_cv).hex() != blk("server", "calculate finished")["finished"]:
        bad.append("server verify_data")
    if mod.expected_verify_data13(hname, S["client_handshake_traffic_secret"], t_sfin).hex() != blk("client", "calculate finished")["finished"]:
        bad.append("client verify_data")
    if sfin[4:] != hx(blk("server", "calculate finished")["finished"]):
        bad.append("轨迹自身：Finished 消息体 ≠ 计算值（提取有误）")
    # 应用数据与 NewSessionTicket（应用流量密钥，seq 从 0 起：服务端先发 NST(seq0) 再发 appdata(seq1)）
    k_sa, iv_sa = mod.traffic_keys13(hname, S["server_application_traffic_secret_0"], 16)
    w = blk("server", "derive write traffic keys for application")
    if (k_sa.hex(), iv_sa.hex()) != (w["key expanded"], w["iv expanded"]):
        bad.append("server ap traffic keys")
    nst = hx(blk("server", "send handshake record", 2)["complete record"])
    pt, ct = mod.decrypt_record13(mod.SUITES13[0x1301], k_sa, iv_sa, 0, nst[:5], nst[5:])
    if (pt, ct) != (hx(blk("server", "construct a NewSessionTicket")["NewSessionTicket"]), 0x16):
        bad.append("解密 NewSessionTicket")
    ad = hx(blk("server", "send application_data")["complete record"])
    pt, ct = mod.decrypt_record13(mod.SUITES13[0x1301], k_sa, iv_sa, 1, ad[:5], ad[5:])
    if (pt, ct) != (hx(blk("server", "send application_data")["payload"]), 0x17):
        bad.append("解密服务端应用数据")
    k_ca, iv_ca = mod.traffic_keys13(hname, S["client_application_traffic_secret_0"], 16)
    ad = hx(blk("client", "send application_data")["complete record"])
    pt, ct = mod.decrypt_record13(mod.SUITES13[0x1301], k_ca, iv_ca, 0, ad[:5], ad[5:])
    if (pt, ct) != (hx(blk("client", "send application_data")["payload"]), 0x17):
        bad.append("解密客户端应用数据")
    al = hx(blk("client", "send alert")["complete record"])
    pt, ct = mod.decrypt_record13(mod.SUITES13[0x1301], k_ca, iv_ca, 1, al[:5], al[5:])
    if (pt, ct) != (hx(blk("client", "send alert")["payload"]), 0x15):
        bad.append("解密客户端 alert")
    return not bad, bad


ok, bad = run_rfc8448(K)
check(f"TLS 1.3：RFC 8448 §3 全轨迹（8 个 secret、3 组流量密钥、6 条真实加密记录、双方 Finished）{bad}", ok)

# ---- 2 TLS 1.2 PRF vs OpenSSL ----
random.seed(5246)
n_ok = 0
for hname, dig in (("sha256", "SHA256"), ("sha384", "SHA384")):
    for _ in range(4):
        secret, seed = random.randbytes(48), random.randbytes(64)
        L = random.choice((40, 72, 104, 136))
        cmd = ["openssl", "kdf", "-keylen", str(L), "-kdfopt", f"digest:{dig}", "-kdfopt", f"hexsecret:{secret.hex()}",
               "-kdfopt", f"hexseed:{(b'key expansion' + seed).hex()}", "TLS1-PRF"]
        r = subprocess.run(cmd, capture_output=True, text=True)
        want = r.stdout.strip().replace(":", "").lower()
        n_ok += K.prf12(hname, secret, b"key expansion", seed, L).hex() == want
check(f"TLS 1.2 PRF 与 OpenSSL TLS1-PRF 逐字节一致（SHA-256/384 各 4 组，{n_ok}/8）", n_ok == 8)

# ---- 2b 长于 HMAC 分组的 secret（P-521 的 PMS 66 字节 > SHA-256 分组 64；129 > SHA-384 分组 128）----
# 2026-11-04 补：hmac_h 的 digestmod 曾写成无参 lambda，这种长度下 TypeError，原有 48 字节用例测不到。
n_ok = 0
for hname, dig, slen in (("sha256", "SHA256", 66), ("sha256", "SHA256", 65), ("sha384", "SHA384", 129), ("sha384", "SHA384", 132)):
    secret, seed = random.randbytes(slen), random.randbytes(64)
    r = subprocess.run(["openssl", "kdf", "-keylen", "48", "-kdfopt", f"digest:{dig}", "-kdfopt", f"hexsecret:{secret.hex()}",
                        "-kdfopt", f"hexseed:{(b'master secret' + seed).hex()}", "TLS1-PRF"], capture_output=True, text=True)
    try:
        n_ok += K.prf12(hname, secret, b"master secret", seed, 48).hex() == r.stdout.strip().replace(":", "").lower()
    except Exception as e:  # noqa: BLE001
        print("   ", type(e).__name__, e)
check(f"TLS 1.2 PRF：secret 长于 HMAC 分组时与 OpenSSL 一致（{n_ok}/4）", n_ok == 4)

# ---- 3 TLS 1.2 记录自造回解 ----
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
for code in (0xC027, 0xC028, 0xC02F, 0xC030):
    s = K.SUITES12[code]
    _, _, hname, mode, klen, machash, maclen, ivlen = s
    ms = random.randbytes(48); cr, sr = random.randbytes(32), random.randbytes(32)
    kb = K.prf12(hname, ms, b"key expansion", sr + cr, K.key_block_len12(s))
    keys = K.split_key_block12(kb, s)
    content = b"hello tls12"
    if mode == "CBC":
        mac = K.hmac_h(machash, keys["client_write_MAC_key"], (3).to_bytes(8, "big") + b"\x17" + K.TLS12 + len(content).to_bytes(2, "big") + content)
        body = content + mac
        pad = 16 - (len(body) + 1) % 16
        body += bytes([pad]) * (pad + 1)
        iv = random.randbytes(16)
        enc = Cipher(algorithms.AES(keys["client_write_key"]), modes.CBC(iv)).encryptor()
        payload = iv + enc.update(body) + enc.finalize()
    else:
        explicit = random.randbytes(8)
        aad = (3).to_bytes(8, "big") + b"\x17" + K.TLS12 + len(content).to_bytes(2, "big")
        payload = explicit + AESGCM(keys["client_write_key"]).encrypt(keys["client_write_IV"] + explicit, content, aad)
    got = K.decrypt_record12(s, keys, "client", 3, 0x17, payload)
    flipped = bytearray(payload); flipped[-1] ^= 1
    try:
        K.decrypt_record12(s, keys, "client", 3, 0x17, bytes(flipped)); bit_ok = False
    except ValueError:
        bit_ok = True
    check(f"TLS 1.2 {s[0]}：自造记录解回 + 翻一位必失败", got == content and bit_ok)

# ---- 4 源码变异 ----
SRC = open(os.path.join(HERE, "tlskdf.py"), encoding="utf-8").read()
MUTS = {
    "HkdfLabel 前缀 tls13→tls12": ('    full = b"tls13 " + label', '    full = b"tls12 " + label'),
    "derived 标签改名": ('    d1 = derive_secret(hname, early, b"derived", b"")', '    d1 = derive_secret(hname, early, b"derive", b"")'),
    "nonce 不异或 seq": ("    nonce = bytes(a ^ b for a, b in zip(iv, seq.to_bytes(12, \"big\")))", "    nonce = iv"),
    "Finished 用 traffic secret 直接 HMAC": ("    fk = finished_key13(hname, traffic_secret)", "    fk = traffic_secret"),
    "HKDF-Expand 计数器从 0 起": ("        t = hmac_h(hname, prk, t + info + bytes([i]))", "        t = hmac_h(hname, prk, t + info + bytes([i - 1]))"),
    "master 的 IKM 不是零串": ("    master = hkdf_extract(hname, d2, bytes(L))", "    master = hkdf_extract(hname, d2, ecdhe)"),
}
for name, (a, b) in MUTS.items():
    assert SRC.count(a) == 1, name
    spec = importlib.util.spec_from_loader("tlskdf_mut", loader=None)
    m = importlib.util.module_from_spec(spec); sys.modules["tlskdf_mut"] = m
    exec(compile(SRC.replace(a, b), "tlskdf_mut", "exec"), m.__dict__)
    try:
        ok_m, _ = run_rfc8448(m)
    except Exception:
        ok_m = False
    check(f"源码变异 {name} 必须失败", not ok_m)
sys.modules.pop("tlskdf_mut", None)
a = "        blk = hmac_h(hname, secret, a + s)"
assert SRC.count(a) == 1
spec = importlib.util.spec_from_loader("tlskdf_mut", loader=None); m = importlib.util.module_from_spec(spec); sys.modules["tlskdf_mut"] = m
exec(compile(SRC.replace(a, "        blk = hmac_h(hname, secret, s + a)"), "tlskdf_mut", "exec"), m.__dict__)
sec, sd = random.randbytes(48), random.randbytes(64)
r = subprocess.run(["openssl", "kdf", "-keylen", "64", "-kdfopt", "digest:SHA256", "-kdfopt", f"hexsecret:{sec.hex()}",
                    "-kdfopt", f"hexseed:{(b'key expansion' + sd).hex()}", "TLS1-PRF"], capture_output=True, text=True)
check("源码变异 PRF 的 A(i)‖seed 顺序反 必须失败", m.prf12("sha256", sec, b"key expansion", sd, 64).hex() != r.stdout.strip().replace(":", "").lower())
sys.modules.pop("tlskdf_mut", None)
print(f"  变异：{len(MUTS) + 1} 个")

print(f"\n{'全部通过' if not fails else f'{fails} 项失败'}")
sys.exit(1 if fails else 0)

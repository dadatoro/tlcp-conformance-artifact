"""test_suites.py —— suites.py 的门禁。

1. TLCP：新 prf / record_mac / slice 与改造前 analyze_batch.py 的写死实现逐字节一致（回归）。
2. TLS 1.2：prf 与 OpenSSL `kdf TLS1-PRF`（独立实现）逐字节一致；AES-CBC 解密能还原自己加密的明文。
"""
import hashlib
import hmac
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import suites as S

fails = 0


def check(name, ok):
    global fails
    print(("  ok   " if ok else "  FAIL ") + name)
    fails += 0 if ok else 1


# ---- 改造前的写死实现（原样抄自 analyze_batch.py，用作回归基准） ----
def _old_hmac_sm3(k, m): return hmac.new(k, m, lambda: hashlib.new("sm3")).digest()


def _old_prf(secret, label, seed, n):
    out, a, seed = b"", label + seed, label + seed
    while len(out) < n:
        a = _old_hmac_sm3(secret, a)
        out += _old_hmac_sm3(secret, a + seed)
    return out[:n]


def test_tlcp_regression():
    print("[TLCP 回归]")
    s = S.SUITES[0xE013]
    ms, sr, cr = os.urandom(48), os.urandom(32), os.urandom(32)
    kb_old = _old_prf(ms, b"key expansion", sr + cr, 32 + 32 + 16 + 16)
    kb_new = S.prf(s, ms, b"key expansion", sr + cr, s.key_block_len())
    check("key_block 前 96 字节一致", kb_new[:96] == kb_old)
    sl = s.slice(kb_new)
    check("swm/cwk/swk 切片与旧偏移一致",
          sl["swm"] == kb_old[32:64] and sl["cwk"] == kb_old[64:80] and sl["swk"] == kb_old[80:96])
    inner = os.urandom(23)
    old_mac = _old_hmac_sm3(sl["swm"], (5).to_bytes(8, "big") + bytes([23]) + bytes.fromhex("0101")
                            + len(inner).to_bytes(2, "big") + inner)
    check("record_mac 与旧实现一致", S.record_mac(s, sl["swm"], 5, 23, inner) == old_mac)


def test_tls12_prf_vs_openssl():
    print("[TLS 1.2 PRF 对照 OpenSSL]")
    s = S.SUITES[0x002F]
    secret, seed = os.urandom(48), os.urandom(64)
    mine = S.prf(s, secret, b"key expansion", seed, 104)
    cmd = ["openssl", "kdf", "-keylen", "104", "-kdfopt", "digest:SHA256",
           "-kdfopt", f"hexsecret:{secret.hex()}",
           "-kdfopt", f"hexseed:{(b'key expansion' + seed).hex()}", "TLS1-PRF"]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        ref = bytes.fromhex(r.stdout.strip().replace(":", ""))
        check("prf == openssl TLS1-PRF", mine == ref)
    except Exception as e:  # noqa: BLE001
        check(f"openssl kdf 不可用（{e!r}）——此项未验证", False)


def test_aes_cbc_roundtrip():
    print("[AES-CBC 往返]")
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    s = S.SUITES[0x0035]
    k, iv, pt = os.urandom(s.key_len), os.urandom(16), os.urandom(48)
    e = Cipher(algorithms.AES(k), modes.CBC(iv)).encryptor()
    check("cbc_decrypt 还原明文", S.cbc_decrypt(s, k, iv, e.update(pt) + e.finalize()) == pt)


def test_lookup_guards():
    print("[lookup 守卫]")
    try:
        S.lookup(0xE013, S.TLS12); check("版本不符应报错", False)
    except ValueError:
        check("版本不符应报错", True)
    try:
        S.lookup(0xC02F, S.TLS12); check("非 CBC 套件应报错", False)
    except KeyError:
        check("非 CBC 套件应报错", True)


if __name__ == "__main__":
    test_tlcp_regression()
    test_tls12_prf_vs_openssl()
    test_aes_cbc_roundtrip()
    test_lookup_guards()
    print("全部通过" if not fails else f"{fails} 项失败")
    sys.exit(1 if fails else 0)

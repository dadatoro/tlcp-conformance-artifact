"""test_tlsticket.py —— cryptoimpl/tlsticket.py 的单测（D15 判据的确定性计算部分）。

覆盖三个结论值各至少一例，且每个"阳性"都配一个只差一处的"阴性"：
  * GnuTLS 布局（HMAC-SHA1，带内部长度字段）与 OpenSSL 布局（HMAC-SHA256，无长度字段）
  * 全零密钥 → zero_key_confirmed；同结构非零密钥 → not_zero_key
  * MAC 翻 1 位 → 不得判 zero_key_confirmed；截断 → unknown_format（D15 的 undetermined 分支）
真实票据另见 samples/cve01 / cve02（GnuTLS 3.6.13 / 3.6.14 实抓）。
"""
import hashlib
import hmac
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cryptoimpl import tlsticket as TK  # noqa: E402

fails = 0


def check(name, got, want):
    global fails
    ok = got == want
    print(("  ok   " if ok else "  FAIL ") + f"{name}: {got}" + ("" if ok else f"（期望 {want}）"))
    fails += 0 if ok else 1


def gnutls(key: bytes, n_state=64):
    kn, iv, st = bytes(16) if key == b"" else os.urandom(16), os.urandom(16), os.urandom(n_state)
    body = kn + iv + len(st).to_bytes(2, "big") + st
    return body + hmac.new(key, body, hashlib.sha1).digest()


def openssl(key: bytes, n_ct=96):
    body = bytes(16) + os.urandom(16) + os.urandom(n_ct)
    return body + hmac.new(key, body, hashlib.sha256).digest()


if __name__ == "__main__":
    k = os.urandom(16)
    check("GnuTLS 布局 + 全零密钥", TK.zero_key_verdict(gnutls(b""))[0], "zero_key_confirmed")
    check("GnuTLS 布局 + 随机密钥", TK.zero_key_verdict(gnutls(k))[0], "not_zero_key")
    check("OpenSSL 布局 + 全零密钥", TK.zero_key_verdict(openssl(b""))[:2],
          ("zero_key_confirmed", "openssl_hmac_sha256"))
    check("OpenSSL 布局 + 随机密钥", TK.zero_key_verdict(openssl(k))[0], "not_zero_key")
    t = bytearray(gnutls(b"")); t[-1] ^= 1
    check("GnuTLS 零密钥票据 MAC 翻 1 位", TK.zero_key_verdict(bytes(t))[0] != "zero_key_confirmed", True)
    t = bytearray(openssl(b"")); t[-1] ^= 1
    check("OpenSSL 零密钥票据 MAC 翻 1 位", TK.zero_key_verdict(bytes(t))[0] != "zero_key_confirmed", True)
    check("截断到 20 字节", TK.zero_key_verdict(os.urandom(20))[0], "unknown_format")
    check("OpenSSL 布局密文非分组整数倍", TK.zero_key_verdict(openssl(b"", n_ct=95))[0] != "zero_key_confirmed", True)
    check("空 HMAC 密钥与 16 字节零密钥等价",
          hmac.new(b"", b"x", hashlib.sha256).digest() == hmac.new(bytes(16), b"x", hashlib.sha256).digest(), True)
    print("全部通过" if not fails else f"{fails} 项失败")
    sys.exit(1 if fails else 0)

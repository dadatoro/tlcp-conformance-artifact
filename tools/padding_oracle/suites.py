"""suites.py —— 记录层分析所需的套件参数表（TLCP 与 TLS 1.2 CBC 套件）。

此前 analyze_batch.py 把 TLCP 参数写死（HMAC-SM3 PRF、SM4、32 字节 MAC、版本 0x0101）。
本表把它们参数化，使同一分析逻辑可用于 TLS 1.2 AES-CBC 套件（计划 A：历史 CVE 阳性对照）。
只收 CBC 套件、只收 TLS 1.2 与 TLCP。TLCP 取值必须与改造前完全一致（回归：test_suites.py）。
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Suite:
    name: str
    version: bytes   # 记录层版本，进 MAC 输入
    prf_hash: str    # PRF 的 HMAC 哈希
    mac_hash: str    # 记录 MAC 的 HMAC 哈希
    mac_len: int
    cipher: str      # "SM4" / "AES"
    key_len: int
    iv_len: int      # 每条记录的显式 IV 长度 = 分组长度

    def key_block_len(self):
        return 2 * (self.mac_len + self.key_len + self.iv_len)

    def slice(self, kb):
        """RFC 5246 §6.3 / GB/T 38636 §6.5.2 的切分顺序：
        client_MAC, server_MAC, client_key, server_key, client_IV, server_IV。"""
        m, k = self.mac_len, self.key_len
        return {"cwm": kb[0:m], "swm": kb[m:2 * m],
                "cwk": kb[2 * m:2 * m + k], "swk": kb[2 * m + k:2 * m + 2 * k]}


TLCP = b"\x01\x01"
TLS12 = b"\x03\x03"

SUITES = {
    # TLCP（GB/T 38636 表 2）
    0xE013: Suite("ECC_SM4_CBC_SM3", TLCP, "sm3", "sm3", 32, "SM4", 16, 16),
    0xE011: Suite("ECDHE_SM4_CBC_SM3", TLCP, "sm3", "sm3", 32, "SM4", 16, 16),
    # TLS 1.2（RFC 5246 / 5289）；PRF 均为 SHA-256（无 _SHA384 套件）
    0x002F: Suite("RSA_WITH_AES_128_CBC_SHA", TLS12, "sha256", "sha1", 20, "AES", 16, 16),
    0x0035: Suite("RSA_WITH_AES_256_CBC_SHA", TLS12, "sha256", "sha1", 20, "AES", 32, 16),
    0x003C: Suite("RSA_WITH_AES_128_CBC_SHA256", TLS12, "sha256", "sha256", 32, "AES", 16, 16),
    0xC013: Suite("ECDHE_RSA_WITH_AES_128_CBC_SHA", TLS12, "sha256", "sha1", 20, "AES", 16, 16),
    0xC027: Suite("ECDHE_RSA_WITH_AES_128_CBC_SHA256", TLS12, "sha256", "sha256", 32, "AES", 16, 16),
}


def lookup(code, record_version):
    s = SUITES.get(code)
    if s is None:
        raise KeyError(f"套件 0x{code:04X} 不在表中（只支持 CBC 套件）")
    if s.version != record_version:
        raise ValueError(f"套件 {s.name} 期望版本 {s.version.hex()}，实际 {record_version.hex()}")
    return s


# ---- 由套件参数驱动的三个原语 -------------------------------------------
import hashlib as _hl
import hmac as _hm


def _hmac(name, key, msg):
    return _hm.new(key, msg, lambda: _hl.new(name)).digest()


def prf(s, secret, label, seed, n):
    """TLS 1.2 / TLCP PRF = P_hash(secret, label‖seed)（RFC 5246 §5，GB/T 38636 §6.5.1）。"""
    out, a, seed = b"", label + seed, label + seed
    while len(out) < n:
        a = _hmac(s.prf_hash, secret, a)
        out += _hmac(s.prf_hash, secret, a + seed)
    return out[:n]


def record_mac(s, key, seq, ctype, inner):
    """HMAC(MAC_key, seq_num‖type‖version‖length‖fragment)。"""
    msg = seq.to_bytes(8, "big") + bytes([ctype]) + s.version + len(inner).to_bytes(2, "big") + inner
    return _hmac(s.mac_hash, key, msg)


def cbc_decrypt(s, key, iv, ct):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    alg = algorithms.SM4(key) if s.cipher == "SM4" else algorithms.AES(key)
    d = Cipher(alg, modes.CBC(iv)).decryptor()
    return d.update(ct) + d.finalize()

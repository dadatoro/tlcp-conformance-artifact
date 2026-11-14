"""sm4pure —— 纯 Python 的 SM4 分组密码（GB/T 32907—2016）及 TLCP 所需的 CBC / GCM 解密。

与 sm3pure 同一动机：让 msverify 的密码计算不再依赖 OpenSSL 血统的代码。

正确性来源（test_msverify.py）：
* GB/T 32907—2016 附录 A 示例 1（单次加密）与示例 2（同一密钥迭代加密 1 000 000 次）；
* SM4-GCM 用 RFC 8998 附录 A.2 的测试向量；
* 与 cryptography(OpenSSL) 做随机差分——只作旁证，不作正确性依据。

只实现检查所需：CBC 解密（无填充处理，填充由调用方按 TLCP 规则判）、
GCM 解密与标签校验。不提供加密接口以外的任何模式。
"""
from __future__ import annotations

_SBOX = bytes.fromhex(
    "d690e9fecce13db716b614c228fb2c05"
    "2b679a762abe04c3aa44132649860699"
    "9c4250f491ef987a33540b43edcfac62"
    "e4b31ca9c908e89580df94fa758f3fa6"
    "4707a7fcf37317ba83593c19e6854fa8"
    "686b81b27164da8bf8eb0f4b70569d35"
    "1e240e5e6358d1a225227c3b01217887"
    "d40046579fd327524c3602e7a0c4c89e"
    "eabf8ad240c738b5a3f7f2cef96115a1"
    "e0ae5da49b341a55ad933230f58cb1e3"
    "1df6e22e8266ca60c02923ab0d534e6f"
    "d5db3745defd8e2f03ff6a726d6c5b51"
    "8d1baf92bbddbc7f11d95c411f105ad8"
    "0ac13188a5cd7bbd2d74d012b8e5b4b0"
    "8969974a0c96777e65b9f109c56ec684"
    "18f07dec3adc4d2079ee5f3ed7cb3948"
)
assert len(_SBOX) == 256 and len(set(_SBOX)) == 256, "S 盒必须是 0..255 的置换"

_FK = (0xA3B1BAC6, 0x56AA3350, 0x677D9197, 0xB27022DC)
# CK_i 的第 j 字节 = (4i + j) * 7 mod 256（GB/T 32907 §7.3）
_CK = tuple(int.from_bytes(bytes(((4 * i + j) * 7) & 0xFF for j in range(4)), "big")
            for i in range(32))
_M = 0xFFFFFFFF


def _rotl(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & _M


def _tau(a: int) -> int:
    return int.from_bytes(bytes(_SBOX[b] for b in a.to_bytes(4, "big")), "big")


def _T(x: int) -> int:        # 轮函数的合成置换 T = L ∘ τ
    b = _tau(x)
    return b ^ _rotl(b, 2) ^ _rotl(b, 10) ^ _rotl(b, 18) ^ _rotl(b, 24)


def _Tk(x: int) -> int:       # 密钥扩展用 T' = L' ∘ τ
    b = _tau(x)
    return b ^ _rotl(b, 13) ^ _rotl(b, 23)


def round_keys(key: bytes) -> list:
    if len(key) != 16:
        raise ValueError("SM4 密钥必须 16 字节")
    k = [int.from_bytes(key[i:i + 4], "big") ^ _FK[i // 4] for i in range(0, 16, 4)]
    for i in range(32):
        k.append(k[i] ^ _Tk(k[i + 1] ^ k[i + 2] ^ k[i + 3] ^ _CK[i]))
    return k[4:]


def _crypt_block(rk: list, blk: bytes) -> bytes:
    x = [int.from_bytes(blk[i:i + 4], "big") for i in range(0, 16, 4)]
    for r in rk:
        x = [x[1], x[2], x[3], x[0] ^ _T(x[1] ^ x[2] ^ x[3] ^ r)]
    return b"".join(w.to_bytes(4, "big") for w in reversed(x))


class SM4:
    """单密钥上下文；解密即逆序轮密钥。"""

    def __init__(self, key: bytes):
        self._enc = round_keys(bytes(key))
        self._dec = self._enc[::-1]

    def encrypt_block(self, blk: bytes) -> bytes:
        return _crypt_block(self._enc, blk)

    def decrypt_block(self, blk: bytes) -> bytes:
        return _crypt_block(self._dec, blk)


def cbc_decrypt(key: bytes, iv: bytes, ct: bytes) -> bytes:
    """CBC 解密，不去填充（TLCP 的填充判定由调用方做，见 GB/T 38636 §6.3.3.4.3）。"""
    if len(iv) != 16 or len(ct) % 16:
        raise ValueError("CBC：IV 须 16 字节、密文须为 16 的整数倍")
    c = SM4(key)
    out, prev = bytearray(), bytes(iv)
    for i in range(0, len(ct), 16):
        blk = ct[i:i + 16]
        out += bytes(a ^ b for a, b in zip(c.decrypt_block(blk), prev))
        prev = blk
    return bytes(out)


# ---------------------------------------------------------------- GCM（NIST SP 800-38D）
_R = 0xE1 << 120


def _gmul(x: int, y: int) -> int:
    z, v = 0, y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        v = (v >> 1) ^ _R if v & 1 else v >> 1
    return z


def _ghash(h: int, aad: bytes, ct: bytes) -> int:
    def blocks(b):
        b = bytes(b) + b"\x00" * (-len(b) % 16)
        return [int.from_bytes(b[i:i + 16], "big") for i in range(0, len(b), 16)]
    y = 0
    for blk in blocks(aad) + blocks(ct):
        y = _gmul(y ^ blk, h)
    lens = (len(aad) * 8 << 64) | (len(ct) * 8)
    return _gmul(y ^ lens, h)


def _ctr(c: SM4, j0: int, data: bytes) -> bytes:
    out = bytearray()
    ctr = j0
    for i in range(0, len(data), 16):
        ctr = (ctr & ~0xFFFFFFFF) | ((ctr + 1) & 0xFFFFFFFF)
        ks = c.encrypt_block(ctr.to_bytes(16, "big"))
        out += bytes(a ^ b for a, b in zip(data[i:i + 16], ks))
    return bytes(out)


def gcm_decrypt(key: bytes, nonce: bytes, ct: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    """GCM 解密并校验标签；标签不符抛 ValueError（与 cryptography 的 InvalidTag 语义对齐）。"""
    c = SM4(key)
    h = int.from_bytes(c.encrypt_block(b"\x00" * 16), "big")
    if len(nonce) == 12:
        j0 = int.from_bytes(nonce + b"\x00\x00\x00\x01", "big")
    else:
        j0 = _ghash(h, b"", nonce)
    s = _ghash(h, aad, ct)
    exp = bytes(a ^ b for a, b in zip(c.encrypt_block(j0.to_bytes(16, "big")), s.to_bytes(16, "big")))
    if len(tag) < 4 or exp[:len(tag)] != bytes(tag):
        raise ValueError("SM4-GCM 认证标签不匹配")
    return _ctr(c, j0, ct)


def gcm_encrypt(key: bytes, nonce: bytes, pt: bytes, aad: bytes = b"") -> tuple:
    """仅供测试向量与变异测试构造密文用。"""
    c = SM4(key)
    h = int.from_bytes(c.encrypt_block(b"\x00" * 16), "big")
    j0 = int.from_bytes(nonce + b"\x00\x00\x00\x01", "big") if len(nonce) == 12 else _ghash(h, b"", nonce)
    ct = _ctr(c, j0, pt)
    s = _ghash(h, aad, ct)
    tag = bytes(a ^ b for a, b in zip(c.encrypt_block(j0.to_bytes(16, "big")), s.to_bytes(16, "big")))
    return ct, tag


# GB/T 32907—2016 附录 A
KAT_KEY = bytes.fromhex("0123456789abcdeffedcba9876543210")
KAT_ONCE = "681edf34d206965e86b3e94f536e4246"
KAT_1M = "595298c7c6fd271f0402f804c33d3f66"
# RFC 8998 附录 A.2（SM4-GCM）
GCM_KAT = dict(
    key="0123456789abcdeffedcba9876543210",
    iv="00001234567800000000abcd",
    aad="feedfacedeadbeeffeedfacedeadbeefabaddad2",
    pt="aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbccccccccccccccccdddddddddddddddd"
       "eeeeeeeeeeeeeeeeffffffffffffffffeeeeeeeeeeeeeeeeaaaaaaaaaaaaaaaa",
    ct="17f399f08c67d5ee19d0dc9969c4bb7d5fd46fd3756489069157b282bb200735"
       "d82710ca5c22f0ccfa7cbf93d496ac15a56834cbcf98c397b4024a2691233b8d",
    tag="83de3541e4c2b58177e065a9bf7b62ec",
)
# 与 tools/msverify/sm3pure.py 同源（2026-09-29 复制），T27 断言两者输出一致。
"""sm3pure —— 纯 Python 的 SM3 与 HMAC-SM3（GB/T 32905—2016；HMAC 按 GB/T 15852.2 / RFC 2104）。

为什么要自己写：msverify 的定位是"检查方独立复算被测实现的密钥派生"。
此前 SM3 走 hashlib、SM4 走 cryptography，二者都链接 OpenSSL——而被测的
Tongsuo 本身就是 OpenSSL fork。裁决者与被裁决执行体之一共享代码，
"独立复算"这个说法就打了折扣。本模块与 sm4pure、sm2pure 一起，
使验证链上的密码计算不再依赖任何 OpenSSL 血统的代码。

正确性不靠作者以为：test_msverify.py 用国标附录 A 的两个示例向量校验，
并与 hashlib 做随机差分（二者一致只说明"两个独立实现一致"，不是正确性证明；
国标向量才是外部权威）。

性能：纯 Python 约为 hashlib 的 1/300，对 TLCP 握手级别的数据量（KB 级）无感。
"""
from __future__ import annotations

_IV = (0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600,
       0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E)
_M = 0xFFFFFFFF


def _rotl(x: int, n: int) -> int:
    n %= 32
    return ((x << n) | (x >> (32 - n))) & _M


def _p0(x: int) -> int:
    return x ^ _rotl(x, 9) ^ _rotl(x, 17)


def _p1(x: int) -> int:
    return x ^ _rotl(x, 15) ^ _rotl(x, 23)


# T_j 预先按 j 循环左移（§4.2 / §5.3.3 中的 T_j <<< j）
_TJ = [_rotl(0x79CC4519 if j < 16 else 0x7A879D8A, j) for j in range(64)]


def _cf(v: tuple, blk: bytes) -> tuple:
    w = [int.from_bytes(blk[i:i + 4], "big") for i in range(0, 64, 4)]
    for j in range(16, 68):
        w.append(_p1(w[j - 16] ^ w[j - 9] ^ _rotl(w[j - 3], 15)) ^ _rotl(w[j - 13], 7) ^ w[j - 6])
    w1 = [w[j] ^ w[j + 4] for j in range(64)]
    a, b, c, d, e, f, g, h = v
    for j in range(64):
        a12 = _rotl(a, 12)
        ss1 = _rotl((a12 + e + _TJ[j]) & _M, 7)
        ss2 = ss1 ^ a12
        if j < 16:
            ff, gg = a ^ b ^ c, e ^ f ^ g
        else:
            ff = (a & b) | (a & c) | (b & c)
            gg = (e & f) | (~e & g & _M)
        tt1 = (ff + d + ss2 + w1[j]) & _M
        tt2 = (gg + h + ss1 + w[j]) & _M
        d, c, b, a = c, _rotl(b, 9), a, tt1
        h, g, f, e = g, _rotl(f, 19), e, _p0(tt2)
    return tuple(x ^ y for x, y in zip((a, b, c, d, e, f, g, h), v))


def sm3(msg: bytes) -> bytes:
    """SM3 杂凑，输出 32 字节。"""
    msg = bytes(msg)
    L = len(msg) * 8
    padded = msg + b"\x80" + b"\x00" * ((55 - len(msg)) % 64) + L.to_bytes(8, "big")
    v = _IV
    for i in range(0, len(padded), 64):
        v = _cf(v, padded[i:i + 64])
    return b"".join(x.to_bytes(4, "big") for x in v)


def hmac_sm3(key: bytes, msg: bytes) -> bytes:
    """HMAC-SM3，分组长度 64 字节。"""
    key = bytes(key)
    if len(key) > 64:
        key = sm3(key)
    key = key.ljust(64, b"\x00")
    ipad = bytes(k ^ 0x36 for k in key)
    opad = bytes(k ^ 0x5C for k in key)
    return sm3(opad + sm3(ipad + bytes(msg)))


# GB/T 32905—2016 附录 A 的两个示例
KAT = [
    (b"abc", "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"),
    (b"abcd" * 16, "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732"),
]

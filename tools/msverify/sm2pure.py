#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""sm2pure.py —— 独立的 SM2 解密、私钥解析、证书公钥提取。

为什么自己写而不借 Tongsuo/GmSSL：手算验证的意义是"不信任被测端"。用 Tongsuo
的 pkeyutl 去解 Tongsuo 样本的 PMS，等于被测库自己验自己。这里只用 Python
整数运算 + hashlib 的 SM3 摘要（来自 Python 链接的 OpenSSL，与被测的三套 TLCP
协议栈无关），曲线参数取自 GB/T 32918.5-2017。

标量乘法不是常数时间的——这是离线验证工具，不处理在线秘密，可以接受。
"""
from __future__ import annotations
import hashlib
import hmac
import base64
from dataclasses import dataclass

P = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF
A = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC
B = 0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93
N = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123
G = (0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7,
     0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0)


class SM2Error(Exception):
    pass


def sm3(b: bytes) -> bytes:
    # 走 cryptobackend：默认纯 Python SM3（2026-09-29 起），不再经 Python 链接的 OpenSSL
    import cryptobackend as CB
    return CB.sm3(b)


def i2b(x: int) -> bytes:
    return x.to_bytes(32, "big")


# ------------------------------------------------------------ 曲线运算
# 2026-10-03：按曲线参数化，使 GB/T 32918.3/.4 附录 A 的示例曲线（Fp-192、Fp-256 测试曲线）
# 能直接跑在检测所用的同一份代码上。推荐曲线下的行为不变（模块级函数默认 SM2P256V1）。
@dataclass(frozen=True)
class Curve:
    p: int
    a: int
    b: int
    n: int
    G: tuple
    name: str = ""

    @property
    def blen(self) -> int:
        """域元素字节长度 ⌈log2 p / 8⌉（GB/T 32918.1 §4.2.5）。"""
        return (self.p.bit_length() + 7) // 8

    @property
    def w(self) -> int:
        """密钥交换的 w = ⌈⌈log2 n⌉ / 2⌉ − 1（GB/T 32918.3 §6.1）。"""
        return (self.n.bit_length() + 1) // 2 - 1

    def i2b(self, x: int) -> bytes:
        return x.to_bytes(self.blen, "big")

    def on_curve(self, pt) -> bool:
        if pt is None:
            return False
        x, y = pt
        return 0 <= x < self.p and 0 <= y < self.p and (y * y - (x ** 3 + self.a * x + self.b)) % self.p == 0

    def add(self, p1, p2):
        if p1 is None:
            return p2
        if p2 is None:
            return p1
        (x1, y1), (x2, y2), p = p1, p2, self.p
        if x1 == x2:
            if (y1 + y2) % p == 0:
                return None
            lam = (3 * x1 * x1 + self.a) * pow(2 * y1, -1, p) % p
        else:
            lam = (y2 - y1) * pow(x2 - x1, -1, p) % p
        x3 = (lam * lam - x1 - x2) % p
        return (x3, (lam * (x1 - x3) - y1) % p)

    def mul(self, k: int, pt):
        r = None
        while k:
            if k & 1:
                r = self.add(r, pt)
            pt = self.add(pt, pt)
            k >>= 1
        return r


SM2P256V1 = Curve(P, A, B, N, G, "sm2p256v1")


def on_curve(pt, C: Curve = SM2P256V1) -> bool:
    return C.on_curve(pt)


def _add(p1, p2, C: Curve = SM2P256V1):
    return C.add(p1, p2)


def mul(k: int, pt, C: Curve = SM2P256V1):
    return C.mul(k, pt)


def pubkey_of(d: int):
    if not 1 <= d < N - 1:
        raise SM2Error("私钥 d 不在 [1, n-2] 范围内")
    return mul(d, G)


def kdf(z: bytes, klen: int) -> bytes:
    """GB/T 32918.4-2016 §5.4.3，杂凑函数取 SM3。"""
    out, ct = b"", 1
    while len(out) < klen:
        out += sm3(z + ct.to_bytes(4, "big"))
        ct += 1
    return out[:klen]


# ------------------------------------------------------------ 最小 DER 读取
def der_read(buf: bytes, off: int):
    """返回 (tag, content, next_off)；越界直接抛错，不做容错猜测。"""
    if off + 2 > len(buf):
        raise SM2Error(f"DER 在偏移 {off} 处截断")
    tag, ln = buf[off], buf[off + 1]
    p = off + 2
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4 or p + n > len(buf):
            raise SM2Error(f"DER 长度字段非法（偏移 {off}）")
        ln = int.from_bytes(buf[p:p + n], "big")
        p += n
    if p + ln > len(buf):
        raise SM2Error(f"DER 元素声明 {ln} 字节越界（偏移 {off}）")
    return tag, buf[p:p + ln], p + ln


def der_items(buf: bytes) -> list:
    out, off = [], 0
    while off < len(buf):
        t, c, off = der_read(buf, off)
        out.append((t, c))
    return out


def der_uint(content: bytes, notes: list, name: str) -> int:
    """按无符号读取 INTEGER，但把 DER 意义上的非规范编码如实记下来。
    （K05 教训：DER INTEGER 是有符号的，最高位为 1 且无前导 00 即为负数。）"""
    if content and content[0] & 0x80:
        notes.append(f"{name}: 最高位为 1 且无前导 00，按 DER 应为负数（非规范编码）")
    if len(content) > 1 and content[0] == 0 and not content[1] & 0x80:
        notes.append(f"{name}: 多余前导 00（非最短编码）")
    return int.from_bytes(content, "big")


# ------------------------------------------------------------ SM2 解密
def parse_sm2cipher(der: bytes) -> dict:
    """GM/T 0009-2012 SM2Cipher ::= SEQUENCE { x INTEGER, y INTEGER,
    hash OCTET STRING(32), ciphertext OCTET STRING }（C1C3C2 顺序）。"""
    notes: list = []
    t, body, end = der_read(der, 0)
    if t != 0x30:
        raise SM2Error(f"SM2Cipher 外层 tag=0x{t:02x}，应为 SEQUENCE(0x30)")
    if end != len(der):
        notes.append(f"SM2Cipher 之后还有 {len(der) - end} 字节残余")
    items = der_items(body)
    if [x[0] for x in items] != [0x02, 0x02, 0x04, 0x04]:
        raise SM2Error(f"SM2Cipher 字段 tag 序列 {[hex(x[0]) for x in items]}，应为 02,02,04,04")
    x = der_uint(items[0][1], notes, "C1.x")
    y = der_uint(items[1][1], notes, "C1.y")
    c3, c2 = items[2][1], items[3][1]
    if len(c3) != 32:
        notes.append(f"C3 长度 {len(c3)}，SM3 应为 32")
    return {"C1": (x, y), "C3": c3, "C2": c2, "notes": notes}


def decrypt(d: int, der: bytes, trace: dict | None = None, C: Curve = SM2P256V1) -> bytes:
    """GB/T 32918.4-2016 §7 解密流程 B1–B7，每步失败都抛错，不返回"半成品"。"""
    c = parse_sm2cipher(der)
    return decrypt_raw(d, c["C1"], c["C3"], c["C2"], trace, C, der_notes=c["notes"])


def decrypt_raw(d: int, C1, C3: bytes, C2: bytes, trace: dict | None = None,
                C: Curve = SM2P256V1, der_notes=None) -> bytes:
    """B1–B7 本体，与密文编码（DER / C1‖C3‖C2 字节串）解耦，供附录 A 示例直接调用。"""
    b = C.i2b
    if trace is not None:
        trace.update({"C1.x": b(C1[0]).hex(), "C1.y": b(C1[1]).hex(),
                      "C3": C3.hex(), "C2_len": len(C2), "der_notes": der_notes or []})
    if not C.on_curve(C1):                                 # B1
        raise SM2Error("B1: C1 不在 SM2 曲线上")
    xy = C.mul(d, C1)                                      # B3（余因子 h=1，B2 平凡）
    if xy is None:
        raise SM2Error("B3: [d]C1 为无穷远点")
    x2, y2 = b(xy[0]), b(xy[1])
    t = kdf(x2 + y2, len(C2))                              # B4
    if not any(t):
        raise SM2Error("B4: KDF 输出全 0")
    M = bytes(a ^ b_ for a, b_ in zip(C2, t))              # B5
    u = sm3(x2 + M + y2)                                   # B6
    if trace is not None:
        trace.update({"x2": x2.hex(), "y2": y2.hex(), "t": t.hex(), "u": u.hex(), "u_eq_C3": u == C3})
    if not hmac.compare_digest(u, C3):
        raise SM2Error("B6: u ≠ C3，密文完整性校验失败（私钥不对或密文被篡改）")
    return M


def encrypt_with_k(P_B, M: bytes, k: int, C: Curve = SM2P256V1) -> tuple:
    """§6.1 A1–A8，k 由调用方给定。**仅供附录 A 示例与自测**，不进检测路径。返回 (C1, C3, C2)。"""
    C1 = C.mul(k, C.G)                                     # A2
    xy = C.mul(k, P_B)                                     # A4（h=1，A3 平凡）
    x2, y2 = C.i2b(xy[0]), C.i2b(xy[1])
    t = kdf(x2 + y2, len(M))                               # A5
    if not any(t):
        raise SM2Error("A5: KDF 输出全 0，须换 k")
    C2 = bytes(a ^ b_ for a, b_ in zip(M, t))              # A6
    C3 = sm3(x2 + M + y2)                                  # A7
    return C1, C3, C2


def decrypt_gmssl_python(d: int, der: bytes) -> bytes | None:
    """第二后端：第三方 gmssl-python 包。⚠ 实测它的 decrypt() 计算了 u
    却从不和 C3 比较（静默跳过 B6），所以这里只拿它当"明文是否一致"的对照，
    不用它判定完整性。包不存在时返回 None。"""
    try:
        from gmssl import sm2 as gsm2
    except ImportError:
        return None
    c = parse_sm2cipher(der)
    raw = i2b(c["C1"][0]) + i2b(c["C1"][1]) + c["C3"] + c["C2"]
    cs = gsm2.CryptSM2(private_key=f"{d:064x}", public_key="", mode=1)
    return cs.decrypt(raw)


# ------------------------------------------------------------ 私钥加载
OID_EC_PUBKEY = bytes.fromhex("2a8648ce3d0201")
OID_SM2 = bytes.fromhex("2a811ccf5501822d")
OID_PBES2 = bytes.fromhex("2a864886f70d01050d")
OID_PBKDF2 = bytes.fromhex("2a864886f70d01050c")
OID_HMAC_SM3 = bytes.fromhex("2a811ccf5501831102")       # 1.2.156.10197.1.401.2（GmSSL pkcs8.c 实测）
OID_SM3_BARE = bytes.fromhex("2a811ccf55018311")         # 1.2.156.10197.1.401 是 SM3 摘要本身，个别实现拿来当 PRF
OID_HMAC_SHA256 = bytes.fromhex("2a864886f70d0209")
OID_SM4_CBC = bytes.fromhex("2a811ccf55016802")
OID_AES256_CBC = bytes.fromhex("60864801650304012a")      # 2.16.840.1.101.3.4.1.42


def _pem_body(text: str) -> tuple:
    lines = text.strip().splitlines()
    label = lines[0].strip("- ").replace("BEGIN ", "")
    b64 = "".join(l for l in lines[1:] if not l.startswith("-----"))
    return label, base64.b64decode(b64)


def _pbkdf2(prf_hash: str, pw: bytes, salt: bytes, it: int, dklen: int) -> bytes:
    """手写 PBKDF2（RFC 8018 §5.2），不依赖 hashlib.pbkdf2_hmac 是否认识 sm3。"""
    out, i = b"", 1
    while len(out) < dklen:
        u = hmac.new(pw, salt + i.to_bytes(4, "big"), prf_hash).digest()
        t = bytearray(u)
        for _ in range(it - 1):
            u = hmac.new(pw, u, prf_hash).digest()
            t = bytearray(a ^ b for a, b in zip(t, u))
        out += bytes(t)
        i += 1
    return out[:dklen]


def _decrypt_pbes2(params: bytes, ct: bytes, password: str) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    kdf_alg, enc_alg = der_items(params)
    kdf_oid, kdf_par = der_items(kdf_alg[1])
    if kdf_oid[1] != OID_PBKDF2:
        raise SM2Error("PBES2 的 KDF 不是 PBKDF2")
    kp = der_items(kdf_par[1])
    salt, it = kp[0][1], int.from_bytes(kp[1][1], "big")
    prf = "sha1"
    for t, c in kp[2:]:
        if t == 0x30:
            oid = der_items(c)[0][1]
            prf = {OID_HMAC_SM3: "sm3", OID_SM3_BARE: "sm3", OID_HMAC_SHA256: "sha256"}.get(oid)
            if prf is None:
                raise SM2Error(f"不支持的 PBKDF2 PRF OID {oid.hex()}")
    enc_oid, iv = der_items(enc_alg[1])
    if enc_oid[1] == OID_SM4_CBC:
        key = _pbkdf2(prf, password.encode(), salt, it, 16)
        algo = algorithms.SM4(key)
    elif enc_oid[1] == OID_AES256_CBC:
        key = _pbkdf2(prf, password.encode(), salt, it, 32)
        algo = algorithms.AES(key)
    else:
        raise SM2Error(f"不支持的 PBES2 加密算法 OID {enc_oid[1].hex()}")
    dec = Cipher(algo, modes.CBC(iv[1])).decryptor()
    pt = dec.update(ct) + dec.finalize()
    pad = pt[-1]
    if not 1 <= pad <= 16 or pt[-pad:] != bytes([pad]) * pad:
        raise SM2Error("私钥解密后填充非法——口令很可能不对")
    return pt[:-pad]


def _d_from_ecprivatekey(der: bytes) -> int:
    items = der_items(der_read(der, 0)[1])
    if items[0] != (0x02, b"\x01") or items[1][0] != 0x04:
        raise SM2Error("ECPrivateKey 结构不符合 RFC 5915")
    return int.from_bytes(items[1][1], "big")


def load_private_key(path: str, password: str | None = None) -> int:
    """支持：PKCS#8 明文（Tongsuo 默认）、PKCS#8 加密 PBES2（GmSSL 默认，
    PBKDF2-HMAC-SM3 + SM4-CBC）、SEC1 "EC PRIVATE KEY"。返回标量 d。"""
    label, der = _pem_body(open(path).read())
    if label == "EC PRIVATE KEY":
        return _d_from_ecprivatekey(der)
    if label == "ENCRYPTED PRIVATE KEY":
        if password is None:
            raise SM2Error(f"{path} 是加密私钥，需要 --pass")
        alg, ct = der_items(der_read(der, 0)[1])
        oid, params = der_items(alg[1])
        if oid[1] != OID_PBES2:
            raise SM2Error("加密私钥不是 PBES2")
        der = _decrypt_pbes2(params[1], ct[1], password)
    elif label != "PRIVATE KEY":
        raise SM2Error(f"不认识的 PEM 标签 {label}")
    ver, alg, pk = der_items(der_read(der, 0)[1])[:3]
    oids = [c for t, c in der_items(alg[1]) if t == 0x06]
    if OID_EC_PUBKEY not in oids and OID_SM2 not in oids:
        raise SM2Error("PKCS#8 算法不是 EC/SM2")
    return _d_from_ecprivatekey(pk[1])


def cert_pubkey(cert_der: bytes):
    """Certificate → TBSCertificate → SubjectPublicKeyInfo 的 BIT STRING 点。"""
    tbs = der_items(der_read(cert_der, 0)[1])[0][1]
    fields = der_items(tbs)
    if fields[0][0] == 0xA0:
        fields = fields[1:]
    spki = der_items(fields[5][1])
    bits = spki[1][1]
    if bits[0] != 0 or bits[1] != 0x04 or len(bits) != 66:
        raise SM2Error("证书公钥不是未压缩的 256 位点")
    return (int.from_bytes(bits[2:34], "big"), int.from_bytes(bits[34:66], "big"))


# ------------------------------------------------------------ SM2 密钥交换（GB/T 32918.3-2016 §6.1）
DEFAULT_ID = b"1234567812345678"   # 线上不传 ID，按业界惯例写死，不作为检测参数


def za(pub, uid: bytes = DEFAULT_ID, C: Curve = SM2P256V1) -> bytes:
    """Z = SM3(ENTL ‖ ID ‖ a ‖ b ‖ x_G ‖ y_G ‖ x_P ‖ y_P)，ENTL 为 ID 的比特长度（2 字节）。"""
    entl = (len(uid) * 8).to_bytes(2, "big")
    b = C.i2b
    return sm3(entl + uid + b(C.a) + b(C.b) + b(C.G[0]) + b(C.G[1]) + b(pub[0]) + b(pub[1]))


_W = 127                                       # 推荐曲线的 w；一般曲线用 Curve.w


def _xbar(x: int, C: Curve = SM2P256V1) -> int:
    w = C.w
    return (1 << w) + (x & ((1 << w) - 1))


def parse_point(b: bytes):
    """未压缩点 04‖X‖Y → (x, y)，并检查在曲线上。"""
    if len(b) != 65 or b[0] != 0x04:
        raise SM2Error(f"不是 65 字节未压缩点（长度 {len(b)}，首字节 {b[:1].hex()}）")
    pt = (int.from_bytes(b[1:33], "big"), int.from_bytes(b[33:], "big"))
    if not on_curve(pt):
        raise SM2Error("点不在 SM2 曲线上")
    return pt


def key_exchange(d_self: int, r_self: int, P_peer, R_peer, is_responder: bool,
                 klen: int = 48, trace: dict | None = None, C: Curve = SM2P256V1,
                 uid_self: bytes = DEFAULT_ID, uid_peer: bytes = DEFAULT_ID) -> bytes:
    """一方用自己的静态私钥 d、临时私钥 r，加上对方的静态公钥 P、临时公钥 R，算出共享密钥 K。

    t = (d + x̄_self · r) mod n；V = [h·t](P_peer + [x̄_peer] R_peer)，h = 1；
    K = KDF(x_V ‖ y_V ‖ Z_A ‖ Z_B, klen)。无论哪一方计算，Z_A 永远是发起方 A 的、Z_B 是响应方 B 的。
    不计算可选的确认值 S_A/S_B（TLCP 不用）。"""
    if not 1 <= d_self < C.n - 1:
        raise SM2Error("私钥 d 不在 [1, n-2] 范围内")
    R_self = C.mul(r_self, C.G)
    P_self = C.mul(d_self, C.G)
    if not C.on_curve(R_peer):
        raise SM2Error("对方临时公钥不在曲线上")
    t = (d_self + _xbar(R_self[0], C) * r_self) % C.n
    V = C.mul(t, C.add(P_peer, C.mul(_xbar(R_peer[0], C), R_peer)))
    if V is None:
        raise SM2Error("V 为无穷远点，协商失败")
    z_self, z_peer = za(P_self, uid_self, C), za(P_peer, uid_peer, C)
    zA, zB = (z_peer, z_self) if is_responder else (z_self, z_peer)
    b = C.i2b
    K = kdf(b(V[0]) + b(V[1]) + zA + zB, klen)
    if trace is not None:
        trace.update({"t": b(t).hex(), "x_V": b(V[0]).hex(), "y_V": b(V[1]).hex(),
                      "Z_A": zA.hex(), "Z_B": zB.hex(), "K": K.hex(),
                      "role": "B（响应方，TLCP 客户端）" if is_responder else "A（发起方，TLCP 服务端）"})
    return K

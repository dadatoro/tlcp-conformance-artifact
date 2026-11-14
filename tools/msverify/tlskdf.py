#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tlskdf.py —— TLS 1.2（RFC 5246 §5/§6.3）与 TLS 1.3（RFC 9846 §7.1）的密钥派生、记录解密与 Finished 校验。

与 tlcpkdf.py 平行（2026-11-03，判据 I 扩到国际侧）。同一套"trace 记中间值"的写法。

TLS 1.2：PRF = P_<hash>(secret, label‖seed)，hash 由套件决定（SHA-256；_SHA384 套件用 SHA-384）。
         key_block = PRF(ms, "key expansion", SR‖CR)；Finished = PRF(ms, label, Hash(transcript))[0:12]。
         记录保护：AES-CBC + HMAC（MAC-then-Encrypt，显式 IV）与 AES-GCM（nonce = implicit(4)‖explicit(8)）。
TLS 1.3：HKDF-Extract / HKDF-Expand-Label（§7.1），traffic key = Expand-Label(secret,"key"), iv = ("iv")；
         记录保护 AES-GCM / ChaCha20-Poly1305（nonce = iv XOR seq），AAD = 外层记录头 5 字节；
         Finished = HMAC(finished_key, Hash(transcript))，finished_key = Expand-Label(traffic_secret,"finished","",H.len)。
         keylog 里给的是 CLIENT_HANDSHAKE_TRAFFIC_SECRET / SERVER_HANDSHAKE_TRAFFIC_SECRET 等（NSS 格式）。

依赖：hashlib（SHA-2）、hmac；AES/ChaCha20 用 cryptography（与 padding_oracle 工具同一依赖）。
"""
from __future__ import annotations
import hashlib
import hmac as _hmac

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

TLS12 = b"\x03\x03"

# ---------------------------------------------------------------- 套件表（只收本工具会遇到的）
# TLS 1.2：(name, kx, prf_hash, mode, enc_key_len, mac_hash|None, mac_len, iv_len)
SUITES12 = {
    0x002F: ("RSA_WITH_AES_128_CBC_SHA", "RSA", "sha256", "CBC", 16, "sha1", 20, 16),
    0x0035: ("RSA_WITH_AES_256_CBC_SHA", "RSA", "sha256", "CBC", 32, "sha1", 20, 16),
    0x003C: ("RSA_WITH_AES_128_CBC_SHA256", "RSA", "sha256", "CBC", 16, "sha256", 32, 16),
    0x003D: ("RSA_WITH_AES_256_CBC_SHA256", "RSA", "sha256", "CBC", 32, "sha256", 32, 16),
    0x009C: ("RSA_WITH_AES_128_GCM_SHA256", "RSA", "sha256", "GCM", 16, None, 0, 4),
    0x009D: ("RSA_WITH_AES_256_GCM_SHA384", "RSA", "sha384", "GCM", 32, None, 0, 4),
    0xC013: ("ECDHE_RSA_WITH_AES_128_CBC_SHA", "ECDHE", "sha256", "CBC", 16, "sha1", 20, 16),
    0xC014: ("ECDHE_RSA_WITH_AES_256_CBC_SHA", "ECDHE", "sha256", "CBC", 32, "sha1", 20, 16),
    0xC027: ("ECDHE_RSA_WITH_AES_128_CBC_SHA256", "ECDHE", "sha256", "CBC", 16, "sha256", 32, 16),
    0xC028: ("ECDHE_RSA_WITH_AES_256_CBC_SHA384", "ECDHE", "sha384", "CBC", 32, "sha384", 48, 16),
    0xC02F: ("ECDHE_RSA_WITH_AES_128_GCM_SHA256", "ECDHE", "sha256", "GCM", 16, None, 0, 4),
    0xC030: ("ECDHE_RSA_WITH_AES_256_GCM_SHA384", "ECDHE", "sha384", "GCM", 32, None, 0, 4),
    0xC009: ("ECDHE_ECDSA_WITH_AES_128_CBC_SHA", "ECDHE", "sha256", "CBC", 16, "sha1", 20, 16),
    0xC00A: ("ECDHE_ECDSA_WITH_AES_256_CBC_SHA", "ECDHE", "sha256", "CBC", 32, "sha1", 20, 16),
    0xC023: ("ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", "ECDHE", "sha256", "CBC", 16, "sha256", 32, 16),
    0xC024: ("ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", "ECDHE", "sha384", "CBC", 32, "sha384", 48, 16),
    0xC02B: ("ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "ECDHE", "sha256", "GCM", 16, None, 0, 4),
    0xC02C: ("ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "ECDHE", "sha384", "GCM", 32, None, 0, 4),
}
# TLS 1.3：(name, hash, aead, key_len)
SUITES13 = {
    0x1301: ("AES_128_GCM_SHA256", "sha256", "AESGCM", 16),
    0x1302: ("AES_256_GCM_SHA384", "sha384", "AESGCM", 32),
    0x1303: ("CHACHA20_POLY1305_SHA256", "sha256", "CHACHA20", 32),
    0x00C6: ("SM4_GCM_SM3", "sm3", "SM4GCM", 16),            # RFC 8998；SM4-GCM 用 cryptobackend
    0x00C7: ("SM4_CCM_SM3", "sm3", "SM4CCM", 16),            # RFC 8998；暂不支持解密，只做 schedule
}


def H(name: str, b: bytes) -> bytes:
    return hashlib.new(name, b).digest()


def hmac_h(name: str, k: bytes, m: bytes) -> bytes:
    # digestmod 必须接受可选的初始数据：密钥长于分组长度（如 TLS 1.2 + P-521 的 66 字节 PMS > SHA-256 的 64）时，
    # hmac 会调用 digestmod(key) 先把密钥杂凑。原来写成无参 lambda，P-521 下直接 TypeError（2026-11-04 #13 探针首跑发现）。
    return _hmac.new(k, m, lambda d=b"": hashlib.new(name, d)).digest()


def hlen(name: str) -> int:
    return hashlib.new(name).digest_size


# ---------------------------------------------------------------- TLS 1.2
def prf12(hname: str, secret: bytes, label: bytes, seed: bytes, length: int, trace: list | None = None) -> bytes:
    """RFC 5246 §5：P_hash(secret, label‖seed)。"""
    s = label + seed
    a, out, i = s, b"", 0
    while len(out) < length:
        i += 1
        a = hmac_h(hname, secret, a)
        blk = hmac_h(hname, secret, a + s)
        if trace is not None:
            trace.append({"i": i, "A": a.hex(), "block": blk.hex()})
        out += blk
    return out[:length]


def key_block_layout12(suite) -> list:
    _, _, _, mode, klen, _, maclen, ivlen = suite
    if mode == "CBC":
        return [("client_write_MAC_key", maclen), ("server_write_MAC_key", maclen),
                ("client_write_key", klen), ("server_write_key", klen),
                ("client_write_IV", ivlen), ("server_write_IV", ivlen)]
    return [("client_write_key", klen), ("server_write_key", klen),
            ("client_write_IV", ivlen), ("server_write_IV", ivlen)]


def split_key_block12(kb: bytes, suite) -> dict:
    out, p = {}, 0
    for name, n in key_block_layout12(suite):
        out[name] = kb[p:p + n]
        p += n
    return out


def key_block_len12(suite) -> int:
    return sum(n for _, n in key_block_layout12(suite))


def decrypt_record12(suite, keys: dict, side: str, seq: int, ctype: int, payload: bytes,
                     trace: dict | None = None, etm: bool = False) -> bytes:
    """TLS 1.2 记录解密（RFC 5246 §6.2.3.2 CBC 显式 IV / RFC 5288 GCM）。失败抛 ValueError。
    etm=True 走 RFC 7366 encrypt-then-MAC：MAC 在密文外面，MAC 输入是 seq‖type‖version‖len(IV‖ct)‖IV‖ct；
    OpenSSL 双方都支持时默认协商（ServerHello 扩展 0x0016），所以现场 CBC 会话多半是 EtM。"""
    _, _, _, mode, klen, machash, maclen, ivlen = suite
    k = keys[f"{side}_write_key"]
    t = trace if trace is not None else {}
    if mode == "CBC":
        mk = keys[f"{side}_write_MAC_key"]
        t["encrypt_then_mac"] = etm
        if etm:
            if len(payload) < 16 + 16 + maclen or (len(payload) - maclen - 16) % 16:
                raise ValueError(f"EtM CBC 记录长度 {len(payload)} 不合法")
            enc_part, mac = payload[:-maclen], payload[-maclen:]
            mac_in = seq.to_bytes(8, "big") + bytes([ctype]) + TLS12 + len(enc_part).to_bytes(2, "big") + enc_part
            exp = hmac_h(machash, mk, mac_in)
            t.update({"mac_input_len": len(mac_in), "mac_got": mac.hex(), "mac_expected": exp.hex(),
                      "mac_ok": _hmac.compare_digest(mac, exp)})
            if not t["mac_ok"]:
                raise ValueError(f"EtM HMAC-{machash.upper()} 不匹配")
            iv, ct = enc_part[:16], enc_part[16:]
            dec = Cipher(algorithms.AES(k), modes.CBC(iv)).decryptor()
            pt = dec.update(ct) + dec.finalize()
            pad = pt[-1]
            t["explicit_IV"], t["padding_length"] = iv.hex(), pad
            if pad + 1 > len(pt) or pt[-(pad + 1):] != bytes([pad]) * (pad + 1):
                t["padding_ok"] = False
                raise ValueError("CBC 填充不合法")
            t["padding_ok"] = True
            return pt[:-(pad + 1)]
        if len(payload) < 32 or (len(payload) - 16) % 16:
            raise ValueError(f"CBC 记录长度 {len(payload)} 不合法")
        iv, ct = payload[:16], payload[16:]
        dec = Cipher(algorithms.AES(k), modes.CBC(iv)).decryptor()
        pt = dec.update(ct) + dec.finalize()
        pad = pt[-1]
        t["explicit_IV"], t["padding_length"] = iv.hex(), pad
        if pad + 1 + maclen > len(pt) or pt[-(pad + 1):] != bytes([pad]) * (pad + 1):
            t["padding_ok"] = False
            raise ValueError("CBC 填充不合法（密钥错误时的典型表现）")
        t["padding_ok"] = True
        body = pt[:-(pad + 1)]
        content, mac = body[:-maclen], body[-maclen:]
        mac_in = seq.to_bytes(8, "big") + bytes([ctype]) + TLS12 + len(content).to_bytes(2, "big") + content
        exp = hmac_h(machash, mk, mac_in)
        t.update({"mac_input": mac_in.hex(), "mac_got": mac.hex(), "mac_expected": exp.hex(),
                  "mac_ok": _hmac.compare_digest(mac, exp)})
        if not t["mac_ok"]:
            raise ValueError(f"HMAC-{machash.upper()} 不匹配")
        return content
    if len(payload) < 8 + 16:
        raise ValueError(f"GCM 记录长度 {len(payload)} 不合法")
    explicit, ct, tag = payload[:8], payload[8:-16], payload[-16:]
    nonce = keys[f"{side}_write_IV"] + explicit
    aad = seq.to_bytes(8, "big") + bytes([ctype]) + TLS12 + len(ct).to_bytes(2, "big")
    t.update({"nonce": nonce.hex(), "aad": aad.hex(), "tag": tag.hex()})
    try:
        pt = AESGCM(k).decrypt(nonce, ct + tag, aad)
    except Exception:
        t["tag_ok"] = False
        raise ValueError("AES-GCM 认证标签不匹配")
    t["tag_ok"] = True
    return pt


def expected_verify_data12(hname: str, ms: bytes, label: bytes, transcript: bytes, trace: dict | None = None) -> bytes:
    h = H(hname, transcript)
    vd = prf12(hname, ms, label, h, 12)
    if trace is not None:
        trace.update({"transcript_len": len(transcript), f"transcript_{hname}": h.hex(), "verify_data_expected": vd.hex()})
    return vd


# ---------------------------------------------------------------- TLS 1.3（RFC 9846 §7.1）
def hkdf_extract(hname: str, salt: bytes, ikm: bytes) -> bytes:
    if not salt:
        salt = bytes(hlen(hname))
    return hmac_h(hname, salt, ikm)


def hkdf_expand(hname: str, prk: bytes, info: bytes, length: int) -> bytes:
    out, t, i = b"", b"", 0
    while len(out) < length:
        i += 1
        t = hmac_h(hname, prk, t + info + bytes([i]))
        out += t
    return out[:length]


def hkdf_expand_label(hname: str, secret: bytes, label: bytes, context: bytes, length: int,
                      trace: dict | None = None) -> bytes:
    """HkdfLabel = uint16 length ‖ opaque label<7..255> = "tls13 " + Label ‖ opaque context<0..255>。"""
    full = b"tls13 " + label
    info = length.to_bytes(2, "big") + bytes([len(full)]) + full + bytes([len(context)]) + context
    out = hkdf_expand(hname, secret, info, length)
    if trace is not None:
        trace.update({"label": label.decode(), "info": info.hex(), "expanded": out.hex()})
    return out


def derive_secret(hname: str, secret: bytes, label: bytes, transcript: bytes, trace: dict | None = None) -> bytes:
    return hkdf_expand_label(hname, secret, label, H(hname, transcript), hlen(hname), trace)


def schedule13(hname: str, ecdhe: bytes, transcript_to_sh: bytes, transcript_to_sfin: bytes | None = None,
               psk: bytes | None = None, trace: dict | None = None) -> dict:
    """从 (EC)DHE 共享秘密出发走完 §7.1 的密钥 schedule（实验室路径：需要临时私钥才拿得到 ecdhe）。
    现场路径不走这里——keylog 直接给 traffic secret，见 finished_key13 / traffic_keys13。"""
    L = hlen(hname)
    early = hkdf_extract(hname, b"", psk or bytes(L))
    d1 = derive_secret(hname, early, b"derived", b"")
    hs = hkdf_extract(hname, d1, ecdhe)
    out = {"early_secret": early, "handshake_secret": hs,
           "client_handshake_traffic_secret": derive_secret(hname, hs, b"c hs traffic", transcript_to_sh),
           "server_handshake_traffic_secret": derive_secret(hname, hs, b"s hs traffic", transcript_to_sh)}
    d2 = derive_secret(hname, hs, b"derived", b"")
    master = hkdf_extract(hname, d2, bytes(L))
    out["master_secret"] = master
    if transcript_to_sfin is not None:
        out["client_application_traffic_secret_0"] = derive_secret(hname, master, b"c ap traffic", transcript_to_sfin)
        out["server_application_traffic_secret_0"] = derive_secret(hname, master, b"s ap traffic", transcript_to_sfin)
        out["exporter_master_secret"] = derive_secret(hname, master, b"exp master", transcript_to_sfin)
    if trace is not None:
        trace.update({k: v.hex() for k, v in out.items()})
    return out


def traffic_keys13(hname: str, secret: bytes, key_len: int, trace: dict | None = None) -> tuple:
    key = hkdf_expand_label(hname, secret, b"key", b"", key_len)
    iv = hkdf_expand_label(hname, secret, b"iv", b"", 12)
    if trace is not None:
        trace.update({"key": key.hex(), "iv": iv.hex()})
    return key, iv


def finished_key13(hname: str, traffic_secret: bytes) -> bytes:
    return hkdf_expand_label(hname, traffic_secret, b"finished", b"", hlen(hname))


def expected_verify_data13(hname: str, traffic_secret: bytes, transcript: bytes, trace: dict | None = None) -> bytes:
    fk = finished_key13(hname, traffic_secret)
    h = H(hname, transcript)
    vd = hmac_h(hname, fk, h)
    if trace is not None:
        trace.update({"finished_key": fk.hex(), "transcript_hash": h.hex(), "verify_data_expected": vd.hex()})
    return vd


def decrypt_record13(suite13, key: bytes, iv: bytes, seq: int, header: bytes, payload: bytes,
                     trace: dict | None = None) -> tuple:
    """RFC 9846 §5.2–5.3：nonce = iv XOR pad64(seq)，AAD = 记录头（type 23 ‖ 0303 ‖ length）。
    返回 (内层明文, 内层 content type)；去掉 TLSInnerPlaintext 的零填充。"""
    _, hname, aead, klen = suite13
    nonce = bytes(a ^ b for a, b in zip(iv, seq.to_bytes(12, "big")))
    t = trace if trace is not None else {}
    t.update({"nonce": nonce.hex(), "aad": header.hex()})
    try:
        if aead == "AESGCM":
            pt = AESGCM(key).decrypt(nonce, payload, header)
        elif aead == "CHACHA20":
            pt = ChaCha20Poly1305(key).decrypt(nonce, payload, header)
        elif aead == "SM4GCM":
            import cryptobackend as CB
            pt = CB.sm4_gcm_decrypt(key, nonce, payload[:-16], payload[-16:], header)
        else:
            raise ValueError(f"不支持的 AEAD {aead}")
    except ValueError:
        raise
    except Exception:
        t["tag_ok"] = False
        raise ValueError("AEAD 认证标签不匹配")
    t["tag_ok"] = True
    i = len(pt) - 1
    while i >= 0 and pt[i] == 0:
        i -= 1
    if i < 0:
        raise ValueError("TLSInnerPlaintext 没有 content type")
    return pt[:i], pt[i]

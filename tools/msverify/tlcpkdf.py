#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tlcpkdf.py —— GB/T 38636-2020 的 PRF、key_block 切分、记录解密与 Finished 校验。

每个函数都可以把中间值写进 trace 字典，目的是产出一份能和手算答卷逐项对照的记录，
而不只是一句"通过"。
"""
from __future__ import annotations
import hmac as _hmac

import cryptobackend as CB   # SM3/SM4 后端：默认纯 Python，见 cryptobackend.py

TLCP_VERSION = b"\x01\x01"

# GB/T 38636-2020 表 2 中本工具支持的套件：(名称, 密钥交换, 记录保护)
SUITES = {
    0xE013: ("ECC_SM4_CBC_SM3", "ECC", "CBC"),
    0xE011: ("ECDHE_SM4_CBC_SM3", "ECDHE", "CBC"),
    0xE053: ("ECC_SM4_GCM_SM3", "ECC", "GCM"),
    0xE051: ("ECDHE_SM4_GCM_SM3", "ECDHE", "GCM"),
}


def sm3(b: bytes) -> bytes:
    return CB.sm3(b)


def hmac_sm3(k: bytes, m: bytes) -> bytes:
    return CB.hmac_sm3(k, m)


def prf(secret: bytes, label: bytes, seed: bytes, length: int, trace: list | None = None) -> bytes:
    """PRF(secret, label, seed) = P_SM3(secret, label || seed)；
    A(0)=seed', A(i)=HMAC(secret, A(i-1))，输出 HMAC(secret, A(i) || seed') 的拼接。"""
    s = label + seed
    a, out, i = s, b"", 0
    while len(out) < length:
        i += 1
        a = hmac_sm3(secret, a)
        blk = hmac_sm3(secret, a + s)
        if trace is not None:
            trace.append({"i": i, "A": a.hex(), "block": blk.hex()})
        out += blk
    return out[:length]


def key_block_layout(mode: str) -> list:
    """(字段名, 长度)。CBC：MAC 密钥 32（HMAC-SM3）、SM4 密钥 16、IV 16；
    GCM：无 MAC 密钥，隐式 IV（salt）4 字节。顺序与 TLS 1.2 相同：先两侧 MAC、再两侧密钥、再两侧 IV。"""
    if mode == "CBC":
        return [("client_write_MAC_key", 32), ("server_write_MAC_key", 32),
                ("client_write_key", 16), ("server_write_key", 16),
                ("client_write_IV", 16), ("server_write_IV", 16)]
    return [("client_write_key", 16), ("server_write_key", 16),
            ("client_write_IV", 4), ("server_write_IV", 4)]


def split_key_block(kb: bytes, mode: str) -> dict:
    out, p = {}, 0
    for name, n in key_block_layout(mode):
        out[name] = kb[p:p + n]
        p += n
    return out


def key_block_len(mode: str) -> int:
    return sum(n for _, n in key_block_layout(mode))


def decrypt_record(mode: str, keys: dict, side: str, seq: int, ctype: int,
                   payload: bytes, trace: dict | None = None) -> bytes:
    """返回明文 content；任何一步不通过都抛 ValueError（带原因），不返回半成品。
    side = "client" 或 "server"（即写方）。"""
    k = keys[f"{side}_write_key"]
    t = trace if trace is not None else {}
    if mode == "CBC":
        mk = keys[f"{side}_write_MAC_key"]
        if len(payload) < 16 + 16 or (len(payload) - 16) % 16:
            raise ValueError(f"CBC 记录长度 {len(payload)} 不合法")
        iv, ct = payload[:16], payload[16:]
        pt = CB.sm4_cbc_decrypt(k, iv, ct)
        pad = pt[-1]
        t["explicit_IV"] = iv.hex()
        t["padding_length"] = pad
        if pad + 1 + 32 > len(pt) or pt[-(pad + 1):] != bytes([pad]) * (pad + 1):
            t["padding_ok"] = False
            raise ValueError("CBC 填充不合法（密钥错误时的典型表现）")
        t["padding_ok"] = True
        body = pt[:-(pad + 1)]
        content, mac = body[:-32], body[-32:]
        mac_in = seq.to_bytes(8, "big") + bytes([ctype]) + TLCP_VERSION + \
            len(content).to_bytes(2, "big") + content
        exp = hmac_sm3(mk, mac_in)
        t.update({"mac_input": mac_in.hex(), "mac_got": mac.hex(), "mac_expected": exp.hex(),
                  "mac_ok": _hmac.compare_digest(mac, exp)})
        if not t["mac_ok"]:
            raise ValueError("HMAC-SM3 不匹配")
        return content
    # GCM：nonce = salt(4) || explicit(8)，AAD = seq || type || version || 明文长度
    if len(payload) < 8 + 16:
        raise ValueError(f"GCM 记录长度 {len(payload)} 不合法")
    explicit, ct, tag = payload[:8], payload[8:-16], payload[-16:]
    nonce = keys[f"{side}_write_IV"] + explicit
    aad = seq.to_bytes(8, "big") + bytes([ctype]) + TLCP_VERSION + len(ct).to_bytes(2, "big")
    t.update({"nonce": nonce.hex(), "aad": aad.hex(), "tag": tag.hex()})
    try:
        pt = CB.sm4_gcm_decrypt(k, nonce, ct, tag, aad)
    except ValueError:
        t["tag_ok"] = False
        raise ValueError("SM4-GCM 认证标签不匹配")
    t["tag_ok"] = True
    return pt


def expected_verify_data(ms: bytes, label: bytes, transcript: bytes, trace: dict | None = None) -> bytes:
    h = sm3(transcript)
    vd = prf(ms, label, h, 12)
    if trace is not None:
        trace.update({"transcript_len": len(transcript), "transcript_sm3": h.hex(),
                      "verify_data_expected": vd.hex()})
    return vd

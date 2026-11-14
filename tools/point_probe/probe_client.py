#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_client.py —— 点校验探针的检查方客户端：最小 TLS 1.3 / TLS 1.2 ECDHE 客户端（交接 #13，2026-11-04）。

只做探针需要的部分：发出可控的 key_share / ClientKeyExchange 公钥，按预言（或诚实）共享秘密走完密钥编排，
**验证服务端的 Finished**。服务端 Finished 用预言秘密验证通过 = 服务端接受了探针点并算出了预言值。
不验证服务端证书和签名（探针只关心密钥交换；身份另有判据），不发应用数据。

TLS 1.3：server Finished 在 client Finished 之前到达，验证它就够了；客户端随后直接断开，不发 client Finished。
TLS 1.2：server Finished 要等客户端发完 CKE + CCS + Finished 才来，所以客户端用同一秘密算出并加密自己的 Finished。
         只支持 AES-GCM 套件（ECDHE_ECDSA/RSA_WITH_AES_128/256_GCM）；不提供 EMS、EtM，减少变量。

每次连接输出一条 JSON：收发的全部记录（hex）、所用秘密、响应分类 cls 与细节，供 judge 离线重判。
响应分类（cls）：
  accepted                   server Finished 用所用秘密验证通过
  finished_mismatch          解密成功但 verify_data 不符
  decrypt_failed             服务端加密记录用所用秘密解不开（它算出的秘密与我们不同）
  alert_before_server_hello  （1.3）ServerHello 之前收到告警      —— 1.3 中公钥处理发生在这一阶段
  closed_before_server_hello （1.3）ServerHello 之前断开
  hello_retry_request        （1.3）服务端要求换群（不支持所测群）
  server_hello_no_secret     （1.3）收到 ServerHello，但本模式无预言，无法继续（h2c/offcurve 对照）
  alert_after_server_hello   （1.3）ServerHello 之后收到明文告警
  alert_before_ccs           （1.2）发出 CKE 后、服务端 CCS 前收到告警 —— 1.2 中公钥处理发生在这一阶段
  alert_before_cke           （1.2）握手前半段即告警（群/套件不支持等）
  closed_before_ccs / closed_after_server_hello / closed_after_ccs
  group_mismatch             服务端用了别的群
  error                      本地异常（记 detail）
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import socket
import struct
import sys
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
sys.path.insert(0, os.path.abspath(os.path.join(_HERE, "..", "msverify")))
import pointprobe as PP  # noqa: E402
import tlskdf as K  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
SIGALGS = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0807, 0x0808, 0x0708, 0x0203, 0x0201]
SUITES13_DEFAULT = {0x0029: [0x00C6]}            # curveSM2 → TLS_SM4_GCM_SM3（RFC 8998）
SUITES13_INTL = [0x1301, 0x1302, 0x1303]
SUITES12_DEFAULT = [0xC02B, 0xC02F, 0xC02C, 0xC030]

ALERTS = {0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 40: "handshake_failure",
          42: "bad_certificate", 47: "illegal_parameter", 50: "decode_error", 51: "decrypt_error",
          70: "protocol_version", 71: "insufficient_security", 80: "internal_error", 109: "missing_extension",
          110: "unsupported_extension", 112: "unrecognized_name"}


def u8(b): return bytes([len(b)]) + b
def u16(b): return len(b).to_bytes(2, "big") + b
def u24(b): return len(b).to_bytes(3, "big") + b
def ext(t, body): return t.to_bytes(2, "big") + u16(body)
def hs(t, body): return bytes([t]) + u24(body)
def alert_name(d): return ALERTS.get(d, f"alert_{d}")


class Wire:
    """记录层收发，记下每条记录（方向、类型、hex）。"""

    def __init__(self, host, port, timeout):
        self.s = socket.create_connection((host, port), timeout=timeout)
        self.s.settimeout(timeout)
        self.buf = b""
        self.log = []

    def send(self, ctype, body, ver=b"\x03\x03"):
        rec = bytes([ctype]) + ver + u16(body)
        self.log.append({"dir": "c2s", "type": ctype, "hex": rec.hex()})
        self.s.sendall(rec)

    def recv(self):
        """返回 (ctype, header5, payload)；对端关闭返回 None；超时抛 socket.timeout。"""
        while len(self.buf) < 5 or len(self.buf) < 5 + int.from_bytes(self.buf[3:5], "big"):
            chunk = self.s.recv(65536)
            if not chunk:
                return None
            self.buf += chunk
        n = int.from_bytes(self.buf[3:5], "big")
        rec, self.buf = self.buf[:5 + n], self.buf[5 + n:]
        self.log.append({"dir": "s2c", "type": rec[0], "hex": rec.hex()})
        return rec[0], rec[:5], rec[5:]

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


def split_hs(buf: bytes):
    """从握手字节流里切出完整消息，返回 ([(type, raw)], 剩余)。"""
    out = []
    while len(buf) >= 4:
        n = int.from_bytes(buf[1:4], "big")
        if len(buf) < 4 + n:
            break
        out.append((buf[0], buf[:4 + n]))
        buf = buf[4 + n:]
    return out, buf


def parse_exts(b: bytes) -> dict:
    out, i = {}, 0
    while i + 4 <= len(b):
        t, n = int.from_bytes(b[i:i + 2], "big"), int.from_bytes(b[i + 2:i + 4], "big")
        out[t] = b[i + 4:i + 4 + n]
        i += 4 + n
    return out


def parse_server_hello(raw: bytes) -> dict:
    b = raw[4:]
    sr = b[2:34]
    sidl = b[34]
    p = 35 + sidl
    suite = int.from_bytes(b[p:p + 2], "big")
    p += 3
    exts = parse_exts(b[p + 2:p + 2 + int.from_bytes(b[p:p + 2], "big")]) if p + 2 <= len(b) else {}
    return {"version": b[:2], "random": sr, "suite": suite, "exts": exts, "hrr": sr == HRR_RANDOM}


def client_hello(version: int, group: int, pub: bytes, suites: list, sni: str | None, rnd: bytes) -> bytes:
    exts = b""
    if sni:
        name = sni.encode()
        exts += ext(0x0000, u16(b"\x00" + u16(name)))
    exts += ext(0x000A, u16(group.to_bytes(2, "big")))
    exts += ext(0x000D, u16(b"".join(a.to_bytes(2, "big") for a in SIGALGS)))
    if version == 13:
        exts += ext(0x002B, u8(b"\x03\x04"))
        exts += ext(0x0033, u16(group.to_bytes(2, "big") + u16(pub)))
        sid = secrets.token_bytes(32)
    else:
        exts += ext(0x000B, u8(b"\x00"))
        exts += ext(0xFF01, b"\x00")
        sid = b""
    body = b"\x03\x03" + rnd + u8(sid) + u16(b"".join(s.to_bytes(2, "big") for s in suites)) + b"\x01\x00" + u16(exts)
    return hs(1, body)


def _shared_for(mode: str, pr: dict, group: int, server_pub: bytes) -> bytes | None:
    if mode == "none":
        return PP.honest_shared(group, pr["sk"], server_pub)
    return pr["predicted"]


# ---------------------------------------------------------------- TLS 1.3
def run13(w: Wire, group: int, mode: str, pr: dict, suites: list, sni, res: dict):
    cr = secrets.token_bytes(32)
    ch = client_hello(13, group, pr["pub"], suites, sni, cr)
    w.send(22, ch, ver=b"\x03\x01")
    transcript, hsbuf, sh = ch, b"", None
    while sh is None:
        r = w.recv()
        if r is None:
            res["cls"] = "closed_before_server_hello"
            return
        ctype, _, pl = r
        if ctype == 21:
            res.update(cls="alert_before_server_hello", alert=alert_name(pl[1]), alert_level=pl[0])
            return
        if ctype != 22:
            continue
        msgs, hsbuf = split_hs(hsbuf + pl)
        for t, raw in msgs:
            if t == 2:
                sh = raw
                break
    info = parse_server_hello(sh)
    if info["hrr"]:
        res["cls"] = "hello_retry_request"
        return
    sv = info["exts"].get(0x002B)
    if sv != b"\x03\x04":
        res.update(cls="error", detail=f"ServerHello 未选 TLS 1.3（supported_versions={sv.hex() if sv else None}）")
        return
    ks = info["exts"].get(0x0033, b"")
    sgroup = int.from_bytes(ks[:2], "big") if len(ks) >= 2 else None
    if sgroup != group:
        res.update(cls="group_mismatch", detail=f"server group {sgroup}")
        return
    spub = ks[4:4 + int.from_bytes(ks[2:4], "big")]
    res.update(suite=f"0x{info['suite']:04x}", server_pub=spub.hex(), server_random=info["random"].hex(),
               client_random=cr.hex())
    transcript += sh
    if info["suite"] not in K.SUITES13:
        res.update(cls="error", detail=f"套件 0x{info['suite']:04x} 不在 tlskdf 表内")
        return
    suite = K.SUITES13[info["suite"]]
    secret = _shared_for(mode, pr, group, spub)
    if secret is None:
        res["cls"] = "server_hello_no_secret"
        # 短暂看一眼后续：有的实现先发 ServerHello 再告警
        try:
            w.s.settimeout(1.0)
            while True:
                r = w.recv()
                if r is None:
                    res["after"] = "closed"
                    break
                if r[0] == 21:
                    res["after"] = f"alert {alert_name(r[2][1])}"
                    break
        except socket.timeout:
            res["after"] = "silent"
        return
    res["secret"] = secret.hex()
    hname, klen = suite[1], suite[3]
    sched = K.schedule13(hname, secret, transcript)
    s_hs = sched["server_handshake_traffic_secret"]
    key, iv = K.traffic_keys13(hname, s_hs, klen)
    seq, hsbuf = 0, b""
    while True:
        r = w.recv()
        if r is None:
            res["cls"] = "closed_after_server_hello"
            return
        ctype, hdr, pl = r
        if ctype == 20:
            continue
        if ctype == 21:
            res.update(cls="alert_after_server_hello", alert=alert_name(pl[1]))
            return
        if ctype != 23:
            continue
        try:
            pt, inner = K.decrypt_record13(suite, key, iv, seq, hdr, pl)
        except ValueError as e:
            res.update(cls="decrypt_failed", detail=str(e))
            return
        seq += 1
        if inner == 21:
            res.update(cls="encrypted_alert", alert=alert_name(pt[1]))
            return
        if inner != 22:
            continue
        msgs, hsbuf = split_hs(hsbuf + pt)
        for t, raw in msgs:
            if t == 20:
                exp = K.expected_verify_data13(hname, s_hs, transcript)
                ok = raw[4:] == exp
                res.update(cls="accepted" if ok else "finished_mismatch", verify_data=raw[4:].hex(),
                           verify_expected=exp.hex())
                return
            transcript += raw


# ---------------------------------------------------------------- TLS 1.2
def _encrypt12_gcm(suite, keys, seq, ctype, pt) -> bytes:
    explicit = seq.to_bytes(8, "big")
    nonce = keys["client_write_IV"] + explicit
    aad = seq.to_bytes(8, "big") + bytes([ctype]) + K.TLS12 + len(pt).to_bytes(2, "big")
    return explicit + AESGCM(keys["client_write_key"]).encrypt(nonce, pt, aad)


def run12(w: Wire, group: int, mode: str, pr: dict, suites: list, sni, res: dict):
    cr = secrets.token_bytes(32)
    ch = client_hello(12, group, pr["pub"], suites, sni, cr)
    w.send(22, ch, ver=b"\x03\x01")
    transcript, hsbuf, sh, ske, done = ch, b"", None, None, False
    while not done:
        r = w.recv()
        if r is None:
            res["cls"] = "closed_before_ccs"
            return
        ctype, _, pl = r
        if ctype == 21:
            res.update(cls="alert_before_cke", alert=alert_name(pl[1]))
            return
        if ctype != 22:
            continue
        msgs, hsbuf = split_hs(hsbuf + pl)
        for t, raw in msgs:
            transcript += raw
            if t == 2:
                sh = parse_server_hello(raw)
            elif t == 12:
                ske = raw
            elif t == 14:
                done = True
    if sh is None or ske is None:
        res.update(cls="error", detail="缺 ServerHello 或 ServerKeyExchange（未协商 ECDHE？）")
        return
    if sh["suite"] not in K.SUITES12 or K.SUITES12[sh["suite"]][3] != "GCM":
        res.update(cls="error", detail=f"服务端选了不支持的套件 0x{sh['suite']:04x}")
        return
    b = ske[4:]
    if b[0] != 3:
        res.update(cls="error", detail="SKE 不是 named_curve")
        return
    sgroup = int.from_bytes(b[1:3], "big")
    if sgroup != group:
        res.update(cls="group_mismatch", detail=f"server group {sgroup}")
        return
    spub = b[4:4 + b[3]]
    suite = K.SUITES12[sh["suite"]]
    hname = suite[2]
    res.update(suite=f"0x{sh['suite']:04x}", server_pub=spub.hex(), server_random=sh["random"].hex(),
               client_random=cr.hex())
    secret = _shared_for(mode, pr, group, spub)
    if secret is None:                      # 无预言的对照：用随机 PMS 把握手推到服务端出结论
        fam, key, C = PP.group_info(group)
        secret = secrets.token_bytes(C["bytes"])
        res["secret_is_random"] = True
    res["secret"] = secret.hex()
    cke = hs(16, u8(pr["pub"]))
    transcript += cke
    ms = K.prf12(hname, secret, b"master secret", cr + sh["random"], 48)
    keys = K.split_key_block12(K.prf12(hname, ms, b"key expansion", sh["random"] + cr, K.key_block_len12(suite)), suite)
    cvd = K.expected_verify_data12(hname, ms, b"client finished", transcript)
    cfin = hs(20, cvd)
    w.send(22, cke)
    w.send(20, b"\x01")
    w.send(22, _encrypt12_gcm(suite, keys, 0, 22, cfin))
    transcript += cfin
    got_ccs = False
    while True:
        r = w.recv()
        if r is None:
            res["cls"] = "closed_after_ccs" if got_ccs else "closed_before_ccs"
            return
        ctype, _, pl = r
        if ctype == 21:
            if got_ccs:
                res.update(cls="alert_after_ccs", detail="服务端 CCS 之后的（加密）告警")
            else:
                res.update(cls="alert_before_ccs", alert=alert_name(pl[1]) if len(pl) == 2 else "encrypted?")
            return
        if ctype == 20:
            got_ccs = True
            continue
        if ctype == 22 and got_ccs:
            try:
                pt = K.decrypt_record12(suite, keys, "server", 0, 22, pl)
            except ValueError as e:
                res.update(cls="decrypt_failed", detail=str(e))
                return
            exp = K.expected_verify_data12(hname, ms, b"server finished", transcript)
            ok = pt[:4] == b"\x14\x00\x00\x0c" and pt[4:16] == exp
            res.update(cls="accepted" if ok else "finished_mismatch", verify_data=pt[4:16].hex(),
                       verify_expected=exp.hex())
            return


# ---------------------------------------------------------------- 入口
def probe_once(host, port, version, group, mode, idx, suites=None, sni=None, timeout=5.0) -> dict:
    pr = PP.probe(group, mode, idx)
    res = {"host": host, "port": port, "version": version, "group": f"0x{group:04x}", "mode": mode, "idx": idx,
           "client_pub": pr["pub"].hex(), "predicted": pr["predicted"].hex() if pr["predicted"] else None,
           "condition": pr["condition"], "t": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    if suites is None:
        suites = (SUITES13_DEFAULT.get(group, SUITES13_INTL) if version == 13 else SUITES12_DEFAULT)
    res["offered_suites"] = [f"0x{s:04x}" for s in suites]
    w = None
    try:
        w = Wire(host, port, timeout)
        (run13 if version == 13 else run12)(w, group, mode, pr, suites, sni, res)
    except socket.timeout:
        res.setdefault("cls", "timeout")
    except (ConnectionResetError, BrokenPipeError) as e:
        res.setdefault("cls", "reset")
        res["detail"] = repr(e)
    except Exception as e:                     # noqa: BLE001  本地异常要记下来，不能让它变成"拒绝"
        res["cls"] = "error"
        res["detail"] = f"{type(e).__name__}: {e}"
    finally:
        if w is not None:
            res["records"] = w.log
            w.close()
    return res


def main(argv=None):
    ap = argparse.ArgumentParser(description="TLS 点校验探针客户端")
    ap.add_argument("host")
    ap.add_argument("port", type=int)
    ap.add_argument("--version", type=int, choices=(12, 13), default=13)
    ap.add_argument("--group", required=True, help="secp256r1 / secp384r1 / secp521r1 / secp256k1 / x25519 / x448 / curveSM2")
    ap.add_argument("--mode", required=True, choices=PP.MODES)
    ap.add_argument("-n", type=int, default=1, help="连接次数（idx 0..n-1）")
    ap.add_argument("--idx0", type=int, default=0)
    ap.add_argument("--sni")
    ap.add_argument("--timeout", type=float, default=5.0)
    ap.add_argument("--out", help="追加写 JSON Lines")
    a = ap.parse_args(argv)
    g = PP.GROUP_BY_NAME[a.group]
    out = open(a.out, "a") if a.out else None
    for i in range(a.idx0, a.idx0 + a.n):
        r = probe_once(a.host, a.port, a.version, g, a.mode, i, sni=a.sni, timeout=a.timeout)
        line = json.dumps(r, ensure_ascii=False)
        if out:
            out.write(line + "\n")
            out.flush()
        print(f"{a.group} tls1{a.version - 10} {a.mode} #{i}: {r.get('cls')} {r.get('alert', '')} {r.get('detail', '')}")
    if out:
        out.close()


if __name__ == "__main__":
    main()

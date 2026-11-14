#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""toy_server.py —— **只供测试**的最小 TLS 1.3 / 1.2 ECDHE 服务端，校验开关可控（交接 #13，2026-11-04）。

用途：沙箱里没有"不校验对端公钥"的真实实现（LD_PRELOAD 关 OpenSSL 上曲线检查无效），
于是用这个玩具服务端给 probe_client + judge_point 做端到端阳性/阴性对照：
    --check full   收到不在曲线上的点 / X25519·X448 全零共享秘密 → 明文告警 illegal_parameter 后断开
    --check none   不校验；点运算用 pointprobe 的仿射公式（不用 b），(x₀,0) 在 d 奇时得 x₀，d 偶时得无穷远 → internal_error
    --parity odd|even|random  服务端临时私钥奇偶（random 为真实情形；odd/even 让测试确定）
**它不是被测目标，也不是合规实现**：不发证书、ServerKeyExchange 签名是占位字节、1.3 不发 Certificate/CertificateVerify。
探针客户端本来就不验证书和签名，只看密钥交换与 Finished。

    python3 toy_server.py PORT [--check full|none] [--parity random|odd|even] [--max-conn N]
"""
from __future__ import annotations

import argparse
import os
import secrets
import socket
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
sys.path.insert(0, os.path.abspath(os.path.join(_HERE, "..", "msverify")))
import pointprobe as PP  # noqa: E402
import probe_client as PC  # noqa: E402
import tlskdf as K  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

SUITES13 = (0x1301, 0x1302)
SUITES12 = (0xC02F, 0xC02B, 0xC030, 0xC02C)
GROUPS_OK = tuple(g for g in PP.GROUPS if g != 0x0029)      # curveSM2 需 SM4-GCM，玩具不做
BAD_FINISHED = False


def _vd(vd: bytes) -> bytes:
    return bytes([vd[0] ^ 1]) + vd[1:] if BAD_FINISHED else vd


class Conn:
    def __init__(self, s):
        self.s, self.buf, self.hsbuf = s, b"", b""

    def rec(self):
        while len(self.buf) < 5 or len(self.buf) < 5 + int.from_bytes(self.buf[3:5], "big"):
            c = self.s.recv(65536)
            if not c:
                return None
            self.buf += c
        n = int.from_bytes(self.buf[3:5], "big")
        r, self.buf = self.buf[:5 + n], self.buf[5 + n:]
        return r[0], r[:5], r[5:]

    def hs_msg(self):
        """读下一条明文握手消息（跨记录重组）。返回 (type, raw) 或 None。"""
        while True:
            msgs, rest = PC.split_hs(self.hsbuf)
            if msgs:
                t, raw = msgs[0]
                self.hsbuf = self.hsbuf[len(raw):]
                return t, raw
            r = self.rec()
            if r is None:
                return None
            if r[0] == 22:
                self.hsbuf += r[2]

    def send(self, ctype, body):
        self.s.sendall(bytes([ctype]) + b"\x03\x03" + PC.u16(body))

    def alert(self, name):
        code = {v: k for k, v in PC.ALERTS.items()}[name]
        self.send(21, bytes([2, code]))


def server_key(group, parity):
    fam, key, C = PP.group_info(group)
    while True:
        sk, pub = PP.keygen(group)
        if fam == "montgomery" or parity == "random" or (sk % 2 == 1) == (parity == "odd"):
            return sk, pub


def shared(group, sk, peer, check):
    """返回 (共享秘密, None) 或 (None, 告警名)。"""
    fam, key, C = PP.group_info(group)
    if fam == "montgomery":
        if len(peer) != C["bytes"]:
            return None, "decode_error"
        z = PP.x_ladder(key, sk, peer)
        if check == "full" and z == bytes(len(z)):
            return None, "illegal_parameter"
        return z, None
    try:
        x, y = PP.w_decode(C, peer)
    except ValueError:
        return None, "decode_error"
    if check == "full" and not PP.w_on_curve(C, x, y):
        return None, "illegal_parameter"
    S = PP.w_mul(C, sk, (x % C["p"], y % C["p"]))
    if S is None:
        return None, "internal_error"
    return S[0].to_bytes(C["bytes"], "big"), None


def parse_ch(raw):
    b = raw[4:]
    cr = b[2:34]
    p = 34
    sid = b[p + 1:p + 1 + b[p]]
    p += 1 + b[p]
    n = int.from_bytes(b[p:p + 2], "big")
    suites = [int.from_bytes(b[p + 2 + i:p + 4 + i], "big") for i in range(0, n, 2)]
    p += 2 + n
    p += 1 + b[p]
    exts = PC.parse_exts(b[p + 2:p + 2 + int.from_bytes(b[p:p + 2], "big")])
    return cr, sid, suites, exts


def serve13(c, ch, cr, sid, suites, exts, check, parity):
    import judge_point as J   # 复用 key_share 解析
    shares = J._key_share_entries(exts.get(0x0033, b"\x00\x00"))
    pick = next(((g, pub) for g, pub in shares if g in GROUPS_OK), None)
    suite_id = next((s for s in suites if s in SUITES13), None)
    if pick is None or suite_id is None:
        c.alert("handshake_failure")
        return
    g, peer = pick
    sk, spub = server_key(g, parity)
    z, err = shared(g, sk, peer, check)
    if err:
        c.alert(err)
        return
    sh_body = b"\x03\x03" + secrets.token_bytes(32) + PC.u8(sid) + suite_id.to_bytes(2, "big") + b"\x00" + PC.u16(
        PC.ext(0x002B, b"\x03\x04") + PC.ext(0x0033, g.to_bytes(2, "big") + PC.u16(spub)))
    sh = PC.hs(2, sh_body)
    c.send(22, sh)
    suite = K.SUITES13[suite_id]
    hname, klen = suite[1], suite[3]
    tr = ch + sh
    s_hs = K.schedule13(hname, z, tr)["server_handshake_traffic_secret"]
    key, iv = K.traffic_keys13(hname, s_hs, klen)
    ee = PC.hs(8, PC.u16(b""))
    tr += ee
    fin = PC.hs(20, _vd(K.expected_verify_data13(hname, s_hs, tr)))
    for seq, msg in enumerate((ee, fin)):
        inner = msg + b"\x16"
        hdr = b"\x17\x03\x03" + (len(inner) + 16).to_bytes(2, "big")
        nonce = bytes(a ^ b for a, b in zip(iv, seq.to_bytes(12, "big")))
        c.s.sendall(hdr + AESGCM(key).encrypt(nonce, inner, hdr))


def serve12(c, ch, cr, sid, suites, exts, check, parity):
    sg = exts.get(0x000A, b"")
    sg = [int.from_bytes(sg[2 + i:4 + i], "big") for i in range(0, len(sg) - 2, 2)]
    g = next((x for x in sg if x in GROUPS_OK), None)
    suite_id = next((s for s in suites if s in SUITES12), None)
    if g is None or suite_id is None:
        c.alert("handshake_failure")
        return
    sk, spub = server_key(g, parity)
    sr = secrets.token_bytes(32)
    sh = PC.hs(2, b"\x03\x03" + sr + PC.u8(b"") + suite_id.to_bytes(2, "big") + b"\x00" + PC.u16(b""))
    ske = PC.hs(12, b"\x03" + g.to_bytes(2, "big") + PC.u8(spub) + b"\x04\x01" + PC.u16(b"\x00" * 8))
    shd = PC.hs(14, b"")
    c.send(22, sh + ske + shd)
    tr = ch + sh + ske + shd
    m = c.hs_msg()
    if m is None or m[0] != 16:
        return
    cke = m[1]
    z, err = shared(g, sk, cke[5:5 + cke[4]], check)
    if err:
        c.alert(err)
        return
    suite = K.SUITES12[suite_id]
    hname = suite[2]
    ms = K.prf12(hname, z, b"master secret", cr + sr, 48)
    keys = K.split_key_block12(K.prf12(hname, ms, b"key expansion", sr + cr, K.key_block_len12(suite)), suite)
    tr += cke
    got_ccs = False
    while True:
        r = c.rec()
        if r is None:
            return
        if r[0] == 20:
            got_ccs = True
            continue
        if r[0] == 22 and got_ccs:
            break
    try:
        cfin = K.decrypt_record12(suite, {"server_write_key": keys["client_write_key"],
                                          "server_write_IV": keys["client_write_IV"]}, "server", 0, 22, r[2])
    except ValueError:
        c.alert("bad_record_mac")
        return
    if cfin[4:] != K.expected_verify_data12(hname, ms, b"client finished", tr):
        c.alert("decrypt_error")
        return
    tr += cfin
    sfin = PC.hs(20, _vd(K.expected_verify_data12(hname, ms, b"server finished", tr)))
    c.send(20, b"\x01")
    explicit = (0).to_bytes(8, "big")
    aad = (0).to_bytes(8, "big") + b"\x16" + K.TLS12 + len(sfin).to_bytes(2, "big")
    c.send(22, explicit + AESGCM(keys["server_write_key"]).encrypt(keys["server_write_IV"] + explicit, sfin, aad))


def handle(s, check, parity):
    c = Conn(s)
    m = c.hs_msg()
    if m is None or m[0] != 1:
        return
    ch = m[1]
    cr, sid, suites, exts = parse_ch(ch)
    v13 = b"\x03\x04" in [exts.get(0x002B, b"")[1 + i:3 + i] for i in range(0, len(exts.get(0x002B, b"")) - 1, 2)]
    (serve13 if v13 else serve12)(c, ch, cr, sid, suites, exts, check, parity)
    try:                                      # 等对端关闭，避免 RST 吞掉最后的记录
        s.settimeout(2.0)
        while s.recv(65536):
            pass
    except OSError:
        pass


def main(argv=None):
    ap = argparse.ArgumentParser(description="测试用玩具 TLS 服务端（校验可关）")
    ap.add_argument("port", type=int)
    ap.add_argument("--check", choices=("full", "none"), default="full")
    ap.add_argument("--parity", choices=("random", "odd", "even"), default="random")
    ap.add_argument("--max-conn", type=int, default=0, help="处理 N 个连接后退出（0 = 不限）")
    ap.add_argument("--bad-finished", action="store_true", help="服务端 Finished 的 verify_data 翻一位（测试：可解密但内容错）")
    a = ap.parse_args(argv)
    global BAD_FINISHED
    BAD_FINISHED = a.bad_finished
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", a.port))
    ls.listen(8)
    print(f"toy_server :{a.port} check={a.check} parity={a.parity}", flush=True)
    n = 0
    while not a.max_conn or n < a.max_conn:
        s, _ = ls.accept()
        n += 1
        try:
            s.settimeout(5.0)
            handle(s, a.check, a.parity)
        except Exception as e:                # noqa: BLE001
            print(f"conn {n}: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
        finally:
            s.close()
    ls.close()


if __name__ == "__main__":
    main()

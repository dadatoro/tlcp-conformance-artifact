#!/usr/bin/env python3
"""gen_point_encoding_samples.py —— 由 gm02 的真实 gotlcp 录制派生出
线上 ECPoint 点编码偏差样本，供 G19 使用。

**为什么从 gm02 派生而不是重新录制**

理想做法是改 gotlcp 的编码开关、重跑一次真实握手。但 gotlcp 没有点格式开关
（`ClientECDHEParamsAsVector` 只管向量前缀，不管点编码），要产出压缩点得改它的
源码并重编 Go —— 那样得到的也不再是"某个实现的真实行为"，而是我们自己改出来的
行为，与在录制字节上做注入在证据强度上**并无差别**，却多了一份不可复现的私有补丁。
所以这里明确按"注入样本"定位，provenance 标 `derived_injection`，不冒充真实采集。

**注入什么，就只应引入什么**（这条纪律在本项目踩过两次）

派生样本会原样继承源样本的证书与 Hello 随机数，于是：
  · client/server random 逐字节相同 → X03/X05 被基准自身的构造方式点燃；
  · 证书相同但端点不同        → X01 同理。
处置：① 按样本名派生固定种子**重写两个 random**（与 gen_rfc8998_injections.py
的 reseed() 同一思路，那次是 A-P3 实测踩出来的）；② **沿用 gm02 的 IP 与端口**——
这些样本在语义上就是"同一台 gotlcp 服务端的另一次握手"，共用端点既真实又使
`cert_at_endpoint` 只有一个 IP，X01 自然不会开火。

**签名会失效，这是已知且可接受的**

改了 SKE 的点就使 signed_params 的签名不再匹配，改了 CKE 的长度也会让
CertificateVerify 与 Finished 的握手哈希对不上。本方法不验签（U15 已声明边界），
判据只看线上字节结构。**将来接入验签预言机时这两份样本会失败**，届时必须
重新生成而不是给预言机开后门。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptoimpl.pcapio import PcapWriter  # noqa: E402

HS_CLIENT_HELLO, HS_SERVER_HELLO = 1, 2
HS_SERVER_KEY_EXCHANGE, HS_CLIENT_KEY_EXCHANGE = 12, 16
CT_HANDSHAKE, CT_CCS = 22, 20


def reseed(name: str, tag: str) -> bytes:
    """按样本名派生 32 字节随机数。

    确定性是刻意的（同一份输入两次生成字节一致，T8 要求），但**必须与源样本
    不同**，否则 X03/X05 会把"派生关系"误报成"随机源失效"。
    """
    return hashlib.sha256(f"{name}/{tag}/point-encoding".encode()).digest()


def compress_point(pt: bytes) -> bytes:
    """未压缩点 04‖X‖Y → X9.62 压缩点 02/03‖X，首字节由 Y 的奇偶决定。

    用真实的 Y 算奇偶而不是固定写 0x02：这样产出的**确实是同一个公钥的
    另一种合法编码**，X9.62/RFC 5480 下完全有效，不合规的只是国密剖面
    要求未压缩这一条。若随手写 0x02，样本就同时带上了"点编码不合规"和
    "点根本不在曲线上"两个缺陷，违反单一注入原则。
    """
    assert len(pt) == 65 and pt[0] == 0x04, "只接受 65 字节未压缩点"
    return bytes([0x02 + (pt[64] & 1)]) + pt[1:33]


def walk_records(data: bytes):
    """切出 [(记录起点, 内容类型, 记录体), ...]。遇到不完整记录就停。"""
    out, p = [], 0
    while p + 5 <= len(data):
        ct = data[p]
        ln = struct.unpack("!H", data[p + 3:p + 5])[0]
        if p + 5 + ln > len(data):
            break
        out.append((p, ct, data[p + 5:p + 5 + ln]))
        p += 5 + ln
    return out


def transform_segment(data: bytes, encrypted: bool, fn) -> tuple:
    """对一个方向的字节流逐记录应用 ``fn(msg_type, body) -> new_body | None``。

    ``encrypted`` 是**进入本段时**该方向是否已过 ChangeCipherSpec。CCS 之后的
    记录体是密文，把它当握手消息解析必然读出垃圾（源录制里就出现过
    `hs type=251 len=9651322` 这种显然越界的"消息"）——那不是解析 bug，
    是在解密文。所以必须带着这个状态位走，返回值里把它传给下一段。
    """
    out, changed = bytearray(), False
    for _off, ct, body in walk_records(data):
        new_body = body
        if ct == CT_HANDSHAKE and not encrypted:
            buf, q = bytearray(), 0
            while q + 4 <= len(body):
                mt = body[q]
                ml = int.from_bytes(body[q + 1:q + 4], "big")
                if q + 4 + ml > len(body):
                    buf += body[q:]            # 消息跨记录，原样透传
                    q = len(body)
                    break
                msg_body = body[q + 4:q + 4 + ml]
                r = fn(mt, msg_body)
                if r is not None:
                    changed = True
                    msg_body = r
                buf += bytes([mt]) + len(msg_body).to_bytes(3, "big") + msg_body
                q += 4 + ml
            buf += body[q:]
            new_body = bytes(buf)
        out += bytes([ct]) + data[_off + 1:_off + 3] + \
            struct.pack("!H", len(new_body)) + new_body
        if ct == CT_CCS:
            encrypted = True
    out += data[sum(5 + len(b) for _o, _c, b in walk_records(data)):]  # 尾部残片
    return bytes(out), encrypted, changed


def patch_hello_random(mt: int, body: bytes, name: str) -> bytes | None:
    """重写 ClientHello / ServerHello 的 random（body 内偏移 2..34）。"""
    if mt == HS_CLIENT_HELLO and len(body) >= 34:
        return body[:2] + reseed(name, "client") + body[34:]
    if mt == HS_SERVER_HELLO and len(body) >= 34:
        return body[:2] + reseed(name, "server") + body[34:]
    return None


# ---------------------------------------------------------------- 重签（2026-10-03）
# 接入握手验签（hs_sig / G23 / G24）后，改过点或随机数的样本签名必然失效——本文件
# 原注释已预告"届时必须重新生成而不是给预言机开后门"。这里用 gm02 那套真实 PKI 的
# 签名私钥（samples/_raw_gotlcp/pki_gm02/{s,c}sign.key）按 GB/T 38636 §6.4.5.4 /
# §6.4.5.9 重签，使这批样本只测它们本来要测的点编码问题。k 由样本名派生（确定性，T8）。
# 签名原文在这里**独立拼接**，不调用 cryptoimpl/hssig.py——生成器与检查器各写一份，
# 两边一致才能互证；共用一份就成了自己验自己。
_MSV = os.path.join(os.path.dirname(os.path.abspath(__file__)), "msverify")
sys.path.insert(0, _MSV)
import sm2pure as _P2   # noqa: E402
import sm2sig as _SG    # noqa: E402

PKI = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                   "samples", "_raw_gotlcp", "pki_gm02")
HS_CERT, HS_CV = 11, 15


def _der_int(x: int, pad: bool = False) -> bytes:
    b = x.to_bytes((x.bit_length() + 8) // 8, "big")          # 最高位为 1 时自动带 0x00
    if pad:
        b = b"\x00" + b                                       # 冗余前导 0x00：违反 X.690 §8.3.2
    return b"\x02" + bytes([len(b)]) + b


def sm2_sig_der(key_file: str, msg: bytes, name: str, tag: str, pad_r: bool = False) -> bytes:
    d = _P2.load_private_key(os.path.join(PKI, key_file))
    k = int.from_bytes(hashlib.sha256(f"{name}/{tag}/resign-k".encode()).digest(), "big") % (_P2.N - 1) + 1
    r, s = _SG.sign_with_k(_SG.SM2P256V1, d, msg, k, _P2.DEFAULT_ID)
    # pad_r：r 最高位为 0 时得 00 xx(<0x80)，为 1 时得 00 00 xx——两种都是冗余前导字节
    body = _der_int(r, pad_r) + _der_int(s)
    return b"\x30" + bytes([len(body)]) + body


def resign_ske(body: bytes, cr: bytes, sr: bytes, name: str, pad_r: bool = False,
               enc_cert: bytes | None = None) -> bytes:
    """signed_params（GB/T 38636 §6.4.5.4）。
    ECDHE：client_random ‖ server_random ‖ ServerECDHEParams（裸字段）；
    ECC（enc_cert 给出时）：client_random ‖ server_random ‖ u24(加密证书)，SKE 体只有签名。"""
    if enc_cert is not None:
        sig = sm2_sig_der("ssign.key", cr + sr + len(enc_cert).to_bytes(3, "big") + enc_cert, name, "ske", pad_r)
        return struct.pack("!H", len(sig)) + sig
    n = 4 + body[3]
    sig = sm2_sig_der("ssign.key", cr + sr + body[:n], name, "ske", pad_r)
    return body[:n] + struct.pack("!H", len(sig)) + sig


def resign_cv(transcript: list, name: str) -> bytes:
    """CertificateVerify：签 SM3(ClientHello … ClientKeyExchange)，含类型与长度域，不含 CV 本身。"""
    tr = b"".join(bytes([mt]) + len(b).to_bytes(3, "big") + b for mt, b in transcript)
    sig = sm2_sig_der("csign.key", _P2.sm3(tr), name, "cv")
    return struct.pack("!H", len(sig)) + sig


def _sm2cipher_items(der: bytes) -> list:
    """SM2Cipher DER（外层长度 0x81 xx 形式）→ [(tag, value), ...]。只供样本构造用。"""
    assert der[0] == 0x30 and der[1] == 0x81, "SM2Cipher 外层不是 30 81 xx 形式"
    body, i, out = der[3:3 + der[2]], 0, []
    while i < len(body):
        t, ln = body[i], body[i + 1]
        assert ln < 0x80, "元素长度超出短格式"
        out.append((t, body[i + 2:i + 2 + ln]))
        i += 2 + ln
    return out


def _sm2cipher_der(items: list) -> bytes:
    body = b"".join(bytes([t, len(v)]) + v for t, v in items)
    return b"\x30\x81" + bytes([len(body)]) + body


def patch_cke_ecc(body: bytes, how: str) -> bytes:
    """ECC CKE：[u16 len][SM2Cipher DER]。
    c1_off_curve：C1.x 末位翻 1 比特（长度、编码不变；n 为素数 ⇒ 几乎必然离开曲线，下方断言核实）；
    c2c3_order：把 HASH 与 CipherText 两项对调——GM/T 0003-2012 旧版 C1‖C2‖C3 顺序，
                不符合 GB/T 35276 §7.2 的 SM2Cipher 字段顺序。"""
    n = struct.unpack("!H", body[:2])[0]
    items = _sm2cipher_items(body[2:2 + n])
    assert [t for t, _ in items] == [2, 2, 4, 4] and len(items[2][1]) == 32
    if how == "c1_off_curve":
        x = bytearray(items[0][1]); x[-1] ^= 1
        pt = (int.from_bytes(bytes(x), "big"), int.from_bytes(items[1][1], "big"))
        assert not _P2.on_curve(pt), "翻位后的 C1 仍在曲线上，换一位"
        items[0] = (2, bytes(x))
    elif how == "c2c3_order":
        items[2], items[3] = items[3], items[2]
    elif how == "x_not_integer":
        items[0] = (4, items[0][1])          # X 坐标以 OCTET STRING 出现：结构违规，且 C1 无法按 INTEGER 取出
    der = _sm2cipher_der(items)
    return struct.pack("!H", len(der)) + der


def patch_ske_hybrid(body: bytes) -> bytes:
    """ECDHE SKE：[curve_type u8][namedcurve u16][point_len u8][point][sig]

    把点首字节 0x04 改成 0x06（X9.62 混合编码）。**长度不变**，所以不必动
    任何长度字段——与证书侧 gs08 的注入方式同构。
    """
    assert len(body) >= 4 and body[0] == 3, "非 named_curve 形态的 SKE"
    plen = body[3]
    pt = body[4:4 + plen]
    assert len(pt) == 65 and pt[0] == 0x04, f"点非 65 字节未压缩点：{len(pt)}"
    return body[:4] + bytes([0x06]) + pt[1:] + body[4 + plen:]


def patch_cke_compressed(body: bytes) -> bytes:
    """ECDHE CKE（合规的 u16_prefixed 形态）：
        [u16 vec_len][curve_type u8][namedcurve u16][point_len u8][point]

    换成压缩点后 **三处长度**同步收缩 32：vec_len、point_len，以及由调用方
    修正的握手消息长度与记录长度。改完仍须满足 parse_tlcp_cke() 的判据 A
    （vec_len == n-2 且 blob[5] == n-6），否则 layout 会掉进 unparsable、
    G19 还没来得及判就先被 U20 接管——那样测的就不是点编码了。
    """
    n = len(body)
    vec_len = struct.unpack("!H", body[0:2])[0]
    assert vec_len == n - 2 and body[2] == 3, "CKE 不是合规的 u16_prefixed 形态"
    plen = body[5]
    assert plen == n - 6, "点长度与消息长度不自洽"
    pt = body[6:6 + plen]
    cpt = compress_point(pt)
    new = body[2:5] + bytes([len(cpt)]) + cpt         # curve_type+曲线+新点
    return struct.pack("!H", len(new)) + new


def patch_ske_off_curve(body: bytes) -> bytes:
    """ECDHE SKE：把点的 **X 分量翻一个比特**，使它离开曲线。

    这份样本要证明的事，与 gm28（混合点编码）**正好相反**：
    gm28 改的是首字节，编码形式随之变化，G19 会报；
    这里改的是 X 的最低位，**首字节仍是 0x04、长度仍是 65**，
    于是 `classify_ec_point()` 依旧判 `uncompressed`、G19 依旧给出
    "编码合规"的阴性结论 —— 而这个点已经不在 sm2p256v1 上了。

    这正是 G20 存在的理由：在它出现之前，这样一份样本会**一条告警都不出**，
    并且 G19 还会盖一个"合规"的章。

    翻最低位而不是随机改：离开曲线的概率约为 1/2 起步，实际上
    翻一位后满足方程的概率可忽略；而且改动最小，便于在报告里指出
    "就差这一个比特"。生成后由调用方用 eccurve 复核确实离开了曲线，
    不靠概率论撑着。
    """
    assert len(body) >= 4 and body[0] == 3, "非 named_curve 形态的 SKE"
    plen = body[3]
    pt = bytearray(body[4:4 + plen])
    assert len(pt) == 65 and pt[0] == 0x04, f"点非 65 字节未压缩点：{len(pt)}"
    pt[32] ^= 0x01                      # X 分量的最后一个字节的最低位
    from cryptoimpl import eccurve as _EC
    v = _EC.validate_point("curveSM2", bytes(pt))
    assert v["status"] == _EC.OFF_CURVE, f"翻位后仍在曲线上：{v}"
    assert bytes(pt)[0] == 0x04 and len(pt) == 65, "编码形式意外改变"
    return body[:4] + bytes(pt) + body[4 + plen:]


def patch_ske_foreign_curve(body: bytes) -> bytes:
    """ECDHE SKE：把命名曲线改成**曲线表里没有**的那一条（secp192r1 = 0x0013）。

    2026-11-02 改过一次：原来用 secp256r1(0x0017)。扩曲线后 secp256r1 进了曲线表，
    同一份样本会变成"命名曲线认识、SM2 的点代入 P-256 方程不成立"——那是 G20 的
    阳性而不是 U23 的载荷。U23 要的是"参数不在表内"，所以换成 IANA 已登记、
    但本工具刻意不收参数的 secp192r1（96 位安全强度，D08 另会报弱群——两条结论
    说的仍是不同的事）。

    这份样本要点亮的是 **U23**（"曲线参数不在已核对的曲线表内，
    无法代入方程判定该点"）。在它之前 U23 是一条**死规则**——
    65 个样本上一次都不开火，把它的规则体整条改成不可满足，
    155 项门禁一条都不会红。边界声明写了却从没被走到过，
    与"注释写了承诺、实现没跟上"是同一类问题：**它声称我们会在
    某种情形下说"判不了"，而那句话从未被验证过真的说得出口**。

    同一份样本上 G12（国密要求 curveSM2）也会命中，这是正确的：
    两条结论说的是不同的事——G12 说"这条曲线不该用"，
    U23 说"这条曲线的参数我们没有，所以点合不合法我判不了"。
    改曲线号不改点字节，长度全不变，无需动任何长度字段。
    """
    assert len(body) >= 4 and body[0] == 3, "非 named_curve 形态的 SKE"
    return body[:1] + struct.pack("!H", 0x0013) + body[3:]


def patch_ske_unrecognized(body: bytes) -> bytes:
    """ECDHE SKE：点首字节改成 0x05——X9.62 未定义的编码（既非 04/02/03 也非 06/07）。

    这份样本为 L711（`point_encoding_bad_session :- …"unrecognized"`）而造：
    判别变异分析发现，这条子句**整条删掉也没有任何门禁发现**。它的职责是在
    "某个槽位的编码认不出来"时，阻止 G19 给整个会话盖"均为未压缩编码"的章。
    此前没有一个样本是"一槽认不出、另一槽合规"——而那恰是它唯一起作用的情形：
    本样本 CKE 仍为合规的 04‖X‖Y，删掉 L711，G19 的阴性结论就会被 CKE 单独撑起来。
    长度不变，不动任何长度字段。
    """
    assert len(body) >= 4 and body[0] == 3, "非 named_curve 形态的 SKE"
    plen = body[3]
    pt = body[4:4 + plen]
    assert len(pt) == 65 and pt[0] == 0x04, f"点非 65 字节未压缩点：{len(pt)}"
    return body[:4] + b"\x05" + pt[1:] + body[4 + plen:]


def build(stream_path: str, out_path: str, name: str, mode: str,
          server_ip: str, server_port: int) -> dict:
    with open(stream_path, encoding="utf-8") as f:
        recs = json.load(f)

    base = recs[0]["ts"]
    w = PcapWriter(out_path, server_ip=server_ip, server_port=server_port)
    w.ts = base
    w.handshake_open()

    enc_c = enc_s = False          # 两个方向各自的 CCS 状态
    hit = 0
    total = 0
    transcript = []                # 已改写后的明文握手消息（线上顺序），供 CV 重签
    resigned = {"ske": 0, "cv": 0}
    for r in recs:
        data = bytes.fromhex(r["hex"])
        if not data:
            continue
        from_client = bool(r["from_client"])

        def patch(mt: int, body: bytes, _fc: bool) -> bytes | None:
            nonlocal hit
            ro = patch_hello_random(mt, body, name)
            if ro is not None:
                return ro
            if mode == "ske_hybrid" and not _fc and mt == HS_SERVER_KEY_EXCHANGE:
                hit += 1
                return patch_ske_hybrid(body)
            if mode == "cke_compressed" and _fc and mt == HS_CLIENT_KEY_EXCHANGE:
                hit += 1
                return patch_cke_compressed(body)
            if mode == "ske_off_curve" and not _fc and mt == HS_SERVER_KEY_EXCHANGE:
                hit += 1
                return patch_ske_off_curve(body)
            if mode == "ske_foreign_curve" and not _fc and mt == HS_SERVER_KEY_EXCHANGE:
                hit += 1
                return patch_ske_foreign_curve(body)
            if mode == "ske_unrecognized" and not _fc and mt == HS_SERVER_KEY_EXCHANGE:
                hit += 1
                return patch_ske_unrecognized(body)
            if mode in ("ecc_c1_off_curve", "ecc_c2c3_order", "ecc_x_not_integer") and _fc and mt == HS_CLIENT_KEY_EXCHANGE:
                hit += 1
                return patch_cke_ecc(body, mode[4:])
            return None

        def fn(mt: int, body: bytes, _fc=from_client) -> bytes | None:
            nonlocal hit
            new = patch(mt, body, _fc)
            cur = body if new is None else new
            if mt == HS_SERVER_KEY_EXCHANGE and not _fc:
                cr = next(b for t, b in transcript if t == HS_CLIENT_HELLO)[2:34]
                sr = next(b for t, b in transcript if t == HS_SERVER_HELLO)[2:34]
                enc = None
                if mode.startswith("ecc_"):              # ECC 分支：签名原文含加密证书（Certificate 第 2 张）
                    cb = next(b for t, b in transcript if t == HS_CERT)
                    l0 = int.from_bytes(cb[3:6], "big")
                    l1 = int.from_bytes(cb[6 + l0:9 + l0], "big")
                    enc = cb[9 + l0:9 + l0 + l1]
                cur = resign_ske(cur, cr, sr, name, pad_r=(mode == "ske_sig_der_pad"), enc_cert=enc)
                resigned["ske"] += 1
                if mode == "ske_sig_der_pad":
                    hit += 1
                if mode == "ske_sig_tamper":
                    hit += 1
                    cur = cur[:-1] + bytes([cur[-1] ^ 1])   # s 的最低位：DER 结构不变、签名失效
            elif mt == HS_CV and _fc:
                cur = resign_cv(transcript, name)
                resigned["cv"] += 1
                if mode == "cv_sig_tamper":
                    hit += 1
                    cur = cur[:-1] + bytes([cur[-1] ^ 1])
            if mt != HS_CV:
                transcript.append((mt, cur))
            return None if cur == body else cur

        if from_client:
            data, enc_c, _ = transform_segment(data, enc_c, fn)
        else:
            data, enc_s, _ = transform_segment(data, enc_s, fn)
        w.data(from_client, data, base + (r["ts"] - base))
        total += len(data)
    w.close()
    if hit != 1:
        raise SystemExit(f"注入点命中 {hit} 次（应为 1 次）——录制结构与预期不符")
    if resigned != {"ske": 1, "cv": 1}:
        raise SystemExit(f"重签命中 {resigned}（应各 1 次）——握手消息跨记录或录制结构变化")
    need = {HS_CLIENT_HELLO, HS_SERVER_HELLO, HS_CERT, HS_SERVER_KEY_EXCHANGE, HS_CLIENT_KEY_EXCHANGE}
    if not need <= {t for t, _ in transcript}:
        raise SystemExit(f"CV 重签所用 transcript 缺消息：{need - {t for t, _ in transcript}}")
    return {"bytes": total, "path": out_path}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stream", default="samples/_raw_gotlcp/gm02_stream.json")
    ap.add_argument("--out-dir", default="samples")
    # 沿用 gm02 的端点：这些样本在语义上是同一台服务端的另一次握手，
    # 共用端点可避免 X01 被派生关系点燃（见模块 docstring）。
    ap.add_argument("--server-ip", default="10.0.2.31")
    ap.add_argument("--server-port", type=int, default=14509)
    a = ap.parse_args()

    jobs = [("gm27_point_compressed_cke", "cke_compressed"),
            ("gm28_point_hybrid_ske", "ske_hybrid"),
            # 编码合规、点却不在曲线上 —— G20 的阳性样本，
            # 同时是"旧判据会放绿灯"的实证（见 patch_ske_off_curve 的说明）
            ("gm34_point_off_curve_ske", "ske_off_curve"),
            # 曲线表外的命名曲线 —— U23 的唯一载荷样本。
            # 在它之前 U23 是死规则：改成不可满足也没有任何门禁会红。
            ("gm35_ske_foreign_curve", "ske_foreign_curve"),
            # 一槽认不出、另一槽合规 —— L711 唯一起作用的情形（判据变异分析补样本，2026-09-29）
            ("gm36_point_unrecognized_ske", "ske_unrecognized"),
            # 握手签名阴性对照（2026-10-03）：先按标准正确重签，再翻 s 的最低 1 比特。
            # DER 结构不变、点与曲线全合规——只有签名本身坏了，G23/G24 是唯一该亮的规则
            ("gm37_ske_sig_tampered", "ske_sig_tamper"),
            ("gm38_cv_sig_tampered", "cv_sig_tamper"),
            # 签名正确、编码不合规：R 带冗余前导 0x00（X.690 §8.3.2）。G25 亮、G23 仍 confirmed——
            # 证明结构判据与验签判据正交（宽松 DER 读取会照常验过）
            ("gm39_ske_sig_der_padded", "ske_sig_der_pad"),
            # ECC 分支 CKE 的 SM2Cipher（缺口 c，2026-10-03）——由 gm31（gotlcp ECC_SM4_GCM_SM3）派生
            ("gm40_ecc_cke_c1_off_curve", "ecc_c1_off_curve"),
            ("gm41_ecc_cke_c1c2c3_order", "ecc_c2c3_order"),
            # C1 坐标取不出：G26 判结构违规，G27 既不判违规也不判合规，由 U31 声明不可判定
            ("gm42_ecc_cke_x_not_integer", "ecc_x_not_integer")]
    ECC_STREAM = os.path.join(os.path.dirname(a.stream), "gm31_stream.json")
    ap_only = os.environ.get("GEN_POINT_ONLY", "")
    if ap_only:
        jobs = [j for j in jobs if j[0] in ap_only.split(",")]
    for name, mode in jobs:
        out = os.path.join(a.out_dir, name + ".pcap")
        info = build(ECC_STREAM if mode.startswith("ecc_") else a.stream, out, name, mode,
                     a.server_ip, a.server_port)
        print(f"已生成 {info['path']}：{info['bytes']} 字节应用层数据")
    return 0


if __name__ == "__main__":
    sys.exit(main())

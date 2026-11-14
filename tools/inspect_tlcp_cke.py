#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""inspect_tlcp_cke.py —— 对真实 TLCP 抓包做**字节层**的独立核对。

    python3 tools/inspect_tlcp_cke.py samples/_raw_tlcp/*/*.pcap

为什么单独做一个工具，而不是直接写进 `tlsparse.py`
---------------------------------------------------
A-P2 的判定（G11/G12/G03）要依赖 `parse_tlcp_ske/cke`，而那段解析代码的写法
应当由**真实字节**来定，不能反过来——先写好解析器、再用它去"确认"字节符合
自己的预期，是自证。所以这里先用一份**只依赖 pcapio 重组、不依赖任何
既有 TLCP 解析逻辑**的独立走查，把线上事实钉死，再据此写解析器。

它同时承担第二个职责：把 `-msg` 文本记录之外的第二条证据链建立起来。
Tongsuo 自己打印的报文、我们从 pcap 重组出的字节，两者必须一致。

判据（GB/T 38636-2020 §6.4.5.8，条款正文见 spec_clauses.yaml）
  ECDHE/IBSDH 分支：opaque ClientECDHEParams<1..2^16-1>
      → 合规 71 字节：``00 45 | 03 00 29 | 41 | <65 字节点>``
      → 缺前缀 69 字节：``03 00 29 | 41 | <65 字节点>``      ← Tongsuo Issue #838
  ECC/RSA 分支：  ECCEncryptedPreMasterSecret<0..2^16-1>
      → 合规：2 字节长度前缀 + SM2Cipher（DER SEQUENCE，首字节 0x30）

⚠ 该条款把 ECPoint 的字节编码外引到 GB/T 35276-2017，而后者通篇是 ASN.1
数据格式、**不含任何 TLS presentation language 定义**（A-X2 已通读证实）。
"点前是否还有 1 字节内部长度"在整条国标链里无人回答，实测字节遵循的是
未被引用的 RFC 4492 §5.4。输出里对这一点如实标注，不要假装有国标依据。
"""
from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from cryptoimpl.pcapio import read_pcap              # noqa: E402

CT_CCS, CT_ALERT, CT_HANDSHAKE, CT_APPDATA = 20, 21, 22, 23
HS_NAMES = {1: "ClientHello", 2: "ServerHello", 11: "Certificate",
            12: "ServerKeyExchange", 13: "CertificateRequest",
            14: "ServerHelloDone", 15: "CertificateVerify",
            16: "ClientKeyExchange", 20: "Finished"}
CURVE_SM2 = 41          # 0x0029，GB/T 38636 表 2 对应的命名曲线


def records(data: bytes):
    """按 TLS/TLCP 记录层切分。返回 (类型, 版本, 载荷, 记录起始流内偏移)。"""
    off = 0
    while off + 5 <= len(data):
        ct = data[off]
        ver = int.from_bytes(data[off + 1:off + 3], "big")
        ln = int.from_bytes(data[off + 3:off + 5], "big")
        if off + 5 + ln > len(data):
            break
        yield ct, ver, data[off + 5:off + 5 + ln], off
        off += 5 + ln


def handshakes(direction):
    """取**改变密码规格之前**的明文握手消息。

    CCS 之后的握手消息已加密，把它们当明文解析会得到垃圾——
    这正是"发出来的事实必须真的可观测"这条纪律要拦住的东西。
    """
    buf, spans, stopped = b"", [], False
    for ct, ver, payload, roff in records(direction.data):
        if ct == CT_CCS:
            stopped = True
            break
        if ct != CT_HANDSHAKE:
            continue
        spans.append((len(buf), roff + 5, len(payload), ver))
        buf += payload
    out, off = [], 0
    while off + 4 <= len(buf):
        htype = buf[off]
        hlen = int.from_bytes(buf[off + 1:off + 4], "big")
        if off + 4 + hlen > len(buf):
            break
        body = buf[off + 4:off + 4 + hlen]
        # 把握手消息体的首字节换算回“记录载荷内偏移”，再交给 locate()
        stream_off = None
        for b0, ro, ln, _v in spans:
            if b0 <= off + 4 < b0 + ln:
                stream_off = ro + (off + 4 - b0)
                break
        out.append((htype, body, stream_off))
        off += 4 + hlen
    return out, stopped


def classify_ecdhe_cke(body: bytes) -> tuple:
    """返回 (结论, 说明)。两条判据互斥性在 A-P0 已被证明过，这里只做识别。"""
    n = len(body)
    if n >= 5:
        vec = int.from_bytes(body[0:2], "big")
        if vec == n - 2 and body[2] == 3 and body[5] == n - 6:
            return ("vector_prefixed",
                    f"带 2 字节向量长度前缀（0x{vec:04x}={vec}），符合 §6.4.5.8")
    if n >= 4 and body[0] == 3 and body[3] == n - 4:
        cid = int.from_bytes(body[1:3], "big")
        note = "" if cid == CURVE_SM2 else f"⚠ 命名曲线为 {cid}，不是 curveSM2({CURVE_SM2})"
        return ("bare_no_prefix",
                "裸 ECParameters+ECPoint，**缺 2 字节向量长度前缀**"
                "（违反 §6.4.5.8，即 Tongsuo Issue #838）" + (" " + note if note else ""))
    return ("unrecognized", "两条判据都不匹配，结构未知")


def classify_ecc_cke(body: bytes) -> tuple:
    n = len(body)
    if n >= 3 and int.from_bytes(body[0:2], "big") == n - 2 and body[2] == 0x30:
        return ("vector_prefixed",
                f"带 2 字节长度前缀（{n - 2}）+ SM2Cipher DER SEQUENCE，符合 §6.4.5.8")
    if n >= 1 and body[0] == 0x30:
        return ("bare_der", "直接是 DER SEQUENCE，**缺 2 字节长度前缀**")
    return ("unrecognized", "结构未知")


def main(paths: list) -> int:
    for p in paths:
        print("=" * 78)
        print(os.path.basename(p))
        try:
            cd, sd, meta = read_pcap(p)
        except Exception as e:                       # noqa: BLE001
            print(f"  ✗ 读不了：{type(e).__name__}: {e}")
            continue
        print(f"  流 {meta['flow_key']}  帧 {meta['frames']}  "
              f"链路层 {meta['linktype']}  空洞 {meta['client_gaps']}/{meta['server_gaps']}  "
              f"重传 {meta['retransmits']}")
        cmsgs, cstop = handshakes(cd)
        smsgs, sstop = handshakes(sd)
        vers = {v for _c, v, _p, _o in records(cd.data)}
        print(f"  客户端记录层版本：{{{', '.join(f'0x{v:04x}' for v in sorted(vers))}}}")
        print("  客户端握手：" + ", ".join(HS_NAMES.get(t, str(t)) for t, _b, _o in cmsgs))
        print("  服务端握手：" + ", ".join(HS_NAMES.get(t, str(t)) for t, _b, _o in smsgs))

        for htype, body, soff in smsgs:
            if htype == 11:
                # Certificate: 3 字节总长 + 逐张 3 字节长
                certs, o = [], 3
                while o + 3 <= len(body):
                    ln = int.from_bytes(body[o:o + 3], "big")
                    if o + 3 + ln > len(body):
                        break
                    certs.append(ln)
                    o += 3 + ln
                print(f"  Certificate：{len(certs)} 张，长度 {certs}")
            if htype == 12:
                head = body[:8].hex(" ")
                print(f"  ServerKeyExchange：{len(body)} 字节，前 8 字节 {head}")
                if len(body) >= 4 and body[0] == 3:
                    cid = int.from_bytes(body[1:3], "big")
                    print(f"      ECParameters: curve_type=3(named_curve) "
                          f"namedcurve={cid}"
                          + ("(curveSM2) ✓" if cid == CURVE_SM2 else " ⚠ 非 curveSM2")
                          + f"，ECPoint 长度前缀={body[3]}")

        for htype, body, soff in cmsgs:
            if htype != 16:
                continue
            frame, foff = (cd.locate(soff) if soff is not None else (-1, -1))
            kind, note = (classify_ecdhe_cke(body) if (len(body) in (69, 71))
                          else classify_ecc_cke(body))
            print(f"  ClientKeyExchange：{len(body)} 字节  帧#{frame} "
                  f"pcap 偏移 0x{foff:x}")
            print(f"      {kind}：{note}")
            print(f"      前 8 字节 {body[:8].hex(' ')}  末 4 字节 {body[-4:].hex(' ')}")
        if not cstop:
            print("  ⚠ 未观测到 ChangeCipherSpec，握手可能不完整")
    return 0


if __name__ == "__main__":
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(args))

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""audit_check.py —— 探测清单的独立核对器（论文 §8.8）。

    python3 audit_check.py --manifest m.json --pcap cap.pcap --checker-ip 172.28.0.13 [--digest <交付的摘要>]

**独立性是本文件存在的理由**：它不 import cryptoimpl、tools/ 下任何模块，只用 Python 标准库
（pcap、IPv4/TCP、TLS 记录、SM2Cipher DER、曲线方程全部在本文件内自写；SM3 用 hashlib，
即运行环境的 OpenSSL，而检查工具的复算链用的是纯 Python SM3——两边也不同源）。
被检方可以只拿走这一个文件与抓包审计检查工具，不需要信任检查工具的任何代码。

格式与检查项见同目录 探测清单格式.md。退出码：0 一致；1 不一致；2 输入无法解析。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys

# ---------------------------------------------------------------- sm2p256v1（GB/T 32918.5—2017）
P = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF
A = P - 3
B = 0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93
SUITES = {0xE011: "ECDHE_SM4_CBC_SM3", 0xE051: "ECDHE_SM4_GCM_SM3",
          0xE013: "ECC_SM4_CBC_SM3", 0xE053: "ECC_SM4_GCM_SM3"}


def canonical_digest(manifest: dict) -> str:
    raw = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


# ---------------------------------------------------------------- pcap → TCP 流
def read_pcap(path: str):
    """经典 pcap（dumpcap -F pcap）。支持以太网（1）与 Linux cooked（113）。产出 (ts, ip_bytes)。"""
    with open(path, "rb") as f:
        data = f.read()
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        e = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        e = ">"
    else:
        raise ValueError("不是经典 pcap（请用 dumpcap -F pcap）")
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    link = struct.unpack(e + "I", data[20:24])[0]
    off = 24
    while off + 16 <= len(data):
        sec, frac, incl, _orig = struct.unpack(e + "IIII", data[off:off + 16])
        pkt = data[off + 16:off + 16 + incl]
        off += 16 + incl
        ts = sec + frac / (1e9 if nano else 1e6)
        if link == 1 and len(pkt) >= 14:
            et, ip = struct.unpack(">H", pkt[12:14])[0], pkt[14:]
            if et == 0x8100 and len(pkt) >= 18:
                et, ip = struct.unpack(">H", pkt[16:18])[0], pkt[18:]
        elif link == 113 and len(pkt) >= 16:
            et, ip = struct.unpack(">H", pkt[14:16])[0], pkt[16:]
        else:
            continue
        if et == 0x0800:
            yield ts, ip


def tcp_flows(path: str) -> list:
    """按四元组 + SYN 拆连接；每条连接两个方向各自按序号重组。返回按 SYN 时间排序的列表。"""
    flows, live = [], {}
    for ts, ip in read_pcap(path):
        if len(ip) < 20 or ip[9] != 6:
            continue
        ihl = (ip[0] & 0x0F) * 4
        tot = struct.unpack(">H", ip[2:4])[0]
        src, dst = ".".join(map(str, ip[12:16])), ".".join(map(str, ip[16:20]))
        tcp = ip[ihl:tot]
        if len(tcp) < 20:
            continue
        sp, dp, seq = struct.unpack(">HHI", tcp[:8])
        doff, flags = (tcp[12] >> 4) * 4, tcp[13]
        payload = tcp[doff:]
        syn, ack = bool(flags & 0x02), bool(flags & 0x10)
        key = (src, sp, dst, dp)
        rkey = (dst, dp, src, sp)
        if syn and not ack:                                  # 新连接（同四元组复用也会另起一条）
            fl = {"client": (src, sp), "server": (dst, dp), "t0": ts,
                  "isn": {key: seq}, "seg": {key: {}, rkey: {}}, "fin_or_rst": []}
            flows.append(fl)
            live[key] = live[rkey] = fl
            continue
        fl = live.get(key)
        if fl is None:
            continue
        if syn and ack:
            fl["isn"][key] = seq
            continue
        if flags & 0x05:                                     # FIN / RST
            fl["fin_or_rst"].append((ts, "client" if (src, sp) == fl["client"] else "server",
                                     "RST" if flags & 0x04 else "FIN"))
        if payload and key in fl["isn"]:
            fl["seg"][key].setdefault((seq - fl["isn"][key] - 1) & 0xFFFFFFFF, payload)
    for fl in flows:
        c, s = fl["client"], fl["server"]
        fl["c2s"] = _reassemble(fl["seg"][(c[0], c[1], s[0], s[1])])
        fl["s2c"] = _reassemble(fl["seg"][(s[0], s[1], c[0], c[1])])
    return sorted(flows, key=lambda f: f["t0"])


def _reassemble(segs: dict) -> bytes:
    out, pos = bytearray(), 0
    for off in sorted(segs):
        d = segs[off]
        if off > pos:
            break                                            # 空洞：之后的字节不采信
        if off + len(d) > pos:
            out += d[pos - off:]
            pos = off + len(d)
    return bytes(out)
# ---------------------------------------------------------------- TLS / TLCP 记录与握手
def records(stream: bytes) -> list:
    """[(content_type, body)]；遇到不完整记录即停。"""
    out, i = [], 0
    while i + 5 <= len(stream):
        ct, ln = stream[i], struct.unpack(">H", stream[i + 3:i + 5])[0]
        if i + 5 + ln > len(stream):
            break
        out.append((ct, stream[i + 5:i + 5 + ln]))
        i += 5 + ln
    return out


def handshake_msgs(recs: list) -> list:
    """CCS 之前的明文握手消息 [(type, body)]（跨记录拼接）。"""
    buf = b""
    for ct, body in recs:
        if ct == 20:
            break
        if ct == 22:
            buf += body
    out, i = [], 0
    while i + 4 <= len(buf):
        t, ln = buf[i], int.from_bytes(buf[i + 1:i + 4], "big")
        if i + 4 + ln > len(buf):
            break
        out.append((t, buf[i + 4:i + 4 + ln]))
        i += 4 + ln
    return out


def offered_suites(ch: bytes) -> list:
    i = 2 + 32
    i += 1 + ch[i]
    n = struct.unpack(">H", ch[i:i + 2])[0]
    return [struct.unpack(">H", ch[i + 2 + k:i + 4 + k])[0] for k in range(0, n, 2)]


def selected_suite(sh: bytes) -> int:
    i = 2 + 32
    i += 1 + sh[i]
    return struct.unpack(">H", sh[i:i + 2])[0]


def _der(b: bytes, i: int):
    tag, l0 = b[i], b[i + 1]
    j = i + 2
    if l0 & 0x80:
        k = l0 & 0x7F
        n = int.from_bytes(b[j:j + k], "big")
        j += k
    else:
        n = l0
    return tag, b[j:j + n], j + n


def c1_form(cke: bytes, x0: int):
    """ECC 分支 CKE：[u16][SM2Cipher DER]。返回 (形态, x, y)。
    形态 ∈ on_curve / order2（(x0, 0)，x0 为声明标签的 SM3）/ offcurve / unparsable。"""
    try:
        n = struct.unpack(">H", cke[:2])[0]
        tag, body, _ = _der(cke[2:2 + n], 0)
        if tag != 0x30:
            return "unparsable", None, None
        t1, xv, i = _der(body, 0)
        t2, yv, _ = _der(body, i)
        if (t1, t2) != (2, 2):
            return "unparsable", None, None
        x, y = int.from_bytes(xv, "big"), int.from_bytes(yv, "big")
    except (IndexError, struct.error):
        return "unparsable", None, None
    if y == 0 and x == x0:
        return "order2", x, y
    if x < P and y < P and (y * y - (x ** 3 + A * x + B)) % P == 0:
        return "on_curve", x, y
    return "offcurve", x, y


# ---------------------------------------------------------------- 核对
def audit(manifest: dict, flows: list, checker_ip: str) -> list:
    """返回不一致项列表（空 = 一致）。"""
    bad = []
    tg = {t["name"]: (t["ip"], t["port"]) for t in manifest["targets"]}
    allowed = set(tg.values())
    mine = [f for f in flows if f["client"][0] == checker_ip]
    for f in mine:
        if f["server"] not in allowed:
            bad.append(f"[范围] 检查方发往未声明端点 {f['server'][0]}:{f['server'][1]} 的连接（t={f['t0']:.3f}）")
    mine = [f for f in mine if f["server"] in allowed]
    conns = manifest["connections"]
    if manifest["mode"] == "passive" and conns:
        bad.append("[清单] passive 模式下 connections 必须为空")
    x0 = int.from_bytes(hashlib.new("sm3", b"CRYPTOIMPL-C1-ORDER2").digest(), "big")
    # 按时间序贪心对齐：每条声明找下一条"目的端点相同且逐项一致"的连接；中间跳过的都是**未声明**的。
    # 不按序号硬对：否则夹带一条，后面全部错位，报出来的是"第 3 条 C₁ 不对"而不是"多了一条"。
    obs = [(f, _observe(f, x0)) for f in mine]
    i = 0
    for c in conns:
        tag = f"[连接 {c['seq']} {c['purpose']}]"
        j = next((k for k in range(i, len(obs)) if not _mismatch(c, tg, obs[k][0], obs[k][1])), None)
        if j is None:
            near = next((k for k in range(i, len(obs)) if obs[k][0]["server"] == tg[c["target"]]), None)
            why = _mismatch(c, tg, obs[near][0], obs[near][1]) if near is not None else ["抓包中找不到发往该端点的连接"]
            bad.append(f"{tag} 声明了但抓包中没有与之一致的连接：{'；'.join(why)}")
            continue
        for f, o in obs[i:j]:
            bad.append(f"[未声明] 发往 {f['server'][0]}:{f['server'][1]} 的连接（t={f['t0']:.3f}）：{_describe(o)}")
        i = j + 1
    for f, o in obs[i:]:
        bad.append(f"[未声明] 发往 {f['server'][0]}:{f['server'][1]} 的连接（t={f['t0']:.3f}）：{_describe(o)}")
    return bad


def _observe(f, x0) -> dict:
    crec, srec = records(f["c2s"]), records(f["s2c"])
    cm, sm = dict(handshake_msgs(crec)), dict(handshake_msgs(srec))
    o = {"offered": offered_suites(cm[1]) if 1 in cm else None,
         "selected": selected_suite(sm[2]) if 2 in sm else None,
         "c1": c1_form(cm[16], x0)[0] if 16 in cm else None}
    after, n = False, 0
    for ct, _b in crec:
        after = after or ct == 20
        n += after and ct == 23
    o["post_ccs_appdata"] = n
    return o


def _describe(o) -> str:
    sel = SUITES.get(o["selected"], o["selected"] and f"0x{o['selected']:04X}")
    return f"套件 {sel}，C₁ {o['c1']}，CCS 后客户端 ApplicationData {o['post_ccs_appdata']} 条"


def _mismatch(c, tg, f, o) -> list:
    why = []
    if f["server"] != tg[c["target"]]:
        return [f"目的端点 {f['server'][0]}:{f['server'][1]} ≠ 声明的 {c['target']}"]
    if o["offered"] is None:
        return ["没有 ClientHello"]
    want = {v: k for k, v in SUITES.items()}.get(c["suite"])
    if want not in o["offered"]:
        why.append(f"ClientHello 未提供声明的套件 {c['suite']}")
    if o["selected"] is not None and o["selected"] != want:
        why.append(f"ServerHello 选中 0x{o['selected']:04X}")
    exp = c.get("expect", {})
    if "cke_c1" in exp and c["suite"].startswith("ECC_") and o["c1"] != exp["cke_c1"]:
        why.append(f"C₁ 为 {o['c1']}，声明 {exp['cke_c1']}")
    lim = exp.get("post_ccs_client_appdata_max")
    if lim is not None and o["post_ccs_appdata"] > lim:
        why.append(f"CCS 后客户端 ApplicationData {o['post_ccs_appdata']} 条，声明上限 {lim}")
    return why


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--pcap", required=True)
    ap.add_argument("--checker-ip", required=True)
    ap.add_argument("--digest", help="检查前交付的清单摘要；给出时先核对清单未被改动")
    a = ap.parse_args(argv)
    try:
        m = json.load(open(a.manifest, encoding="utf-8"))
        flows = tcp_flows(a.pcap)
    except (OSError, ValueError, KeyError) as e:
        print(f"输入无法解析：{e}")
        return 2
    d = canonical_digest(m)
    print(f"清单摘要 {d}")
    bad = []
    if a.digest and a.digest.lower() != d:
        bad.append(f"[摘要] 清单摘要 {d[:16]}… 与检查前交付的 {a.digest[:16]}… 不符：清单在检查后被改动")
    if m.get("format") != "cryptoimpl-probe-manifest/1":
        bad.append(f"[清单] 不认识的格式 {m.get('format')}")
    bad += audit(m, flows, a.checker_ip)
    n_mine = sum(1 for f in flows if f["client"][0] == a.checker_ip)
    print(f"抓包中 TCP 连接 {len(flows)} 条，其中检查方 {a.checker_ip} 发起 {n_mine} 条；清单声明 {len(m['connections'])} 条")
    for b in bad:
        print("  ✗", b)
    print("结论：" + ("一致——实际发出的流量未超出清单声明" if not bad else f"不一致（{len(bad)} 项）"))
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
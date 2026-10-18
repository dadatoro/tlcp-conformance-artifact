#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""multi_flow.py —— 从一份 pcap 里按四元组拆出**全部**满足条件的 TCP 流，
而不是 pcapio.read_pcap() 只挑"载荷最多的那条"这一条。

直接复用 pcapio.py 的私有重组原语（Segment/Direction/_reassemble），
不重写 TCP 重组逻辑——那段代码已经过既有门禁反复验证，重写只会引入
新的、未经验证的 bug。这里只是把"挑一条最大流"换成"按条件挑出多条流"。

⚠ 批量试验踩出的一个真实 bug（2026-09-28）：高频连续开连接（几百毫秒一次）
时，Linux 的临时端口分配会在 TIME_WAIT 还没清空前就复用同一个四元组。
若只按四元组分桶，两次独立试验的报文会被错误地拼成"一条流"，解密出来的
明文里会同时出现两组握手消息——这不是被测实现的行为，是抓包分流逻辑的
缺陷。修法：同一四元组内，每次看到新的"SYN 且不带 ACK"，就开启一个新的
"化身"（incarnation），之后的报文归属到最近一次化身，而不是归到四元组本身。
"""
from __future__ import annotations
import os
import struct
import sys

# 仓库根 = 本文件上两级。此前写死为某次会话的沙箱绝对路径，换机器即导入失败，
# 只因门禁脚本自己补了 sys.path 才一直没暴露（2026-09-29 发现）。
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
from cryptoimpl.pcapio import (
    Segment, Direction, _reassemble,
    PCAP_MAGIC_US, PCAP_MAGIC_NS, PCAPNG_MAGIC, LINKTYPE_ETHERNET, LINKTYPE_RAW,
    SYN, ACK, PcapFormatError,
)


def read_all_flows(path: str, server_port: int):
    """返回按到达顺序排好的 [(client_dir, server_dir, meta), ...] 列表，
    只保留 server_port 一侧端口等于给定值的流（每个元素对应一次独立的
    TCP 连接 = 一次探测试验）。同一四元组内的多次连接会被正确拆开。"""
    with open(path, "rb") as f:
        blob = f.read()
    head = struct.unpack(">I", blob[:4])[0]
    if head == PCAPNG_MAGIC:
        raise PcapFormatError("pcapng 格式，请先转换为 classic pcap")
    magic_le = struct.unpack("<I", blob[:4])[0]
    if magic_le in (PCAP_MAGIC_US, PCAP_MAGIC_NS):
        endian, nano = "<", magic_le == PCAP_MAGIC_NS
    elif head in (PCAP_MAGIC_US, PCAP_MAGIC_NS):
        endian, nano = ">", head == PCAP_MAGIC_NS
    else:
        raise PcapFormatError(f"不支持的 pcap magic: {blob[:4].hex()}")
    linktype = struct.unpack(endian + "I", blob[20:24])[0]
    if linktype not in (LINKTYPE_ETHERNET, LINKTYPE_RAW):
        raise PcapFormatError(f"暂不支持的链路层类型 {linktype}")

    # incarnations[4tuple] = [inc0, inc1, ...]；每个 inc = {"segs": {}, "syn": {}, "first": frame_no}
    incarnations: dict = {}
    order: list = []  # (4tuple, incarnation_index) 按首次出现顺序
    pos = 24
    tick = 1e9 if nano else 1e6
    frame_no = 0
    while pos + 16 <= len(blob):
        sec, frac, caplen, origlen = struct.unpack(endian + "IIII", blob[pos:pos + 16])
        pos += 16
        if pos + caplen > len(blob):
            break
        frame = blob[pos:pos + caplen]
        fbase = pos
        pos += caplen
        frame_no += 1
        ipoff = 14 if linktype == LINKTYPE_ETHERNET else 0
        if linktype == LINKTYPE_ETHERNET and (len(frame) < 14 or frame[12:14] != b"\x08\x00"):
            continue
        if len(frame) < ipoff + 20:
            continue
        ihl = (frame[ipoff] & 0x0F) * 4
        if frame[ipoff + 9] != 6:
            continue
        flag_frag = struct.unpack("!H", frame[ipoff + 6:ipoff + 8])[0]
        if (flag_frag & 0x1FFF) or (flag_frag & 0x2000):
            continue
        total_len = struct.unpack("!H", frame[ipoff + 2:ipoff + 4])[0]
        src = ".".join(str(b) for b in frame[ipoff + 12:ipoff + 16])
        dst = ".".join(str(b) for b in frame[ipoff + 16:ipoff + 20])
        toff = ipoff + ihl
        if len(frame) < toff + 20:
            continue
        sport, dport, seq = struct.unpack("!HHI", frame[toff:toff + 8])
        doff = (frame[toff + 12] >> 4) * 4
        tflags = frame[toff + 13]
        poff = toff + doff
        plen = max(0, min(ipoff + total_len - poff, len(frame) - poff))
        if server_port not in (sport, dport):
            continue
        key = tuple(sorted([(src, sport), (dst, dport)]))
        who = (src, sport)
        is_fresh_syn = bool(tflags & SYN) and not bool(tflags & ACK)

        lst = incarnations.setdefault(key, [])
        if is_fresh_syn or not lst:
            # 新的化身：要么是一个从未见过的四元组，要么是同一四元组上
            # 出现了新的 SYN（说明上一次连接已经结束，端口被复用了）
            lst.append({"segs": {}, "syn": {}, "first": frame_no})
            order.append((key, len(lst) - 1))
        inc = lst[-1]
        inc["segs"].setdefault(who, []).append(
            Segment(frame_no, sec + frac / tick, seq, tflags,
                    frame[poff:poff + plen], fbase + poff, caplen < origlen))
        if tflags & SYN and not (tflags & ACK):
            inc["syn"][who] = seq
        elif tflags & SYN and tflags & ACK:
            inc["syn"].setdefault(who, seq)

    out = []
    for key, idx in order:
        inc = incarnations[key][idx]
        endpoints = list(inc["segs"].keys())
        client = None
        for who, sq in inc["syn"].items():
            seg0 = inc["segs"][who][0]
            if seg0.flags & SYN and not (seg0.flags & ACK):
                client = who
                break
        if client is None:
            payload_segs = [(s.frame_no, who) for who, lst in inc["segs"].items() for s in lst if s.payload]
            if not payload_segs:
                continue
            client = min(payload_segs)[1]
        server = next((e for e in endpoints if e != client), None)
        if server is None or server[1] != server_port:
            continue
        cd = _reassemble(inc["segs"].get(client, []), inc["syn"].get(client))
        sd = _reassemble(inc["segs"].get(server, []), inc["syn"].get(server))
        meta = {"client_ip": client[0], "client_port": client[1],
                "server_ip": server[0], "server_port": server[1],
                "first_frame": inc["first"]}
        out.append((cd, sd, meta))
    return out

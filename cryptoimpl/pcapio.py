"""pcapio — 纯标准库实现的 pcap 读写与 TCP 流重组。

设计说明
--------
本模块不依赖 scapy / pyshark / tshark。原因有三：
1) 甲方现场环境往往是最小化安装的离线主机，任何外部二进制依赖都会成为演示障碍；
2) 自研解析器可以把 **字节偏移** 一路带到告警证据里（`frame#/offset/len`），
   这是"可审计"的前提，第三方库的抽象层会把这些信息抹掉；
3) 后续要做的 nonce 重用 / AEAD epoch 区间聚合等规则，需要在记录层做
   非标准的统计，第三方库反而是负担。

重组纪律
--------
TCP 流重组 **按序列号** 进行，而不是按抓包文件里的出现顺序。乱序、重传、
重叠、空洞在现网抓包中是常态，按文件顺序拼接会静默产出错误的字节流——
而错误的字节流会让真阳性凭空消失。因此：
  * 重传/重叠：按序列号裁剪，不重复追加；
  * 空洞：记录 `gaps`，由上层判为"不可判定"而不是当作连续数据；
  * 快照截断（`caplen < origlen`，即 tcpdump -s 抓短了）：记录并上报。

支持的格式：classic pcap（微秒 0xA1B2C3D4 / 纳秒 0xA1B23C4D，两种字节序），
链路层 ETHERNET(1) 与 RAW(101)。pcapng 会给出明确的转换提示而不是含糊报错。
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass, field

PCAP_MAGIC_US = 0xA1B2C3D4
PCAP_MAGIC_NS = 0xA1B23C4D
PCAPNG_MAGIC = 0x0A0D0D0A
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10


class PcapFormatError(ValueError):
    pass


# --------------------------------------------------------------------------
# 写入侧：把"方向+字节"的会话记录合成为可用 Wireshark 打开的 pcap
# --------------------------------------------------------------------------
def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) | data[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def _ipv4(src: str, dst: str, payload: bytes, ident: int) -> bytes:
    src_b = bytes(int(x) for x in src.split("."))
    dst_b = bytes(int(x) for x in dst.split("."))
    total = 20 + len(payload)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, ident, 0x4000, 64, 6, 0,
                      src_b, dst_b)
    hdr = hdr[:10] + struct.pack("!H", _checksum(hdr)) + hdr[12:]
    return hdr + payload


def _tcp(sport: int, dport: int, seq: int, ack: int, flags: int,
         payload: bytes, src: str, dst: str) -> bytes:
    hdr = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, (5 << 4), flags,
                      65535, 0, 0)
    src_b = bytes(int(x) for x in src.split("."))
    dst_b = bytes(int(x) for x in dst.split("."))
    pseudo = src_b + dst_b + struct.pack("!BBH", 0, 6, len(hdr) + len(payload))
    ck = _checksum(pseudo + hdr + payload)
    return hdr[:16] + struct.pack("!H", ck) + hdr[18:] + payload


ETH_HDR = bytes.fromhex("00005e005301") + bytes.fromhex("00005e005302") + b"\x08\x00"
ETH_HDR_REV = bytes.fromhex("00005e005302") + bytes.fromhex("00005e005301") + b"\x08\x00"


class PcapWriter:
    """把 (方向, 时间戳, 数据) 序列合成为带完整 TCP 三次握手的 pcap。

    合成 TCP 层是刻意的：这样产出的样本能直接用 Wireshark / tshark 复核，
    甲方可以自己验证"检测结论确实来自这段流量"，而不是只能相信我们的输出。
    文件头按主机小端写出（magic 落盘为 d4c3b2a1），这是合法的 classic pcap，
    tcpdump / Wireshark 均按字节序自动识别。
    """

    def __init__(self, path: str, client_ip="10.0.0.11", server_ip="10.0.0.22",
                 client_port=45123, server_port=443):
        self.f = open(path, "wb")
        self.f.write(struct.pack("<IHHiIII", PCAP_MAGIC_US, 2, 4, 0, 0,
                                 65535, LINKTYPE_ETHERNET))
        self.cip, self.sip = client_ip, server_ip
        self.cport, self.sport = client_port, server_port
        self.cseq, self.sseq = 1000, 5000
        self.ident = 1
        self.ts = 1758400000.0

    def _emit(self, frame: bytes, ts: float | None = None) -> None:
        t = self.ts if ts is None else ts
        sec, usec = int(t), int(round((t - int(t)) * 1e6))
        self.f.write(struct.pack("<IIII", sec, min(usec, 999999),
                                 len(frame), len(frame)))
        self.f.write(frame)
        self.ts = t + 0.0002

    def _pkt(self, from_client: bool, flags: int, payload: bytes,
             ts: float | None = None) -> None:
        if from_client:
            seg = _tcp(self.cport, self.sport, self.cseq, self.sseq, flags,
                       payload, self.cip, self.sip)
            eth = ETH_HDR + _ipv4(self.cip, self.sip, seg, self.ident)
            self.cseq += len(payload) + (1 if flags & (SYN | FIN) else 0)
        else:
            seg = _tcp(self.sport, self.cport, self.sseq, self.cseq, flags,
                       payload, self.sip, self.cip)
            eth = ETH_HDR_REV + _ipv4(self.sip, self.cip, seg, self.ident)
            self.sseq += len(payload) + (1 if flags & (SYN | FIN) else 0)
        self.ident += 1
        self._emit(eth, ts)

    def handshake_open(self) -> None:
        self._pkt(True, SYN, b"")
        self._pkt(False, SYN | ACK, b"")
        self._pkt(True, ACK, b"")

    def data(self, from_client: bool, payload: bytes, ts: float | None = None) -> None:
        # 按 1400 字节分段，贴近真实 MTU 行为，也顺带验证解析器的重组能力
        for i in range(0, len(payload), 1400):
            self._pkt(from_client, PSH | ACK, payload[i:i + 1400], ts)
            ts = None

    def close(self) -> None:
        self._pkt(True, FIN | ACK, b"")
        self._pkt(False, FIN | ACK, b"")
        self._pkt(True, ACK, b"")
        self.f.close()


# --------------------------------------------------------------------------
# 读取侧
# --------------------------------------------------------------------------
@dataclass
class Segment:
    frame_no: int
    ts: float
    seq: int
    flags: int
    payload: bytes
    file_offset: int          # 载荷首字节在 pcap 文件中的绝对偏移
    snap_truncated: bool = False


@dataclass
class Direction:
    """单方向的重组结果 + 偏移映射表。"""
    data: bytes = b""
    index: list = field(default_factory=list)   # (stream_off, frame, file_off, len)
    gaps: list = field(default_factory=list)    # (stream_off, missing_bytes)
    retransmits: int = 0
    overlaps: int = 0

    def locate(self, off: int) -> tuple:
        """把流内偏移映射回 (帧号, pcap 文件偏移)。证据链的关键一步。"""
        for so, fno, fo, ln in self.index:
            if so <= off < so + ln:
                return fno, fo + (off - so)
        return -1, -1


def _reassemble(segs: list, syn_seq: int | None) -> Direction:
    """按序列号重组：处理乱序、重传、重叠与空洞。"""
    d = Direction()
    payload_segs = [s for s in segs if s.payload]
    if not payload_segs:
        return d
    base = (syn_seq + 1) & 0xFFFFFFFF if syn_seq is not None else payload_segs[0].seq
    rel = [(((s.seq - base) & 0xFFFFFFFF), s) for s in payload_segs]
    # 32 位回绕：演示与常规抓包不涉及 4GB 单流，回绕在此按"极大相对值"排序即可
    rel.sort(key=lambda x: (x[0], x[1].frame_no))

    expected = 0
    for r, s in rel:
        end = r + len(s.payload)
        if end <= expected:                      # 纯重传
            d.retransmits += 1
            continue
        if r < expected:                         # 部分重叠：裁掉已有部分
            d.overlaps += 1
            cut = expected - r
            payload = s.payload[cut:]
            r = expected
            file_off = s.file_offset + cut
        else:
            if r > expected and expected > 0:    # 空洞
                d.gaps.append((expected, r - expected))
            payload = s.payload
            file_off = s.file_offset
        d.index.append((len(d.data), s.frame_no, file_off, len(payload)))
        d.data += payload
        expected = r + len(payload)
    return d


def read_pcap(path: str) -> tuple:
    """返回 (client_dir, server_dir, meta)。

    多条 TCP 流时选取 **载荷最多的那条** 作为主流，并在 meta 里报明流的数量与
    所选流的四元组——上层据此发出"存在多条流"的事实，避免把别的连接的字节
    混进当前会话的判定。
    """
    with open(path, "rb") as f:
        blob = f.read()
    if len(blob) < 24:
        raise PcapFormatError("文件太短，不是有效的 pcap")
    head = struct.unpack(">I", blob[:4])[0]
    if head == PCAPNG_MAGIC:
        raise PcapFormatError(
            "这是 pcapng 格式（Wireshark 默认保存格式）。请用 "
            "`editcap -F pcap in.pcapng out.pcap` 转换，或在 Wireshark 中"
            "另存为 \"Wireshark/tcpdump/... - pcap\"。")
    magic_le = struct.unpack("<I", blob[:4])[0]
    if magic_le in (PCAP_MAGIC_US, PCAP_MAGIC_NS):
        endian, nano = "<", magic_le == PCAP_MAGIC_NS
    elif head in (PCAP_MAGIC_US, PCAP_MAGIC_NS):
        endian, nano = ">", head == PCAP_MAGIC_NS
    else:
        raise PcapFormatError(f"不支持的 pcap magic: {blob[:4].hex()}")
    linktype = struct.unpack(endian + "I", blob[20:24])[0]
    if linktype not in (LINKTYPE_ETHERNET, LINKTYPE_RAW):
        raise PcapFormatError(f"暂不支持的链路层类型 {linktype}"
                              f"（仅支持 Ethernet 与 RAW IP）")

    flows: dict = {}
    frame_no, snap_trunc, ip_frag, nontcp = 0, 0, 0, 0
    pos = 24
    tick = 1e9 if nano else 1e6
    while pos + 16 <= len(blob):
        sec, frac, caplen, origlen = struct.unpack(endian + "IIII",
                                                   blob[pos:pos + 16])
        pos += 16
        if pos + caplen > len(blob):
            snap_trunc += 1
            break
        frame = blob[pos:pos + caplen]
        fbase = pos
        pos += caplen
        frame_no += 1
        if caplen < origlen:
            snap_trunc += 1
        ipoff = 14 if linktype == LINKTYPE_ETHERNET else 0
        if linktype == LINKTYPE_ETHERNET and (len(frame) < 14 or
                                              frame[12:14] != b"\x08\x00"):
            continue
        if len(frame) < ipoff + 20:
            continue
        ihl = (frame[ipoff] & 0x0F) * 4
        if frame[ipoff + 9] != 6:
            nontcp += 1
            continue
        flag_frag = struct.unpack("!H", frame[ipoff + 6:ipoff + 8])[0]
        if (flag_frag & 0x1FFF) or (flag_frag & 0x2000):    # 分片
            ip_frag += 1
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
        plen = ipoff + total_len - poff
        plen = max(0, min(plen, len(frame) - poff))

        key = tuple(sorted([(src, sport), (dst, dport)]))
        fl = flows.setdefault(key, {"segs": {}, "syn": {}, "first": frame_no})
        who = (src, sport)
        fl["segs"].setdefault(who, []).append(
            Segment(frame_no, sec + frac / tick, seq, tflags,
                    frame[poff:poff + plen], fbase + poff, caplen < origlen))
        if tflags & SYN and not (tflags & ACK):
            fl["syn"][who] = seq
        elif tflags & SYN and tflags & ACK:
            fl["syn"].setdefault(who, seq)

    if not flows:
        raise PcapFormatError("未在 pcap 中发现任何 TCP 流量")

    def flow_bytes(fl) -> int:
        return sum(len(s.payload) for lst in fl["segs"].values() for s in lst)

    key, fl = max(flows.items(), key=lambda kv: flow_bytes(kv[1]))

    # 判定客户端方向：优先用不带 ACK 的 SYN；否则用首个发言方
    endpoints = list(fl["segs"].keys())
    client = None
    for who, sq in fl["syn"].items():
        seg0 = fl["segs"][who][0]
        if seg0.flags & SYN and not (seg0.flags & ACK):
            client = who
            break
    if client is None:
        first = min((s.frame_no, who) for who, lst in fl["segs"].items()
                    for s in lst if s.payload)
        client = first[1]
        dir_source = "首个发送载荷的一方（未捕获到 SYN）"
    else:
        dir_source = "TCP SYN（无 ACK）"
    server = next((e for e in endpoints if e != client), None)

    cd = _reassemble(fl["segs"].get(client, []), fl["syn"].get(client))
    sd = _reassemble(fl["segs"].get(server, []), fl["syn"].get(server)) \
        if server else Direction()

    meta = {
        "frames": frame_no,
        "linktype": linktype,
        "endian": "little" if endian == "<" else "big",
        "timestamp_precision": "ns" if nano else "us",
        "first_frame_ts": min((s.ts for lst in fl["segs"].values() for s in lst),
                             default=0.0),
        "flow_count": len(flows),
        "flow_key": f"{client[0]}:{client[1]} ⇄ "
                    f"{server[0] if server else '?'}:{server[1] if server else '?'}",
        "client_ip": client[0], "client_port": client[1],
        "server_ip": server[0] if server else "", 
        "server_port": server[1] if server else 0,
        "direction_source": dir_source,
        "snap_truncated_frames": snap_trunc,
        "ip_fragments_skipped": ip_frag,
        "non_tcp_frames": nontcp,
        "client_gaps": cd.gaps, "server_gaps": sd.gaps,
        "retransmits": cd.retransmits + sd.retransmits,
        "overlaps": cd.overlaps + sd.overlaps,
    }
    return cd, sd, meta


def iter_pcap_files(dirpath: str):
    for name in sorted(os.listdir(dirpath)):
        if name.endswith(".pcap"):
            yield os.path.join(dirpath, name)

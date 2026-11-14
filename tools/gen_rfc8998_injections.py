#!/usr/bin/env python3
"""gen_rfc8998_injections.py —— 由真实 RFC 8998 采集派生三份字节级注入样本。

**为什么需要**

G13 / G14 两条规则从 A-P0 起就写好了，但在 2026-09-24 之前**从未在任何样本上命中**
（登记在 T16 的 `KNOWN_DARK` 里）。一条从未开火的规则等于未经验证——把它的前提
整句删掉也不会有门禁变红。真实采集 gm12 / gm23 是合规的，只能验证"不误报"，
验证不了"判据方向对不对"，所以必须有阳性样本。

**三份注入各自隔离一条判据**（刻意不合并：合并了就分不清是哪条前提在起作用）：

* `gm13_rfc8998_no_sm2_group` —— supported_groups 里的 curveSM2(0x0029) 改成
  secp256r1(0x0017)。预期**只有 G14 的 supported_groups 变体**命中；
  key_share 仍是 SM2，故 G14c 必须保持沉默。
* `gm24_rfc8998_keyshare_not_sm2` —— key_share 的 NamedGroup 改成 secp256r1。
  预期**只有 G14c** 命中。两份互为对照，能证明两个变体各自独立生效。
* `gm25_rfc8998_suite_on_tls12` —— ServerHello 的 supported_versions 从 0x0304
  改成 0x0303，套件仍为 RFC 8998 的 0x00C6。预期 **G13** 命中
  （§3.1 MUST NOT：RFC 8998 套件不得用于非 TLS 1.3）。此时剖面不再是 tls13_sm，
  G14 系列**必须**一并熄灭——这正好验证 G13 刻意不依赖 protocol_profile 的设计。

三处改动都**保持字节长度不变**（0x0029→0x0017、0x0304→0x0303 均为 2 字节，
secp256r1 与 curveSM2 的未压缩点同为 65 字节），因此不必重算任何长度字段，
注入只影响被改的那一个语义位。"注入什么缺陷，就只应引入什么缺陷。"
"""
from __future__ import annotations

import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SAMPLES = os.path.join(ROOT, "samples")

GROUP_SM2 = 0x0029
GROUP_P256 = 0x0017
EXT_SUPPORTED_GROUPS = 0x000A
EXT_KEY_SHARE = 0x0033
EXT_SUPPORTED_VERSIONS = 0x002B
EXT_SIGNATURE_ALGORITHMS = 0x000D


def load_frames(path: str):
    with open(path, "rb") as f:
        blob = f.read()
    hdr, pos, frames = blob[:24], 24, []
    while pos + 16 <= len(blob):
        sec, usec, caplen, origlen = struct.unpack("<IIII", blob[pos:pos + 16])
        frames.append([sec, usec, caplen, origlen,
                       blob[pos + 16:pos + 16 + caplen]])
        pos += 16 + caplen
    return hdr, frames


def save_frames(hdr: bytes, frames: list, path: str) -> None:
    with open(path, "wb") as f:
        f.write(hdr)
        for sec, usec, caplen, origlen, data in frames:
            f.write(struct.pack("<IIII", sec, usec, caplen, origlen))
            f.write(data)


def ip_tcp(frame: bytes):
    ip = frame[14:]
    ihl = (ip[0] & 0x0F) * 4
    total = struct.unpack("!H", ip[2:4])[0]
    doff = (ip[ihl + 12] >> 4) * 4
    sport, dport = struct.unpack("!HH", ip[ihl:ihl + 4])
    return 14 + ihl + doff, 14 + total, sport, dport


def server_port(frames: list) -> int:
    for fr in frames:
        if len(fr[4]) >= 34:
            s, e, _sp, dp = ip_tcp(fr[4])
            if e > s:
                return dp
    raise RuntimeError("找不到带载荷的帧")


def find_hello_ext(payload: bytes, hs_type: int, ext_type: int):
    """返回 (扩展体在 payload 中的绝对起点, 扩展体长度)。"""
    pos = 0
    while pos + 5 <= len(payload):
        ct = payload[pos]
        rlen = struct.unpack("!H", payload[pos + 3:pos + 5])[0]
        body = payload[pos + 5:pos + 5 + rlen]
        if ct == 22 and body and body[0] == hs_type:
            hlen = int.from_bytes(body[1:4], "big")
            hs = body[4:4 + hlen]
            base = pos + 5 + 4
            # ClientHello/ServerHello 固定头：version(2) random(32) session_id
            p = 2 + 32
            p += 1 + hs[p]                                   # session_id
            if hs_type == 1:                                 # ClientHello
                p += 2 + struct.unpack("!H", hs[p:p + 2])[0]  # cipher_suites
                p += 1 + hs[p]                               # compression
            else:                                            # ServerHello
                p += 2                                       # cipher_suite
                p += 1                                       # compression
            if p + 2 > len(hs):
                return None
            p += 2                                           # extensions 总长
            while p + 4 <= len(hs):
                et = struct.unpack("!H", hs[p:p + 2])[0]
                el = struct.unpack("!H", hs[p + 2:p + 4])[0]
                if et == ext_type:
                    return base + p + 4, el
                p += 4 + el
            return None
        pos += 5 + rlen
    return None


def find_hello_random(payload: bytes, hs_type: int):
    """返回 Hello.random 在 payload 中的绝对起点（version 之后的 32 字节）。"""
    pos = 0
    while pos + 5 <= len(payload):
        ct = payload[pos]
        rlen = struct.unpack("!H", payload[pos + 3:pos + 5])[0]
        body = payload[pos + 5:pos + 5 + rlen]
        if ct == 22 and body and body[0] == hs_type:
            return pos + 5 + 4 + 2
        pos += 5 + rlen
    return None


def reseed(frames: list, port: int, seed: bytes) -> int:
    """给注入样本换上独立的 ClientHello/ServerHello.random。

    **这一步不是可选的。** 字节注入样本会原样继承源样本的随机数，于是
    "同一个 random 出现在多个会话"成立，X03/X05 被**基准自身的构造方式**点燃——
    那是构造伪影，不是被测实现的缺陷。更阴险的是它会让 T10 的敏感性测试失效：
    源样本与派生样本互相佐证，改坏其中一个的字节，X03 仍由另一对维持命中。
    2026-09-24 第一版注入样本就是这样让 T10 变红的，红得对。

    用固定种子派生，保证可复现。
    """
    import hashlib
    n = 0
    for fr in frames:
        if len(fr[4]) < 34:
            continue
        s, e, sport, dport = ip_tcp(fr[4])
        if e <= s:
            continue
        payload = bytearray(fr[4][s:e])
        for hs_type, to_server in ((1, True), (2, False)):
            if (dport != port) if to_server else (sport != port):
                continue
            off = find_hello_random(bytes(payload), hs_type)
            if off is None or off + 32 > len(payload):
                continue
            payload[off:off + 32] = hashlib.sha256(
                seed + bytes([hs_type])).digest()
            n += 1
        fr[4] = fr[4][:s] + bytes(payload) + fr[4][e:]
    return n


def patch(src: str, dst: str, *, hs_type: int, ext_type: int,
          to_server: bool, old: int, new: int, which: str,
          seed: bytes = b"") -> bool:
    """在指定方向的 Hello 扩展里把一个 2 字节取值改掉，长度保持不变。"""
    hdr, frames = load_frames(src)
    port = server_port(frames)
    done = False
    for fr in frames:
        if len(fr[4]) < 34:
            continue
        s, e, sport, dport = ip_tcp(fr[4])
        if e <= s:
            continue
        if (dport != port) if to_server else (sport != port):
            continue
        payload = bytearray(fr[4][s:e])
        hit = find_hello_ext(bytes(payload), hs_type, ext_type)
        if not hit:
            continue
        off, ln = hit
        ext = payload[off:off + ln]
        # 定位要改的那 2 字节：
        #   supported_groups / signature_algorithms : [u16 列表长][项...]
        #   key_share(client) : [u16 总长]{[group][u16 len][key]}
        #   supported_versions: ServerHello 侧就是单个 u16
        idx = None
        if which == "list":
            n = struct.unpack("!H", ext[0:2])[0]
            for i in range(2, min(2 + n, len(ext)) - 1, 2):
                if struct.unpack("!H", ext[i:i + 2])[0] == old:
                    idx = i
                    break
        elif which == "key_share":
            total = struct.unpack("!H", ext[0:2])[0]
            i, end = 2, min(2 + total, len(ext))
            while i + 4 <= end:
                g = struct.unpack("!H", ext[i:i + 2])[0]
                klen = struct.unpack("!H", ext[i + 2:i + 4])[0]
                if g == old:
                    idx = i
                    break
                i += 4 + klen
        elif which == "scalar":
            if struct.unpack("!H", ext[0:2])[0] == old:
                idx = 0
        if idx is None:
            continue
        struct.pack_into("!H", ext, idx, new)
        payload[off:off + ln] = ext
        fr[4] = fr[4][:s] + bytes(payload) + fr[4][e:]
        done = True
        break
    if not done:
        return False
    reseed(frames, port, seed or dst.encode())
    save_frames(hdr, frames, dst)
    return True


def main() -> int:
    base_gcm = os.path.join(SAMPLES, "gm12_rfc8998_sm4gcm.pcap")
    if not os.path.exists(base_gcm):
        print("缺少 gm12_rfc8998_sm4gcm.pcap，先采 RFC 8998 样本")
        return 2
    jobs = [
        ("gm13_rfc8998_no_sm2_group", dict(
            hs_type=1, ext_type=EXT_SUPPORTED_GROUPS, to_server=True,
            old=GROUP_SM2, new=GROUP_P256, which="list")),
        ("gm24_rfc8998_keyshare_not_sm2", dict(
            hs_type=1, ext_type=EXT_KEY_SHARE, to_server=True,
            old=GROUP_SM2, new=GROUP_P256, which="key_share")),
        ("gm25_rfc8998_suite_on_tls12", dict(
            hs_type=2, ext_type=EXT_SUPPORTED_VERSIONS, to_server=False,
            old=0x0304, new=0x0303, which="scalar")),
        # sm2sig_sm3(0x0708) → ecdsa_secp256r1_sha256(0x0403)：
        # 同为 2 字节、同在列表里，等长替换。RFC 8998 §3.3.1.1 的第三项 MUST。
        ("gm26_rfc8998_no_sm2sig", dict(
            hs_type=1, ext_type=EXT_SIGNATURE_ALGORITHMS, to_server=True,
            old=0x0708, new=0x0403, which="list")),
    ]
    rc = 0
    for name, kw in jobs:
        dst = os.path.join(SAMPLES, name + ".pcap")
        ok = patch(base_gcm, dst, seed=name.encode(), **kw)
        print(("已生成 " if ok else "**失败** ") + dst)
        rc |= 0 if ok else 1
    return rc


if __name__ == "__main__":
    sys.exit(main())

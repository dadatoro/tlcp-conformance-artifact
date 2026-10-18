#!/usr/bin/env python3
"""gen_client_policy_samples.py —— 为 D10 / D13 / D14 造阳性样本。

这三条规则长期躺在 T16 的 `KNOWN_DARK`（从未命中）里。它们判的都是
**客户端/服务端的配置策略**，而不是密码学缺陷：

    D13  客户端在 supported_groups 里提供弱群（secp192r1，96 位 < 下限 112）
    D14  客户端在 compression_methods 里提供非 null 压缩方法
    D10  服务端**协商**了非 null 压缩方法

**为什么是注入而不是真实采集**：现代 OpenSSL 默认不编译 zlib 压缩支持，
`s_client`/`s_server` 根本发不出非 null 的 compression_methods；secp192r1
也早被移出默认曲线列表。也就是说这三种流量**现役工具链产不出来**——
它们恰恰是"老旧配置"的特征，而我们手上只有新工具。这与 G03 的处境相同。

三份样本都由 `b02_baseline_tls12`（真实 OpenSSL TLS 1.2 握手）派生，
每份**只注入一个缺陷**，且均为**定长替换**（不改任何长度字段）：
    D14 / D10：把压缩方法字节 0x00 改成 0x01（DEFLATE）
    D13     ：把 supported_groups 里的一个群码点改成 0x0013

⚠ **随机数必须重写**。派生样本原样继承源样本的 Hello.random 会点燃 X03/X05，
并让 T10 的单字节敏感性测试失效（源样本与派生样本互相佐证，改坏一个另一个
还在维持命中）——A-P3 踩过这个坑，见 `gen_rfc8998_injections.py` 的 reseed()。
"""
from __future__ import annotations

import hashlib
import json
import os
import struct
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

SAMPLES = os.path.join(ROOT, "samples")

import verify as V                                    # noqa: E402


def _ch_offsets(body: bytes) -> tuple:
    """定位 ClientHello 体内的 compression_methods 与 extensions 区段。

    结构：version(2) random(32) session_id(1+n) cipher_suites(2+n)
          compression_methods(1+n) extensions(2+n)
    """
    p = 2 + 32
    p += 1 + body[p]                                  # session_id
    cs_len = struct.unpack("!H", body[p:p + 2])[0]
    p += 2 + cs_len                                   # cipher_suites
    comp_off = p                                      # [len][methods...]
    p += 1 + body[p]
    ext_off = p
    return comp_off, ext_off


def inject_client_compression(body: bytes) -> bytes | None:
    """D14：把客户端提供的压缩方法由 null(0x00) 改成 DEFLATE(0x01)。定长。"""
    comp_off, _ = _ch_offsets(body)
    n = body[comp_off]
    if n < 1:
        return None
    methods = bytearray(body[comp_off + 1:comp_off + 1 + n])
    if 0x00 not in methods:
        return None
    methods[methods.index(0x00)] = 0x01
    return body[:comp_off + 1] + bytes(methods) + body[comp_off + 1 + n:]


def inject_weak_group(body: bytes) -> bytes | None:
    """D13：把 supported_groups(0x000A) 里的第一个群换成 secp192r1(0x0013)。定长。

    只改一个码点而不是整张表：注入的应该是"客户端提供了一个弱群"，
    不是"客户端只提供弱群"——后者顺带改变了协商结果，会牵动别的规则。
    """
    _, ext_off = _ch_offsets(body)
    total = struct.unpack("!H", body[ext_off:ext_off + 2])[0]
    p, end = ext_off + 2, ext_off + 2 + total
    while p + 4 <= end:
        etype = struct.unpack("!H", body[p:p + 2])[0]
        elen = struct.unpack("!H", body[p + 2:p + 4])[0]
        if etype == 0x000A and elen >= 4:             # supported_groups
            lo = p + 4                                # [u16 列表长][群...]
            return body[:lo + 2] + b"\x00\x13" + body[lo + 4:]
        p += 4 + elen
    return None


def inject_server_compression(body: bytes) -> bytes | None:
    """D10：把 ServerHello 协商的压缩方法改成 DEFLATE(0x01)。定长。

    ServerHello：version(2) random(32) session_id(1+n) cipher_suite(2)
                 compression_method(1) ...
    """
    p = 2 + 32
    p += 1 + body[p]
    p += 2                                            # cipher_suite
    if p >= len(body) or body[p] != 0x00:
        return None
    return body[:p] + b"\x01" + body[p + 1:]


def reseed(path: str, out_path: str, name: str) -> bool:
    """重写两个方向的 Hello.random。中间文件落 /tmp——挂载目录不允许删文件。"""
    tmp = os.path.join(tempfile.gettempdir(), f"_{name}_reseed.pcap")
    ok = True
    for hs_type, to_server, tag in ((1, True, "client"), (2, False, "server")):
        seed = hashlib.sha256(f"{name}/{tag}/policy".encode()).digest()
        src = path if hs_type == 1 else tmp
        dst = tmp if hs_type == 1 else out_path
        ok = V._edit_handshake(
            src, dst, hs_type, to_server=to_server,
            edit=lambda b, s=seed: (b[:2] + s + b[34:]) if len(b) >= 34 else None) and ok
    if os.path.exists(tmp):
        os.unlink(tmp)
    return ok


JOBS = [
    ("b26_client_offers_deflate", 1, True, inject_client_compression, ["D14"],
     "客户端在 ClientHello 的 compression_methods 中提供 DEFLATE(0x01)",
     "定长注入：把 compression_methods 列表里的 null(0x00) 改为 DEFLATE(0x01)，"
     "列表长度不变。",
     "**协商结果仍为 null**，故 D10 不命中、只有 D14 ——这正是两条规则的分工："
     "D10 判『实际启用了压缩』，D14 判『客户端还在提供压缩』。即便最终没启用，"
     "提供本身就是配置过时的信号（CRIME，CVE-2012-4929）。"
     "expected_absent 里的 D10 是这条分工的载荷测试：两条规则若共用同一个事实，"
     "本样本必然让 D10 一起误报。"),
    ("b27_client_offers_weak_group", 1, True, inject_weak_group, ["D13"],
     "客户端在 supported_groups 中提供 secp192r1（96 位，低于 112 位下限）",
     "定长注入：把 supported_groups 扩展里的第一个群码点改为 0x0013(secp192r1)，"
     "扩展长度不变。",
     "只改一个码点、不动整张表是刻意的：要注入的是『客户端提供了一个弱群』，"
     "而非『客户端只提供弱群』——后者会连带改变协商结果，牵动 D08 等规则，"
     "就不是单一注入了。**协商群不变**，故 D08 不命中、只有 D13。"),
    ("b28_server_negotiates_deflate", 2, False, inject_server_compression, ["D10"],
     "服务端在 ServerHello 中协商启用 DEFLATE 压缩(0x01)",
     "定长注入：把 ServerHello 的 compression_method 字节由 0x00 改为 0x01。",
     "与 b26 互补：这里压缩被**实际协商启用**，D10 命中。客户端侧未改，"
     "故 D14 不命中——再次验证两条规则的事实来源相互独立。"),
]


def main() -> int:
    base = os.path.join(SAMPLES, "b02_baseline_tls12.pcap")
    gt_path = os.path.join(SAMPLES, "ground_truth.json")
    with open(gt_path, encoding="utf-8") as f:
        gt = json.load(f)
    src_gt = gt.get("b02_baseline_tls12", {})

    rc = 0
    for name, hs_type, to_server, fn, expect, desc, injection, note in JOBS:
        tmp = os.path.join(tempfile.gettempdir(), f"_{name}_inj.pcap")
        out = os.path.join(SAMPLES, name + ".pcap")
        if not V._edit_handshake(base, tmp, hs_type, to_server=to_server, edit=fn):
            print(f"✗ {name}：注入失败（未匹配到目标结构）")
            rc = 1
            continue
        if not reseed(tmp, out, name):
            print(f"✗ {name}：重写随机数失败")
            rc = 1
            continue
        os.unlink(tmp)
        gt[name] = {
            "description": desc,
            "expected_rules": expect,
            "expected_absent": sorted(
                (set(src_gt.get("expected_absent", [])) | {"D10", "D13", "D14"})
                - set(expect)),
            "profile": "tls",
            "server_ip": src_gt.get("server_ip", ""),
            "capture_bytes": os.path.getsize(out),
            "status": "ok",
            "provenance": "derived_injection_from_b02",
            "injection": injection,
            "note": note + "\n⚠ Hello 随机数已按样本名重写：派生样本原样继承源样本"
                           "随机数会点燃 X03/X05，并让 T10 的单字节敏感性测试失效"
                           "（A-P3 踩过）。",
        }
        print(f"· {name}  {os.path.getsize(out)} 字节  预期 {expect}")

    with open(gt_path, "w", encoding="utf-8") as f:
        json.dump(gt, f, ensure_ascii=False, indent=2)
        f.write("\n")
    return rc


if __name__ == "__main__":
    sys.exit(main())

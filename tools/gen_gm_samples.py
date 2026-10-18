#!/usr/bin/env python3
"""gen_gm_samples.py — 生成国密剖面相关的字节级注入样本。

P0 阶段只生成两个**不需要 Tongsuo** 的样本，用来验证剖面分流本身：

  gm14  剖面混淆：TLS 1.2 的 ServerHello 协商 GB/T 38636-2020 的套件 0xE013。
        版本字节说 TLS、套件说 TLCP，两套握手语义不可混用。
  gm15  抗规避：把 TLS 1.0 会话的 ServerHello.legacy_version 改成 0x0101，
        企图冒充 TLCP 从而逃出 D 组规则的适用域。
        **这是本次扩展最关键的一个样本**——剖面是新引入的适用域边界，
        而边界就是新的攻击面。断言 D01 仍然命中，与 T2 对
        supported_versions 注入的处理如出一辙。

真实握手样本（gm01–gm13、gm16、gm17）需要 Tongsuo 环境，属 P2 阶段。
"""
from __future__ import annotations

import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))

from cryptoimpl import tlsparse as T           # noqa: E402
from cryptoimpl.pcapio import read_pcap        # noqa: E402
from gen_samples import rebuild_with_patches   # noqa: E402

SAMPLES = os.path.join(ROOT, "samples")


def hello_offsets(path: str):
    """返回 (ServerHello dict, ClientHello.random 流内偏移)。"""
    cdir, sdir, _ = read_pcap(path)
    cside = T.parse_records(cdir.data)
    sside = T.parse_records(sdir.data)
    T.reassemble_handshake(cside)
    T.reassemble_handshake(sside)
    sh = ch_off = None
    for m in sside.messages:
        if m.msg_type == T.HS_SERVER_HELLO:
            sh = T.parse_server_hello(m, sside)
            break
    for m in cside.messages:
        if m.msg_type == T.HS_CLIENT_HELLO:
            ch_off = T.parse_client_hello(m, cside)["random_off"]
            break
    if sh is None:
        raise SystemExit(f"{path} 里没有 ServerHello")
    return sh, ch_off


def main() -> int:
    jobs = [
        ("b02_baseline_tls12.pcap", "gm14_profile_confusion.pcap",
         "cipher_suite_off", b"\xe0\x13",
         "剖面混淆：TLS 1.2 的 ServerHello 协商 TLCP 套件 ECC_SM4_CBC_SM3(0xE013)"),
        ("b03_tls10_legacy.pcap", "gm15_tlcp_masquerade.pcap",
         "legacy_version_off", b"\x01\x01",
         "抗规避：TLS 1.0 会话把 ServerHello.legacy_version 改为 0x0101 冒充 TLCP"),
    ]
    rnd = random.Random(20260923)          # 固定种子，保证样本可复现
    for src_name, dst_name, off_key, value, desc in jobs:
        src = os.path.join(SAMPLES, src_name)
        dst = os.path.join(SAMPLES, dst_name)
        if not os.path.exists(src):
            print(f"· 跳过 {dst_name}：缺少源样本 {src_name}")
            continue
        sh, ch_random_off = hello_offsets(src)
        patches = [(False, sh[off_key], value)]
        # ⚠ 必须同时重随机化两个 random。
        # 这些样本是从既有 pcap 复制后改几个字节得来的，随机数自然与源样本
        # 逐字节相同——于是 X03/X05 会凭空报出"随机源失效"。构造方式污染
        # 标签，和"每个正常样本各自签发独立证书，否则 X01 会被基准自身
        # 触发"是同一类陷阱：注入什么缺陷，就只应引入什么缺陷。
        patches.append((False, sh["random_off"],
                        bytes(rnd.randrange(256) for _ in range(32))))
        if ch_random_off is not None:
            patches.append((True, ch_random_off,
                            bytes(rnd.randrange(256) for _ in range(32))))
        rebuild_with_patches(src, dst, patches)
        print(f"· {dst_name}\n    源 {src_name}，改服务端流偏移 {sh[off_key]} 处 "
              f"{len(value)} 字节 -> {value.hex()}\n    {desc}\n"
              f"    另重随机化 ClientHello/ServerHello.random，避免误触 X03/X05")
    print("\n注意：这两个样本是字节级注入，必须在 ground_truth.json 里"
          "标注 injection，不能与真实握手样本混为一谈。")
    return 0


if __name__ == "__main__":
    sys.exit(main())

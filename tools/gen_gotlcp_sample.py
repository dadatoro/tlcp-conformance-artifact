#!/usr/bin/env python3
"""gen_gotlcp_sample.py —— 把 gotlcp 录下的 TLCP 握手字节流合成为基准样本 pcap。

**为什么需要这个工具**

Tongsuo 的 ECDHE ClientKeyExchange 缺 GB/T 38636-2020 §6.4.5.8 规定的 2 字节
向量长度前缀（Issue #838），而且它的服务端会**拒收**合规的 71 字节编码
（`tls_process_cke_sm2dhe_ntls()` 末尾断言 `PACKET_remaining(pkt) != 0`），
所以 Tongsuo 侧**产不出**合规样本——G11 的阴性基线在该实现上不存在。

gotlcp（gitee.com/Trisia/gotlcp）提供了显式开关 `ClientECDHEParamsAsVector`：
true 时发 71 字节合规编码，false 时发 69 字节裸结构。它是目前唯一能产出
**真实（非合成）合规字节**的实现，因此 V11 的阴性基线由它提供。
样本出自第三方实现这一点不是缺点——它恰好补强"样本与被测代码同源"这一弱点。

**录制方式与诚实标注**

握手字节由 gotlcp 客户端与 gotlcp 服务端真实协商产生，经进程内 TCP 中继逐段录下
（`tools/remote/gotlcp_probe.go`）。TCP/IP 封装由本脚本用项目自己的 `PcapWriter`
合成，因此 provenance 必须写 `recording_relay`，**不能**含糊成 "dumpcap 采集"。
两者的差别在于：中继保证了应用层字节的真实性，但 TCP 分段边界是重放出来的。
若要与 gm01–gm22 的采集方式完全一致，应在能用 dumpcap 的机器上重采。

    python3 tools/gen_gotlcp_sample.py --stream /tmp/gm02_stream.json \\
        --out samples/gm02_gotlcp_ecdhe_gcm.pcap --server-ip 10.0.2.31
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptoimpl.pcapio import PcapWriter  # noqa: E402


def build(stream_path: str, out_path: str, server_ip: str,
          server_port: int = 14509) -> dict:
    with open(stream_path, encoding="utf-8") as f:
        recs = json.load(f)
    if not recs:
        raise SystemExit("录制内容为空")

    # 时间戳：**保留录制时的真实 wall clock**，与 dumpcap 采集的 gm01–gm22 一致。
    #
    # 一开始这里把时间平移到固定基准 1758400000（2025-09-21）想换取"每次生成
    # 字节一致"，结果 C03 立刻开火：证书是 2026 年签的，把采集时刻挪到 2025 年，
    # 于是两张证书都成了 not_yet_valid——**凭空注入了一个有效期缺陷**。
    # 这正是"注入什么缺陷，就只应引入什么缺陷"那条纪律的又一次现形。
    # 可复现性由"pcap 作为文件入库"保证，不需要靠生成过程可重放。
    base = recs[0]["ts"]
    t0 = base

    w = PcapWriter(out_path, server_ip=server_ip, server_port=server_port)
    w.ts = t0
    w.handshake_open()
    total = 0
    for r in recs:
        data = bytes.fromhex(r["hex"])
        if not data:
            continue
        w.data(bool(r["from_client"]), data, t0 + (r["ts"] - base))
        total += len(data)
    w.close()
    return {"segments": len(recs), "bytes": total,
            "path": out_path, "server_ip": server_ip}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stream", required=True, help="gotlcp_probe 录制的 JSON")
    ap.add_argument("--out", required=True, help="输出 pcap")
    ap.add_argument("--server-ip", required=True,
                    help="合成的服务端 IP —— **必须全基准唯一**，"
                         "否则 X01/X04 会被基准自身的构造方式点燃")
    ap.add_argument("--server-port", type=int, default=14509)
    a = ap.parse_args()
    info = build(a.stream, a.out, a.server_ip, a.server_port)
    print(f"已生成 {info['path']}：{info['segments']} 段 / "
          f"{info['bytes']} 字节应用层数据，server_ip={info['server_ip']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

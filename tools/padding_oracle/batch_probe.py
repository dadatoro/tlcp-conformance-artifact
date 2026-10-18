#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""batch_probe.py —— 在远端（Kali）驱动 N 次独立 TLCP 连接，每次经中继在
CCS 之后篡改客户端发出的第一条 ApplicationData 记录（末块替换为等长随机
字节），统计服务端的响应行为。每次试验是一条全新 TCP 连接（一次真实握手 +
一次篡改 + 一次响应），不在同一条连接里重复扰动。

本脚本在被测服务器本机（或其可达网络）运行，由 driver.sh 调用。
"""
from __future__ import annotations
import socket
import subprocess
import sys
import time
import os

RELAY_PY = os.environ.get("PO_RELAY_PY", "/tmp/relay.py")
# 被测服务端所在主机。Kali 上服务端与中继同机，默认 127.0.0.1；
# tlcp-lab 容器里服务端是另一个 compose 服务，传服务名（如 ts840）。
# 客户端→中继始终走本机回环，只有中继→服务端这一跳跨主机。
SERVER_HOST = os.environ.get("PO_SERVER_HOST", "127.0.0.1")
PROTO = os.environ.get("PO_PROTO", "tlcp")
if PROTO not in ("tlcp", "tls12"):
    raise SystemExit(f"PO_PROTO 只能是 tlcp 或 tls12，收到 {PROTO!r}")


def _wait_relay_listen(port, timeout=5.0, interval=0.01):
    """等中继真正 bind 完成再放客户端上去。

    原来这里只 `time.sleep(0.15)`。在负载高的容器里 0.15 s 不够，客户端会连到一个还没
    listen 的端口拿到 connection refused；而中继会一直空等到它自己的 15 s accept 超时，
    于是下面 `relay.wait(timeout=5)` 抛 TimeoutExpired——**未捕获，整批试验直接中断**。
    2026-09-30 在 tlcp-lab 上实测：ts840 采到 2/200 条、gotlcp 0/200 条，而 analyze 仍
    给出 "conformant"，冒烟判它 ok。（Kali 上没触发，冻结数字 n_ok+n_bad 恰好 2000。）

    注意**不能用 connect 探测**：中继只 accept 一次，探测连接会把名额吃掉。
    所以直接读 /proc/net/tcp 找该端口的 LISTEN 项（st == 0A）。
    """
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with open("/proc/net/tcp") as f:
                for line in f:
                    parts = line.split()
                    # sl local_address rem_address st ...
                    if len(parts) > 3 and parts[3] == "0A" \
                       and int(parts[1].split(":")[1], 16) == port:
                        return True
        except (OSError, ValueError, IndexError):
            time.sleep(0.15)   # 非 Linux 或格式不符：退回原来的固定等待
            return True
        time.sleep(interval)
    return False


def run_one_trial(idx, ossl, pki_dir, cipher, server_port, relay_port, mode,
                   trial_log_path, keylog_path, no_ticket=True, client_cert_dir=None):
    # relay 是一次性进程：绑定端口、accept 一个连接、处理完退出
    relay = subprocess.Popen(
        ["python3", RELAY_PY, str(relay_port), SERVER_HOST, str(server_port),
         mode, trial_log_path],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    _wait_relay_listen(relay_port)  # 等 bind 完成（见上面的说明：固定 sleep 不够）

    # PO_PROTO=tlcp（默认，行为与改造前完全相同）| tls12（计划 A：国际 TLS 1.2 CBC 套件）
    if PROTO == "tls12":
        # 不传 -CAfile：被测端每次启动现签自签名证书，s_client 校验失败时默认仍完成握手；
        # 填充对照只看记录层，不依赖证书校验结果
        cli_args = [ossl, "s_client", "-tls1_2",
                    "-connect", f"127.0.0.1:{relay_port}",
                    "-cipher", cipher,
                    "-keylogfile", keylog_path]
        client_cert_dir = None   # TLS 1.2 对照不用客户端证书
    else:
        cli_args = [ossl, "s_client", "-enable_ntls", "-ntls",
                    "-connect", f"127.0.0.1:{relay_port}",
                    "-cipher", cipher, "-CAfile", f"{pki_dir}/sca.crt",
                    "-keylogfile", keylog_path]
    if client_cert_dir:
        cli_args += ["-sign_cert", f"{client_cert_dir}/csign.crt",
                     "-sign_key", f"{client_cert_dir}/csign.key",
                     "-enc_cert", f"{client_cert_dir}/cenc.crt",
                     "-enc_key", f"{client_cert_dir}/cenc.key"]
    if no_ticket:
        cli_args.append("-no_ticket")
    try:
        p = subprocess.run(cli_args, input=b"GET / HTTP/1.0\r\n\r\n",
                            capture_output=True, timeout=8)
        rc = p.returncode
    except subprocess.TimeoutExpired:
        rc = -1
    try:
        relay.wait(timeout=5)
    except subprocess.TimeoutExpired:
        # 中继一次都没被连上（客户端在它 bind 前就退了，或客户端自己超时）。
        # 杀掉它、记 rc = -2 跳过这一条，**不要**让未捕获异常把整批试验打断——
        # 原来正是这里把 ts840 的 200 次打断在 2 次。样本数不足由调用方把关。
        relay.kill()
        relay.wait()
        return -2
    return rc


def main():
    n = int(sys.argv[1])
    ossl = sys.argv[2]
    pki_dir = sys.argv[3]
    cipher = sys.argv[4]
    server_port = int(sys.argv[5])
    relay_port_base = int(sys.argv[6])
    mode = sys.argv[7]
    out_prefix = sys.argv[8]
    client_cert_dir = sys.argv[9] if len(sys.argv) > 9 and sys.argv[9] != "-" else None

    trial_log = out_prefix + "_trials.log"
    keylog = out_prefix + "_keylog.txt"
    for p in (trial_log, keylog):
        if os.path.exists(p):
            os.remove(p)

    t0 = time.time()
    rcs = []
    for i in range(n):
        rc = run_one_trial(i, ossl, pki_dir, cipher, server_port,
                            relay_port_base, mode, trial_log, keylog,
                            client_cert_dir=client_cert_dir)
        rcs.append(rc)
        if (i + 1) % 25 == 0:
            print(f"进度 {i+1}/{n}，用时 {time.time()-t0:.1f}s", flush=True)
    print(f"完成 {n} 次试验，用时 {time.time()-t0:.1f}s，rc 分布："
          f"{sorted(set(rcs))} 计数 {[rcs.count(x) for x in sorted(set(rcs))]}")


if __name__ == "__main__":
    main()

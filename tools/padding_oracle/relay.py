#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""relay.py —— TLCP 填充预言机差分探测：透明中继 + CCS 后单条记录篡改。

用法：
    python3 relay.py <listen_port> <upstream_host> <upstream_port> <mode>

mode:
    passthrough   —— 完全透传，不做任何篡改（对照组，验证中继本身不引入干扰）
    corrupt_last  —— CCS 之后，客户端发往服务端的第一条 ApplicationData(23) 记录，
                      保留其 5 字节记录头与前 16 字节（显式 IV）不变，其余密文字节
                      全部替换为新的随机字节（长度不变，块对齐不变，只改内容）。

设计要点（写这里而不是只写在论文里，方便下次看代码就懂）：
* 中继不解密任何东西、不需要密钥——只在 TLS/TLCP 记录层做结构性篡改。
  这正是经典 Vaudenay 攻击的本质：攻击者不需要密钥就能构造"结构合法、
  内容未知"的密文，PKCS7 填充恰好合法的概率约为 1/256。
* 中继不判断服务端回了什么（不解析响应），因为响应是加密的，中继没有
  密钥解不出 Alert 类型。响应的解密与分类完全放到脱机分析阶段，用
  keylogfile 拿到的 master_secret 离线做——这样"实时转发"这个高频、
  容易出并发 bug 的部分保持最简单，"密码学解密判定"这个容易出错的部分
  只写一遍、离线反复验证。
* 每次连接只篡改一条记录，之后的记录原样转发直到某一侧关闭——不在同一
  条连接里重复扰动，一次连接只做一次实验，这与既有 tlcp_probe.go 单
  连接单次探测的纪律一致。
"""
from __future__ import annotations
import socket
import sys
import threading
import os
import struct
import time

CT_CCS, CT_ALERT, CT_HANDSHAKE, CT_APPDATA = 20, 21, 22, 23


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return buf
        buf += chunk
    return buf


def relay_client_to_server(csock: socket.socket, ssock: socket.socket, mode: str, log: list):
    """解析 client->server 方向的记录边界，在正确时机篡改，其余原样转发。"""
    seen_ccs = False
    corrupted = False
    try:
        while True:
            head = recv_exact(csock, 5)
            if len(head) < 5:
                break
            ctype, ver, length = head[0], struct.unpack("!H", head[1:3])[0], struct.unpack("!H", head[3:5])[0]
            body = recv_exact(csock, length)
            if len(body) < length:
                break
            if ctype == CT_CCS:
                seen_ccs = True
                ssock.sendall(head + body)
                continue
            if (mode == "corrupt_last" and seen_ccs and ctype == CT_APPDATA
                    and not corrupted):
                # 保留 IV（前 16 字节），其余密文替换为等长随机字节
                if len(body) > 16:
                    new_body = body[:16] + os.urandom(len(body) - 16)
                else:
                    new_body = os.urandom(len(body))
                log.append(("corrupt", ctype, length, body[:8].hex(), new_body[:8].hex()))
                ssock.sendall(head + new_body)
                corrupted = True
                continue
            ssock.sendall(head + body)
    except (ConnectionError, OSError):
        pass
    finally:
        log.append(("c2s_done", seen_ccs, corrupted))


def relay_server_to_client(ssock: socket.socket, csock: socket.socket, log: list):
    """server->client 方向纯透传，但记录每条记录的 (type, length) 供离线分析核对。"""
    try:
        while True:
            head = recv_exact(ssock, 5)
            if len(head) < 5:
                break
            ctype, ver, length = head[0], struct.unpack("!H", head[1:3])[0], struct.unpack("!H", head[3:5])[0]
            body = recv_exact(ssock, length)
            if len(body) < length:
                break
            log.append(("s2c_record", ctype, length))
            csock.sendall(head + body)
    except (ConnectionError, OSError):
        pass
    finally:
        log.append(("s2c_done",))


def handle_one(csock: socket.socket, upstream_host: str, upstream_port: int, mode: str, trial_log_path: str):
    log = []
    ssock = socket.create_connection((upstream_host, upstream_port), timeout=10)
    ssock.settimeout(8)
    csock.settimeout(8)
    t1 = threading.Thread(target=relay_client_to_server, args=(csock, ssock, mode, log))
    t2 = threading.Thread(target=relay_server_to_client, args=(ssock, csock, log))
    t1.start(); t2.start()
    t1.join(timeout=12); t2.join(timeout=12)
    try:
        ssock.close()
    except OSError:
        pass
    try:
        csock.close()
    except OSError:
        pass
    with open(trial_log_path, "a") as f:
        f.write(repr(log) + "\n")


def main():
    listen_port = int(sys.argv[1])
    upstream_host = sys.argv[2]
    upstream_port = int(sys.argv[3])
    mode = sys.argv[4]
    trial_log_path = sys.argv[5] if len(sys.argv) > 5 else "/tmp/relay_trials.log"

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", listen_port))
    srv.listen(1)
    srv.settimeout(15)
    try:
        csock, _ = srv.accept()
    except socket.timeout:
        print("RELAY_TIMEOUT_NO_CLIENT")
        return
    finally:
        srv.close()
    handle_one(csock, upstream_host, upstream_port, mode, trial_log_path)
    print("RELAY_DONE")


if __name__ == "__main__":
    main()

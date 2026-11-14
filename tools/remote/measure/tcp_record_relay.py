#!/usr/bin/env python3
"""tcp_record_relay.py —— 夹在客户端与服务端之间的录制中继。

**为什么需要它**

要测某个实现的 **ClientKeyExchange**（G11 关注的正是客户端侧字节），就必须让
那个实现当客户端。但第三方客户端（GmSSL 的 `gmssl tlcp_client`、各类命令行工具）
不会把线上字节交给我们。沙箱又没有 `cap_net_raw`，`tcpdump` 抓不了包。

于是走中继：客户端连中继，中继原样转发给真实服务端，两个方向的字节逐段录下。
应用层字节是**真实**的，只有 TCP 分段边界是重放出来的——与 `gm02` 系列同构，
provenance 必须如实标 `recording_relay`，不能含糊成"抓包采集"。

    python3 tools/remote/measure/tcp_record_relay.py \
        --listen 127.0.0.1:18470 --upstream 127.0.0.1:18460 \
        --out /tmp/gmssl_stream.json

输出格式与 `gotlcp_probe.go` 一致，可直接喂给 `tools/gen_gotlcp_sample.py`。
"""
from __future__ import annotations

import argparse
import json
import socket
import threading
import time


def _hostport(s: str) -> tuple:
    h, p = s.rsplit(":", 1)
    return h, int(p)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", required=True, help="中继监听 host:port")
    ap.add_argument("--upstream", required=True, help="真实服务端 host:port")
    ap.add_argument("--out", required=True, help="录制输出 JSON")
    ap.add_argument("--timeout", type=float, default=15.0)
    a = ap.parse_args()

    lh, lp = _hostport(a.listen)
    uh, up = _hostport(a.upstream)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((lh, lp))
    srv.listen(1)
    srv.settimeout(a.timeout)
    print(f"中继就绪 {a.listen} → {a.upstream}", flush=True)

    try:
        cli, _ = srv.accept()
    except socket.timeout:
        print("✗ 超时：没有客户端连入")
        return 1

    ups = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ups.connect((uh, up))

    segs: list = []
    lock = threading.Lock()
    t0 = time.time()
    done = threading.Event()

    def pump(src: socket.socket, dst: socket.socket, from_client: bool):
        try:
            while True:
                b = src.recv(65536)
                if not b:
                    break
                with lock:
                    # 时间戳用真实 wall clock：把它归一到固定基准会让
                    # 2026 年签发的证书变成 not_yet_valid，凭空注入 C03
                    # ——这个坑 gen_gotlcp_sample.py 里已经踩过一次。
                    segs.append({"ts": time.time(), "from_client": from_client,
                                 "hex": b.hex()})
                dst.sendall(b)
        except OSError:
            pass
        finally:
            done.set()
            for s in (src, dst):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    t1 = threading.Thread(target=pump, args=(cli, ups, True), daemon=True)
    t2 = threading.Thread(target=pump, args=(ups, cli, False), daemon=True)
    t1.start()
    t2.start()
    done.wait(timeout=a.timeout)
    time.sleep(0.4)                      # 收尾：让对向剩余字节落地

    for s in (cli, ups, srv):
        try:
            s.close()
        except OSError:
            pass

    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(segs, f, ensure_ascii=False, indent=1)
    total = sum(len(x["hex"]) // 2 for x in segs)
    print(f"已录制 {len(segs)} 段 / {total} 字节 → {a.out}")
    return 0 if segs else 1


if __name__ == "__main__":
    raise SystemExit(main())

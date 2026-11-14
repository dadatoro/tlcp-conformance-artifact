#!/usr/bin/env python3
"""gen_tls_msverify_samples.py —— 为 msverify 的 TLS 1.2/1.3 路径采真实握手（2026-11-03）。

沙箱里 tcpdump 不能抓包，所以用一个只转发、不解密的 TCP 中继把两个方向的字节流录下来，
再用 cryptoimpl.pcapio.PcapWriter 合成 pcap。握手双方都是本机 OpenSSL（s_server / s_client），
keylog 由 s_client 的 -keylogfile 写出（NSS 格式：TLS 1.2 一行 CLIENT_RANDOM，TLS 1.3 五行 *_TRAFFIC_SECRET）。

每个配置一条流；输出到 samples/_raw_msverify_tls/<tag>/{tag.pcap, client_keylog.txt, server.crt, server.key}，
并追加 manifest.json。产物进 msverify 的测试（test_msverify.py），不进基准 samples/（它们不是判据样本）。
"""
from __future__ import annotations
import json, os, shutil, socket, subprocess, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
from cryptoimpl.pcapio import PcapWriter  # noqa: E402

OUT = os.path.join(ROOT, "samples", "_raw_msverify_tls")

CONFIGS = [
    # tag, server extra args, client extra args, cert kind
    ("ossl_tls13_aes128gcm_x25519",   ["-tls1_3", "-ciphersuites", "TLS_AES_128_GCM_SHA256", "-groups", "X25519"], ["-tls1_3"], "rsa"),
    ("ossl_tls13_aes256gcm_p256",     ["-tls1_3", "-ciphersuites", "TLS_AES_256_GCM_SHA384", "-groups", "P-256"], ["-tls1_3"], "rsa"),
    ("ossl_tls13_chacha_x25519",      ["-tls1_3", "-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256", "-groups", "X25519"], ["-tls1_3"], "ec"),
    ("ossl_tls12_ecdhe_rsa_gcm256",   ["-tls1_2", "-cipher", "ECDHE-RSA-AES256-GCM-SHA384", "-groups", "P-256"], ["-tls1_2"], "rsa"),
    ("ossl_tls12_ecdhe_rsa_cbc128",   ["-tls1_2", "-cipher", "ECDHE-RSA-AES128-SHA256", "-groups", "X25519"], ["-tls1_2"], "rsa"),
    ("ossl_tls12_ecdhe_ecdsa_gcm128", ["-tls1_2", "-cipher", "ECDHE-ECDSA-AES128-GCM-SHA256", "-groups", "P-256"], ["-tls1_2"], "ec"),
    ("ossl_tls12_rsa_cbc128_sha",     ["-tls1_2", "-cipher", "AES128-SHA"], ["-tls1_2"], "rsa"),   # RSA 密钥传输：实验室路径可用服务端私钥解 PMS
]


def relay(listen_port: int, target_port: int, log: list, stop: threading.Event):
    ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", listen_port)); ls.listen(1); ls.settimeout(10)
    try:
        c, _ = ls.accept()
    except socket.timeout:
        return
    s = socket.create_connection(("127.0.0.1", target_port))

    def pump(src, dst, from_client):
        try:
            while True:
                b = src.recv(65536)
                if not b:
                    break
                log.append((from_client, time.time(), b))
                dst.sendall(b)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    t1 = threading.Thread(target=pump, args=(c, s, True)); t2 = threading.Thread(target=pump, args=(s, c, False))
    t1.start(); t2.start(); t1.join(15); t2.join(15)
    for x in (c, s, ls):
        try:
            x.close()
        except OSError:
            pass


def make_certs(d: str, kind: str):
    if kind == "rsa":
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{d}/server.key",
                        "-out", f"{d}/server.crt", "-subj", "/CN=localhost", "-days", "3650"], check=True, capture_output=True)
    else:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-keyout", f"{d}/server.key", "-out", f"{d}/server.crt", "-subj", "/CN=localhost", "-days", "3650"],
                       check=True, capture_output=True)


def one(tag, sargs, cargs, kind, sport, rport):
    d = os.path.join(OUT, tag); os.makedirs(d, exist_ok=True)
    make_certs(d, kind)
    srv = subprocess.Popen(["openssl", "s_server", "-accept", str(sport), "-cert", f"{d}/server.crt", "-key", f"{d}/server.key",
                            "-www", "-naccept", "1"] + sargs, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.6)
    log, stop = [], threading.Event()
    th = threading.Thread(target=relay, args=(rport, sport, log, stop)); th.start()
    time.sleep(0.3)
    kl = f"{d}/client_keylog.txt"
    cli = subprocess.run(["openssl", "s_client", "-connect", f"127.0.0.1:{rport}", "-keylogfile", kl, "-quiet",
                          "-no_ign_eof"] + cargs, input=b"GET / HTTP/1.0\r\n\r\n", capture_output=True, timeout=15)
    th.join(20); srv.terminate()
    try:
        srv.wait(3)
    except subprocess.TimeoutExpired:
        srv.kill()
    if not log:
        return None
    w = PcapWriter(f"{d}/{tag}.pcap", server_ip="10.0.9.1", server_port=sport)
    w.ts = log[0][1]
    w.handshake_open()
    for fc, ts, b in log:
        w.data(fc, b, ts)
    w.close()
    return {"tag": tag, "port": sport, "server": "OpenSSL " + subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout.split()[1],
            "client": "OpenSSL s_client", "client_secrets": "client_keylog.txt", "server_key": "server.key",
            "server_args": sargs, "cert": kind, "bytes_c2s": sum(len(b) for fc, _, b in log if fc),
            "bytes_s2c": sum(len(b) for fc, _, b in log if not fc), "mode": "lab_local_openssl"}


def main():
    os.makedirs(OUT, exist_ok=True)
    man = []
    for i, (tag, sargs, cargs, kind) in enumerate(CONFIGS):
        m = one(tag, sargs, cargs, kind, 15901 + 2 * i, 15902 + 2 * i)
        print(("已采 " if m else "**失败** ") + tag, (m or {}).get("bytes_s2c"))
        if m:
            man.append(m)
    json.dump(man, open(os.path.join(OUT, "manifest.json"), "w"), ensure_ascii=False, indent=1)
    return 0 if len(man) == len(CONFIGS) else 1


if __name__ == "__main__":
    sys.exit(main())

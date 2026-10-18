#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""extract_master_secret.py —— 从 TLCP pcap 中独立推导 master_secret。

密评人员级别的独立验证：不依赖被测实现导出 keylog，而是从抓包中提取
ClientKeyExchange 的加密 PMS，用服务器加密证书私钥解密，推导 master_secret。

方法：调用 Tongsuo 的 pkeyutl 命令解密 PMS（确保与加密端完全兼容，避免
gmssl 等第三方库的实现差异）。

输入：
  - pcap 文件
  - 服务器端口
  - 服务器加密证书私钥（PEM 格式）
  - Tongsuo openssl 二进制路径

输出：
  - keylog 格式文件（CLIENT_RANDOM <hex> <master_secret_hex>），
    可直接喂给 analyze_batch.py
"""
from __future__ import annotations
import sys
import os
import hmac
import hashlib
import subprocess
import tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from padding_oracle.multi_flow import read_all_flows
from cryptoimpl import tlsparse as T


def sm3(b): return hashlib.new("sm3", b).digest()
def hmac_sm3(key, msg): return hmac.new(key, msg, lambda: hashlib.new("sm3")).digest()


def p_hash(secret, seed, length):
    out = b""; a = seed
    while len(out) < length:
        a = hmac_sm3(secret, a)
        out += hmac_sm3(secret, a + seed)
    return out[:length]


def prf(secret, label, seed, length):
    return p_hash(secret, label + seed, length)


def decrypt_pms_tongsuo(encrypted_pms: bytes, tongsuo_path: str, privkey_path: str) -> bytes:
    """用 Tongsuo 的 pkeyutl 命令解密 PMS。"""
    # 写入临时文件
    with tempfile.NamedTemporaryFile(mode='wb', delete=False, suffix='.bin') as f_enc:
        f_enc.write(encrypted_pms)
        enc_path = f_enc.name

    with tempfile.NamedTemporaryFile(mode='rb', delete=False, suffix='.bin') as f_dec:
        dec_path = f_dec.name

    try:
        # 调用 Tongsuo pkeyutl -decrypt
        cmd = [tongsuo_path, 'pkeyutl', '-decrypt',
               '-inkey', privkey_path, '-in', enc_path, '-out', dec_path]
        result = subprocess.run(cmd, capture_output=True, timeout=5)

        if result.returncode != 0:
            raise RuntimeError(f"pkeyutl 失败: {result.stderr.decode()}")

        # 读取解密结果
        with open(dec_path, 'rb') as f:
            pms = f.read()

        if len(pms) != 48:
            raise RuntimeError(f"PMS 长度异常: {len(pms)} 字节（应为48）")

        return pms
    finally:
        # 清理临时文件
        try:
            os.unlink(enc_path)
            os.unlink(dec_path)
        except:
            pass


def extract_one_flow(cd, sd, tongsuo_path: str, privkey_path: str):
    """从一条 TLCP 流中提取 client_random, server_random, PMS 并推导 master_secret。"""
    cs = T.parse_records(cd.data)
    ss = T.parse_records(sd.data)
    T.reassemble_handshake(cs)
    T.reassemble_handshake(ss)

    ch = next((m for m in cs.messages if m.msg_type == 1), None)
    sh = next((m for m in ss.messages if m.msg_type == 2), None)
    cke = next((m for m in cs.messages if m.msg_type == 16), None)

    if ch is None or sh is None or cke is None:
        return None

    crandom = ch.body[2:34]
    shd = T.parse_server_hello(sh, ss)
    srandom = shd["random"]

    # ClientKeyExchange 格式：[长度2字节][加密的PMS]
    cke_body = cke.body
    if len(cke_body) < 2:
        return None

    enc_pms_len = int.from_bytes(cke_body[0:2], 'big')
    encrypted_pms = cke_body[2:2+enc_pms_len]

    # 用 Tongsuo 解密 PMS
    try:
        pms = decrypt_pms_tongsuo(encrypted_pms, tongsuo_path, privkey_path)
    except Exception as e:
        print(f"警告：PMS 解密失败 {e}", file=sys.stderr)
        return None

    # 推导 master_secret
    master_secret = prf(pms, b"master secret", crandom + srandom, 48)

    return {
        "client_random": crandom.hex(),
        "master_secret": master_secret.hex()
    }


def main():
    if len(sys.argv) < 5:
        print(f"用法: {sys.argv[0]} <pcap> <server_port> <enc_privkey.pem> <tongsuo_openssl> [output_keylog.txt]")
        print("\n从 TLCP pcap 中独立推导 master_secret（不依赖 keylogfile）")
        print("使用 Tongsuo 的 pkeyutl 命令解密 PMS，确保与加密端完全兼容")
        print("\n示例:")
        print(f"  {sys.argv[0]} batch.pcap 15591 senc.key /opt/tongsuo/bin/openssl")
        sys.exit(1)

    pcap_path = sys.argv[1]
    server_port = int(sys.argv[2])
    enc_privkey_path = sys.argv[3]
    tongsuo_path = sys.argv[4]
    output_path = sys.argv[5] if len(sys.argv) > 5 else pcap_path.replace(".pcap", "_derived_keylog.txt")

    # 验证 Tongsuo 可用
    try:
        result = subprocess.run([tongsuo_path, 'version'], capture_output=True, timeout=5)
        if result.returncode != 0:
            print(f"错误：无法运行 Tongsuo: {tongsuo_path}", file=sys.stderr)
            return 1
        print(f"使用 Tongsuo: {result.stdout.decode().strip()}")
    except Exception as e:
        print(f"错误：Tongsuo 不可用: {e}", file=sys.stderr)
        return 1

    # 读取所有流
    flows = read_all_flows(pcap_path, server_port)
    print(f"从 {pcap_path} 中识别到 {len(flows)} 条流")

    results = []
    for cd, sd, meta in flows:
        r = extract_one_flow(cd, sd, tongsuo_path, enc_privkey_path)
        if r:
            results.append(r)

    print(f"成功推导 {len(results)}/{len(flows)} 条流的 master_secret")

    # 写入 keylog 格式
    with open(output_path, 'w') as f:
        for r in results:
            f.write(f"CLIENT_RANDOM {r['client_random']} {r['master_secret']}\n")

    print(f"已写入 {output_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

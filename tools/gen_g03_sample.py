#!/usr/bin/env python3
"""gen_g03_sample.py —— 由真实 Tongsuo 采集裁出"缺加密证书"的 TLCP 样本（G03）。

**为什么必须靠裁剪而不是重新采集**

Tongsuo 与 gotlcp 的 TLCP 服务端都**强制**配置签名+加密两张证书，少给一张
根本起不来（gotlcp 的 `Config.Certificates` 少一张会在握手时报错）。也就是说
"服务端只发一张证书"这种流量，**两个实现都产不出来**——它是标准允许被违反、
而现有实现不会违反的情形。这类缺陷只能靠对真实采集做**结构级裁剪**得到。

裁剪对象选 gm01（真实 Tongsuo ECC_SM4_GCM_SM3），而不是合成的 gs* 样本：
证书本身、TLS 记录分帧、握手序列全部保持真实，注入的只有"少一张证书"这一件事。

**注入什么，就只应引入什么** —— 本脚本刻意只动 Certificate 消息：
  · 证书向量里删掉第 2 项（加密证书），并同步修正外层 3 字节向量长度；
  · 握手消息长度与 TLS 记录长度由 `_edit_handshake` 重算；
  · **不碰** Hello 随机数、不碰端点、不碰其余任何消息。
随机数保持与 gm01 相同会不会点燃 X03/X05？会——所以本脚本**也重写随机数**，
与 gen_point_encoding_samples.py 同一思路（A-P3 踩过的坑）。

**已知的连带影响（必须如实标注，不能假装只有 G03）**

删掉加密证书后，ECC 分支的 CKE 里那份 SM2Cipher 是用**原加密证书公钥**加密的，
样本里却已不存在该证书。本方法不做密码学验算（U15 已声明边界），故不影响判定；
但若将来接入 crypto oracle，这份样本会失败，届时须重新构造而非放宽预言机。
"""
from __future__ import annotations

import hashlib
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

SAMPLES = os.path.join(ROOT, "samples")

import verify as V                                    # noqa: E402  复用 pcap 编辑工具


def strip_enc_cert(body: bytes) -> bytes | None:
    """从 TLCP Certificate 消息体里删掉第二张证书（加密证书）。

    结构（GB/T 38636-2020 §6.4.5.3）：
        [u24 证书向量总长][u24 len1][cert1][u24 len2][cert2]...
    """
    if len(body) < 3:
        return None
    total = int.from_bytes(body[0:3], "big")
    if total != len(body) - 3:
        return None
    certs, p = [], 3
    while p + 3 <= len(body):
        n = int.from_bytes(body[p:p + 3], "big")
        if p + 3 + n > len(body):
            return None
        certs.append(body[p + 3:p + 3 + n])
        p += 3 + n
    if len(certs) < 2:
        return None                                   # 本来就没有第二张，无从裁剪
    kept = [certs[0]] + certs[2:]                     # 删掉加密证书，链证书保留
    blob = b"".join(len(c).to_bytes(3, "big") + c for c in kept)
    return len(blob).to_bytes(3, "big") + blob


def reseed_hellos(path: str, out_path: str, name: str) -> bool:
    """重写 ClientHello / ServerHello 的 random，避免与源样本撞出 X03/X05。

    两个方向各改一次，故不能用一次 `_edit_handshake` 了事（它只改第一条匹配
    消息就返回）。中间文件一律落 `/tmp`：**挂载目录上删文件会报
    `Operation not permitted`**，在那里放临时文件必然留下垃圾。
    """
    import tempfile
    ok = True
    tmp = os.path.join(tempfile.gettempdir(), f"_{name}_reseed.pcap")
    for hs_type, to_server, tag in ((1, True, "client"), (2, False, "server")):
        seed = hashlib.sha256(f"{name}/{tag}/g03".encode()).digest()
        src = path if hs_type == 1 else tmp
        dst = tmp if hs_type == 1 else out_path
        ok = V._edit_handshake(
            src, dst, hs_type, to_server=to_server,
            edit=lambda b, s=seed: (b[:2] + s + b[34:]) if len(b) >= 34 else None) and ok
    if os.path.exists(tmp):
        os.unlink(tmp)
    return ok


def main() -> int:
    import tempfile
    base = os.path.join(SAMPLES, "gm01_t850p2_ecc_gcm.pcap")
    name = "gm33_tlcp_missing_enc_cert"
    stripped = os.path.join(SAMPLES, name + ".pcap")
    tmp = os.path.join(tempfile.gettempdir(), f"_{name}_stripped.pcap")

    if not V._edit_handshake(base, tmp, 11, to_server=False, edit=strip_enc_cert):
        print("✗ 未能在 gm01 中定位并裁剪 Certificate 消息")
        return 1
    if not reseed_hellos(tmp, stripped, name):
        print("✗ 重写 Hello 随机数失败")
        return 1
    os.unlink(tmp)

    size = os.path.getsize(stripped)
    print(f"· 已生成 {os.path.relpath(stripped, ROOT)}（{size} 字节）")

    gt_path = os.path.join(SAMPLES, "ground_truth.json")
    with open(gt_path, encoding="utf-8") as f:
        gt = json.load(f)
    src = gt["gm01_t850p2_ecc_gcm"]
    entry = {
        "description": "TLCP ECC_SM4_GCM_SM3 服务端只发送签名证书，**缺加密证书**"
                       "——GB/T 38636-2020 表 3 规定 RSA/ECC/ECDHE 分支应使用"
                       "加密证书中的公钥，该证书不存在时此要求无法满足",
        "expected_rules": ["G03"],
        "expected_confirmed": [],
        "expected_confirmed_absent": ["G03"],
        "expected_absent": sorted(set(src["expected_absent"]) - {"G03"}),
        "profile": "tlcp_ext",
        "server_ip": src.get("server_ip", ""),
        "capture_bytes": size,
        "status": "ok",
        "provenance": "derived_injection_from_gm01",
        "injection": "结构级裁剪：从真实 Tongsuo 采集 gm01 的 Certificate 消息中"
                     "删除第二张证书（加密证书），同步修正证书向量 u24 总长、"
                     "握手消息 u24 长度与 TLS 记录 u16 长度；链证书保留。"
                     "另按样本名重写 Hello 随机数。",
        "note": "**为什么只能靠裁剪**：Tongsuo 与 gotlcp 的 TLCP 服务端都强制配置"
                "签名+加密两张证书，少一张根本起不来——『服务端只发一张证书』是"
                "**标准允许被违反、而现有实现不会违反**的情形，两个实现都产不出来。"
                "这正是注入样本不可替代的场景，与 #838 那种无注入即复现恰好互补。\n"
                "`expected_confirmed_absent` 列 G03：阳性样本上阴性规则不得同时开火。\n"
                "⚠ **已知连带影响**：ECC 分支的 CKE 里那份 SM2Cipher 是用原加密证书"
                "公钥加密的，而该证书已被删除。本方法不做密码学验算（U15 声明的边界），"
                "故当前判定不受影响；但**将来接入 crypto oracle 时这份样本会失败**，"
                "届时须重新构造样本，而不是放宽预言机。",
    }
    gt[name] = entry
    with open(gt_path, "w", encoding="utf-8") as f:
        json.dump(gt, f, ensure_ascii=False, indent=2)
        f.write("\n")
    print(f"· 已入册 {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

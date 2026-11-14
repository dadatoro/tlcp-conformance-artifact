#!/usr/bin/env python3
"""gen_tls_point_samples.py —— TLS 族点合法性规则（G28 / G29 / U33）的样本（2026-11-02 扩曲线）。

全部是**定长字节注入**，复用 gen_rfc8998_injections 的帧定位与 reseed（换 random，免得 X03/X05 被构造伪影点燃）。
"注入什么缺陷，就只应引入什么缺陷"：每份样本只改一个语义位，所有长度字段不动。

* `b37_x25519_low_order_keyshare`（源 b01，x25519）——
  ClientHello key_share 的 32 字节公钥换成 u = 0（RFC 7748 §6.1 低阶点）。预期 **G29** 命中
  （client_key_share）；服务端槽位仍 not_low_order，所以 G29 的阴性结论必须保持沉默（V19 守卫）。
* `b38_x25519_keyshare_bad_group`（源 b01，x25519）——
  把 key_share 的 NamedGroup 从 x25519(0x001D) 改成 secp256r1(0x0017)，32 字节公钥不动。
  群认识、点却解不出（P-256 的点要 65 字节），这是 **U33** 的载荷；G28 不得命中（undecidable 不是违规）。
  同时客户端 supported_groups 仍只含 x25519 等，与 key_share 不一致本身不在现有规则内（登记，不扩）。
* `b39_p256_keyshare_off_curve`（源 gm12 → 先做 gm24 那一步把 group 改成 secp256r1 的样本已存在，
  本样本改走另一条路：源 b02_baseline_tls12 若为 P-256 ECDHE 则翻 SKE 点的 X 最低位）——
  **本版未生成**：b02 协商的是 x25519，基准里没有 P-256 的 TLS 握手。G28 的阳性由 gm24 承担
  （group 改成 P-256、点仍是 SM2 点 → off_curve）。留此说明免得将来有人以为是漏做。
  b39 这个编号因此空着，不复用。
* `b40_x25519_keyshare_as_x448`（源 b01，2026-11-04 补，重冻 #4 对账发现 V19b 无样本覆盖）——
  把 ClientHello key_share 的 NamedGroup 从 x25519(0x001D) 改成 x448(0x001E)，32 字节公钥不动。
  x448 公钥应为 56 字节 → 客户端槽位 montgomery_u_validity = undecidable（U33b）；服务端槽位仍是
  x25519 且 not_low_order，于是 G29 的阴性结论**只靠 V19b 压住**——删掉 V19b，本样本就会多出
  confirmed G29 而被发现。x448 在 b01 的 supported_groups 里，本注入不额外违反 RFC 9846 §4.3.8
  "key_share 的群须在 supported_groups 中"；服务端用 x25519 回应而非 HRR 这一点与 b38 相同（登记，不扩）。
"""
from __future__ import annotations

import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SAMPLES = os.path.join(ROOT, "samples")
sys.path.insert(0, HERE)
import gen_rfc8998_injections as G  # noqa: E402

EXT_KEY_SHARE = 0x0033
X25519, P256, X448 = 0x001D, 0x0017, 0x001E


def patch_client_keyshare(src: str, dst: str, mutate, seed: bytes) -> bool:
    """定位 ClientHello key_share 扩展体，交给 mutate(ext: bytearray) 原地改，长度不得变。"""
    hdr, frames = G.load_frames(src)
    port = G.server_port(frames)
    for fr in frames:
        if len(fr[4]) < 34:
            continue
        s, e, _sp, dp = G.ip_tcp(fr[4])
        if e <= s or dp != port:
            continue
        payload = bytearray(fr[4][s:e])
        hit = G.find_hello_ext(bytes(payload), 1, EXT_KEY_SHARE)
        if not hit:
            continue
        off, ln = hit
        ext = bytearray(payload[off:off + ln])
        mutate(ext)
        assert len(ext) == ln, "注入改变了长度"
        payload[off:off + ln] = ext
        fr[4] = fr[4][:s] + bytes(payload) + fr[4][e:]
        G.reseed(frames, port, seed)
        G.save_frames(hdr, frames, dst)
        return True
    return False


def first_entry(ext: bytearray):
    """返回首个 KeyShareEntry 的 (group_off, len_off, key_off, klen)。"""
    total = struct.unpack("!H", ext[0:2])[0]
    assert total + 2 <= len(ext)
    g_off = 2
    klen = struct.unpack("!H", ext[g_off + 2:g_off + 4])[0]
    return g_off, g_off + 2, g_off + 4, klen


def mut_low_order(ext: bytearray) -> None:
    g_off, _l, k_off, klen = first_entry(ext)
    assert struct.unpack("!H", ext[g_off:g_off + 2])[0] == X25519 and klen == 32, "源样本不是 x25519"
    ext[k_off:k_off + 32] = bytes(32)                    # u = 0


def mut_bad_group(ext: bytearray) -> None:
    g_off, _l, _k, klen = first_entry(ext)
    assert struct.unpack("!H", ext[g_off:g_off + 2])[0] == X25519 and klen == 32, "源样本不是 x25519"
    struct.pack_into("!H", ext, g_off, P256)             # 群改名，32 字节公钥原样留着


def mut_as_x448(ext: bytearray) -> None:
    g_off, _l, _k, klen = first_entry(ext)
    assert struct.unpack("!H", ext[g_off:g_off + 2])[0] == X25519 and klen == 32, "源样本不是 x25519"
    struct.pack_into("!H", ext, g_off, X448)             # 同为 Montgomery 曲线，长度应为 56，实为 32


GT = {
    "b37_x25519_low_order_keyshare": {
        "description": "字节注入：ClientHello key_share 的 x25519 公钥换成 u = 0（RFC 7748 §6.1 低阶点）。"
                       "G29 的阳性样本：共享秘密恒为全零；服务端槽位仍正常，G29 的阴性结论不得点亮",
        "expected_rules": ["G29"], "expected_confirmed": [], "expected_confirmed_absent": ["G29"],
        "expected_absent": ["G28", "D08"],
        "profile": "tls", "status": "ok", "provenance": "injection_from_b01",
        "injection": "定长注入：首个 KeyShareEntry 的 key_exchange 32 字节全置 0。群与长度字段不变。",
    },
    "b38_x25519_keyshare_bad_group": {
        "description": "字节注入：ClientHello key_share 的 NamedGroup 由 x25519 改为 secp256r1，32 字节公钥不动。"
                       "群已登记参数、点却解不出（P-256 点应为 65 字节）：U33 的载荷；G28 不得命中（判不了不是违规）",
        "expected_rules": [], "expected_confirmed": ["G29"], "expected_confirmed_absent": ["G28"],
        "expected_absent": ["G28", "G29"],
        "profile": "tls", "status": "ok", "provenance": "injection_from_b01",
        "injection": "定长注入：首个 KeyShareEntry 的 group 0x001D → 0x0017。公钥字节与全部长度字段不变。",
        "note": "ServerHello 的 key_share 仍是 x25519，服务端槽位 not_low_order 照发，于是 G29 的阴性结论成立——它判的是\"看见的 x25519 u 坐标都不低阶\"，而客户端槽位的 undecidable 挂在 ec_point_validity（另一个谓词、另一条曲线族）下，不是 G29 的论域。两个谓词分开正是为了让这两句话各自成立。",
    },
    "b40_x25519_keyshare_as_x448": {
        "description": "字节注入：ClientHello key_share 的 NamedGroup 由 x25519 改为 x448，32 字节公钥不动。"
                       "x448 公钥应为 56 字节：客户端槽位 u 坐标判不了（U33b）；服务端 x25519 槽位正常，"
                       "G29 的阴性结论必须保持沉默——这是 V19b 唯一的守卫样本",
        "expected_rules": [], "expected_confirmed": [], "expected_confirmed_absent": ["G29"],
        "expected_absent": ["G28", "G29"],
        "profile": "tls", "status": "ok", "provenance": "injection_from_b01",
        "injection": "定长注入：首个 KeyShareEntry 的 group 0x001D → 0x001E。公钥字节与全部长度字段不变。",
        "note": "与 b38 的区别：b38 的客户端槽位落到 ec_point_validity（Weierstrass 族，U33），不触及 montgomery_bad_session，"
                "所以 b38 的 G29 阴性结论照常成立；本样本两个槽位都在 montgomery_u_validity 下，一个 undecidable、一个 not_low_order，"
                "会话级否定 V19b 是唯一挡住'均不低阶'这句话的子句。2026-11-04 重冻 #4 对账发现 V19b 删除不被任何样本察觉，按用户裁定补。",
    },
}


def main() -> int:
    src = os.path.join(SAMPLES, "b01_baseline_tls13.pcap")
    jobs = [("b37_x25519_low_order_keyshare", mut_low_order), ("b38_x25519_keyshare_bad_group", mut_bad_group),
            ("b40_x25519_keyshare_as_x448", mut_as_x448)]
    rc = 0
    for name, mut in jobs:
        dst = os.path.join(SAMPLES, name + ".pcap")
        ok = patch_client_keyshare(src, dst, mut, name.encode())
        print(("已生成 " if ok else "**失败** ") + dst)
        rc |= 0 if ok else 1
    gtp = os.path.join(SAMPLES, "ground_truth.json")
    gt = json.load(open(gtp, encoding="utf-8"))
    for k, v in GT.items():
        gt[k] = v
    json.dump(gt, open(gtp, "w", encoding="utf-8"), ensure_ascii=False, indent=2)   # 与 ground_truth 既有格式一致（indent=2）
    print("ground_truth.json 已登记", list(GT))
    return rc


if __name__ == "__main__":
    sys.exit(main())

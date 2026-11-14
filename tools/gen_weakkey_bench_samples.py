#!/usr/bin/env python3
"""gen_weakkey_bench_samples.py —— 小标量私钥规则 G30 / G31 的基准样本（2026-11-04 并入冻结）。

* `gm43_rfc8998_keyshare_small_d`（源 gm12：真实 Tongsuo 8.5.0-pre2 的 RFC 8998 TLS 1.3 握手，curveSM2）——
  ClientHello key_share 的 65 字节 curveSM2 公钥换成 [0x1234]G（定长注入，群与长度字段不动，reseed 换 random）。
  点仍在曲线上（G28/G20 不响），预期 **G31**（client_key_share）。国密侧 G31 阳性。
* `b41_tls12_emudhra_weak_intermediate`（= tools/weakkey/samples/wk01_emudhra_chain.pcap 原样拷入）——
  TLS 1.2 明文握手，服务端链 = [自建 P-256 终端证书, 真实 eMudhra "EM OV TLS CA - G3C"（P-384，d = 4）]。
  弱的是**中间 CA**；预期 **G30**。国际侧 G30 阳性，也是 eMudhra 事件本身的复现。
* `gs16_tlcp_enc_cert_small_d`（= tools/weakkey/samples/wk08_tlcp_weak_enc_cert.pcap 原样拷入）——
  TLCP 双证书，加密证书 SM2 私钥 d = 0x1234；预期 **G30**。国密侧 G30 阳性。

G31 的国际侧阳性（P 曲线临时公钥）没有单独样本：基准里没有 P-256 的 TLS 握手（见 gen_tls_point_samples 关于 b39 的说明）；
判据与曲线无关（同一 weakscalar.check，曲线参数取自 eccurve），由单元测试覆盖 P-256/384/521、secp256k1。
"""
from __future__ import annotations

import os
import shutil
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SAMPLES = os.path.join(ROOT, "samples")
sys.path.insert(0, HERE)
sys.path.insert(0, ROOT)
import gen_tls_point_samples as TP  # noqa: E402
from cryptoimpl import eccurve as EC  # noqa: E402
from cryptoimpl import weakscalar as WS  # noqa: E402

CURVE_SM2 = 0x0029
D_SMALL = 0x1234


def mut_small_d(ext: bytearray) -> None:
    g_off, _l, k_off, klen = TP.first_entry(ext)
    assert struct.unpack("!H", ext[g_off:g_off + 2])[0] == CURVE_SM2 and klen == 65, "源样本不是 curveSM2"
    C = EC.CURVES["sm2p256v1"]
    P = WS._mul(D_SMALL, WS._G(C), C)
    ext[k_off:k_off + 65] = b"\x04" + P[0].to_bytes(32, "big") + P[1].to_bytes(32, "big")


GT = {
    "gm43_rfc8998_keyshare_small_d": {
        "description": "字节注入：ClientHello key_share 的 curveSM2 公钥换成 [0x1234]G（点仍在曲线上）。G31 的国密侧阳性："
                       "临时私钥可由公钥求出，旁观者可算出该次会话的共享秘密；服务端槽位为随机强密钥（not_in_range）",
        "expected_rules": ["G31"], "expected_confirmed": ["G28"], "expected_absent": ["G28", "G14", "G30"],
        "profile": "tls13_sm", "status": "ok", "provenance": "injection_from_gm12",
        "injection": "定长注入：首个 KeyShareEntry（curveSM2，65 字节）的 key_exchange 换成 04‖x‖y，(x,y)=[0x1234]G。群与长度字段不变；reseed 换 random。",
    },
    "b41_tls12_emudhra_weak_intermediate": {
        "description": "eMudhra 2026 事件复现：TLS 1.2 明文握手，服务端链 = [自建 P-256 终端证书, 真实 eMudhra 中间 CA "
                       "'EM OV TLS CA - G3C'（P-384，私钥 d = 4）]。G30 的国际侧阳性：弱的是中间 CA，不是终端证书",
        "expected_rules": ["C03", "C15", "D09", "G30"], "expected_absent": ["G31", "G28"],
        "profile": "tls", "status": "ok", "provenance": "weakkey_wk01_real_emudhra_intermediate",
        "note": "C03/C15/D09 来自自建终端证书与握手构造（自签终端、无法建路径、未协商 EMS），与弱私钥无关；"
                "eMudhra 中间证书原样取自公开披露（we-have-a-problem.com impacted-intermediates），本项目未用其弱私钥签任何东西。"
                "cert_point_validity 对 NIST 曲线证书仍记 undecidable（只判国密集合），弱私钥判定在抽取层就地验算点在曲线上后才做。",
    },
    "gs16_tlcp_enc_cert_small_d": {
        "description": "TLCP 双证书，加密证书 SM2 私钥 d = 0x1234。G30 的国密侧阳性",
        "expected_rules": ["C03", "C04", "C10", "C15", "G30"], "expected_weakness": ["G15", "G16"],
        "expected_confirmed": ["G21"], "expected_absent": ["G31", "G17", "G20"],
        "profile": "tlcp", "status": "ok", "provenance": "weakkey_wk08_synthetic",
        "note": "C03/C04/C10/C15 与 G15/G16 来自 wk08 生成器的简化证书与套件选择（自签、CA 标志、ECC_SM4_CBC 套件），与弱私钥无关，照实登记。",
    },
}


def main() -> int:
    rc = 0
    dst = os.path.join(SAMPLES, "gm43_rfc8998_keyshare_small_d.pcap")
    ok = TP.patch_client_keyshare(os.path.join(SAMPLES, "gm12_rfc8998_sm4gcm.pcap"), dst, mut_small_d,
                                  b"gm43_rfc8998_keyshare_small_d")
    print(("已生成 " if ok else "**失败** ") + dst)
    rc |= 0 if ok else 1
    for src, name in (("wk01_emudhra_chain.pcap", "b41_tls12_emudhra_weak_intermediate.pcap"),
                      ("wk08_tlcp_weak_enc_cert.pcap", "gs16_tlcp_enc_cert_small_d.pcap")):
        shutil.copyfile(os.path.join(ROOT, "tools", "weakkey", "samples", src), os.path.join(SAMPLES, name))
        print("已拷入 " + name)
    import json
    gtp = os.path.join(SAMPLES, "ground_truth.json")
    gt = json.load(open(gtp, encoding="utf-8"))
    for k, v in GT.items():
        gt[k] = v
    json.dump(gt, open(gtp, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    print("ground_truth.json 已登记", list(GT))
    return rc


if __name__ == "__main__":
    sys.exit(main())

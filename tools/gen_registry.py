#!/usr/bin/env python3
"""gen_registry.py — 生成 **参数封闭集** `data/params.json`。

术语说明（2026-09-23 修正）：本文件产出的**不是注册表**。
IANA 的 TLS Cipher Suites 注册表只有 Value / Description / DTLS-OK /
Recommended / Reference / Comment 六列，**不含 Kx/Au/Enc/Mac 分解**。
本文件里实际混了三层来源，必须逐字段区分：

  ① registered —— 码点到标识符的映射，确系 IANA 登记内容；
  ② normative  —— 算法分解（kx/au/enc/mac 等），来自 `openssl ciphers -V`
                   这一实现侧镜像，或国标的规范表；
  ③ derived    —— aead / pfs / anonymous / 群的安全强度 bits，
                   由本脚本自行推导，**无人登记过**。

第③层是 D02/D03/D04/D06/D08/D12 以及 G15/G16 的判定依据。把它标成
"registry" 会让证明树的叶子说谎——读者会以为 IANA 这么说过。因此每个
字段都带 `_tier`，每条 derived 字段都在 `_derivations` 里留下推导规则。

工程纪律：封闭集内容一律结构化导入，不经 LLM。任何经语言模型抽取的
知识只能进入"复核层/报告层"，不允许进入判定链——否则规则的可靠性
等级会从 SR-1 掉到 SR-3。
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "data")

LINE = re.compile(
    r"0x([0-9A-Fa-f]{2}),0x([0-9A-Fa-f]{2})\s+-\s+(\S+)\s+-\s+(\S+)\s+"
    r"(\S+)\s+Kx=(\S+)\s+Au=(\S+)\s+Enc=(\S+)\s+Mac=(\S+)")


def enc_props(enc: str) -> dict:
    """把 Enc 字段拆成 算法/模式/密钥长度，并判定是否 AEAD。"""
    m = re.match(r"([A-Za-z0-9/\-]+?)(?:\((\d+)\))?$", enc)
    algo = m.group(1) if m else enc
    bits = int(m.group(2)) if m and m.group(2) else 0
    up = algo.upper()
    aead = ("GCM" in up) or ("CCM" in up) or ("POLY1305" in up) or ("CHACHA20" in up)
    mode = ("GCM" if "GCM" in up else
            "CCM" if "CCM" in up else
            "POLY1305" if "POLY1305" in up or "CHACHA20" in up else
            "NONE" if up == "NONE" else "CBC")
    return {"enc_algo": algo, "enc_bits": bits, "aead": aead, "enc_mode": mode}


# --------------------------------------------------------------- 国密套件
# GB/T 38636-2020 §6.4.5.2.1 表 2。逐条人工录入，与 gotlcp 常量表交叉核对。
# 标准原文："本标准实现 ECC 和 ECDHE 的算法为 SM2；实现 IBC 和 IBSDH 的算法为 SM9。"
#
# ⚠ 这些码点落在 **IANA 未分配区间**：现行 tls-parameters 中
#   `0xE000-0xE003 Reserved for backward compatibility [RFC9846]`、
#   `0xE004-0xE0FF Unassigned`。即它们**不是注册条目**，由国标自行规定。
#   与 RFC 8998 的 0x00C6/0x00C7（IANA 已登记）性质完全不同。
TLCP_SUITES = {
    #  code   : (iana_name,            kx,      au,    mode,   mac,      pfs)
    "0xE011": ("ECDHE_SM4_CBC_SM3",  "ECDHE", "SM2", "CBC", "SM3",    True),
    "0xE051": ("ECDHE_SM4_GCM_SM3",  "ECDHE", "SM2", "GCM", "SM3",    True),
    "0xE013": ("ECC_SM4_CBC_SM3",    "ECC",   "SM2", "CBC", "SM3",    False),
    "0xE053": ("ECC_SM4_GCM_SM3",    "ECC",   "SM2", "GCM", "SM3",    False),
    "0xE015": ("IBSDH_SM4_CBC_SM3",  "IBSDH", "SM9", "CBC", "SM3",    True),
    "0xE055": ("IBSDH_SM4_GCM_SM3",  "IBSDH", "SM9", "GCM", "SM3",    True),
    "0xE017": ("IBC_SM4_CBC_SM3",    "IBC",   "SM9", "CBC", "SM3",    False),
    "0xE057": ("IBC_SM4_GCM_SM3",    "IBC",   "SM9", "GCM", "SM3",    False),
    "0xE019": ("RSA_SM4_CBC_SM3",    "RSA",   "RSA", "CBC", "SM3",    False),
    "0xE059": ("RSA_SM4_GCM_SM3",    "RSA",   "RSA", "GCM", "SM3",    False),
    "0xE01C": ("RSA_SM4_CBC_SHA256", "RSA",   "RSA", "CBC", "SHA256", False),
    "0xE05A": ("RSA_SM4_GCM_SHA256", "RSA",   "RSA", "GCM", "SHA256", False),
}
# ⚠ 待核对：`RSA_SM4_CBC_SHA256` 在不同实现中存在 0xE01C 与 0xE01E 两种写法，
#   此处暂取 gotlcp 主线的 0xE01C。该套件不在 P0–P3 样本范围内。
UNVERIFIED_CODES = {"0xE01C"}

# RFC 8998 §2 与 §4 IANA 表（全文已核对）。这两个码点 **IANA 已登记**，
# Recommended=N、DTLS-OK=N。
RFC8998_SUITES = {
    "0x00C6": ("TLS_SM4_GCM_SM3", "GCM"),
    "0x00C7": ("TLS_SM4_CCM_SM3", "CCM"),
}


def gm_suites() -> dict:
    out = {}
    for code, (name, kx, au, mode, mac, pfs) in TLCP_SUITES.items():
        rec = {
            "code": code, "iana_name": name, "openssl_name": name,
            "min_protocol": "TLCP", "kx": kx, "au": au, "mac": mac,
            "enc_algo": "SM4", "enc_bits": 128, "enc_mode": mode,
            # GB/T 38636-2020 表 2 只定义 CBC 与 GCM 两种模式，GCM 即 AEAD
            "aead": mode == "GCM",
            # 国密侧的 pfs 判据与 TLS 侧不同：不是看 OpenSSL 的字符串写法，
            # 而是按国标的密钥交换分支定义（ECDHE/IBSDH 临时，ECC/IBC/RSA 静态）
            "pfs": pfs,
            "anonymous": False,
            "profile": "tlcp",
            "_src": "gbt38636_table2",
            "_registered": False,
            "_note": "码点在 IANA 未分配区间（0xE004-0xE0FF Unassigned），非注册条目",
        }
        if code in UNVERIFIED_CODES:
            rec["_verified"] = False
            rec["_note"] += "；该码点存在 0xE01C/0xE01E 两种写法，待核对标准原文"
        out[code] = rec

    for code, (name, mode) in RFC8998_SUITES.items():
        out[code] = {
            "code": code, "iana_name": name, "openssl_name": name,
            "min_protocol": "TLSv1.3", "kx": "any", "au": "any", "mac": "AEAD",
            "enc_algo": "SM4", "enc_bits": 128, "enc_mode": mode,
            "aead": True,
            "pfs": True,          # TLS 1.3 恒为真，由 key_share 决定
            "anonymous": False,
            "profile": "tls13_sm",
            "_src": "rfc8998",
            "_registered": True,
            "_note": "IANA 已登记，Recommended=N / DTLS-OK=N",
        }
    return out


def main() -> None:
    os.makedirs(DATA, exist_ok=True)
    out = subprocess.run(
        ["openssl", "ciphers", "-V", "-stdname", "ALL:COMPLEMENTOFALL:@SECLEVEL=0"],
        capture_output=True, text=True, check=True).stdout

    suites = {}
    for line in out.splitlines():
        m = LINE.search(line)
        if not m:
            continue
        hi, lo, iana, ossl, proto, kx, au, enc, mac = m.groups()
        code = f"0x{hi.upper()}{lo.upper()}"
        rec = {"code": code, "iana_name": iana, "openssl_name": ossl,
               "min_protocol": proto, "kx": kx, "au": au, "mac": mac}
        rec.update(enc_props(enc))
        # OpenSSL 的 Kx 字段里，"ECDH"/"DH" 表示临时（ephemeral）密钥交换，
        # 静态密钥交换写作 "ECDH/RSA"、"ECDH/ECDSA"；"RSA" 即静态 RSA。
        ku = kx.upper()
        rec["pfs"] = ("/" not in ku) and ku not in ("RSA", "PSK", "RSAPSK", "SRP", "GOST")
        rec["anonymous"] = (au.upper() == "NONE")
        suites[code] = rec

    # TLS 1.3 的 Kx=any 在语义上是"由 key_share 决定"，不是"无 PFS"
    for r in suites.values():
        if r["min_protocol"] == "TLSv1.3":
            r["pfs"] = True

    # 显式补齐 SSLv2/导出级/RC4/3DES 等本机 OpenSSL 已移除、
    # 但现网仍可能出现的历史套件（IANA 注册表值，手工核对）
    legacy = {
        "0x0004": ("TLS_RSA_WITH_RC4_128_MD5", "RSA", "RSA", "RC4", 128, "MD5"),
        "0x0005": ("TLS_RSA_WITH_RC4_128_SHA", "RSA", "RSA", "RC4", 128, "SHA1"),
        "0xC011": ("TLS_ECDHE_RSA_WITH_RC4_128_SHA", "ECDH", "RSA", "RC4", 128, "SHA1"),
        "0x000A": ("TLS_RSA_WITH_3DES_EDE_CBC_SHA", "RSA", "RSA", "3DES", 112, "SHA1"),
        "0x0016": ("TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA", "DH", "RSA", "3DES", 112, "SHA1"),
        "0xC012": ("TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", "ECDH", "RSA", "3DES", 112, "SHA1"),
        "0x0003": ("TLS_RSA_EXPORT_WITH_RC4_40_MD5", "RSA", "RSA", "RC4", 40, "MD5"),
        "0x0008": ("TLS_RSA_EXPORT_WITH_DES40_CBC_SHA", "RSA", "RSA", "DES", 40, "SHA1"),
        "0x0009": ("TLS_RSA_WITH_DES_CBC_SHA", "RSA", "RSA", "DES", 56, "SHA1"),
        "0x0000": ("TLS_NULL_WITH_NULL_NULL", "NULL", "NULL", "None", 0, "NULL"),
    }
    for code, (iana, kx, au, algo, bits, mac) in legacy.items():
        if code in suites:
            continue
        suites[code] = {
            "code": code, "iana_name": iana, "openssl_name": iana,
            "min_protocol": "SSLv3", "kx": kx, "au": au, "mac": mac,
            "enc_algo": algo, "enc_bits": bits, "aead": False,
            "enc_mode": "NONE" if algo == "None" else "STREAM" if algo == "RC4" else "CBC",
            "pfs": kx.upper().startswith(("ECDHE", "DHE")),
            "anonymous": au.upper() == "NONE",
            "source": "IANA registry (manual, verified)",
        }

    # 既有条目统一补 profile 与来源标记（此前没有这两个字段）
    for code, r in suites.items():
        r.setdefault("profile", "tls")
        r.setdefault("_src", "iana_manual" if "source" in r else "openssl_mirror")
        r.setdefault("_registered", True)

    # 国密套件：OpenSSL 完全不认识 0xE0xx 与 0x00C6/0x00C7，只能手工录入
    for code, rec in gm_suites().items():
        if code in suites:
            raise SystemExit(f"意外：{code} 已由 OpenSSL 提供，手工表与之冲突，请核对")
        suites[code] = rec

    # IANA TLS Supported Groups（bits 是按 NIST SP 800-57 折算的安全强度，
    # IANA 并不发布该列，属 derived）
    groups = {
        "0x0017": {"name": "secp256r1", "bits": 128, "kind": "ecdhe"},
        "0x0018": {"name": "secp384r1", "bits": 192, "kind": "ecdhe"},
        "0x0019": {"name": "secp521r1", "bits": 256, "kind": "ecdhe"},
        "0x001D": {"name": "x25519", "bits": 128, "kind": "ecdhe"},
        "0x001E": {"name": "x448", "bits": 224, "kind": "ecdhe"},
        "0x0100": {"name": "ffdhe2048", "bits": 112, "kind": "ffdhe"},
        "0x0101": {"name": "ffdhe3072", "bits": 128, "kind": "ffdhe"},
        "0x0102": {"name": "ffdhe4096", "bits": 152, "kind": "ffdhe"},
        "0x0013": {"name": "secp192r1", "bits": 96, "kind": "ecdhe"},
        "0x0015": {"name": "secp224r1", "bits": 112, "kind": "ecdhe"},
        "0x0016": {"name": "secp256k1", "bits": 128, "kind": "ecdhe"},
        "0x11EC": {"name": "X25519MLKEM768", "bits": 128, "kind": "hybrid-kem"},
        "0x11EB": {"name": "SecP256r1MLKEM768", "bits": 128, "kind": "hybrid-kem"},
        "0x6399": {"name": "X25519Kyber768Draft00", "bits": 128, "kind": "hybrid-kem"},
        # RFC 8998 §4：IANA 已登记 curveSM2 = 41 = 0x0029。
        # GB/T 38636-2020 的 ServerKeyExchange 使用同一码点表示 SM2 曲线。
        "0x0029": {"name": "curveSM2", "bits": 128, "kind": "ecdhe",
                   "_src": "rfc8998", "_registered": True},
        # SM2 与 ML-KEM-768 的混合群，IANA 已登记 4590。
        # 国密与 PQC 迁移两条线的交汇点，提前纳入封闭集以免日后静默漏报。
        "0x11EE": {"name": "curveSM2MLKEM768", "bits": 128, "kind": "hybrid-kem",
                   "_src": "iana_draft", "_registered": True,
                   "_note": "draft-yang-tls-hybrid-sm2-mlkem，IANA 已分配码点"},
    }
    for g in groups.values():
        g.setdefault("_src", "iana_manual")
        g.setdefault("_registered", True)

    ext = {
        "0x0000": "server_name", "0x000A": "supported_groups",
        "0x000B": "ec_point_formats", "0x000D": "signature_algorithms",
        "0x0010": "application_layer_protocol_negotiation",
        "0x0015": "padding", "0x0016": "encrypt_then_mac",
        "0x0017": "extended_master_secret", "0x0023": "session_ticket",
        "0x0029": "pre_shared_key", "0x002A": "early_data",
        "0x002B": "supported_versions", "0x002C": "cookie",
        "0x002D": "psk_key_exchange_modes", "0x0033": "key_share",
        "0x0005": "status_request", "0x0012": "signed_certificate_timestamp",
        "0xFF01": "renegotiation_info", "0x001C": "record_size_limit",
        "0x0032": "signature_algorithms_cert",
    }

    # IANA TLS SignatureScheme。现有代码从未解析 signature_algorithms 扩展，
    # RFC 8998 §3.3.1.1 的 MUST 检查需要它。
    # hash/sig 两列由名称约定拆分得到，IANA 不发布该分解，属 derived。
    sig_schemes = {
        "0x0201": ("rsa_pkcs1_sha1", "SHA1", "RSA"),
        "0x0203": ("ecdsa_sha1", "SHA1", "ECDSA"),
        "0x0401": ("rsa_pkcs1_sha256", "SHA256", "RSA"),
        "0x0403": ("ecdsa_secp256r1_sha256", "SHA256", "ECDSA"),
        "0x0501": ("rsa_pkcs1_sha384", "SHA384", "RSA"),
        "0x0503": ("ecdsa_secp384r1_sha384", "SHA384", "ECDSA"),
        "0x0601": ("rsa_pkcs1_sha512", "SHA512", "RSA"),
        "0x0603": ("ecdsa_secp521r1_sha512", "SHA512", "ECDSA"),
        "0x0708": ("sm2sig_sm3", "SM3", "SM2"),
        "0x0804": ("rsa_pss_rsae_sha256", "SHA256", "RSA-PSS"),
        "0x0805": ("rsa_pss_rsae_sha384", "SHA384", "RSA-PSS"),
        "0x0806": ("rsa_pss_rsae_sha512", "SHA512", "RSA-PSS"),
        "0x0807": ("ed25519", "SHA512", "EdDSA"),
        "0x0808": ("ed448", "SHAKE256", "EdDSA"),
        "0x0809": ("rsa_pss_pss_sha256", "SHA256", "RSA-PSS"),
        "0x080A": ("rsa_pss_pss_sha384", "SHA384", "RSA-PSS"),
        "0x080B": ("rsa_pss_pss_sha512", "SHA512", "RSA-PSS"),
    }
    schemes = {c: {"code": c, "name": n, "hash": h, "sig": s,
                   "_src": "rfc8998" if c == "0x0708" else "iana_manual",
                   "_registered": True}
               for c, (n, h, s) in sig_schemes.items()}

    payload = {
        "_meta": {
            "kind": "parameter closed set",
            "note": ("本文件是参数封闭集，不是注册表。IANA 的 TLS Cipher Suites "
                     "注册表只有 Value/Description/DTLS-OK/Recommended/Reference/"
                     "Comment 六列，不含 Kx/Au/Enc/Mac 分解。逐字段来源见 _tier，"
                     "派生字段的推导规则见 _derivations。"),
            "generated_at": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
            "llm_involved": False,
        },
        "_sources": {
            "openssl_mirror": ("本机 openssl ciphers -V -stdname 的输出"
                               "（实现侧镜像，非 IANA 发布内容）"),
            "iana_manual": "IANA TLS Parameters 注册表，人工核对录入",
            "iana_draft": "IANA 已分配码点但规范仍为 Internet-Draft",
            "gbt38636_table2": ("GB/T 38636-2020 §6.4.5.2.1 表 2，逐条人工录入，"
                                "与 gotlcp 常量表交叉核对；码点在 IANA 未分配区间"),
            "rfc8998": "RFC 8998 §2 与 §4 IANA 表（全文已核对）",
        },
        "_tier": {
            "cipher_suites": {
                "code": "registered", "iana_name": "registered",
                "openssl_name": "normative", "min_protocol": "normative",
                "kx": "normative", "au": "normative", "mac": "normative",
                "enc_algo": "normative", "enc_bits": "normative",
                "enc_mode": "derived", "aead": "derived",
                "pfs": "derived", "anonymous": "derived",
                "profile": "normative",
            },
            "supported_groups": {
                "name": "registered", "bits": "derived", "kind": "derived",
            },
            "extension_types": {"*": "registered"},
            "signature_schemes": {
                "code": "registered", "name": "registered",
                "hash": "derived", "sig": "derived",
            },
        },
        "_derivations": {
            "cipher_suites.enc_mode": "由 enc_algo 名称匹配 GCM/CCM/POLY1305/NONE，其余记为 CBC",
            "cipher_suites.aead": "enc_algo 含 GCM/CCM/POLY1305/CHACHA20 之一",
            "cipher_suites.pfs@openssl_mirror": (
                "OpenSSL Kx 书写约定：不含 '/' 且不属于 {RSA,PSK,RSAPSK,SRP,GOST}；"
                "min_protocol 为 TLSv1.3 时恒为真"),
            "cipher_suites.pfs@gbt38636_table2": (
                "按 GB/T 38636-2020 的密钥交换分支定义：ECDHE/IBSDH 为临时密钥交换，"
                "ECC/IBC/RSA 为静态。**与 TLS 侧是两条不同判据**"),
            "cipher_suites.anonymous": "au == NONE",
            "supported_groups.bits": "NIST SP 800-57 Part 1 Rev.5 的安全强度折算",
            "supported_groups.kind": "按群的数学结构归类（ecdhe/ffdhe/hybrid-kem）",
            "signature_schemes.hash": "由 IANA 名称中的摘要部分拆出",
            "signature_schemes.sig": "由 IANA 名称中的签名算法部分拆出",
        },
        "cipher_suites": suites,
        "supported_groups": groups,
        "extension_types": ext,
        "signature_schemes": schemes,
    }
    path = os.path.join(DATA, "params.json")
    if len(sys.argv) > 1:
        path = sys.argv[1]
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=1)
    gm = sum(1 for r in suites.values() if r["profile"] != "tls")
    print(f"写出 {path}：{len(suites)} 条套件（其中国密 {gm} 条），"
          f"{len(groups)} 个命名群，{len(ext)} 个扩展类型，{len(schemes)} 个签名方案")


if __name__ == "__main__":
    sys.exit(main())

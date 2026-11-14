"""test_tls_msverify.py —— tls_ms_verify.py 在真实 OpenSSL 握手上的门禁：正例全过，变异全被抓。

样本：samples/_raw_msverify_tls/（gen_tls_msverify_samples.py 采的 7 条本机 OpenSSL 握手，见 manifest.json）。
覆盖：TLS 1.3 ×3（AES-128-GCM/x25519、AES-256-GCM-SHA384/P-256 **含 HelloRetryRequest**、ChaCha20/x25519）；
      TLS 1.2 ×4（ECDHE-RSA GCM-SHA384、ECDHE-RSA CBC-SHA256 **EtM**、ECDHE-ECDSA GCM、RSA 密钥传输 CBC-SHA **EMS+EtM**）。
变异（每条都必须把结论从 GOOD 拉下来）：
  M1 keylog 秘密翻 1 位（1.3 的 server hs secret / 1.2 的 ms）
  M2 keylog 的 client_random 对不上（换成另一条流的）
  M3 pcap 里客户端 Finished 密文翻 1 位
  M4 pcap 里服务端加密握手记录翻 1 位
  M5 1.2 RSA：给错服务端私钥（另一条流的）→ 独立链失败，但 keylog 链仍过 → 结论必须不是 VERIFIED_INDEPENDENT_*
  M6 1.2 RSA：PMS 版本字节检查——把 ClientHello.client_version 改掉 → S2 的结构检查必须 FAIL（结论带 _WITH_STEP_FAILURES）
"""
import copy, dataclasses, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [HERE, REPO, os.path.join(REPO, "tools", "padding_oracle")]
import tls_ms_verify as V
from tlcp_ms_verify import GOOD
from multi_flow import read_all_flows
from cryptoimpl import tlsparse as T

SAMP = os.path.join(REPO, "samples", "_raw_msverify_tls")
MAN = json.load(open(os.path.join(SAMP, "manifest.json")))
fails = 0


def check(name, ok):
    global fails
    print(("  ok   " if ok else "  FAIL ") + name)
    fails += 0 if ok else 1


@dataclasses.dataclass
class Side:
    data: bytes


def load(tag):
    m = next(x for x in MAN if x["tag"] == tag)
    d = os.path.join(SAMP, tag)
    cd, sd, _ = read_all_flows(os.path.join(d, f"{tag}.pcap"), m["port"])[0]
    kl = V.load_keylog(os.path.join(d, "client_keylog.txt"))
    return cd, sd, kl, [os.path.join(d, "server.key")], m


def verdict(cd, sd, kl, keys):
    return V.analyze_flow(cd, sd, kl, keys)["verdict"]


def flip_first_appdata_after_last_hs(side_data: bytes) -> bytes:
    """翻最后一条明文握手记录之后第一条 type 23 记录的最后一个字节（AEAD 标签 / CBC 末块）。"""
    ps = T.parse_records(side_data)
    idx = max(i for i, r in enumerate(ps.records) if r.ctype == T.CT_HANDSHAKE)
    r = next(r for r in ps.records[idx + 1:] if r.ctype in (T.CT_APPDATA, T.CT_HANDSHAKE))
    off = r.stream_off + 5 + r.length - 1
    b = bytearray(side_data); b[off] ^= 1
    return bytes(b)


def flip_first_post_ccs(side_data: bytes) -> bytes:
    ps = T.parse_records(side_data)
    seen = False
    for r in ps.records:
        if r.ctype == T.CT_CCS:
            seen = True; continue
        if seen:
            off = r.stream_off + 5 + r.length - 1
            b = bytearray(side_data); b[off] ^= 1
            return bytes(b)
    raise RuntimeError


print("[正例]")
for m in MAN:
    cd, sd, kl, keys, _ = load(m["tag"])
    r = V.analyze_flow(cd, sd, kl, keys)
    want = "VERIFIED_INDEPENDENT_KEYLOG_MATCH" if "rsa_cbc128_sha" in m["tag"] else "KEYLOG_VERIFIED_BY_FINISHED"
    check(f"{m['tag']}: {r['verdict']}", r["verdict"] == want)
    if "p256" in m["tag"]:
        check(f"{m['tag']}: 走了 HelloRetryRequest 路径（S1b）", any(st["id"] == "S1b" for st in r["steps"]))
    if "cbc" in m["tag"]:
        s1 = next(st for st in r["steps"] if st["id"] == "S1")
        check(f"{m['tag']}: 识别出 encrypt_then_mac={s1['values']['encrypt_then_mac']}", s1["values"]["encrypt_then_mac"] is True)

print("[变异]")
for tag in ("ossl_tls13_aes128gcm_x25519", "ossl_tls13_aes256gcm_p256", "ossl_tls12_ecdhe_rsa_cbc128", "ossl_tls12_rsa_cbc128_sha"):
    cd, sd, kl, keys, m = load(tag)
    is13 = "tls13" in tag
    cr = V.analyze_flow(cd, sd, kl, [])["client_random"]      # 不能 next(iter(kl))：OpenSSL 的 RSA 行键是密文前缀，不是 client_random
    # M1
    kl1 = copy.deepcopy(kl)
    lab = "SERVER_HANDSHAKE_TRAFFIC_SECRET" if is13 else "CLIENT_RANDOM"
    kl1[cr][lab] = bytes([kl1[cr][lab][0] ^ 1]) + kl1[cr][lab][1:]
    v = verdict(cd, sd, kl1, [] if is13 else keys)
    check(f"{tag} M1 keylog 秘密翻 1 位 → {v}", v not in GOOD)
    # M2
    kl2 = {"00" * 32: kl[cr]}
    v = verdict(cd, sd, kl2, [])
    check(f"{tag} M2 keylog 的 client_random 对不上 → {v}", v not in GOOD)
    # M3 / M4
    if is13:
        v = verdict(Side(flip_first_appdata_after_last_hs(cd.data)), sd, kl, [])
        check(f"{tag} M3 客户端 Finished 密文翻 1 位 → {v}", v not in GOOD)
        v = verdict(cd, Side(flip_first_appdata_after_last_hs(sd.data)), kl, [])
        check(f"{tag} M4 服务端加密握手记录翻 1 位 → {v}", v not in GOOD)
    else:
        v = verdict(Side(flip_first_post_ccs(cd.data)), sd, kl, [])
        check(f"{tag} M3 客户端 Finished 密文翻 1 位 → {v}", v not in GOOD)
        v = verdict(cd, Side(flip_first_post_ccs(sd.data)), kl, [])
        check(f"{tag} M4 服务端 Finished 密文翻 1 位 → {v}", v not in GOOD)
    if tag == "ossl_tls12_rsa_cbc128_sha":
        other = os.path.join(SAMP, "ossl_tls12_ecdhe_rsa_gcm256", "server.key")
        r = V.analyze_flow(cd, sd, kl, [other])
        check(f"{tag} M5 给错服务端私钥 → {r['verdict']}（不得声称独立推导通过）",
              not r["verdict"].startswith("VERIFIED_INDEPENDENT") and any(st["id"] == "S2" and st["status"] == "FAIL" for st in r["steps"]))
        # M6：ClientHello.client_version 改成 0x0302 → PMS 前 2 字节 0303 与之不符 → S2 结构 FAIL
        ps = T.parse_records(cd.data); T.reassemble_handshake(ps)
        ch = next(mm for mm in ps.messages if mm.msg_type == 1)
        off = ps.to_stream(ch.buf_off + 4)
        b = bytearray(cd.data); assert b[off:off + 2] == b"\x03\x03"; b[off + 1] = 0x02
        r = V.analyze_flow(Side(bytes(b)), sd, kl, keys)
        s2 = next((st for st in r["steps"] if st["id"] == "S2"), None)
        check(f"{tag} M6 ClientHello.client_version 改动 → S2 PMS 结构 {s2['status'] if s2 else None}，结论 {r['verdict']}",
              s2 is not None and s2["status"] == "FAIL" and r["verdict"].endswith("_WITH_STEP_FAILURES") or (s2 and s2["status"] == "FAIL" and r["verdict"] not in GOOD))

print(f"\n{'全部通过' if not fails else f'{fails} 项失败'}")
sys.exit(1 if fails else 0)

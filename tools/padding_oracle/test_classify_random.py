"""test_classify_random.py —— classify_random.py 的单测（独立运行，不进 verify.py 门禁计数）。

1. 三分类边界：L=0、L=len-1、L=len、L=255、内容错一字节。
2. MAC 路径：构造合法记录（TLCP 与 TLS 1.2 各一），full 时 MAC 通过；改一个非末尾填充字节
   → lenonly 且剥填充后 MAC 仍通过（宽松接收方会接受）；改长度字节 → invalid 且 MAC 不通过。
3. 若 po_multi 原始记录在，逐配置核对 full 数 == analyze_batch 的 n_pad_ok（同一真值两条实现）。
"""
import hashlib, hmac, json, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import suites as SU
from classify_random import classify_plaintext, mac_after_strip

fails = 0


def check(name, ok):
    global fails
    print(("  ok   " if ok else "  FAIL ") + name)
    fails += 0 if ok else 1


# ---- 1 边界 ----
pt = bytes(47) + b"\x00"
check("L=0 → full", classify_plaintext(pt, 32)[0] == "full")
check("L=47=len-1 全 47 → full", classify_plaintext(bytes([47]) * 48, 32)[0] == "full")
check("L=47 首字节错 → lenonly", classify_plaintext(b"\x00" + bytes([47]) * 47, 32)[0] == "lenonly")
check("L=48=len → invalid", classify_plaintext(bytes(47) + b"\x30", 32)[0] == "invalid")
check("L=255 → invalid", classify_plaintext(bytes(47) + b"\xff", 32)[0] == "invalid")
check("L=1 次末字节错 → lenonly", classify_plaintext(bytes(46) + b"\x02\x01", 32)[0] == "lenonly")
check("空 → invalid", classify_plaintext(b"", 32)[0] == "invalid")
check("room：48-(15+1)=32≥32", classify_plaintext(bytes(32) + bytes([15]) * 16, 32)[2] is True)
check("room：48-(16+1)=31<32", classify_plaintext(bytes(31) + bytes([16]) * 17, 32)[2] is False)


# ---- 2 MAC 路径 ----
def build(suite, key, seq, inner, L):
    return inner + SU.record_mac(suite, key, seq, 23, inner) + bytes([L]) * (L + 1)


for code, rv in ((0xE013, SU.TLCP), (0x003C, SU.TLS12)):
    s = SU.lookup(code, rv)
    key = os.urandom(s.mac_len)
    p = build(s, key, 1, b"ping", 11)
    tag = s.name
    check(f"{tag} 合法记录 → full", classify_plaintext(p, s.mac_len)[0] == "full")
    check(f"{tag} 合法记录 MAC 通过", mac_after_strip(p, s, key, 1))
    check(f"{tag} 错序号 MAC 不通过", not mac_after_strip(p, s, key, 2))
    q = bytearray(p); q[-5] ^= 0x01; q = bytes(q)
    check(f"{tag} 改填充字节 → lenonly", classify_plaintext(q, s.mac_len)[0] == "lenonly")
    check(f"{tag} lenonly 剥填充后 MAC 仍通过（宽松方会接受）", mac_after_strip(q, s, key, 1))
    r = p[:-1] + b"\xff"
    check(f"{tag} 改长度字节越界 → invalid 且 MAC 不通过",
          classify_plaintext(r, s.mac_len)[0] == "invalid" and not mac_after_strip(r, s, key, 1))


# ---- 3 与 analyze_batch 交叉核对（原始记录在才跑） ----
O = os.path.join(HERE, "..", "..", "docker", "tlcp-lab", "out", "po_multi")
CFG = {"ts840_ecc": 15621, "ts840_ecdhe": 15631, "ts850_ecc": 15641,
       "normal": 15661, "go_ecdhe": 15651, "faulty": 15671}
if os.path.exists(os.path.join(O, "normal.pcap")) and "--quick" not in sys.argv:
    for tag, port in CFG.items():
        out = subprocess.run([sys.executable, os.path.join(HERE, "classify_random.py"),
                              os.path.join(O, tag + ".pcap"), os.path.join(O, tag + "_keylog.txt"), str(port)],
                             capture_output=True, text=True, check=True).stdout
        c = json.loads(out.strip().splitlines()[-1])
        v = json.load(open(os.path.join(O, tag + "_verdict.json")))
        check(f"{tag} full={c['classes'].get('full', 0)} == n_pad_ok={v['n_pad_ok']}",
              c["classes"].get("full", 0) == v["n_pad_ok"]
              and c["n"] - c["classes"].get("full", 0) == v["n_pad_bad"])
        check(f"{tag} MAC 碰巧通过 0 次", not c["mac_ok"])
else:
    print("  skip 交叉核对（无 po_multi 原始记录或 --quick）")

print(f"\n{'全部通过' if not fails else f'{fails} 项失败'}")
sys.exit(1 if fails else 0)

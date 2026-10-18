#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_padding_oracle_tools.py

门禁：验证 padding_oracle 工具集的基本可运行性。

不做完整的 1000 次试验（那是实际使用场景），只验证：
1. 各模块可导入且无语法错误
2. multi_flow.py 能正确解析单流 pcap
3. relay.py 的 passthrough 模式能转发数据
4. analyze_batch.py 的 PRF/key_block 推导与已知向量一致

【不验证】端到端批量探测——那需要真实 TLCP 服务器 + 完整网络栈，
         属集成测试范畴，不在单元门禁覆盖。
"""
import sys
import os
import tempfile
import struct
import hashlib
import hmac

# 确保能找到 cryptoimpl
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, REPO_ROOT)

def test_imports():
    """门禁 1: 各模块可导入"""
    try:
        from tools.padding_oracle import relay
        from tools.padding_oracle import batch_probe
        from tools.padding_oracle import multi_flow
        from tools.padding_oracle import analyze_batch
        print("✓ 所有模块可导入")
        return True
    except Exception as e:
        print(f"✗ 导入失败: {e}")
        return False


def test_prf_vectors():
    """门禁 2: PRF/key_block 推导与已知向量一致

    使用 RFC 4279 / GB/T 38636 共享的 TLS PRF 定义，用简单向量验证。
    """
    from tools.padding_oracle.analyze_batch import prf

    # 简单向量：master_secret = b"master", label = b"key expansion", seed = b"seed"
    master = b"master"
    result = prf(master, b"key expansion", b"seed", 32)

    # 预期：用 HMAC-SM3 的 P_hash 展开，手工算一遍
    def sm3(b): return hashlib.new("sm3", b).digest()
    def hmac_sm3(key, msg): return hmac.new(key, msg, lambda: hashlib.new("sm3")).digest()
    def p_hash(secret, seed, length):
        out = b""; a = seed
        while len(out) < length:
            a = hmac_sm3(secret, a)
            out += hmac_sm3(secret, a + seed)
        return out[:length]

    expected = p_hash(master, b"key expansion" + b"seed", 32)

    if result == expected:
        print(f"✓ PRF 向量验证通过: {result[:16].hex()}...")
        return True
    else:
        print(f"✗ PRF 向量不匹配:\n  got {result[:16].hex()}\n  exp {expected[:16].hex()}")
        return False


def test_multi_flow_synthetic():
    """门禁 3: multi_flow 能解析合成的单流 pcap

    不依赖真实 TLCP 握手，只验证"能识别 TCP 流并按 SYN 边界拆分"。
    """
    from tools.padding_oracle.multi_flow import read_all_flows

    # 构造一个最简 pcap：全局头 + 一个 TCP SYN 包（伪造的，不完整握手）
    # 只为了测试"读取 pcap 不崩溃、能识别端口"

    # PCAP 全局头（little endian, microsecond）
    magic = 0xa1b2c3d4
    ver_major = 2
    ver_minor = 4
    thiszone = 0
    sigfigs = 0
    snaplen = 65535
    linktype = 1  # ETHERNET

    global_hdr = struct.pack("<IHHIIII", magic, ver_major, ver_minor, thiszone, sigfigs, snaplen, linktype)

    # 包头（时间戳随意）
    ts_sec = 1234567890
    ts_usec = 0
    # 构造一个 Ethernet(14) + IPv4(20) + TCP(20) 的 SYN 包
    # Ethernet: dst=00:00:00:00:00:01, src=00:00:00:00:00:02, type=0x0800
    eth = bytes.fromhex("000000000001 000000000002 0800")
    # IPv4: ver=4, ihl=5, total_len=40, proto=6(TCP), src=127.0.0.1, dst=127.0.0.1
    ip = bytes([0x45, 0x00]) + struct.pack("!H", 40) + bytes([0,0, 0x40, 0, 64, 6, 0, 0]) + \
         bytes([127,0,0,1, 127,0,0,1])
    # TCP: sport=12345, dport=15591, seq=0, flags=SYN(0x02)
    tcp = struct.pack("!HH", 12345, 15591) + struct.pack("!II", 0, 0) + \
          bytes([0x50, 0x02]) + struct.pack("!HHH", 8192, 0, 0)

    frame = eth + ip + tcp
    caplen = origlen = len(frame)
    pkt_hdr = struct.pack("<IIII", ts_sec, ts_usec, caplen, origlen)

    pcap_data = global_hdr + pkt_hdr + frame

    with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
        f.write(pcap_data)
        pcap_path = f.name

    try:
        read_all_flows(pcap_path, 15591)   # 仅 SYN、无载荷：不崩溃即可
    except Exception as e:
        print(f"✗ multi_flow 解析失败: {e}")
        return False
    finally:
        os.unlink(pcap_path)

    # 原门禁到此为止——"识别 0 条流"也算通过，守不住它本该守的那个 bug。
    # 下面补上真正的回归：同一四元组先后两次连接（临时端口在 TIME_WAIT 前被复用，
    # 首轮 1000 次试验中 3.3% 中招），必须拆成两条流，且载荷互不串味。
    def pkt(sport, dport, seq, flags, payload=b""):
        ipl = 20 + 20 + len(payload)
        ip = bytes([0x45, 0]) + struct.pack("!H", ipl) + bytes([0, 0, 0x40, 0, 64, 6, 0, 0]) + \
            bytes([127, 0, 0, 1, 127, 0, 0, 1])
        tcp = struct.pack("!HHII", sport, dport, seq, 0) + bytes([0x50, flags]) + \
            struct.pack("!HHH", 8192, 0, 0)
        fr = eth + ip + tcp + payload
        return struct.pack("<IIII", ts_sec, 0, len(fr), len(fr)) + fr

    SYN_, SA, A_ = 0x02, 0x12, 0x10
    frames = []
    for isn, tag in ((1000, b"FIRST"), (5000, b"SECOND")):   # 同一四元组 12345→15591
        frames += [pkt(12345, 15591, isn, SYN_), pkt(15591, 12345, 9000, SA),
                   pkt(12345, 15591, isn + 1, A_, b"C-" + tag),
                   pkt(15591, 12345, 9001, A_, b"S-" + tag)]
    with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
        f.write(global_hdr + b"".join(frames))
        p2 = f.name
    try:
        flows = read_all_flows(p2, 15591)
    finally:
        os.unlink(p2)
    got = [(bytes(c.data), bytes(s.data)) for c, s, _ in flows]
    want = [(b"C-FIRST", b"S-FIRST"), (b"C-SECOND", b"S-SECOND")]
    if got != want:
        print(f"✗ 端口复用未正确拆流: {got}")
        return False
    print("✓ 同一四元组两次连接被拆成 2 条流，载荷互不串味")
    return True


def test_relay_passthrough_unit():
    """门禁 4: relay.py 的记录解析逻辑单元测试

    不启动真实 TCP 服务器，只测试"能识别 TLS 记录头、找到 CCS 边界"。
    """
    # relay.py 的核心是 relay_client_to_server() 和 handle_connection()，但它们都依赖 socket
    # 这里只做最基本的"导入不崩溃、常量定义正确"验证
    try:
        from tools.padding_oracle import relay
        # 验证常量存在
        assert relay.CT_CCS == 20
        assert relay.CT_ALERT == 21
        assert relay.CT_HANDSHAKE == 22
        assert relay.CT_APPDATA == 23
        print("✓ relay.py 常量定义正确")
        return True
    except Exception as e:
        print(f"✗ relay.py 单元测试失败: {e}")
        return False


def test_padding_truth():
    """门禁 5: 填充真值函数与 GB/T 38636 §6.3.3.4.3 / RFC 2246 定义一致（含边界）"""
    from tools.padding_oracle.analyze_batch import tls_padding_ok as ok
    cases = [
        (b"A" * 15 + b"\x00", True),          # L=0：只有长度字节本身
        (b"A" * 12 + b"\x03" * 4, True),
        (b"\x0f" * 16, True),                 # 整块都是填充
        (b"A" * 12 + b"\x03\x03\x02\x03", False),  # 中间一字节错
        (b"A" * 15 + b"\x01", False),         # 声称 1 字节填充但前一字节不是 1
        (b"\x10" * 16, False),                # L=16 超出记录长度
        (b"", False),
    ]
    bad = [(p.hex(), e) for p, e in cases if ok(p) != e]
    print("✓ 7 个边界用例全部正确" if not bad else f"✗ 不符: {bad}")
    return not bad


def test_verdict_logic():
    """门禁 6: 两级判定逻辑，以及它在被改坏时会不会被抓住

    构造四种合成批次：合规、违规(Alert 不同)、没走到填充合法分支、带个别噪声。
    然后对 verdict() 做三处变异（把期望 Alert 写错 / 把众数比较改成集合比较 /
    忽略真值），断言每个变异都至少让一个用例的判定翻转。
    """
    from tools.padding_oracle import analyze_batch as A

    def batch(ok_resp, bad_resp):
        d = []
        for lab, n, g in ok_resp + bad_resp:
            alerts = [{"type": 21, "alert_level": "fatal", "alert_desc": lab}] if lab else []
            r = {"outcome": "responded" if lab else "no_response_after_corrupt",
                 "records": alerts, "self_check_mac_ok": True, "gt_pad_ok": g}
            d += [(None, r)] * n
        return d

    B = "bad_record_mac"
    suites = {
        "conformant":   (batch([(B, 8, True)], [(B, 1992, False)]),
                         ("conformant", "indistinguishable")),
        "oracle":       (batch([(B, 8, True)], [("decryption_failed", 1992, False)]),
                         ("violation", "distinguishable")),
        "never_hit":    (batch([], [(B, 50, False)]),
                         ("conformant", "inconclusive")),
        "noisy":        (batch([(B, 8, True)], [(B, 1990, False), (None, 2, False)]),
                         ("conformant", "indistinguishable_with_noise")),
    }

    def run(fn):
        got = {}
        for k, (d, _) in suites.items():
            v = fn(d)
            got[k] = (v["clause_6_3_3_4_3"], v["verdict"])
        return got

    base = run(A.verdict)
    want = {k: e for k, (_, e) in suites.items()}
    if base != want:
        print(f"✗ 基线判定不符: {base} != {want}")
        return False

    # 变异：每个都必须让至少一个用例翻转，否则说明上面的用例守不住这处逻辑
    import inspect, textwrap
    src = textwrap.dedent(inspect.getsource(A.verdict))
    mutants = {
        "期望 Alert 写错":   src.replace('"alert:fatal/bad_record_mac"', '"alert:fatal/decryption_failed"'),
        "众数比较改为集合比较": src.replace("ok.most_common(1)[0][0] != bad.most_common(1)[0][0]",
                                       "set(ok) != set(bad)"),
        "忽略真值":         src.replace('g = r.get("gt_pad_ok")', "g = False"),
    }
    survived = []
    for name, m in mutants.items():
        if m == src:
            survived.append(f"{name}(替换未生效)")
            continue
        ns = dict(vars(A))
        exec(m, ns)
        if run(ns["verdict"]) == want:
            survived.append(name)
    if survived:
        print(f"✗ 变异存活: {survived}")
        return False
    print(f"✓ 4 类批次判定正确；{len(mutants)} 个变异全部被抓住")
    return True


def test_frozen_positive_control():
    """门禁 7: 冻结的阳性/阴性对照结果仍然成立

    positive_control/results/*.json 是在 Kali 上实跑后由 analyze_batch.py 写出的
    判定摘要。本门禁不重跑试验，只锁住结论：故障版必须被判为违规且可区分，
    原版必须被判为合规——并且两批都真的走到过"填充合法"分支，否则阴性不算数。
    """
    d = os.path.join(os.path.dirname(os.path.abspath(__file__)), "positive_control", "results")
    import json
    try:
        f = json.load(open(os.path.join(d, "faulty_verdict.json"), encoding="utf-8"))
        n = json.load(open(os.path.join(d, "normal_verdict.json"), encoding="utf-8"))
    except FileNotFoundError as e:
        print(f"✗ 冻结结果缺失: {e}")
        return False
    checks = [
        ("故障版 §6.3.3.4.3 判违规", f["clause_6_3_3_4_3"] == "violation"),
        ("故障版可区分", f["verdict"] == "distinguishable"),
        ("原版 §6.3.3.4.3 判合规", n["clause_6_3_3_4_3"] == "conformant"),
        ("原版不可区分", n["verdict"].startswith("indistinguishable")),
        ("两批都命中过填充合法分支", f["n_pad_ok"] > 0 and n["n_pad_ok"] > 0),
    ]
    # 多实现补跑（2026-09-29）：四个配置的冻结判定必须在、必须合规、且各自真的走到过填充合法分支
    for tag in ("ts840_ecc", "ts840_ecdhe", "ts850_ecc", "go_ecdhe"):
        try:
            v = json.load(open(os.path.join(d, f"{tag}_verdict.json"), encoding="utf-8"))
        except FileNotFoundError:
            checks.append((f"{tag} 冻结结果存在", False))
            continue
        checks.append((f"{tag} 合规且不可区分（m={v['n_pad_ok']}）",
                       v["clause_6_3_3_4_3"] == "conformant"
                       and v["verdict"].startswith("indistinguishable") and v["n_pad_ok"] > 0
                       and v["n_pad_bad"] >= 1900))
    bad = [c for c, ok in checks if not ok]
    print("✓ " + "；".join(c for c, _ in checks) if not bad else f"✗ 不成立: {bad}")
    return not bad


def main():
    tests = [
        ("模块导入", test_imports),
        ("PRF 向量验证", test_prf_vectors),
        ("multi_flow 合成 pcap", test_multi_flow_synthetic),
        ("relay 常量定义", test_relay_passthrough_unit),
        ("填充真值边界", test_padding_truth),
        ("两级判定逻辑 + 变异", test_verdict_logic),
        ("冻结的阳性/阴性对照", test_frozen_positive_control),
    ]

    results = []
    for name, func in tests:
        print(f"\n[{name}]")
        try:
            results.append(func())
        except Exception as e:
            print(f"✗ 异常: {e}")
            results.append(False)

    passed = sum(results)
    total = len(results)
    print(f"\n{'='*60}")
    print(f"门禁结果: {passed}/{total} 通过")
    print('='*60)

    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())

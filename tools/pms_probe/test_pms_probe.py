"""test_pms_probe.py —— judge_pms.py 的离线单测（独立运行，不进 verify.py 门禁计数）。

用 samples/_raw_msverify 里真实的 GoTLCP↔GoTLCP / GoTLCP↔Tongsuo ECC 现场样本（带我方客户端导出的 PMS）：
  P1 正例：导出值 = 真实 PMS → accepted，服务端私钥解出值与导出值一致
  P2 导出的是合规值、却声称发了 ver_tls12 → HARNESS_MISMATCH
  P3 导出值改成 0x0303‖… 而线上仍是原密文 → 用例识别为 ver_tls12，Finished 不过 → ccs_no_match；
     且服务端私钥解出值 ≠ 导出值（第二条来源抓住"管线说谎"）
  P4 len47 同理 → ccs_no_match
  P5 服务端字节流在 CCS 处截断 + 明文 fatal 告警 → alert_before_ccs:fatal/handshake_failure
  P6 截断不加告警 → closed_no_alert
  U  case_of 边界；G gate 的四种结论
"""
import dataclasses, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
import judge_pms as J
from judge_pms import S, V, T, read_all_flows

fails = 0


def check(name, ok):
    global fails
    print(("  ok   " if ok else "  FAIL ") + name)
    fails += 0 if ok else 1


SAMP = os.path.join(REPO, "samples", "_raw_msverify")


@dataclasses.dataclass
class Side:
    data: bytes


def load(tag, port):
    d = os.path.join(SAMP, tag)
    cd, sd, _ = read_all_flows(os.path.join(d, f"{tag}.pcap"), port)[0]
    sec = V.load_client_secrets(os.path.join(d, "client_keylog.txt"))
    key = [("senc", S.load_private_key(os.path.join(d, "pki", "senc.key")))]
    return cd, sd, sec, key


def cut_at_server_ccs(sd, alert: bytes = b""):
    ss = T.parse_records(sd.data)
    ccs = next(r for r in ss.records if r.ctype == T.CT_CCS)
    return Side(sd.data[:ccs.stream_off] + alert)


# ---- U case_of ----
cv = b"\x01\x01"
check("U1 48B 0101 → none", J.case_of(cv + bytes(46), cv) == "none")
check("U2 48B 0303 → ver_tls12", J.case_of(b"\x03\x03" + bytes(46), cv) == "ver_tls12")
check("U3 48B 0000 → ver_zero", J.case_of(bytes(48), cv) == "ver_zero")
check("U4 47B → len47", J.case_of(cv + bytes(45), cv) == "len47")
check("U5 49B → len49", J.case_of(cv + bytes(47), cv) == "len49")
check("U6 47B 且版本错 → unknown", J.case_of(b"\x03\x03" + bytes(45), cv) == "unknown")
check("U7 48B 0102 → unknown", J.case_of(b"\x01\x02" + bytes(46), cv) == "unknown")

# ---- P 真实样本 ----
for tag, port in (("go_cli_go_srv_ECC_CBC", 15206), ("go_cli_ts_srv_ECC_GCM", 15207)):
    cd, sd, sec, key = load(tag, port)
    cr = next(iter(sec))
    real = sec[cr]["pms"]
    r = J.judge_flow(cd, sd, sec, key, "none")
    check(f"{tag} P1 正例 → accepted 且双来源一致 ({r['outcome']}, {r.get('server_key_pms_match')})",
          r["outcome"] == "accepted" and r["server_key_pms_match"] is True)
    r = J.judge_flow(cd, sd, sec, key, "ver_tls12")
    check(f"{tag} P2 合规值冒充 ver_tls12 → HARNESS_MISMATCH", r["outcome"] == "HARNESS_MISMATCH")
    fake = {cr: {"pms": b"\x03\x03" + real[2:]}}
    r = J.judge_flow(cd, sd, fake, key, "ver_tls12")
    check(f"{tag} P3 导出 0303 但线上未改 → ccs_no_match 且双来源不一致 ({r['outcome']})",
          r["outcome"] == "ccs_no_match" and r["server_key_pms_match"] is False)
    r = J.judge_flow(cd, sd, {cr: {"pms": real[:47]}}, [], "len47")
    check(f"{tag} P4 len47 → ccs_no_match ({r['outcome']})", r["outcome"] == "ccs_no_match")
    alert = b"\x15\x01\x01\x00\x02\x02\x28"     # TLCP 记录版本 0x0101，fatal/handshake_failure
    r = J.judge_flow(cd, cut_at_server_ccs(sd, alert), sec, key, "none")
    check(f"{tag} P5 截断+明文告警 → alert_before_ccs ({r['outcome']}:{r.get('alert')})",
          r["outcome"] == "alert_before_ccs" and r["alert"] == "fatal/handshake_failure")
    r = J.judge_flow(cd, cut_at_server_ccs(sd), sec, key, "none")
    check(f"{tag} P6 截断无告警 → closed_no_alert ({r['outcome']})", r["outcome"] == "closed_no_alert")


# ---- G gate ----
def s(tgt, case, dist, mism=0):
    return {"target": tgt, "case": case, "n": sum(dist.values()), "dist": dist, "server_key_pms_mismatch": mism}


g = J.gate([s("a", "none", {"accepted": 20}), s("a", "ver_tls12", {"accepted": 20}),
            s("a", "len47", {"alert_before_ccs:fatal/decrypt_error": 20}),
            s("b", "none", {"accepted": 19, "closed_no_alert": 1}), s("b", "ver_tls12", {"accepted": 20}),
            s("c", "none", {"accepted": 20}), s("c", "ver_zero", {"accepted": 1, "HARNESS_MISMATCH": 19}),
            s("d", "none", {"accepted": 20}, mism=1), s("d", "len49", {"closed_no_alert": 20})])
check("G1 有 accepted → violation", g["a"]["verdicts"]["ver_tls12"] == "violation")
check("G2 全未接受 → no_violation_observed", g["a"]["verdicts"]["len47"] == "no_violation_observed")
check("G3 对照组未全过 → inconclusive", g["b"]["verdicts"] == {"none": "control_failed", "ver_tls12": "inconclusive"})
check("G4 用例错配 → inconclusive（即便有 accepted）", g["c"]["verdicts"]["ver_zero"] == "inconclusive")
check("G5 对照组双来源不一致 → control_failed", g["d"]["verdicts"]["none"] == "control_failed")
g = J.gate([s("e", "none", {"accepted": 20}), s("e", "len49", {"accepted": 1, "closed_no_alert": 19})])
check("G6 20 次里只接受 1 次 → 仍是 violation", g["e"]["verdicts"]["len49"] == "violation")

print(f"\n{'全部通过' if not fails else f'{fails} 项失败'}")
sys.exit(1 if fails else 0)

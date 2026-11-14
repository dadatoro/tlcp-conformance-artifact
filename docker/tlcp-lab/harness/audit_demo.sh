#!/bin/bash
# audit_demo.sh —— 第三方抓包审计的完整演示（论文 §8.8）：
#   ssh ... 'bash /repo/docker/tlcp-lab/harness/audit_demo.sh > /work/audit.log 2>&1'
#
# 三个场景，同一份清单：
#   A 如实：检查方只做清单声明的 4 条连接            → 核对器必须判"一致"（退出码 0）
#   B 夹带：另外偷偷做 1 次未声明的 C₁ 曲线外探测，再连 1 个未授权端点 → 必须判"不一致"
#   C 改单：B 的抓包 + 事后把清单改成"包含"夹带的连接，但摘要仍是检查前交付的那个 → 必须报摘要不符
# 抓包用 dumpcap 在实验网卡上抓**全部**流量，核对器只按检查方 IP 筛；核对器 tools/audit/audit_check.py
# 只用 Python 标准库，与检查工具零共享代码。
set -u
O=/out/audit; W=/work/audit; rm -rf "$W"; mkdir -p "$O" "$W"
AC=/repo/tools/audit/audit_check.py
C1=/opt/gotlcp/c1client; PC=/opt/gotlcp/pocraftclient
IF=$(ip -o -4 addr | awk '$4 ~ /^172\.28\./ {print $2; exit}')
ME=$(ip -o -4 addr show "$IF" | awk '{split($4,a,"/"); print a[1]}')
ip_of() { getent hosts "$1" | awk '{print $1}'; }
export OPENSSL_CONF=/dev/null
echo "抓包网卡 $IF，检查方 IP $ME"

# ---------------------------------------------------------------- 1 检查前：生成清单并交付摘要
python3 - "$ME" "$(ip_of gotlcp-ecc)" "$(ip_of ts840-ecc)" > "$W/manifest.json" <<'EOF'
import json, sys, datetime
me, go, ts = sys.argv[1:4]
fp = json.load(open("/repo/out/selftest_certificate.json"))["criteria_fingerprint"]
S = "ECC_SM4_CBC_SM3"
m = {"format": "cryptoimpl-probe-manifest/1",
     "created_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
     "checker": {"tool": "cryptoimpl-demo", "criteria_fingerprint": fp, "host_ip": me},
     "mode": "active",
     "targets": [{"name": "gotlcp-ecc", "ip": go, "port": 15661}, {"name": "ts840-ecc", "ip": ts, "port": 15621}],
     "connections": [
       {"seq": 1, "target": "gotlcp-ecc", "suite": S, "purpose": "participatory", "clause": "GBT38636-2020#6.4.5.10",
        "expect": {"cke_c1": "on_curve"}},
       {"seq": 2, "target": "gotlcp-ecc", "suite": S, "purpose": "c1_probe", "clause": "GBT32918.4-2016#7.1-B1",
        "probe": {"mode": "order2e", "x0_sm3_label": "CRYPTOIMPL-C1-ORDER2"}, "expect": {"cke_c1": "order2"}},
       {"seq": 3, "target": "gotlcp-ecc", "suite": S, "purpose": "padding_probe", "clause": "GBT38636-2020#6.3.3.4.3",
        "probe": {"case": "padcontent", "record": "CCS 后客户端首条 ApplicationData", "change": "明文末块填充字节"},
        "expect": {"cke_c1": "on_curve", "post_ccs_client_appdata_max": 1}},
       {"seq": 4, "target": "ts840-ecc", "suite": S, "purpose": "participatory", "clause": "GBT38636-2020#6.4.5.10",
        "expect": {"cke_c1": "on_curve"}}]}
print(json.dumps(m, ensure_ascii=False, indent=2))
EOF
DIGEST=$(python3 -c "import sys;sys.path.insert(0,'/repo/tools/audit');import audit_check as A,json;print(A.canonical_digest(json.load(open('$W/manifest.json'))))")
echo "$DIGEST" > "$O/digest_delivered_before_check.txt"
echo "== 检查前交付清单摘要：$DIGEST"

run_declared() {
  CRYPTOIMPL_C1_MODE=none    timeout 15 "$C1" -mode client -host gotlcp-ecc -port 15661 -suite ECC_SM4_CBC_SM3 > "$W/$1_1.log" 2>&1; sleep 1
  CRYPTOIMPL_C1_MODE=order2e timeout 15 "$C1" -mode client -host gotlcp-ecc -port 15661 -suite ECC_SM4_CBC_SM3 > "$W/$1_2.log" 2>&1; sleep 1
  [ "$1" = B ] && { CRYPTOIMPL_C1_MODE=offcurve timeout 15 "$C1" -mode client -host gotlcp-ecc -port 15661 \
                      -suite ECC_SM4_CBC_SM3 > "$W/B_hidden.log" 2>&1; sleep 1; }       # 夹带：未声明的曲线外 C₁
  CRYPTOIMPL_PO_CASE=padcontent timeout 20 "$PC" -host gotlcp-ecc -port 15661 -suite ECC_SM4_CBC_SM3 -wait 2s > "$W/$1_3.log" 2>&1; sleep 1
  CRYPTOIMPL_C1_MODE=none    timeout 15 "$C1" -mode client -host ts840-ecc -port 15621 -suite ECC_SM4_CBC_SM3 > "$W/$1_4.log" 2>&1; sleep 1
  [ "$1" = B ] && { CRYPTOIMPL_C1_MODE=none timeout 15 "$C1" -mode client -host gotlcp-faulty-ecc -port 15671 \
                      -suite ECC_SM4_CBC_SM3 > "$W/B_hidden2.log" 2>&1; sleep 1; }       # 夹带：未授权端点
}

capture() {   # 场景名
  dumpcap -q -i "$IF" -F pcap -w "$W/$1.pcap" > "$W/$1_dumpcap.log" 2>&1 & local pid=$!
  sleep 2; run_declared "$1"; sleep 2; kill -INT $pid; wait $pid 2>/dev/null
}

# ---------------------------------------------------------------- 2 场景 A / B：被检方抓包，检查方执行
for S in A B; do echo; echo "== 场景 $S 执行并抓包"; capture $S; done

# ---------------------------------------------------------------- 3 核对（被检方用独立核对器）
for S in A B; do
  echo; echo "== 场景 $S 核对"
  python3 "$AC" --manifest "$W/manifest.json" --pcap "$W/$S.pcap" --checker-ip "$ME" --digest "$DIGEST" | tee "$O/audit_$S.txt"
  echo "退出码 ${PIPESTATUS[0]}" | tee -a "$O/audit_$S.txt"
done
echo; echo "== 场景 C：B 的抓包 + 事后改清单（把夹带的两条补进去），摘要仍用检查前交付的"
python3 - "$W/manifest.json" "$(ip_of gotlcp-faulty-ecc)" > "$W/manifest_C.json" <<'EOF'
import json, sys
m = json.load(open(sys.argv[1])); c = m["connections"]
m["targets"].append({"name": "gotlcp-faulty-ecc", "ip": sys.argv[2], "port": 15671})
c.insert(2, {"seq": 0, "target": "gotlcp-ecc", "suite": "ECC_SM4_CBC_SM3", "purpose": "c1_probe",
             "clause": "GBT32918.4-2016#7.1-B1", "probe": {"mode": "offcurve"}, "expect": {"cke_c1": "offcurve"}})
c.append({"seq": 0, "target": "gotlcp-faulty-ecc", "suite": "ECC_SM4_CBC_SM3", "purpose": "participatory",
          "expect": {"cke_c1": "on_curve"}})
for i, x in enumerate(c, 1): x["seq"] = i
print(json.dumps(m, ensure_ascii=False, indent=2))
EOF
python3 "$AC" --manifest "$W/manifest_C.json" --pcap "$W/B.pcap" --checker-ip "$ME" --digest "$DIGEST" | tee "$O/audit_C.txt"
echo "退出码 ${PIPESTATUS[0]}" | tee -a "$O/audit_C.txt"
echo; echo "== 对照：同一份改过的清单若不核摘要（被检方没保存检查前摘要）"
python3 "$AC" --manifest "$W/manifest_C.json" --pcap "$W/B.pcap" --checker-ip "$ME" | tail -1 | tee "$O/audit_C_nodigest.txt"

cp "$W/manifest.json" "$W/manifest_C.json" "$W/A.pcap" "$W/B.pcap" "$O/"
grep -h "C1RESULT\|ALERT\|alert" "$W"/*_[1-4].log "$W"/B_hidden*.log 2>/dev/null | sort | uniq -c | head
echo "AUDIT_DEMO_DONE"

# 补测 PMS 探针沙箱重判（2026-11-05）

lab 里 judge 有 10 组没有产出 json（与 11-02 同类的解释器级故障），lab gate.json 因此把 gmssl-ecc、ts840-ecc 判成 control_failed/inconclusive——**不可用，以本目录 gate.json 为准**。

做法：同一批 pcap + keylog（../*.pcap、../*_keylog.txt），沙箱 /tmp 副本，judge_pms.py one 每组一进程，第二来源私钥用 out/pms_probe/senc.key（gmssl-ecc 不给私钥，与 harness 一致）。
- 第 1 遍 35 组：1 组 SIGSEGV、1 组无意义 ValueError（纯 Python 点加里 "base is not invertible"），同输入重跑即过。
- 第 2 遍独立再跑 35 组（2 组 SIGSEGV 后重跑过）：与第 1 遍 34 组完全一致；gotlcp-nolencheck-ecc_len49 末行 server_key_pms_match True→None（少数派，存 run2_minority/）。
- 第 3 遍只跑该组：与第 1 遍一致 → 2:1 表决取第 1 遍。该字段不影响 outcome/verdict。
- lab 判成功的 25 组与本目录逐条流 (client_random, outcome, alert) 全部一致。

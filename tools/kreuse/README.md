# kreuse：SM2 签名随机数 k 复用检测（独立工具，不进冻结）

被动扫描一批 pcap，跨会话找 TLCP 握手中**同一个 k 签了两条不同消息**的 SM2 签名；命中且为同一公钥时直接解出私钥并做独立复核。

```bash
python3 tools/kreuse/gen_kreuse_samples.py        # 生成回归样本到 tools/kreuse/samples/
python3 tools/kreuse/test_kreuse.py               # KR01–KR11 断言 + M1–M5 变异
python3 tools/kreuse/kreuse_scan.py DIR_OR_PCAPS [--all-flows] [--json out.json] [--reveal]
```

退出码：有 `k_reuse_*` 结论为 2，否则为 0。默认只输出私钥指纹，加 `--reveal` 才输出 d。

## 判据

GB/T 32918.2 §6.1：r = (e + x1) mod n，其中 (x1, y1) = k·G。所以 **x1 ≡ (r − e) mod n 只取决于 k，与消息无关**，分桶键是 (签名公钥, x1)。

ECDSA 惯用的"r 相同"筛法用在 SM2 上必然漏报，因为 r 里含 e（KR02 实测：同 k 的两条签名 r 不同）。

两条签名同 k、同私钥时：d = (s2 − s1)/(s1 − s2 + r1 − r2) mod n，k = s1(1+d) + r1·d。解出的 d 要过三道复核才判阳性：d·G = 公钥；(k·G).x = x1；openssl 独立实现由 d 重算公钥逐字节一致。第三道复用 `tools/weakkey/weakscalar.independent_pubkey`。

**只有验签通过的签名才入桶。** 验签不过说明 e 不可信（ID 或原文不对），这时 (r−e) 是个随机数，放进桶里只会造成静默漏报。签名原文由本工具独立拼接；对同一条签名，若与主流水线 `cryptoimpl/hssig.py` 的验签结论不一致，记为 `internal_mismatch`，不入桶。

| 结论 | 含义 |
|---|---|
| `k_reuse_key_recovered` | 同一公钥下 ≥2 条不同签名共用同一 k，私钥已解出并复核 |
| `k_reuse_unconfirmed` | x1 碰撞，但解出的 d 复核不过（理论上不应出现，出现即排查） |
| `k_shared_across_keys` | 不同公钥用了同一个 k：随机数源失效的强信号；每把公钥各只有一条签名时解不出私钥 |
| `identical_signature` | 同一 (r, s) 重复出现（重放或会话复用），不构成 k 复用 |

## 覆盖面

| 签名来源 | 覆盖 |
|---|---|
| TLCP 服务端 ServerKeyExchange（ECC / ECDHE 两个分支） | ✔ 明文握手 |
| TLCP 客户端 CertificateVerify | ✔ 有双向认证时 |
| 非默认签名者 ID 的签名 | ✘ 默认 ID 下验不过，记 `not_bucketed`（KR08） |
| RFC 8998（TLS 1.3 国密）CertificateVerify | ✘ 已加密 |
| 证书链上 CA 的签名 | ✘ 未实现 |
| k 熵低但没有精确重复 | ✘ 需要生日界数量的样本；单签名小 k 搜索未实现 |
| k 有少量偏置或泄露 | ✘ 属格攻击（HNP），超出本工具范围 |

默认每份 pcap 取载荷最多的那条流，与主流水线一致；`--all-flows` 会按 SYN 拆出全部流（复用 `padding_oracle/multi_flow.py`）。

## 样本与测试（2026-10-24）

样本由 gm02（gotlcp ECDHE，带客户端 CV）和 gm31（gotlcp ECC）的真实录制派生，用 pki_gm02 的真实签名私钥按指定 k 重签，写在本目录 `samples/` 下，**不进主样本目录**。

| 编号 | 样本 | 期望 |
|---|---|---|
| KR01–02 | kr01a/b：ECDHE 两次 SKE 同 k | 解出 ssign 私钥；两条 r 不同 |
| KR03 | kr02a/b：ECC 分支同 k | 同上（签名原文含加密证书） |
| KR04 | kr03a/b：两次 CV 同 k | 解出 csign 私钥 |
| KR05 | kr04：一次握手内 SKE 与 CV 同 k | 只报 `k_shared_across_keys` |
| KR06 | kr05a/b：逐字节相同 | 只报 `identical_signature` |
| KR07 | kr01a + kr06（同 k，s 翻 1 比特） | 无结论；篡改的那条不入桶 |
| KR08 | kr01a + kr07（同 k，非默认 ID） | 无结论；已知盲区 |
| KR09 | kr08a/b：k 各自独立 | 阴性 |
| KR10 | 退出码 | 阳性 2、阴性 0 |
| KR11 | 主样本目录全量（41 条 TLCP 流） | 零结论；与 hssig 零分歧 |

变异 M1–M5（按 r 分桶、验签失败也入桶、恢复式符号错、不按公钥分组、重放不去重）全部被断言杀死，没有一个是靠崩溃杀死的。

## 冻结边界

`tools/kreuse/` 不在 `selftest.CODE_GLOBS` 内。实测加入本工具后代码指纹仍为 `85ae1ca2…`，与 `out/selftest_certificate.json` 一致。正式并入（facts → gm.dl/global.dl → 本体 → 条款库）需要重冻，待裁定。

## 披露

命中 `k_reuse_key_recovered` 即为私钥级问题。对非本方受控目标的结果，按项目披露流程先行处置，报告与日志中不出现 d（默认行为）。

## ECDSA（国际侧，2026-11-03）

`kreuse_ecdsa.py`：与 SM2 内核平行，但分桶键不同——ECDSA 的 r = x1 mod n **不含 e**，所以直接按 (曲线, r) 分桶；
SM2 必须按 (r − e)。恢复式 k = (e1 − e2)/(s1 − s2)、d = (s1·k − e1)/r。ECDSA 的 (r, s) 与 (r, n−s) 都有效（低 s 规范化），
恢复时对 s2 的两种符号都试、以 d·G == 公钥 为准。曲线 P-256/384/521、secp256k1（参数取 eccurve.py）。

扫描器 `kreuse_scan.py` 对 TLS 1.2（0x0303）流取 ECDHE_ECDSA 套件的 ServerKeyExchange 签名（RFC 8422 §5.4，
原文 CR‖SR‖ServerECDHParams，哈希由 SignatureAndHashAlgorithm 决定），证书公钥用 cryptography 读 SPKI。
SM2 记录与 ECDSA 记录**分开分桶**。TLS 1.2 的客户端 CertificateVerify 与 TLS 1.3（CV 已加密）不取。

核对：`test_kreuse_ecdsa.py` 对 cryptography/OpenSSL 双向验签（4 条曲线）、复用/规范化/跨公钥/重放/独立 k/不入桶
各一例、4 个源码变异全杀。`test_kreuse.py` 新增 KE01–KE07：回归样本 `samples_ecdsa/`（由真实 OpenSSL ECDHE-ECDSA
录制重签派生，`gen_kreuse_ecdsa_samples.py`），恢复出的私钥指纹与服务端真实 server.key 一致；SM2/ECDSA 混扫互不串扰；
真实 OpenSSL TLS 1.2 语料阴性。顺带把 `weakkey/weakscalar.independent_pubkey` 扩到 P-521 与 secp256k1。

# 补测：GmSSL 3.2.0 与 Tongsuo 8.5.0（2026-11-05）

**目的**：论文测的是 GmSSL 3.1.1 和 Tongsuo 8.5.0-pre2，而两家都有了更新的正式版（GmSSL 3.2.0 发布于 2026-06-21，Tongsuo 8.5.0 发布于 2026-09-30）。在 lab 里对新版本重跑论文涉及的全部检查，再决定论文口径。

**不碰冻结数据**：
- 结果全部写到 `docker/tlcp-lab/out_retest_20261105/`，冻结的 `out/` 在补测期间不挂进 harness。
- harness/ 下的脚本原样调用，一行不改，所以代码指纹不变。
- 新增文件都放在指纹范围之外：本目录、`targets/gmssl320/`、`compose.retest.yaml`。

## 测什么

| 项 | 论文里对应的结论（旧版本） | 补测里怎么跑 |
|---|---|---|
| 握手冒烟 | — | `smoke.sh` |
| 判据 I 闭环 | 无不一致 | `msverify_batch.sh` |
| 畸形 PMS | Tongsuo 8.5.0-pre2、GmSSL 3.1.1 接受错版本（20/20） | `pms_probe.sh 20` |
| 判据 II 填充 | Tongsuo 合规；GmSSL 3.1.1 不告警（L1 违规） | `po_craft.sh 100 100`；GmSSL 仍违规时自动补 10 s / 30 s 长窗口 |
| 判据 III C₁ | Tongsuo 8.5.0-pre2、GmSSL 3.1.1 均为 no violation observed | `c1.sh`；另在宿主机用 8.5.0 的 pkeyutl 做库级差分 |
| #838 | Tongsuo 客户端 ECDHE CKE 缺两字节前缀 | 宿主机：8.5.0 / 8.4.0 的 s_client 连 gotlcp-ecdhe，`-msg` 看 CKE 长度（缺前缀 69 字节、带前缀 71 字节） |
| BasicConstraints | GmSSL 3.1.1 链校验拒绝空 `30 00` | 宿主机：3.2.0 / 3.1.1 的 tlcp_client 连 gotlcp-ecc（OpenSSL 签发的叶证书）；正对照：3.2.0 连 GmSSL 自建 PKI |

源码静态预读（还没跑过，以实测为准）：
- GmSSL 3.2.0 的 `x509_basic_constraints_from_der` 仍对空 SEQUENCE 报错，预计 BasicConstraints 一条仍然成立。
- 3.2.0 已加 PMS 版本检查，预计 PMS 一条不再成立。
- Tongsuo 8.5.0 含 PMS 隐式拒绝（PR #851），预计 PMS 一条不再成立。
- Tongsuo 8.5.0 含 commit 37634788（"Support GB/T 38636-2020 Section 6.4.5.8 ECDHE ClientKeyExchange encoding"），#838 可能已改。

## 步骤（PowerShell，在 `cryptoimpl-demo\docker\tlcp-lab` 下执行）

### 1 下载源码包并记摘要

```powershell
cd <repo>\docker\tlcp-lab
Invoke-WebRequest https://codeload.github.com/Tongsuo-Project/Tongsuo/tar.gz/refs/tags/8.5.0 -OutFile vendor\ts-8.5.0.tgz
Invoke-WebRequest https://codeload.github.com/guanzhi/GmSSL/tar.gz/refs/tags/v3.2.0 -OutFile vendor\gmssl-3.2.0.tar.gz
Get-FileHash vendor\ts-8.5.0.tgz, vendor\gmssl-3.2.0.tar.gz -Algorithm SHA256 | Format-List
```

如果 github 下载不了，用浏览器从 Release 页面下载同名 tag 的源码包，放到 `vendor\` 下，文件名与上面一致即可。两行摘要请发给我，我记进 versions.lock 的补测段。

### 2 构建两个镜像

```powershell
$ts = (Get-FileHash vendor\ts-8.5.0.tgz -Algorithm SHA256).Hash.ToLower()
$gm = (Get-FileHash vendor\gmssl-3.2.0.tar.gz -Algorithm SHA256).Hash.ToLower()
docker build -t tlcp-lab/tongsuo:8.5.0 -f targets\tongsuo\Dockerfile --build-arg TS_VERSION=8.5.0 --build-arg TS_SHA256=$ts ..\..
docker build -t tlcp-lab/gmssl:3.2.0 -f targets\gmssl320\Dockerfile --build-arg GMSSL_SHA256=$gm ..\..
```

Tongsuo 8.5.0 沿用原来的 Dockerfile，构建末尾会自检 `openssl version` 含 "Tongsuo 8.5.0"。GmSSL 3.2.0 用新的 Dockerfile，不打任何补丁，因为 3.1.1 的两个补丁对 3.2.0 的源码不适用。每个镜像大约需要几分钟。

### 3 用叠加文件启动

```powershell
docker compose down
New-Item -ItemType Directory -Force out_retest_20261105 | Out-Null
docker compose -f compose.yaml -f compose.retest.yaml up -d
docker compose -f compose.yaml -f compose.retest.yaml ps --all
docker compose -f compose.yaml -f compose.retest.yaml logs pki-gmssl320-init gmssl-ecc ts850-ecc
```

日志里应看到：
- `GMSSL320_PKI_OK`
- `gmssl GmSSL 3.2.0 ... pki=GmSSL 3.1.1`
- `tongsuo 8.5.0 mode=ecc`

**如果 gmssl-ecc 日志里反复出现 tlcp_server 退出、并带 pem/key 相关错误**：说明 3.2.0 读不了 3.1.1 格式的私钥。改由 3.2.0 自建 PKI 即可。下面会删掉补测专用的测试 PKI 卷，里面只有一次性测试密钥：

```powershell
docker compose -f compose.yaml -f compose.retest.yaml down
docker volume rm tlcp-lab_pki-gmssl320
$env:GMSSL_PKI = "v320"; docker compose -f compose.yaml -f compose.retest.yaml up -d
```

这种情况下，harness 用 3.1.1 签检查方客户端证书那一步可能失败。3.2.0 的 ECC 单向认证用不到客户端证书，但各脚本会把失败如实记下来，我对账时会区分。

### 4 在 harness 里跑一键补测（预计 1.5–3 小时，大头是 30 s 窗口）

```powershell
docker compose -f compose.yaml -f compose.retest.yaml exec -u checker -d harness bash -c "bash /repo/docker/tlcp-lab/retest_20261105/run_retest.sh > /work/retest.log 2>&1"
# 查进度：
docker compose -f compose.yaml -f compose.retest.yaml exec harness bash -c "grep -a '^step\|FATAL' /out/retest_summary.txt /work/retest.log"
```

跑完时 `out_retest_20261105\retest_summary.txt` 末尾会有 `retest end`。

### 5 宿主机三项小测试（第 4 步跑完后再跑，要用 c1 步骤生成的密文）

```powershell
.\retest_20261105\retest_host.ps1
```

结果在 `out_retest_20261105\host\`。

### 6 恢复冻结配置

```powershell
docker compose -f compose.yaml -f compose.retest.yaml down
docker compose up -d     # 需要时
```

完成后告诉我，我来对账：逐项和论文里的旧版本结论比，给出论文口径建议。各脚本的判定 JSON 会在沙箱里独立重判一遍，与 PMS 那次的做法相同。

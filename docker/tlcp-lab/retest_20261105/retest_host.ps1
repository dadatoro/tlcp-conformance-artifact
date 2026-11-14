<#
补测（2026-11-05）宿主机侧的三项小测试。前提：已按 README 第 2 步用 compose.retest.yaml 叠加启动。
  1  #838 复测：Tongsuo 8.5.0 作 TLCP ECDHE 客户端时 ClientKeyExchange 是否带两字节向量长度前缀（对照：8.4.0）
  2  GmSSL BasicConstraints 复测：3.2.0 的 tlcp_client 能否校验 OpenSSL 签发、basicConstraints 为空 SEQUENCE（30 00）的服务端证书
     （对照：3.1.1 同一命令；正对照：3.2.0 连 GmSSL 自建 PKI 的 gmssl-ecc）
  3  Tongsuo 8.5.0 库级差分：用 c1.sh 段 4 生成的同一批密文跑 8.5.0 的 pkeyutl（与论文里 8.4.0 的库级证据同法）
结果写 out_retest_20261105\host\。只读挂载卷，不写任何冻结目录。
用法：cd ...\cryptoimpl-demo\docker\tlcp-lab ; .\retest_20261105\retest_host.ps1
#>
$ErrorActionPreference = "Continue"
$Lab = Split-Path -Parent $PSScriptRoot
$Out = Join-Path $Lab "out_retest_20261105\host"
New-Item -ItemType Directory -Force $Out | Out-Null
$Net = "tlcp-lab_lab"
function Save($name, $text) { $text | Out-File -Encoding utf8 (Join-Path $Out $name); Write-Host "  -> $name" }

Write-Host "== 0 版本留痕"
Save "versions.txt" (@(
  "date: $(Get-Date -Format o)",
  (docker run --rm --entrypoint openssl tlcp-lab/tongsuo:8.5.0 version 2>&1),
  (docker run --rm --entrypoint openssl tlcp-lab/tongsuo:8.4.0 version 2>&1),
  (docker run --rm --entrypoint gmssl tlcp-lab/gmssl:3.2.0 version 2>&1),
  (docker run --rm --entrypoint gmssl tlcp-lab/gmssl:3.1.1 version 2>&1),
  (docker image inspect --format "{{.RepoTags}} {{.Id}}" tlcp-lab/tongsuo:8.5.0 tlcp-lab/gmssl:3.2.0 2>&1)
) -join "`n")

Write-Host "== 1 #838：Tongsuo 客户端 ECDHE ClientKeyExchange（-msg 打印握手消息字节）"
foreach ($v in @("8.5.0", "8.4.0")) {
  $r = "" | docker run -i --rm --network $Net -v tlcp-lab_pki:/pki:ro --entrypoint openssl "tlcp-lab/tongsuo:$v" `
      s_client -enable_ntls -ntls -connect gotlcp-ecdhe:15651 -cipher ECDHE-SM2-SM4-CBC-SM3 `
      -sign_cert /pki/csign.crt -sign_key /pki/csign.key -enc_cert /pki/cenc.crt -enc_key /pki/cenc.key `
      -CAfile /pki/sca.crt -no_ticket -msg 2>&1
  Save "t838_tongsuo_$v.txt" ($r -join "`n")
}

Write-Host "== 2 GmSSL BasicConstraints：tlcp_client 校验 OpenSSL 签发的服务端链"
$r = "" | docker run -i --rm --network $Net -v tlcp-lab_pki:/pki:ro --entrypoint gmssl tlcp-lab/gmssl:3.2.0 `
    tlcp_client -host gotlcp-ecc -port 15661 -cacert /pki/sca.crt -cipher_suite TLS_ECC_SM4_CBC_SM3 2>&1
Save "bc_gmssl320_vs_gotlcp.txt" ($r -join "`n")
$r = "" | docker run -i --rm --network $Net -v tlcp-lab_pki:/pki:ro --entrypoint gmssl tlcp-lab/gmssl:3.1.1 `
    tlcp_client -host gotlcp-ecc -port 15661 -cacert /pki/sca.crt 2>&1
Save "bc_gmssl311_vs_gotlcp.txt" ($r -join "`n")
$r = "" | docker run -i --rm --network $Net -v tlcp-lab_pki-gmssl320:/pki-gmssl:ro --entrypoint gmssl tlcp-lab/gmssl:3.2.0 `
    tlcp_client -host gmssl-ecc -port 15691 -cacert /pki-gmssl/sca.crt -cipher_suite TLS_ECC_SM4_CBC_SM3 2>&1
Save "bc_gmssl320_vs_gmssl320_positive.txt" ($r -join "`n")
# 证书字节留痕：服务端叶证书 basicConstraints 的 DER（期望 30 00）
$r = docker run --rm -v tlcp-lab_pki:/pki:ro --entrypoint sh tlcp-lab/tongsuo:8.4.0 -c `
    "openssl x509 -in /pki/ssign.crt -noout -text | grep -A1 'Basic Constraints'; openssl asn1parse -in /pki/ssign.crt | grep -A2 'Basic Constraints'" 2>&1
Save "bc_leaf_bytes.txt" ($r -join "`n")

Write-Host "== 3 Tongsuo 8.5.0 库级差分（需先跑完 run_retest.sh 的 c1 步骤，密文在 work 卷 /work/c1/）"
$cmd = @'
set -u; cd /work/c1 || { echo "NO /work/c1"; exit 2; }
for c in ct_ok.der ct_badc3.der ct_py.der ct_malformed.der; do
  echo "== $c"; [ -f "$c" ] || { echo "missing"; continue; }
  openssl pkeyutl -decrypt -inkey /pki/senc.key -in "$c" -out /dev/null 2>&1; echo "rc=$?"
done
'@
foreach ($v in @("8.5.0", "8.4.0")) {
  $r = docker run --rm -e OPENSSL_CONF=/dev/null -v tlcp-lab_pki:/pki:ro -v tlcp-lab_work:/work:ro --entrypoint sh "tlcp-lab/tongsuo:$v" -c $cmd 2>&1
  Save "lib_pkeyutl_tongsuo_$v.txt" ($r -join "`n")
}
Write-Host "完成：$Out"

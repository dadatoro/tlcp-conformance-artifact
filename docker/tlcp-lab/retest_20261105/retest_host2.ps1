<#
补测（2026-11-05）宿主机侧第二轮：修正 retest_host.ps1 的三处问题，并加一项 #838 opt-in 检查。
  0  版本留痕（上一轮多行输出被写成 System.Object[]）
  1  #838 opt-in：Tongsuo 8.5.0 新增 -enable_ntls_strict_ecdhe_cke（默认关）；开启后 CKE 是否带两字节前缀、对端是否接受
  2  GmSSL BasicConstraints：3.2.0 的 tlcp_client 要求服务端证书带 SAN dNSName（tls_cert_match_server_name），
     测试证书都没有 SAN，握手停在名字检查、到不了链校验。改用 `gmssl certverify -tlcp_server`，
     它调的是握手同一个函数 x509_certs_verify_tlcp。三条链：
       a  /pki 现有服务端双证书（basicConstraints = 30 00）
       b  现签一对（sca 签、同 KU），basicConstraints=critical,CA:FALSE（编码同样是 30 00）
       c  同一对密钥、不带 basicConstraints 扩展（正对照：只差这一处）
     3.2.0 与 3.1.1 各跑一遍。现签用的私钥只在容器 /tmp，不落盘；证书写 host\bc_certs\。
  3  Tongsuo 库级差分：上一轮多行 sh -c 被 PowerShell 拆坏，这里改为单行。
结果写 out_retest_20261105\host\（文件名带 2_ 前缀，不覆盖上一轮）。
用法：cd ...\cryptoimpl-demo\docker\tlcp-lab ; .\retest_20261105\retest_host2.ps1
#>
$ErrorActionPreference = "Continue"
$Lab = Split-Path -Parent $PSScriptRoot
$Out = Join-Path $Lab "out_retest_20261105\host"
$Bc  = Join-Path $Out "bc_certs"
New-Item -ItemType Directory -Force $Out, $Bc | Out-Null
$Net = "tlcp-lab_lab"
function Save($name, $text) { ($text | Out-String) | Out-File -Encoding utf8 (Join-Path $Out $name); Write-Host "  -> $name" }

Write-Host "== 0 版本留痕"
$v = @("date: $(Get-Date -Format o)")
foreach ($i in @("tongsuo:8.5.0", "tongsuo:8.4.0")) { $v += "[$i] " + ((docker run --rm --entrypoint openssl "tlcp-lab/$i" version 2>&1) | Out-String) }
foreach ($i in @("gmssl:3.2.0", "gmssl:3.1.1")) { $v += "[$i] " + ((docker run --rm --entrypoint gmssl "tlcp-lab/$i" version 2>&1) | Out-String) }
$v += ((docker image inspect --format "{{.RepoTags}} {{.Id}}" tlcp-lab/tongsuo:8.5.0 tlcp-lab/tongsuo:8.4.0 tlcp-lab/gmssl:3.2.0 tlcp-lab/gmssl:3.1.1 2>&1) | Out-String)
Save "2_versions.txt" $v

Write-Host "== 1 #838 opt-in：Tongsuo 8.5.0 -enable_ntls_strict_ecdhe_cke"
foreach ($t in @("gotlcp-ecdhe:15651", "ts840-ecdhe:15631")) {
  $r = "" | docker run -i --rm --network $Net -v tlcp-lab_pki:/pki:ro --entrypoint openssl "tlcp-lab/tongsuo:8.5.0" `
      s_client -enable_ntls -ntls -enable_ntls_strict_ecdhe_cke -connect $t -cipher ECDHE-SM2-SM4-CBC-SM3 `
      -sign_cert /pki/csign.crt -sign_key /pki/csign.key -enc_cert /pki/cenc.crt -enc_key /pki/cenc.key `
      -CAfile /pki/sca.crt -no_ticket -msg 2>&1
  Save ("2_t838_optin_tongsuo_8.5.0_vs_" + ($t -split ":")[0] + ".txt") $r
}

Write-Host "== 2 GmSSL BasicConstraints：certverify -tlcp_server（与握手同一函数 x509_certs_verify_tlcp）"
$Rt = Join-Path $Lab "retest_20261105"
# sh 命令都放在 retest_20261105\host2_*.sh 里挂载执行：PowerShell 5 传含双引号/多行的参数会被拆坏（上一轮 pkeyutl 即此因）
$r = docker run --rm -v tlcp-lab_pki:/pki:ro -v "${Bc}:/bc" -v "${Rt}:/retest:ro" --entrypoint sh tlcp-lab/tongsuo:8.4.0 /retest/host2_bc_gen.sh 2>&1
Save "2_bc_gen.txt" $r
foreach ($g in @("3.2.0", "3.1.1")) {
  $r = docker run --rm -v "${Bc}:/bc:ro" -v "${Rt}:/retest:ro" --entrypoint sh "tlcp-lab/gmssl:$g" /retest/host2_bc_verify.sh 2>&1
  Save "2_bc_certverify_gmssl_$g.txt" $r
}

Write-Host "== 3 Tongsuo 库级差分"
foreach ($t in @("8.5.0", "8.4.0")) {
  $r = docker run --rm -e OPENSSL_CONF=/dev/null -v tlcp-lab_pki:/pki:ro -v tlcp-lab_work:/work:ro -v "${Rt}:/retest:ro" --entrypoint sh "tlcp-lab/tongsuo:$t" /retest/host2_pkeyutl.sh 2>&1
  Save "2_lib_pkeyutl_tongsuo_$t.txt" $r
}
Write-Host "完成：$Out"

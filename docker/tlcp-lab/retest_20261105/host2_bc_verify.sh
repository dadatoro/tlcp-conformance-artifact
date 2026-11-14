#!/bin/sh
# retest_host2.ps1 第 2 段：gmssl certverify -tlcp_server（3.2.0 与握手同走 x509_certs_verify_tlcp）
for c in chain_a_pki chain_b_emptybc chain_c_nobc; do
  echo "== $c"
  gmssl certverify -tlcp_server -in /bc/$c.pem -cacert /bc/sca.crt 2>&1; echo "exit=$?"
done

#!/bin/sh
# retest_host2.ps1 第 2 段：在 tongsuo:8.4.0 里现签 BasicConstraints 对照链。私钥只在 /tmp，不落盘。
set -eu
cd /tmp
printf '[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nC=CN\n' > r.cnf
printf 'keyUsage=critical,digitalSignature,nonRepudiation\n' > s_nobc.ext
printf 'keyUsage=critical,keyEncipherment,dataEncipherment,keyAgreement\n' > e_nobc.ext
for n in s e; do
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:SM2 -out $n.key
  openssl req -new -key $n.key -sm3 -config r.cnf -subj "/C=CN/O=CryptoImpl-Bench TEST ONLY/CN=bc$n.test" -out $n.csr
  { printf 'basicConstraints=critical,CA:FALSE\n'; cat ${n}_nobc.ext; } > ${n}_bc.ext
  for x in bc nobc; do
    openssl x509 -req -in $n.csr -CA /pki/sca.crt -CAkey /pki/sca.key -CAcreateserial -CAserial /tmp/sca.srl \
        -days 30 -sm3 -extfile ${n}_$x.ext -out /bc/${n}_$x.crt
  done
done
cat /bc/s_bc.crt /bc/e_bc.crt > /bc/chain_b_emptybc.pem
cat /bc/s_nobc.crt /bc/e_nobc.crt > /bc/chain_c_nobc.pem
cat /pki/ssign.crt /pki/senc.crt > /bc/chain_a_pki.pem
cp /pki/sca.crt /bc/sca.crt
for f in /bc/s_bc.crt /bc/s_nobc.crt /pki/ssign.crt; do
  echo "== $f"; openssl asn1parse -in $f | grep -A2 'Basic Constraints' || echo '(no basicConstraints)'
done
echo BC_GEN_OK

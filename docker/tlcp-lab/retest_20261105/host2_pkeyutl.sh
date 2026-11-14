#!/bin/sh
# retest_host2.ps1 第 3 段：Tongsuo 库级差分（c1.sh 段 4 生成的同一批密文）
cd /work/c1 || { echo 'NO /work/c1'; exit 2; }
for c in ct_ok.der ct_badc3.der ct_py.der ct_malformed.der; do
  echo "== $c"
  if [ -f "$c" ]; then openssl pkeyutl -decrypt -inkey /pki/senc.key -in "$c" -out /dev/null 2>&1; echo "rc=$?"; else echo missing; fi
done
echo '== ls /work/c1'; ls -la --time-style=+%F_%T /work/c1 | head -60
echo '== csign2.crt 有效期（c1.sh 复用的 openHiTLS 客户端证书）'
openssl x509 -in /work/c1/csign2.crt -noout -startdate -enddate 2>&1

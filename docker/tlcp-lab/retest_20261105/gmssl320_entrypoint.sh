#!/bin/sh
# 补测（2026-11-05）：GmSSL 3.2.0 TLCP 服务端入口（compose.retest.yaml 以只读挂载提供）。
# 与 3.1.1 版的差别只在 tlcp_server 的参数——3.2.0 改了命令行：
#   3.1.1: -cert double_certs.pem -key signkey.pem -pass PW -ex_key enckey.pem -ex_pass PW -cacert cacert.pem
#   3.2.0: -cert double_certs.pem -key keys.pem(签名私钥+加密私钥) -pass PW -cipher_suite TLS_ECC_SM4_CBC_SM3
# 3.1.1 版带 -cacert（要求客户端证书）；3.2.0 要客户端证书须另加 -cert_request，ECC 单向认证不加，与 Tongsuo ECC 一致。
# GMSSL_PKI=v320 时由 3.2.0 自己生成 PKI（3.2.0 装载不了 3.1.1 格式私钥时的回退，见 README）。
set -eu
: "${PORT:?PORT 未设置}"
P=/pki-gmssl; PW=1234
if [ "${GMSSL_PKI:-v311}" = v320 ] && [ ! -f "$P/.ready" ]; then
  cd "$P"
  gmssl sm2keygen -pass $PW -out rootcakey.pem
  gmssl certgen -C CN -O "CryptoImpl-Bench TEST ONLY" -CN gm-root -days 3650 -key rootcakey.pem -pass $PW \
      -out rootcacert.pem -key_usage keyCertSign -key_usage cRLSign -ca
  gmssl sm2keygen -pass $PW -out cakey.pem
  gmssl reqgen -C CN -O "CryptoImpl-Bench TEST ONLY" -CN gm-subca -key cakey.pem -pass $PW -out careq.pem
  gmssl reqsign -in careq.pem -days 3650 -key_usage keyCertSign -path_len_constraint 0 \
      -cacert rootcacert.pem -key rootcakey.pem -pass $PW -out cacert.pem -ca
  for k in sign:digitalSignature enc:keyEncipherment; do
    n=${k%%:*}; ku=${k#*:}
    gmssl sm2keygen -pass $PW -out ${n}key.pem
    gmssl reqgen -C CN -O "CryptoImpl-Bench TEST ONLY" -CN gmssl.test -key ${n}key.pem -pass $PW -out ${n}req.pem
    gmssl reqsign -in ${n}req.pem -days 825 -key_usage $ku -cacert cacert.pem -key cakey.pem -pass $PW -out ${n}cert.pem
  done
  cat signcert.pem enccert.pem cacert.pem > double_certs.pem
  cat signkey.pem enckey.pem > keys.pem
  cp rootcacert.pem sca.crt
  gmssl version > pki_generated_by.txt
  touch .ready
fi
i=0; while [ ! -f "$P/.ready" ]; do i=$((i+1)); [ $i -gt 60 ] && { echo "FATAL: $P/.ready 60s 内未出现"; exit 2; }; sleep 1; done
echo "gmssl $(gmssl version) port=$PORT pki=$(cat $P/pki_generated_by.txt 2>/dev/null)"
cat /opt/gmssl/cmake_options.txt
n=0
while :; do
  n=$((n+1)); rc=0
  gmssl tlcp_server -port "$PORT" -cert $P/double_certs.pem -key $P/keys.pem -pass $PW \
      -cipher_suite TLS_ECC_SM4_CBC_SM3 || rc=$?
  echo "tlcp_server 第 $n 次退出 rc=$rc"
  sleep 0.05
done

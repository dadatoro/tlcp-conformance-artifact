#!/bin/sh
# 测试 PKI 生成（pki-init 服务调用，用 ts840 镜像里的 Tongsuo 8.4.0）
# 命令与 tools/padding_oracle/positive_control/run_multi_impl.sh 的 PKI 段逐条一致：
#   sca/cca 两个自签根；ssign/senc 由 sca 签发，csign/cenc 由 cca 签发（客户端双证书，ECDHE 双向认证用）
# 已存在 .ready 则跳过——同一个卷上反复 up 不换证书，结果可比。
# 要换证书：docker volume rm tlcp-lab_pki
set -eu
P=/pki
if [ -f "$P/.ready" ]; then echo "PKI 已存在，跳过"; exit 0; fi
cd "$P"
printf '[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nC=CN\n[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' > req.cnf
for n in sca cca; do
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:SM2 -out $n.key
  openssl req -x509 -new -key $n.key -sm3 -days 3650 \
      -subj "/C=CN/O=CryptoImpl-Bench TEST ONLY/CN=po-$n" -config req.cnf -extensions v3_ca -out $n.crt
done
for s in ssign:sca:digitalSignature,nonRepudiation senc:sca:keyEncipherment,dataEncipherment,keyAgreement \
         csign:cca:digitalSignature,nonRepudiation cenc:cca:keyEncipherment,dataEncipherment,keyAgreement; do
  nm=${s%%:*}; rest=${s#*:}; ca=${rest%%:*}; ku=${rest#*:}
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:SM2 -out $nm.key
  openssl req -new -key $nm.key -sm3 -config req.cnf \
      -subj "/C=CN/O=CryptoImpl-Bench TEST ONLY/CN=$nm.test" -out $nm.csr
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,%s\n' "$ku" > $nm.ext
  openssl x509 -req -in $nm.csr -CA $ca.crt -CAkey $ca.key -CAcreateserial -days 825 -sm3 \
      -extfile $nm.ext -out $nm.crt
done
# 被测容器以 uid 10001 运行，需能读私钥；这是测试 PKI，不是生产密钥
chmod 644 ./*.key ./*.crt
sha256sum ./*.crt > certs.sha256
openssl version > generated_by.txt
touch .ready
echo "PKI_OK"

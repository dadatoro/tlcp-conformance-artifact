#!/bin/sh
# 补测（2026-11-05）：为 GmSSL 3.2.0 服务端生成测试 PKI。
# 在 tlcp-lab/gmssl:3.1.1 镜像里跑（compose.retest.yaml 的 pki-gmssl320-init），命令与 targets/gmssl/entrypoint.sh 的 PKI 段逐条相同。
# 用 3.1.1 生成，是为了让 harness 里的 GmSSL 3.1.1 工具（各脚本用它签检查方客户端证书）一定读得了子 CA 私钥；
# 3.2.0 服务端能否装载 3.1.1 格式的加密私钥，由冒烟测试第一段验证（不行就改用 GMSSL_PKI=v320，见 README）。
set -eu
[ "${GMSSL_PKI:-v311}" = v320 ] && { echo "GMSSL_PKI=v320：由 3.2.0 服务端自建 PKI，这里跳过"; exit 0; }
P=/pki-gmssl; PW=1234   # 测试 PKI 口令，与上游 demo 一致；不是生产密钥
if [ -f "$P/.ready" ]; then echo "GMSSL320_PKI_EXISTS"; exit 0; fi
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
cat signkey.pem enckey.pem > keys.pem        # 3.2.0 的 tlcp_server：-key 一个文件里先签名私钥、后加密私钥
cp rootcacert.pem sca.crt
gmssl version > pki_generated_by.txt
sha256sum ./*.pem > certs.sha256
touch .ready
echo "GMSSL320_PKI_OK"

#!/bin/sh
# GmSSL 3.1.1 TLCP 服务端入口。
#
# 两处与 Tongsuo/GoTLCP 不同，必须知道：
# 1. PKI 自建。GmSSL 的私钥是它自己的加密 PEM（PBKDF2-HMAC-SM3），不能直接吃 Tongsuo 生成的 PKCS#8，
#    所以用 GmSSL 自己的 demos/scripts/tlcp_server.sh 流程（根 CA → 子 CA(pathLen 0) → 签名/加密证书），
#    写到独立卷 /pki-gmssl。检查方客户端的 CAfile 用 /pki-gmssl/sca.crt（= 根 CA）。
#    M03 当年卡在 "-cert pem_read 失败"，这里严格照上游 demo 的证书顺序：签名 + 加密 + 子 CA。
# 2. 进程保活。tools/tlcp_server.c 在握手失败时直接 return -1 退出整个进程，
#    而 C₁ 核验每一次试验都会故意让握手失败——所以这里用循环拉起，并在日志里记每次退出码。
#    （这也解释了填充预言机多实现补跑为何没纳入 GmSSL。）
set -eu
: "${PORT:?PORT 未设置}"
P=/pki-gmssl; PW=1234   # 测试 PKI 口令，与上游 demo 一致；不是生产密钥

if [ ! -f "$P/.ready" ]; then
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
  cp rootcacert.pem sca.crt          # 与 batch_probe.py 的 "<pki_dir>/sca.crt" 约定对齐
  sha256sum ./*.pem > certs.sha256
  touch .ready
  echo "GMSSL_PKI_OK"
fi

echo "gmssl $(gmssl version) port=$PORT"
cat /opt/gmssl/cmake_options.txt
n=0
while :; do
  n=$((n+1))
  rc=0
  gmssl tlcp_server -port "$PORT" -cert $P/double_certs.pem -key $P/signkey.pem -pass $PW \
      -ex_key $P/enckey.pem -ex_pass $PW -cacert $P/cacert.pem || rc=$?
  echo "tlcp_server 第 $n 次退出 rc=$rc"
  # 不能按"非零退出"限速：C₁ 核验里每次试验本来就是握手失败、非零退出。
  # 证书装载错导致的空转由 compose 的日志轮转（max-size）兜住，冒烟测试第一步就会暴露。
  sleep 0.05
done

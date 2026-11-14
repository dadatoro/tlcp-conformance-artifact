#!/bin/sh
# harness 入口（root 运行，只做三件事后 exec sshd；实际试验都以 checker 身份经 SSH 执行）
set -eu
# 1. 主机密钥放持久卷：容器重建后指纹不变，客户端 known_hosts 不用反复改
[ -f /etc/ssh/keys/ssh_host_ed25519_key ] || ssh-keygen -q -t ed25519 -N "" -f /etc/ssh/keys/ssh_host_ed25519_key
echo "host key: $(ssh-keygen -lf /etc/ssh/keys/ssh_host_ed25519_key.pub)"
# 2. 公钥从只读挂载复制成 root 属主 0644；Windows 绑定挂载的属主/权限过不了 sshd 的 StrictModes
PUB=/run/secrets/checker.pub
[ -s "$PUB" ] || { echo "FATAL: 未挂载公钥 $PUB（见 build_lab.sh）"; exit 2; }
mkdir -p /etc/ssh/authorized_keys
tr -d '\r' < "$PUB" > /etc/ssh/authorized_keys/checker
chmod 755 /etc/ssh/authorized_keys && chmod 644 /etc/ssh/authorized_keys/checker
# 3. 留痕：本容器里的客户端版本与二进制摘要，写到结果目录
{ date -u +%FT%TZ; openssl version; cat /opt/gotlcp/build_env.txt; dumpcap --version | head -1; python3 --version;
  python3 -c "import cryptography;print('cryptography',cryptography.__version__)";
  souffle --version | grep -m1 Version; sha256sum /usr/local/bin/souffle; cat /opt/souffle_rtdeps.txt;
  pip list 2>/dev/null | grep -iE "^(cryptography|gmssl|pyyaml|numpy|scipy) "; } > /out/harness_env.txt 2>&1 || true
chown checker /out/harness_env.txt 2>/dev/null || true
exec /usr/sbin/sshd -D -e

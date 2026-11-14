# harness：检查方一侧（客户端 + 中继 + 抓包 + 离线分析），唯一开 SSH 的容器
#
# 客户端二进制直接从已构建的被测镜像里拷，保证与被测镜像同一次构建、逐字节一致：
#   Tongsuo 8.4.0 s_client（写 keylog，填充预言机沿用 v2 的客户端）← ts840 镜像
#   GoTLCP keylogpeer（msverify 用）与 c1client（C₁ 核验探针）      ← gotlcp 镜像
#   C₁ 反查工具 c1dbg_pristine / c1dbg_nocheck，用于逐字节自证 C₂/C₃ 构造
# 所以 build_lab.sh 必须先 build 被测镜像，再 build harness（compose 里用 additional_contexts 表达依赖）。
#
# 安全边界：不挂 docker.sock；sshd 只允许密钥登录、禁 root、禁密码；公钥运行时挂载，不进镜像。
ARG PY_IMAGE=python:3.14-slim-trixie
ARG TS840_IMAGE=tlcp-lab/tongsuo:8.4.0
ARG GOTLCP_IMAGE=tlcp-lab/gotlcp:v1.5.0
# G22 验签预言机的另两个后端（2026-09-30 起 Kali 退役，三库 CLI 都从被测镜像拷进来，本机执行）
ARG GMSSL_IMAGE=tlcp-lab/gmssl:3.1.1
ARG OPENHITLS_IMAGE=tlcp-lab/openhitls:93c13fa

FROM ${TS840_IMAGE} AS ts840
FROM ${GOTLCP_IMAGE} AS gotlcp
FROM ${GMSSL_IMAGE} AS gmssl
FROM ${OPENHITLS_IMAGE} AS openhitls

FROM ${PY_IMAGE}
# dumpcap 在 wireshark-common 里；装时预答"非 root 可抓包"= 否，能力由 setcap 单独给
# 2026-10-04：宿主代理（127.0.0.1:7892）对 deb.debian.org 的 .deb 下载约 20 s 必断（索引能下、包全断），
# 重试救不了。可选 --build-arg APT_MIRROR=mirrors.tuna.tsinghua.edu.cn（或 mirrors.ustc.edu.cn）改走镜像站；
# 默认空 = 原行为。镜像站只换下载源，包与版本同 Debian 官方（同步滞后时以 build 日志里的版本为准）。
ARG APT_MIRROR=
RUN echo "wireshark-common wireshark-common/install-setuid boolean false" | debconf-set-selections \
    && if [ -n "$APT_MIRROR" ]; then sed -i "s#deb.debian.org#$APT_MIRROR#g" /etc/apt/sources.list.d/debian.sources; fi \
    && echo 'Acquire::Retries "5";' > /etc/apt/apt.conf.d/80-retries \
    && for i in 1 2 3; do \
         apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
           openssh-server wireshark-common libcap2-bin procps iproute2 && break; \
         echo "apt 第 $i 次失败，重试"; sleep 5; \
       done \
    && command -v dumpcap >/dev/null \
    && rm -rf /var/lib/apt/lists/* \
    && setcap cap_net_raw,cap_net_admin=eip /usr/bin/dumpcap
# 版本与 Kali v2 冻结环境逐一对齐（2026-09-30 从 Kali `pip list` 读出）：
#   cryptography 46.0.7；gmssl-python 3.2.2（只用于 msverify 的明文比对，不判完整性）；
#   PyYAML 6.0.3（本体/规则加载，全量门禁必需）；scipy 1.16.3 + numpy 2.3.5（填充预言机汇总的
#   Clopper–Pearson 上界，tools/padding_oracle/summarize_multi.py）。
# 论文数字统一在本容器里产出（2026-09-30 用户裁定，Kali 退役），所以这里缺一个包就意味着某项数字出不来。
RUN pip install --no-cache-dir cryptography==46.0.7 gmssl==3.2.2 PyYAML==6.0.3 numpy==2.3.5 scipy==1.16.3
# Soufflé 2.5（双引擎比对的第二引擎）。
# Debian 官方源没有 souffle 包，上游只发 Ubuntu 的 .deb；它 Depends 里的 libncurses5-dev 在 trixie 已被移除，
# 所以 **不用 apt 装这个 .deb**，而是解包只取 /usr/bin/souffle 与头文件，运行期依赖另行 apt 装。
# 只跑解释器模式（souffle -F -D），不需要 g++；但 mcpp 是 .dl 的预处理器，必须有。
# 二进制已核对与 Kali 上 v2 冻结时用的那一份逐字节相同（sha256 e8e4d8bf…）。
ARG SOUFFLE_DEB_SHA256=c7e9dd1349506bbb23c4dcf89e87396198006235f79b1cc516c0a2b67ac067bc
ARG SOUFFLE_BIN_SHA256=e8e4d8bff0b8377d2d42ae30886121a61061ec0c8bb948f1f5129e09aecfa9a1
COPY docker/tlcp-lab/vendor/souffle-2.5-ubuntu2404-amd64.deb /tmp/souffle.deb
# apt 走 HTTPS：2026-09-30 实测 deb.debian.org 的 HTTP 路径（尤其 debian-security）间歇 502 Bad Gateway，
# 同一时刻 HTTPS 稳定 200。只换传输协议、不换源（仍是 Debian 官方源），出处可追溯不变。
# trixie 的 apt 自带 https 传输，不需要额外装 apt-transport-https / ca-certificates（python 基础镜像已有）。
# update 失败重试 3 次，仍失败则构建报错——不允许在没刷新索引的情况下继续装包。
RUN echo "${SOUFFLE_DEB_SHA256}  /tmp/souffle.deb" | sha256sum -c - \
    && sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources \
    && for i in 1 2 3; do apt-get update && break; echo "apt-get update 第 $i 次失败，重试"; sleep 5; \
         [ $i = 3 ] && exit 1; done \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        mcpp libffi8 libgomp1 libncurses6 libtinfo6 libsqlite3-0 zlib1g libstdc++6 \
    && dpkg-query -W -f='${Package} ${Version}\n' mcpp libffi8 libgomp1 libncurses6 libsqlite3-0 > /opt/souffle_rtdeps.txt \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir /tmp/sx && dpkg-deb -x /tmp/souffle.deb /tmp/sx \
    && install -m 0755 /tmp/sx/usr/bin/souffle /usr/local/bin/souffle \
    && cp -r /tmp/sx/usr/include/souffle /usr/local/include/ \
    && rm -rf /tmp/sx /tmp/souffle.deb \
    && echo "${SOUFFLE_BIN_SHA256}  /usr/local/bin/souffle" | sha256sum -c - \
    && souffle --version | grep -q "Version: 2.5" \
    && printf '.decl e(x:number)\ne(1).\n.decl r(x:number)\n.output r(IO=stdout)\nr(x) :- e(x).\n' > /tmp/t.dl \
    && souffle /tmp/t.dl | grep -q "^1$" && rm /tmp/t.dl
# 路径必须与被测镜像里一模一样：Tongsuo 的 rpath 写死了 /opt/tongsuo/lib*。
# 换路径后动态链接器会**静默**回落到 Debian 自带的 libssl3——"Tongsuo 客户端"实际跑的是 stock OpenSSL。
COPY --from=ts840  /opt/tongsuo /opt/tongsuo
COPY --from=gotlcp /opt/gotlcp  /opt/gotlcp
# GmSSL / openHiTLS 与被测镜像同一次构建、逐字节一致；**不进 PATH、不设全局 LD_LIBRARY_PATH**——
# 两者都装 libcrypto 同名/同类库，混进全局搜索路径会让 Tongsuo 的 openssl 或 python cryptography
# 静默链错库。预言机后端脚本自己 `export LD_LIBRARY_PATH=<prefix>/lib` 只在子 shell 里生效。
COPY --from=gmssl     /opt/gmssl     /opt/gmssl
COPY --from=openhitls /opt/openhitls /opt/openhitls
RUN LD_LIBRARY_PATH=/opt/gmssl/lib /opt/gmssl/bin/gmssl version | grep -q "GmSSL 3.1.1" \
    && LD_LIBRARY_PATH=/opt/openhitls/lib /opt/openhitls/bin/hitls version | grep -q "openHiTLS" \
    && ! ldd /opt/tongsuo/bin/openssl | grep -E "/opt/(gmssl|openhitls)/"
RUN ldd /opt/tongsuo/bin/openssl | grep -E "libssl|libcrypto" \
    && ! ldd /opt/tongsuo/bin/openssl | grep -E "libssl|libcrypto" | grep -v "/opt/tongsuo/" \
    && OPENSSL_CONF=/dev/null /opt/tongsuo/bin/openssl version | grep -q "Tongsuo 8.4.0"
# 检查方用户：uid 与被测容器一致，便于读写共享卷。
# usermod -p '*'：useradd 建的账户默认口令字段为 "!"（锁定），UsePAM no 的 sshd 会拒绝锁定账户——
# 连公钥登录也拒。"*" 表示"无可用口令"而非"锁定"，口令登录照样不可能（sshd_config 也禁了）。
RUN useradd -m -u 10001 -s /bin/bash checker && usermod -p '*' checker \
    && mkdir -p /run/sshd /etc/ssh/keys /work /out \
    && chown checker /work /out
COPY docker/tlcp-lab/harness/sshd_config /etc/ssh/sshd_config
COPY docker/tlcp-lab/harness/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 644 /etc/ssh/sshd_config && chmod +x /usr/local/bin/entrypoint.sh
# 注意：ENV 只对 docker exec / 入口进程生效，**不会**进入 SSH 会话（sshd 自己重建环境）。
# SSH 会话要用的变量写在 /etc/profile.d/tlcp-lab.sh（登录 shell 读），smoke.sh 里也显式再设一遍。
ENV PATH=/opt/tongsuo/bin:/opt/gotlcp:$PATH OPENSSL_CONF=/dev/null
RUN printf '%s\n' 'export PATH=/opt/tongsuo/bin:/opt/gotlcp:$PATH' 'export OPENSSL_CONF=/dev/null' \
        'export PYTHONPATH=/repo' 'export PO_RELAY_PY=/repo/tools/padding_oracle/relay.py' \
        '# G22 验签预言机：三后端都在本机（host=local），前缀指向从被测镜像拷来的安装目录' \
        'export CRYPTOIMPL_ORACLE_TONGSUO_HOST=local CRYPTOIMPL_ORACLE_TONGSUO_PREFIX=/opt/tongsuo' \
        'export CRYPTOIMPL_ORACLE_GMSSL_HOST=local CRYPTOIMPL_ORACLE_GMSSL_PREFIX=/opt/gmssl' \
        'export CRYPTOIMPL_ORACLE_OPENHITLS_HOST=local CRYPTOIMPL_ORACLE_OPENHITLS_PREFIX=/opt/openhitls' \
        > /etc/profile.d/tlcp-lab.sh
LABEL org.cryptoimpl.role="harness"
EXPOSE 22
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]

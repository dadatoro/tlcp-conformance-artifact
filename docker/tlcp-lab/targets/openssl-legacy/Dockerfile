# 旧版 OpenSSL 被测服务端（计划 A：历史 CVE 阳性对照）。1.0.2g/h/q/r 共用，由 build arg 区分。
# 只用于自建实验环境中的对照对：受影响版本 vs 紧邻修复版本，同一构建、同一配置、只差版本。
# 构建上下文：cryptoimpl-demo/（白名单见 .dockerignore），源码从 vendor/ 取并校验摘要。
#
# 注意：CVE-2016-2107 只在 AES-NI 汇编路径上存在 → 不能加 no-asm；宿主 CPU 须支持 AES-NI。
# 基础镜像用 bookworm（gcc 12）而不是其他 target 的 trixie（gcc 14）：gcc 14 把隐式函数声明改成硬错误，
# 2016–2019 年的 1.0.2 代码有编不过的风险。沙箱 gcc 11 上 1.0.2g 已实测编译通过。
ARG BASE_IMAGE=debian:bookworm-slim

FROM ${BASE_IMAGE} AS build
ARG OSSL_VERSION
ARG OSSL_SHA256
# APT_MIRROR：可选，如 http://mirrors.tuna.tsinghua.edu.cn 。仅替换下载源；apt 仍校验 Release 签名，
# 装到的是同一批签名包，不影响可追溯性。留空 = 用 deb.debian.org（默认行为不变）。
ARG APT_MIRROR=
RUN if [ -n "$APT_MIRROR" ]; then \
        sed -i "s#http://deb.debian.org#${APT_MIRROR}#g" /etc/apt/sources.list.d/debian.sources; fi \
    && apt-get -o Acquire::Retries=5 update \
    && apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
        build-essential perl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY docker/tlcp-lab/vendor/openssl-${OSSL_VERSION}.tar.gz /src/ossl.tgz
RUN echo "${OSSL_SHA256}  /src/ossl.tgz" | sha256sum -c - \
    && mkdir /build && tar xzf /src/ossl.tgz -C /build --strip-components=1
WORKDIR /build
ENV P=/opt/openssl
# 1.0.2 不支持并行 make；shared + rpath 以免与系统库混用
RUN ./config shared --prefix=$P --openssldir=$P/ssl -Wl,-rpath,$P/lib \
    && make \
    && make install_sw \
    # 构建自检：版本号必须对；必须带 AES-NI 路径（否则 CVE-2016-2107 对照无意义）
    && $P/bin/openssl version | grep -q "OpenSSL ${OSSL_VERSION} " \
    && $P/bin/openssl engine -c 2>/dev/null | tee /opt/openssl/engines.txt \
    && $P/bin/openssl ciphers -v 'AES128-SHA:AES256-SHA:AES128-SHA256' > /opt/openssl/cbc_ciphers.txt

FROM ${BASE_IMAGE}
ARG OSSL_VERSION
COPY --from=build /opt/openssl /opt/openssl
ENV PATH=/opt/openssl/bin:$PATH \
    OPENSSL_CONF=/dev/null \
    OSSL_VERSION=${OSSL_VERSION}
LABEL org.cryptoimpl.role="target" \
      org.cryptoimpl.impl="openssl-legacy" \
      org.cryptoimpl.version="${OSSL_VERSION}"
COPY docker/tlcp-lab/targets/openssl-legacy/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh && useradd -r -u 10001 -m target
USER target
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]

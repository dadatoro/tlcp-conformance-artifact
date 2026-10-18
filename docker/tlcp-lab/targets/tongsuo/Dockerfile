# Tongsuo 被测服务端镜像（8.4.0 与 8.5.0-pre2 共用，由 build arg 区分）
# 构建参数与 Kali ~/tongsuo/build_tongsuo.sh 一致：enable-ntls + rpath + install_sw
# 构建上下文：cryptoimpl-demo/（白名单见 cryptoimpl-demo/.dockerignore），源码从 vendor/ 取，全程离线。
ARG BASE_IMAGE=debian:trixie-slim

FROM ${BASE_IMAGE} AS build
ARG TS_VERSION
ARG TS_SHA256
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential perl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY docker/tlcp-lab/vendor/ts-${TS_VERSION}.tgz /src/ts.tgz
# 校验失败立即中止：防止 vendor/ 被误换
RUN echo "${TS_SHA256}  /src/ts.tgz" | sha256sum -c - \
    && mkdir /build && tar xzf /src/ts.tgz -C /build --strip-components=1
WORKDIR /build
ENV P=/opt/tongsuo
RUN ./config enable-ntls --prefix=$P --openssldir=$P/ssl \
        -Wl,-rpath,$P/lib -Wl,-rpath,$P/lib64 \
    && make -j"$(nproc)" \
    && make install_sw \
    # 构建自检：必须是 Tongsuo 且带 NTLS，否则镜像不产出
    && $P/bin/openssl version | grep -q "Tongsuo ${TS_VERSION}" \
    && $P/bin/openssl s_server -help 2>&1 | grep -q enable_ntls \
    && $P/bin/openssl ciphers -v ALL | grep -i sm > /opt/tongsuo/sm_ciphers.txt

FROM ${BASE_IMAGE}
ARG TS_VERSION
# 被测镜像只放库本身；不装 sshd、不装抓包工具（这些在 harness 里）
COPY --from=build /opt/tongsuo /opt/tongsuo
ENV PATH=/opt/tongsuo/bin:$PATH \
    OPENSSL_CONF=/dev/null \
    TS_VERSION=${TS_VERSION}
LABEL org.cryptoimpl.role="target" \
      org.cryptoimpl.impl="tongsuo" \
      org.cryptoimpl.version="${TS_VERSION}"
COPY docker/tlcp-lab/targets/tongsuo/entrypoint.sh /usr/local/bin/entrypoint.sh
# /pki 预建并归 uid 10001：命名卷首次挂载时会继承这个属主，pki-init 才写得进去
RUN chmod +x /usr/local/bin/entrypoint.sh && useradd -r -u 10001 -m target \
    && mkdir /pki && chown target /pki
USER target
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]

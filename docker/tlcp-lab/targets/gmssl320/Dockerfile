# GmSSL 3.2.0 被测服务端镜像（2026-11-05 补测用；不替换 gmssl:3.1.1，冻结数据仍来自 3.1.1）
# 与 targets/gmssl/Dockerfile 的差别：
#   * 不打任何补丁：3.1.1 的 keylog / reuseaddr 补丁对 3.2.0 重构后的源码不适用；
#     3.2.0 的 tools/tlcp_server.c 握手失败后 goto restart、不再退出进程，所以不需要 reuseaddr。
#   * entrypoint 在 compose.retest.yaml 里以只读挂载提供（retest_20261105/gmssl320_entrypoint.sh），镜像里不放。
# 构建上下文：cryptoimpl-demo/（.dockerignore 白名单已含 docker/tlcp-lab/vendor/）。
ARG BASE_IMAGE=debian:trixie-slim

FROM ${BASE_IMAGE} AS build
ARG GMSSL_SHA256
RUN apt-get update && apt-get install -y --no-install-recommends build-essential cmake \
    && rm -rf /var/lib/apt/lists/*
COPY docker/tlcp-lab/vendor/gmssl-3.2.0.tar.gz /in/
RUN test -n "${GMSSL_SHA256}" \
    && cd /in && echo "${GMSSL_SHA256}  gmssl-3.2.0.tar.gz" | sha256sum -c - \
    && mkdir /build && tar xzf gmssl-3.2.0.tar.gz -C /build --strip-components=1
WORKDIR /build
RUN mkdir b && cd b && cmake .. -DCMAKE_INSTALL_PREFIX=/opt/gmssl \
    && make -j"$(nproc)" && make install \
    && grep -E "^(ENABLE_[A-Z0-9_]+|BUILD_SHARED_LIBS):BOOL=" CMakeCache.txt | sort > /opt/gmssl/cmake_options.txt \
    && LD_LIBRARY_PATH=/opt/gmssl/lib /opt/gmssl/bin/gmssl version | tee /opt/gmssl/version.txt | grep -q "GmSSL 3.2.0"

FROM ${BASE_IMAGE}
COPY --from=build /opt/gmssl /opt/gmssl
ENV PATH=/opt/gmssl/bin:$PATH LD_LIBRARY_PATH=/opt/gmssl/lib
RUN useradd -r -u 10001 -m target && mkdir /pki-gmssl && chown target /pki-gmssl
LABEL org.cryptoimpl.role="target" org.cryptoimpl.impl="gmssl" org.cryptoimpl.version="3.2.0"
USER target

# GmSSL 3.1.1 被测服务端镜像
# cmake 选项与 Kali 构建一致：全部默认（见 reference/kali_gmssl_cmake_options.txt），CMAKE_BUILD_TYPE 为空
# 默认原版；--build-arg GMSSL_KEYLOG=1 才打 keylog 补丁（msverify 实验室链用，被测端不需要）
ARG BASE_IMAGE=debian:trixie-slim

FROM ${BASE_IMAGE} AS build
ARG GMSSL_SHA256=23ed2ce74e408fc4c80289d2b499c7c5eec8373fefaf3827a53cb4c134dd5263
ARG GMSSL_KEYLOG_PATCH_SHA256=768895f39761f64df177eeecf92a2aaeb592577a20c53f8e7ab9e3dda7947444
ARG GMSSL_REUSEADDR_PATCH_SHA256=5cac3a1762359daeb6c5afebe93ff7a223f40666aa0f634d09f00316790e6716
ARG GMSSL_KEYLOG=0
RUN apt-get update && apt-get install -y --no-install-recommends build-essential cmake patch \
    && rm -rf /var/lib/apt/lists/*
COPY docker/tlcp-lab/vendor/gmssl-3.1.1.tar.gz docker/tlcp-lab/vendor/gmssl-3.1.1-tlcp-keylog.patch docker/tlcp-lab/vendor/gmssl-3.1.1-tlcp-server-reuseaddr.patch /in/
RUN cd /in && echo "${GMSSL_SHA256}  gmssl-3.1.1.tar.gz" | sha256sum -c - \
    && echo "${GMSSL_KEYLOG_PATCH_SHA256}  gmssl-3.1.1-tlcp-keylog.patch" | sha256sum -c - \
    && echo "${GMSSL_REUSEADDR_PATCH_SHA256}  gmssl-3.1.1-tlcp-server-reuseaddr.patch" | sha256sum -c - \
    && mkdir /build && tar xzf gmssl-3.1.1.tar.gz -C /build --strip-components=1
WORKDIR /build
# reuseaddr 补丁总是打：只改 tools/tlcp_server.c 的监听套接字（demo 工具，非库），
# 否则握手失败→进程退出→循环拉起时会撞 TIME_WAIT，bind 失败约 60 s
RUN patch -p1 < /in/gmssl-3.1.1-tlcp-server-reuseaddr.patch \
    && if [ "$GMSSL_KEYLOG" = 1 ]; then patch -p1 < /in/gmssl-3.1.1-tlcp-keylog.patch; fi \
    && mkdir b && cd b && cmake .. -DCMAKE_INSTALL_PREFIX=/opt/gmssl \
    && make -j"$(nproc)" && make install \
    # 留痕：实际生效的 cmake 选项，供与 Kali 参考文件逐行比对
    && grep -E "^(ENABLE_[A-Z0-9_]+|BUILD_SHARED_LIBS):BOOL=" CMakeCache.txt | sort > /opt/gmssl/cmake_options.txt \
    && echo "keylog_patch=$GMSSL_KEYLOG" >> /opt/gmssl/cmake_options.txt \
    && LD_LIBRARY_PATH=/opt/gmssl/lib /opt/gmssl/bin/gmssl version | grep -q "GmSSL 3.1.1"

FROM ${BASE_IMAGE}
COPY --from=build /opt/gmssl /opt/gmssl
# Kali 上的构建没有 rpath（同样靠 LD_LIBRARY_PATH）；镜像里只有这一套库，不存在串库风险
ENV PATH=/opt/gmssl/bin:$PATH LD_LIBRARY_PATH=/opt/gmssl/lib
COPY docker/tlcp-lab/targets/gmssl/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh && useradd -r -u 10001 -m target \
    && mkdir /pki-gmssl && chown target /pki-gmssl
LABEL org.cryptoimpl.role="target" org.cryptoimpl.impl="gmssl" org.cryptoimpl.version="3.1.1"
USER target
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]

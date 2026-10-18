# openHiTLS 被测服务端镜像（main 快照 93c13fa，TLCP11）
# cmake 选项与 Kali 构建一致：HITLS_BUILD_PROFILE=full、HITLS_BUILD_EXE=ON，其余默认
# （Kali 实际生效值见 reference/kali_openhitls_cmake_options.txt；镜像里导出同格式文件逐行比对）
ARG BASE_IMAGE=debian:trixie-slim

FROM ${BASE_IMAGE} AS build
ARG OPENHITLS_SHA256=b9d676ce5798c7f39635a168f9c16b4923dc4818c980687e9e443361880f2df5
ARG OPENHITLS_COMMIT=93c13fa29fc1cf9ab1f5e158fb38d5bfc99de84e
# cmake_minimum_required 3.16；git 仅用来从 tar 里读嵌入的 commit 做核对
RUN apt-get update && apt-get install -y --no-install-recommends build-essential cmake git \
    && rm -rf /var/lib/apt/lists/*
COPY docker/tlcp-lab/vendor/openhitls-main.tar.gz /in/
RUN cd /in && echo "${OPENHITLS_SHA256}  openhitls-main.tar.gz" | sha256sum -c - \
    && test "$(gzip -dc openhitls-main.tar.gz | git get-tar-commit-id)" = "${OPENHITLS_COMMIT}" \
    && mkdir /build && tar xzf openhitls-main.tar.gz -C /build --strip-components=1
WORKDIR /build/b
RUN cmake .. -DHITLS_BUILD_PROFILE=full -DHITLS_BUILD_EXE=ON -DCMAKE_INSTALL_PREFIX=/opt/openhitls \
    && make -j"$(nproc)" && make install \
    && grep -E "^HITLS_[A-Z0-9_]+:(BOOL|STRING)=" CMakeCache.txt | sort > /opt/openhitls/cmake_options.txt \
    && grep -q "^HITLS_TLS_PROTO_TLCP11:BOOL=ON" /opt/openhitls/cmake_options.txt \
    && echo "${OPENHITLS_COMMIT}" > /opt/openhitls/COMMIT

FROM ${BASE_IMAGE}
COPY --from=build /opt/openhitls /opt/openhitls
ENV PATH=/opt/openhitls/bin:$PATH LD_LIBRARY_PATH=/opt/openhitls/lib
COPY docker/tlcp-lab/targets/openhitls/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh && useradd -r -u 10001 -m target
LABEL org.cryptoimpl.role="target" org.cryptoimpl.impl="openhitls" org.cryptoimpl.version="main-93c13fa"
USER target
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]

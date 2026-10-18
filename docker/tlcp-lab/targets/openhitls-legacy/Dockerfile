# 旧版 openHiTLS（计划 A：CVE-2026-57826 对照对）。0.3.2 / 0.3.3 共用，由 build arg 区分。
# CVE-2026-57826：0.2.0–0.3.2 证书链校验只对 v3 证书检查 basicConstraints/cA，v1/v2 中间 CA 被放过；0.3.3 修复
#   （pki/x509_verify/src/hitls_x509_verify.c：0.3.3 起中间 CA 必须为 v3 且 cA=TRUE）。
# 本镜像只用 `hitls verify` 做证书链判定的差分对照，不起 TLS 服务端。
#
# 用法（已按 0.3.2/0.3.3 源码核对，见计划 A 进度）：
#   hitls verify -nokeyusage -CAfile <root+inter.pem> <leaf.crt>
#   * 0.3.x 的 verify 没有 -untrusted：中间 CA 只能与根一起放进 -CAfile（进信任库）。
#   * 不设 PARTIAL_CHAIN 时，建链会一直上溯到自签名证书（X509_BuildChain），故 v1 中间 CA 处于 depth=1，
#     而不是被当成根——正好落在 0.3.2 只查 v3 的那个分支上；0.3.3 在 depth=1 上要求 v3+cA。
#   * -nokeyusage：只跳过 app 层对 leaf/CA 的 keyUsage 预检（测试叶证书不含 keyEncipherment），不影响库内链校验。
#
# 源码：GitHub tag 源码包（tar 内嵌 commit 用 git get-tar-commit-id 核对）。0.3.x 依赖子模块
# platform/Secure_C（libboundscheck），tag 源码包不含子模块，单独取其被 tag 锁定的提交
# 1ae16ab9（0.3.2 与 0.3.3 锁定同一提交，经 GitHub contents API 查得）。
# 构建流程按 0.3.x README：configure.py → cmake → make（main 分支已不需要 Secure_C，故与 targets/openhitls 分开）。
ARG BASE_IMAGE=debian:bookworm-slim

FROM ${BASE_IMAGE} AS build
ARG OH_VERSION
ARG OH_SHA256
ARG OH_COMMIT
ARG LBC_SHA256=eb8c966c70034ce090823827ab45304b9cc652fd073e2e2774716e5d53a85851
ARG LBC_COMMIT=1ae16ab92de4884eacea211dcd1989af95dae79b
ARG APT_MIRROR=
RUN if [ -n "$APT_MIRROR" ]; then \
        sed -i "s#http://deb.debian.org#${APT_MIRROR}#g" /etc/apt/sources.list.d/debian.sources; fi \
    && apt-get -o Acquire::Retries=5 update \
    && apt-get -o Acquire::Retries=5 install -y --no-install-recommends build-essential cmake git python3 openssl \
    && rm -rf /var/lib/apt/lists/*
COPY docker/tlcp-lab/vendor/openhitls-${OH_VERSION}.tar.gz docker/tlcp-lab/vendor/libboundscheck-1ae16ab9.tar.gz /in/
RUN cd /in && echo "${OH_SHA256}  openhitls-${OH_VERSION}.tar.gz" | sha256sum -c - \
    && echo "${LBC_SHA256}  libboundscheck-1ae16ab9.tar.gz" | sha256sum -c - \
    && test "$(gzip -dc openhitls-${OH_VERSION}.tar.gz | git get-tar-commit-id)" = "${OH_COMMIT}" \
    && test "$(gzip -dc libboundscheck-1ae16ab9.tar.gz | git get-tar-commit-id)" = "${LBC_COMMIT}" \
    && mkdir /build && tar xzf openhitls-${OH_VERSION}.tar.gz -C /build --strip-components=1 \
    && mkdir -p /build/platform/Secure_C \
    && tar xzf libboundscheck-1ae16ab9.tar.gz -C /build/platform/Secure_C --strip-components=1
WORKDIR /build/build
# 0.3.x 的 configure.py 生成的 install 规则：hitls 装到 ${CMAKE_INSTALL_PREFIX}（不是 bin/），库装到 lib/；
# 安装时会用 openssl dgst -hmac -sm3 生成 .hmac 完整性文件，故 build 阶段装了 openssl。
RUN python3 ../configure.py --enable all --executes hitls \
    && cmake .. -DCMAKE_INSTALL_PREFIX=/opt/openhitls \
    && make -j"$(nproc)" && make install \
    && echo "${OH_COMMIT}" > /opt/openhitls/COMMIT \
    # 构建自检：hitls 必须存在且可执行，verify 子命令必须可用；不满足则镜像不产出
    && test -x /opt/openhitls/hitls \
    && LD_LIBRARY_PATH=/opt/openhitls/lib /opt/openhitls/hitls verify -help 2>&1 | tee /opt/openhitls/verify_help.txt \
    && grep -q -i -E "CAfile|untrusted" /opt/openhitls/verify_help.txt

FROM ${BASE_IMAGE}
ARG OH_VERSION
COPY --from=build /opt/openhitls /opt/openhitls
ENV PATH=/opt/openhitls:$PATH LD_LIBRARY_PATH=/opt/openhitls/lib OH_VERSION=${OH_VERSION}
LABEL org.cryptoimpl.role="target" org.cryptoimpl.impl="openhitls-legacy" org.cryptoimpl.version="${OH_VERSION}"
RUN useradd -r -u 10001 -m target
USER target
ENTRYPOINT ["hitls"]

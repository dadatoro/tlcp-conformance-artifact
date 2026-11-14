# 旧版 GnuTLS 被测服务端（计划 A：CVE-2020-13777 对照对）。3.6.13 / 3.6.14 共用，由 build arg 区分。
# CVE-2020-13777：3.6.4–3.6.13 在首次密钥轮换前用全零密钥加密会话票据；3.6.14 修复。
# 源码从 vendor/ 取，按 versions.lock 的 SHA256 校验（该摘要已在下载后用上游 GPG 签名验证）。
# 依赖用 bookworm 的二进制包（nettle 3.8.1 ≥ 3.6.13 要求的 3.4.1）；关掉与本对照无关的可选组件。
ARG BASE_IMAGE=debian:bookworm-slim

FROM ${BASE_IMAGE} AS build
ARG GNUTLS_VERSION
ARG GNUTLS_SHA256
ARG APT_MIRROR=
RUN if [ -n "$APT_MIRROR" ]; then \
        sed -i "s#http://deb.debian.org#${APT_MIRROR}#g" /etc/apt/sources.list.d/debian.sources; fi \
    && apt-get -o Acquire::Retries=5 update \
    && apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
        build-essential pkg-config xz-utils nettle-dev libgmp-dev libtasn1-6-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY docker/tlcp-lab/vendor/gnutls-${GNUTLS_VERSION}.tar.xz /src/gnutls.tar.xz
RUN echo "${GNUTLS_SHA256}  /src/gnutls.tar.xz" | sha256sum -c - \
    && mkdir /build && tar xJf /src/gnutls.tar.xz -C /build --strip-components=1
WORKDIR /build
ENV P=/opt/gnutls
RUN ./configure --prefix=$P --disable-doc --disable-tests --disable-cxx --disable-guile \
        --without-p11-kit --without-tpm --without-idn --with-included-unistring --disable-libdane \
        LDFLAGS="-Wl,-rpath,$P/lib" \
    && make -j"$(nproc)" \
    && make install \
    # 构建自检：版本号必须对
    && $P/bin/gnutls-cli --version | head -1 | tee /opt/gnutls/version.txt \
    && grep -q "${GNUTLS_VERSION}" /opt/gnutls/version.txt

FROM ${BASE_IMAGE}
ARG GNUTLS_VERSION
ARG APT_MIRROR=
# 运行时只需 nettle / gmp / tasn1 的共享库
RUN if [ -n "$APT_MIRROR" ]; then \
        sed -i "s#http://deb.debian.org#${APT_MIRROR}#g" /etc/apt/sources.list.d/debian.sources; fi \
    && apt-get -o Acquire::Retries=5 update \
    && apt-get -o Acquire::Retries=5 install -y --no-install-recommends libnettle8 libhogweed6 libgmp10 libtasn1-6 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /opt/gnutls /opt/gnutls
ENV PATH=/opt/gnutls/bin:$PATH \
    GNUTLS_VERSION=${GNUTLS_VERSION}
LABEL org.cryptoimpl.role="target" \
      org.cryptoimpl.impl="gnutls-legacy" \
      org.cryptoimpl.version="${GNUTLS_VERSION}"
COPY docker/tlcp-lab/targets/gnutls-legacy/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh && useradd -r -u 10001 -m target
USER target
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]

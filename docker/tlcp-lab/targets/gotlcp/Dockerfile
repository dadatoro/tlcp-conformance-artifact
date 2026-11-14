# GoTLCP 镜像：被测服务端（原版 + 故障注入阳性对照）+ 检查方客户端（keylog 补丁、C₁ 探针）
# 源码：gitee.com/Trisia/gotlcp v1.5.0 + go mod vendor（vendor/gotlcp-v1.5.0-vendored.tgz），全程离线
#
# 六棵源码树，互不污染（apply_fault.py / apply_c1.py 的纪律：任何补丁只打在独立副本上）：
#   /src/pristine  原版                       → po_server          （阴性对照 / 被测）
#   /src/faulty    原版 + 填充故障注入        → po_server_faulty   （阳性对照：填充错报 decryption_failed）
#   /src/keylog    原版 + keylog              → keylogpeer         （msverify 的检查方客户端）
#   /src/c1        原版 + keylog + C₁ 探针    → c1client           （C₁ 核验的检查方客户端）
#   /src/nlen      原版 + ASN.1 解析补丁      → po_server_nlen     （C₁ 匹配对的"校验仍在"一侧）
#   /src/nocheck   原版 + ASN.1 解析补丁 + 去掉 C₁ 曲线校验 → po_server_nocheck（匹配对的"校验去掉"一侧）
#   /src/pocraft   原版 + 确定性填充用例客户端 hook → pocraftclient （2026-10-01，建议 B 的检查方客户端）
#   /src/lax       原版 + 只看填充长度字节           → po_server_lax  （阳性对照：POODLE-TLS 类宽松检查）
# （上面"六棵"已变为八棵；新增两棵不改动前六棵任何文件，前六个二进制的 SHA-256 应与重建前逐一相同）
# 外加 /src/pristine 与 /src/nocheck 各编一份 c1dbg（反查工具），用于逐字节自证 C₂/C₃ 构造。
#
# 三条补丁的由来（细节见 tools/c1_probe/README.md）：
#   - C₁ 探针客户端：把 CKE 里的 C₁ 换成 2 阶点 (x₀,0)，由已知共享点反算 C₂、C₃，
#     判据变成"握手能否成功"。
#   - ASN.1 解析补丁（asn1len）：原版 processClientKeyExchange 里 `length := 3 + int(cipher[2])`
#     硬编码长形式头 30 81 LL，内容 <128 字节的合法 DER 短形式密文会被截成 5 字节。
#     2 阶点的 ASN.1 内容上限只有 122 字节，所以**不打这个补丁探针就送不进去**。
#     ⚠ 这是 gotlcp 自身的一条缺陷发现，不是探针的问题；被测端 gotlcp-ecc 保持原版不动。
#   - 去掉 C₁ 校验（nocheck）：只在匹配对里当阳性对照。
#
# 与 v2 的一处差异（有意为之）：v2 的 po_server 是在 keylog 补丁树上编的；
# 这里被测端一律用原版树。keylog 补丁只加一个服务端不用的字段，冒烟测试会验证结论不变。
ARG GO_IMAGE=golang:1.25.0-bookworm
ARG BASE_IMAGE=debian:trixie-slim

FROM ${GO_IMAGE} AS build
ARG GOTLCP_TGZ_SHA256=32dcefa60e0f632dc615f94753311f6b65ae3facb92de58ee457b784446ed907
ARG GOTLCP_KEYLOG_PATCH_SHA256=b50158731f3bb0bd557cdc471007a1d742e32bfc052fffe9b6443516d0cec4a8
ARG C1INJECT_SHA256=76e6fe30640677634d8eca3b8ee9f17be0da7c167182888078ce4ab6a68f038c
ARG APPLY_C1_SHA256=8094b4b9e84290b6699e682b02bb71852e854ddcf4d2814cb8aa6464b4b3096e
ARG C1DBG_SHA256=f630b868b67f75a6f38e26dc4296ae7947af0767d996e3c7a4a1156089f700d8
# 2026-10-01 填充预言机确定性用例（tools/padding_oracle/craft/）
ARG POCRAFT_SHA256=97011796e4a682300dc7d4ca2af48c2500bd4e1686d948925ab9e69f3ff43d21
ARG APPLY_POCRAFT_SHA256=d0f4781a9a9778cd8193c3bb9dde322c0dca8b4121a13b8b12136b7eef3e86f5
# apply_fault.py / apply_c1.py 需要 python3；golang 镜像基于 buildpack-deps，自带 patch 但不一定带 python3
RUN (command -v python3 && command -v patch) || \
    (apt-get update && apt-get install -y --no-install-recommends python3 patch && rm -rf /var/lib/apt/lists/*)
# 检查方客户端源码的摘要。放在 apt 层之后（理由见下）：这几个文件改得勤，摘要一变，前面的 apt 层就不该跟着失效。
# 2026-10-04：三个客户端改为"只给 -sig 时只发签名证书"（GmSSL 3.1.1 客户端链校验需要）。
ARG C1CLIENT_SHA256=7353540203fd5089a6d62b1a361e9509a72af211dc1945a2bb4f251eec8a358c
ARG POCRAFT_CLIENT_SHA256=0719274bc69096ec0f1144d969cc03eb6d81a9e11ea9dc2811070495b4204de0
# 2026-10-04 检查方客户端 ClientHello 剖面开关（tools/hello_profile/）：CRYPTOIMPL_HELLO_PROFILE=gmt0024（默认，原行为）|strict
# 只打在 keylog / c1 / pocraft 三棵客户端树上；被测服务端树不动，其二进制 SHA-256 应与重建前相同。
# ⚠ 这两个 ARG 必须放在上面的 apt 层**之后**：ARG 会进入其后每个 RUN 的环境，放在前面会让 apt 层缓存失效、
#   重新联网下载（2026-10-04 实测即因此失败于代理断连）。
ARG HELLOPROFILE_SHA256=97f151df428119bf78ea70e1ec62861839b4edfb8b3e3b44f5d59cbe62aaaf5d
ARG APPLY_HELLO_SHA256=949802f880eb3e695d40d85ca46b53be7eb672115f8c6d507d2b77782a10a4b9
COPY docker/tlcp-lab/vendor/gotlcp-v1.5.0-vendored.tgz docker/tlcp-lab/vendor/gotlcp-v1.5.0-keylog.patch /in/
COPY tools/padding_oracle/positive_control/apply_fault.py tools/padding_oracle/positive_control/gotlcp_po_server.go /in/
COPY tools/msverify/remote/gotlcp_keylog_peer.go /in/
COPY tools/c1_probe/c1inject.go tools/c1_probe/apply_c1.py tools/c1_probe/c1dbg.go tools/c1_probe/gotlcp_c1_client.go /in/
COPY tools/padding_oracle/craft/pocraft.go tools/padding_oracle/craft/apply_pocraft.py tools/padding_oracle/craft/gotlcp_po_craft_client.go /in/
COPY tools/hello_profile/helloprofile.go tools/hello_profile/apply_hello.py /in/
RUN cd /in && echo "${GOTLCP_TGZ_SHA256}  gotlcp-v1.5.0-vendored.tgz" | sha256sum -c - \
    && echo "${GOTLCP_KEYLOG_PATCH_SHA256}  gotlcp-v1.5.0-keylog.patch" | sha256sum -c - \
    && echo "${C1INJECT_SHA256}  c1inject.go" | sha256sum -c - \
    && echo "${APPLY_C1_SHA256}  apply_c1.py" | sha256sum -c - \
    && echo "${C1DBG_SHA256}  c1dbg.go" | sha256sum -c - \
    && echo "${C1CLIENT_SHA256}  gotlcp_c1_client.go" | sha256sum -c - \
    && echo "${POCRAFT_SHA256}  pocraft.go" | sha256sum -c - \
    && echo "${APPLY_POCRAFT_SHA256}  apply_pocraft.py" | sha256sum -c - \
    && echo "${POCRAFT_CLIENT_SHA256}  gotlcp_po_craft_client.go" | sha256sum -c - \
    && echo "${HELLOPROFILE_SHA256}  helloprofile.go" | sha256sum -c - \
    && echo "${APPLY_HELLO_SHA256}  apply_hello.py" | sha256sum -c -
RUN for t in pristine faulty keylog c1 nlen nocheck pocraft lax; do \
      mkdir -p /src/$t && tar xzf /in/gotlcp-v1.5.0-vendored.tgz -C /src/$t --strip-components=1; \
    done
RUN python3 /in/apply_fault.py /src/faulty \
    && for t in keylog c1; do (cd /src/$t/tlcp && patch -p1 --no-backup-if-mismatch < /in/gotlcp-v1.5.0-keylog.patch); done \
    && python3 /in/apply_c1.py client  /src/c1 /in/c1inject.go \
    && python3 /in/apply_c1.py asn1len /src/nlen \
    && python3 /in/apply_c1.py asn1len /src/nocheck \
    && python3 /in/apply_c1.py nocheck  /src/nocheck \
    && python3 /in/apply_pocraft.py client /src/pocraft /in/pocraft.go \
    && python3 /in/apply_pocraft.py lax    /src/lax \
    && for t in keylog c1 pocraft; do python3 /in/apply_hello.py /src/$t /in/helloprofile.go; done
# 离线、只用镜像自带工具链、只用 vendor/ 里的依赖
ENV GOFLAGS=-mod=vendor GOPROXY=off GOTOOLCHAIN=local CGO_ENABLED=0 GOCACHE=/tmp/gocache
RUN mkdir -p /out \
    && for t in pristine faulty lax; do \
         mkdir -p /src/$t/example/poserver && cp /in/gotlcp_po_server.go /src/$t/example/poserver/main.go \
         && (cd /src/$t && go build -trimpath -o /out/po_server_$t ./example/poserver); \
       done \
    && mv /out/po_server_pristine /out/po_server \
    && for t in nlen nocheck; do \
         mkdir -p /src/$t/example/poserver && cp /in/gotlcp_po_server.go /src/$t/example/poserver/main.go \
         && (cd /src/$t && go build -trimpath -o /out/po_server_$t ./example/poserver); \
       done \
    && mkdir -p /src/keylog/example/keylogpeer && cp /in/gotlcp_keylog_peer.go /src/keylog/example/keylogpeer/main.go \
    && (cd /src/keylog && go build -trimpath -o /out/keylogpeer ./example/keylogpeer) \
    && mkdir -p /src/c1/example/c1client && cp /in/gotlcp_c1_client.go /src/c1/example/c1client/main.go \
    && (cd /src/c1 && go build -trimpath -o /out/c1client ./example/c1client) \
    && mkdir -p /src/pocraft/example/pocraft && cp /in/gotlcp_po_craft_client.go /src/pocraft/example/pocraft/main.go \
    && (cd /src/pocraft && go build -trimpath -o /out/pocraftclient ./example/pocraft) \
    && mkdir -p /src/pristine/example/c1dbg && cp /in/c1dbg.go /src/pristine/example/c1dbg/main.go \
    && (cd /src/pristine && go build -trimpath -o /out/c1dbg_pristine ./example/c1dbg) \
    # 留痕：各补丁的真实 diff、匹配对的全树差异、各二进制摘要。
    # ⚠ 顺序要紧：/src/nocheck 的 example/c1dbg 是编 c1dbg_nocheck 才放进去的**构建期产物**，
    # 必须排在下面这条 diff 之后——否则 c1_pair_diffq.txt 会多出 "Only in …/example: c1dbg" 一行。
    # "匹配对全树只差一处"是这组对照实验成立的前提，留痕里不该有这种杂音。
    && (diff -u /src/pristine/tlcp/conn.go /src/faulty/tlcp/conn.go > /out/fault_injected.diff || true) \
    && (diff -u /src/pristine/tlcp/conn.go /src/lax/tlcp/conn.go > /out/lax_injected.diff || true) \
    && (diff -u /src/pristine/tlcp/conn.go /src/pocraft/tlcp/conn.go > /out/pocraft_client_hook.diff || true) \
    && (diff -u /src/pristine/tlcp/key_agreement.go /src/nlen/tlcp/key_agreement.go > /out/c1_parser_fix.diff || true) \
    && (diff -u /src/pristine/tlcp/key_agreement.go /src/c1/tlcp/key_agreement.go > /out/c1_client_hook.diff || true) \
    && (diff -rq /src/nlen /src/nocheck > /out/c1_pair_diffq.txt || true) \
    && (S=/src/nlen/vendor/github.com/emmansun/gmsm/internal/sm2ec; \
        diff -u $S/sm2p256_asm.go /src/nocheck/vendor/github.com/emmansun/gmsm/internal/sm2ec/sm2p256_asm.go >  /out/c1_matched_pair.diff; \
        diff -u $S/sm2p256.go     /src/nocheck/vendor/github.com/emmansun/gmsm/internal/sm2ec/sm2p256.go     >> /out/c1_matched_pair.diff; \
        true) \
    && mkdir -p /src/nocheck/example/c1dbg && cp /in/c1dbg.go /src/nocheck/example/c1dbg/main.go \
    && (cd /src/nocheck && go build -trimpath -o /out/c1dbg_nocheck ./example/c1dbg) \
    && go version > /out/build_env.txt \
    && (cd /out && sha256sum po_server po_server_faulty po_server_nlen po_server_nocheck keylogpeer c1client c1dbg_pristine c1dbg_nocheck po_server_lax pocraftclient >> build_env.txt)

# ---- 2026-11-02 畸形预主密钥探针（tools/pms_probe/，外部建议 3 / 代码②）----
# 单独一层，放在上面全部构建之后：前面八棵树与十个二进制一个字节都不动（build_env.txt 只追加行）。
#   /src/pmscli    原版 + keylog + PMS hook + hello 剖面 → pmsclient（检查方客户端；main 复用 gotlcp_c1_client.go）
#   /src/vercheck  原版 + 补上 client_version 比对      → po_server_vercheck   （匹配对："版本校验在"）
#   /src/nolen     原版 + 去掉 48 字节长度检查          → po_server_nolencheck （阳性对照："长度校验不在"）
# 原版 po_server 本身就不比对 client_version，因此 ver_* 用例的匹配对是 pristine ↔ vercheck，
# len* 用例的匹配对是 pristine ↔ nolencheck；每对只差 key_agreement.go 里一处（留痕见 pms_*.diff）。
ARG PMSINJECT_SHA256=a0f1783ee1cf5a349161ddd479fca82e4e5447e51f232ce01357efa2ba9e69df
ARG APPLY_PMS_SHA256=00479c706368ae9744ac0400eb241e9bee764838a40d954209cc1d99a7e82f7a
COPY tools/pms_probe/pmsinject.go tools/pms_probe/apply_pms.py /in/
RUN cd /in && echo "${PMSINJECT_SHA256}  pmsinject.go" | sha256sum -c - \
    && echo "${APPLY_PMS_SHA256}  apply_pms.py" | sha256sum -c - \
    && for t in pmscli vercheck nolen; do \
         mkdir -p /src/$t && tar xzf /in/gotlcp-v1.5.0-vendored.tgz -C /src/$t --strip-components=1; \
       done \
    && (cd /src/pmscli/tlcp && patch -p1 --no-backup-if-mismatch < /in/gotlcp-v1.5.0-keylog.patch) \
    && python3 /in/apply_pms.py client /src/pmscli /in/pmsinject.go \
    && python3 /in/apply_hello.py /src/pmscli /in/helloprofile.go \
    && python3 /in/apply_pms.py vercheck   /src/vercheck \
    && python3 /in/apply_pms.py nolencheck /src/nolen \
    && mkdir -p /src/pmscli/example/pmsclient && cp /in/gotlcp_c1_client.go /src/pmscli/example/pmsclient/main.go \
    && (cd /src/pmscli && go build -trimpath -o /out/pmsclient ./example/pmsclient) \
    && for t in vercheck nolen; do \
         mkdir -p /src/$t/example/poserver && cp /in/gotlcp_po_server.go /src/$t/example/poserver/main.go \
         && (cd /src/$t && go build -trimpath -o /out/po_server_$t ./example/poserver); \
       done \
    && mv /out/po_server_nolen /out/po_server_nolencheck \
    && (diff -u /src/pristine/tlcp/key_agreement.go /src/vercheck/tlcp/key_agreement.go > /out/pms_vercheck.diff || true) \
    && (diff -u /src/pristine/tlcp/key_agreement.go /src/nolen/tlcp/key_agreement.go    > /out/pms_nolencheck.diff || true) \
    && (diff -rq -x example /src/pristine /src/vercheck > /out/pms_vercheck_diffq.txt || true) \
    && (diff -rq -x example /src/pristine /src/nolen    > /out/pms_nolencheck_diffq.txt || true) \
    && (diff -u /src/c1/tlcp/key_agreement.go /src/pmscli/tlcp/key_agreement.go > /out/pms_client_hook.diff || true) \
    && (cd /out && sha256sum pmsclient po_server_vercheck po_server_nolencheck >> build_env.txt)

FROM ${BASE_IMAGE}
COPY --from=build /out/ /opt/gotlcp/
COPY docker/tlcp-lab/targets/gotlcp/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh && useradd -r -u 10001 -m target
LABEL org.cryptoimpl.role="target" org.cryptoimpl.impl="gotlcp" org.cryptoimpl.version="v1.5.0"
USER target
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]

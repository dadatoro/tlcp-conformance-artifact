# TLS 1.2 确定性填充用例检查方客户端（计划 A：CVE-2016-2107 对照）。
# 用 go build -overlay 在编译时给标准库 crypto/tls 打 hook，不改 GOROOT。
# Go 版本与 targets/gotlcp 相同（golang:1.25.0-bookworm），make_tls12_overlay.py 的锚点已对 1.25.0 源码核对。
# 产物是静态二进制；用法：docker build ... --output type=local,dest=<dir> 导出，或直接 docker run。
ARG GO_IMAGE=golang:1.25.0-bookworm

FROM ${GO_IMAGE} AS build
ARG APT_MIRROR=
RUN (command -v python3) || ( \
      if [ -n "$APT_MIRROR" ]; then sed -i "s#http://deb.debian.org#${APT_MIRROR}#g" /etc/apt/sources.list.d/debian.sources; fi \
      && apt-get -o Acquire::Retries=5 update && apt-get install -y --no-install-recommends python3 \
      && rm -rf /var/lib/apt/lists/*)
COPY tools/padding_oracle/craft/pocraft.go tools/padding_oracle/craft/make_tls12_overlay.py \
     tools/padding_oracle/craft/tls12_po_craft_client.go /src/
WORKDIR /src
# go.mod 只为让 go build 在模块模式下工作；客户端只用标准库，无外部依赖
RUN go version | tee /src/go_version.txt | grep -q "go1.25.0 " \
    && python3 make_tls12_overlay.py "$(go env GOROOT)" pocraft.go /src/ovl \
    && printf 'module tls12craft\n\ngo 1.25\n' > go.mod \
    && CGO_ENABLED=0 go build -overlay /src/ovl/overlay.json -trimpath -o /out/tls12_po_craft_client tls12_po_craft_client.go \
    && cp /src/go_version.txt /out/ \
    # 构建自检：二进制必须带上 hook（字符串 POCRAFT 来自 pocraft.go 的 trace 输出）
    && grep -q -a "CRYPTOIMPL_PO_CASE" /out/tls12_po_craft_client

FROM scratch AS export
COPY --from=build /out/ /

FROM debian:bookworm-slim
COPY --from=build /out/ /opt/tls12craft/
ENTRYPOINT ["/opt/tls12craft/tls12_po_craft_client"]

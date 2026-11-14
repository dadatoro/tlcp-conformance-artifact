#!/usr/bin/env bash
# build_tongsuo.sh —— 在远端（Kali）编译安装带 NTLS 的 Tongsuo，供 A-P2 采集真实 TLCP 握手。
#
# 为什么要两个版本
# ----------------
# Tongsuo Issue #838（TLCP ECDHE 的 ClientKeyExchange 缺 GB/T 38636-2020 §6.4.5.8
# 规定的 2 字节向量长度前缀）是按 8.5.0-pre2 报的。我们需要：
#   * 一个**确实带该偏差**的版本 → gm10 的“无注入阳性样本”，这是论文外部有效性的关键；
#   * 一个对照版本（8.4.0 stable）→ 回答“这条偏差存在于哪些版本”，
#     若 8.4.0 合规，则阴性基线与阳性样本同源，是最理想的结构。
# 两个版本各自装到独立 prefix，**不碰系统 OpenSSL**。
#
# 用法（在 Kali 上）：
#   bash build_tongsuo.sh 8.5.0-pre2
#   bash build_tongsuo.sh 8.4.0
# 源码包须已存在于 ~/tongsuo/src/ts-<版本>.tgz（github.com 直连被墙，
# 走 codeload.github.com 下载，见 fetch 步骤）。
#
# 纪律：用 rpath 而不是 LD_LIBRARY_PATH。后者要求每条采集命令都记得带环境变量，
# 漏一次就会静默链到系统 OpenSSL——而系统 OpenSSL 不支持 NTLS，
# 表现为“握手失败”这种容易被误读成环境问题的现象。
set -u
VER="${1:?用法: build_tongsuo.sh <版本>，如 8.5.0-pre2}"
SRC="$HOME/tongsuo/src/ts-${VER}.tgz"
BUILD="$HOME/tongsuo/build/${VER}"
PREFIX="$HOME/opt/tongsuo-${VER}"
LOG="$HOME/tongsuo/log/build-${VER}.log"

mkdir -p "$HOME/tongsuo/log" "$HOME/tongsuo/build"
exec > "$LOG" 2>&1
set -x
date

test -f "$SRC" || { echo "FATAL 源码包不存在: $SRC"; exit 2; }
gzip -t "$SRC" || { echo "FATAL 源码包 gzip 校验失败（下载不完整）"; exit 2; }

rm -rf "$BUILD"; mkdir -p "$BUILD"
tar xzf "$SRC" -C "$BUILD" --strip-components=1 || exit 3

cd "$BUILD" || exit 3
# 记录源码的真实身份：tar 包里没有 .git，只能靠 VERSION/NEWS 与目录时间戳
ls VERSION* NEWS* CHANGES* 2>/dev/null | head
cat VERSION 2>/dev/null || true
grep -m3 -n "TONGSUO_VERSION_TEXT\|SHLIB_VERSION" include/openssl/opensslv.h 2>/dev/null || true

./config enable-ntls --prefix="$PREFIX" --openssldir="$PREFIX/ssl" \
         -Wl,-rpath,"$PREFIX/lib" -Wl,-rpath,"$PREFIX/lib64" || exit 4
make -j"$(nproc)" || exit 5
make install_sw || exit 6

date
"$PREFIX/bin/openssl" version -a
echo "=== NTLS 相关编译开关 ==="
"$PREFIX/bin/openssl" version -f | tr ' ' '\n' | grep -i "ntls\|sm2\|sm3\|sm4" || true
echo "=== 套件清单（含 NTLS） ==="
"$PREFIX/bin/openssl" ciphers -v 'ALL' 2>/dev/null | grep -i "SM" || true
echo "BUILD_OK ${VER}"

// helloprofile.go —— 检查方客户端的 ClientHello 剖面开关（由 apply_hello.py 拷入 gotlcp 副本的 tlcp/ 包）。
//
// 环境变量 CRYPTOIMPL_HELLO_PROFILE：
//   gmt0024（默认，未设置即此值）：不改动，按 GM/T 0024—2023 携带扩展（gotlcp v1.5.0 原行为）。
//   strict ：清空全部扩展字段，ClientHello 在 compression_methods 之后闭合，
//            即 GB/T 38636—2020 §6.4.5.2.1 的结构。
// 其他取值直接 panic——宁可失败也不静默按默认值发。
//
// 只决定"发什么"，不决定"连哪个端点用哪种"：那由 harness 在基线握手时选定并记录，
// 探针阶段固定不变，以免把"探针导致的失败"误当成"Hello 被拒"而换剖面重试。
package tlcp

import (
	"fmt"
	"os"
)

func applyHelloProfile(hello *clientHelloMsg) {
	p := os.Getenv("CRYPTOIMPL_HELLO_PROFILE")
	switch p {
	case "", "gmt0024":
		fmt.Fprintln(os.Stderr, "HELLO_PROFILE gmt0024")
	case "strict":
		// handshake_messages.go 的 marshal 中，扩展块只由这 7 个字段决定；
		// 全部为空时 extBytes 为空，不写扩展块长度（v1.5.0 第 320 行 if len(extBytes) > 0）。
		hello.serverName = ""
		hello.trustedAuthorities = nil
		hello.ocspStapling = false
		hello.supportedCurves = nil
		hello.supportedSignatureAlgorithms = nil
		hello.alpnProtocols = nil
		hello.ibsdhClientID = nil
		fmt.Fprintln(os.Stderr, "HELLO_PROFILE strict")
	default:
		panic("CRYPTOIMPL_HELLO_PROFILE 取值非法（应为 gmt0024 或 strict）: " + p)
	}
}

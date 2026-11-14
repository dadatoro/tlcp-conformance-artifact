// pmsinject.go —— 仅用于 tlcp-lab 的检查方客户端副本（绝不进入被测端构建）。
// ECC 套件 ClientKeyExchange：在 SM2 加密之前改写预主密钥，核验接收方是否执行
// GB/T 38636—2020 §6.4.5.8"服务端要检查这个值（client_version）是否跟客户端 hello
// 消息中所发送的值相匹配"，以及 PreMasterSecret 的 48 字节结构（client_version‖random[46]）。
//
// 由环境变量 CRYPTOIMPL_PMS_CASE 选择（未设置或 "none" 时原样返回，客户端行为与原版一致）：
//
//	none       不改（对照组：正常握手）
//	ver_tls12  前两字节改成 0x0303（TLS 1.2 的版本号）
//	ver_zero   前两字节改成 0x0000
//	len47      去掉最后 1 字节（47 字节）
//	len49      末尾追加 1 个随机字节（49 字节）
//
// 改写后的值同时用于我方自己的密钥派生、keylog 的 PMS_CLIENT_RANDOM 行和 SM2 加密——
// 所以"握手成功 / 服务端 Finished 按畸形值重算通过"= 被测端拿这个畸形值派生了密钥。
// 47/49 字节的 SM2Cipher 内容长度为 152/154，仍是 30 81 LL 长形式，不受 gotlcp asn1len 缺陷影响。
//
// 2026-11-02 lab 首跑后补：keylog 补丁只在握手**成功**后写 PMS，被拒的握手因此没有 PMS、判不了回应。
// 设 CRYPTOIMPL_PMS_LOG=<路径> 时，这里在生成当时就追加一行 "PMS_CLIENT_RANDOM <cr> <pms>"，与握手成败无关。
package tlcp

import (
	"fmt"
	"io"
	"os"
)

func pmsInjectHook(pms, clientRandom []byte, rand io.Reader) []byte {
	var out []byte
	switch c := os.Getenv("CRYPTOIMPL_PMS_CASE"); c {
	case "", "none":
		out = pms
	case "ver_tls12":
		pms[0], pms[1] = 0x03, 0x03
		out = pms
	case "ver_zero":
		pms[0], pms[1] = 0x00, 0x00
		out = pms
	case "len47":
		out = pms[:47]
	case "len49":
		b := make([]byte, 1)
		if _, err := io.ReadFull(rand, b); err != nil {
			panic("pmsinject: " + err.Error())
		}
		out = append(append([]byte(nil), pms...), b[0])
	default:
		panic("pmsinject: 未知 CRYPTOIMPL_PMS_CASE=" + c)
	}
	if p := os.Getenv("CRYPTOIMPL_PMS_LOG"); p != "" {
		f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			panic("pmsinject: " + err.Error())
		}
		fmt.Fprintf(f, "PMS_CLIENT_RANDOM %x %x\n", clientRandom, out)
		f.Close()
	}
	return out
}

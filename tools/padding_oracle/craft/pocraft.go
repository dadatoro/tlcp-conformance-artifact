// pocraft.go —— 填充预言机**确定性构造用例**的客户端 hook（注入 gotlcp 独立副本的 tlcp 包）。
//
// 背景（密码学贡献审视 §1.2 / 建议 B）：随机密文探测"有密钥却按无密钥的方式探测"，
// 且按构造查不到宽松填充检查（POODLE-TLS 类：只看长度字节、不看填充内容）——随机密文下
// MAC 必然也错，宽松与严格实现都回 bad_record_mac。检查方作为握手客户端本就持有客户端写密钥，
// 于是在 halfConn.encrypt 的 CBC 分支、加密之前直接改明文尾部，逐类构造确定的畸形记录。
//
// 环境变量 CRYPTOIMPL_PO_CASE（未设置或 none 时与原版逐字节同行为）：
//
//	none        不改（基线：服务端应正常收下）
//	mac         MAC 第 1 字节翻转，填充合法            → 应 bad_record_mac
//	padcontent  填充长度字节正确、填充首字节被改       → 应 bad_record_mac（宽松实现会收下）
//	padlen      填充长度字节改为 0xFF（超出记录长度）  → 应 bad_record_mac
//	padmac      padcontent + mac 同时                → 应 bad_record_mac
//	maxpad      合法的最大填充（≤255，按块对齐）      → 仅记录，不作判定（标准未规定上限处理）
//
// 只改客户端发出的**第一条 ApplicationData(23)** 记录，且整进程只改一次。
// MAC 在填充之前已按原始 payload 计算，改填充不影响 MAC 本身的正确性。
package tlcp

import (
	"errors"
	"fmt"
	"net"
	"os"
)

var poCraftFired bool

// poCraftHook 在 CBC 加密前被调用。record 的尾部 dst 是 payload‖MAC‖padding 的明文。
// 返回（可能变长的）新 record 与新 dst；dst 始终是 record 的尾部。
func poCraftHook(record, dst []byte, macLen, blockSize int) ([]byte, []byte) {
	cs := os.Getenv("CRYPTOIMPL_PO_CASE")
	if cs == "" || cs == "none" || poCraftFired || recordType(record[0]) != recordTypeApplicationData {
		return record, dst
	}
	poCraftFired = true
	padLen := int(dst[len(dst)-1]) // 填充字节数减一（TLS/TLCP 约定：每个填充字节 = 填充长度字节值）
	body := len(dst) - padLen - 1  // payload‖MAC
	head := record[:len(record)-len(dst)]
	tail := append([]byte(nil), dst[:body]...)
	macAt := body - macLen

	// 需要"至少一个非长度字节的填充字节"时，追加一整块填充（仍然合法）
	widen := func() {
		if padLen == 0 {
			padLen += blockSize
		}
	}
	fill := func(v byte, n int) {
		for i := 0; i < n; i++ {
			tail = append(tail, v)
		}
	}
	switch cs {
	case "mac":
		fill(byte(padLen), padLen+1)
		tail[macAt] ^= 0x01
	case "padcontent", "padmac":
		widen()
		fill(byte(padLen), padLen+1)
		tail[body] ^= 0x5A // 最前面的填充字节；最后一字节（长度字节）不动
		if cs == "padmac" {
			tail[macAt] ^= 0x01
		}
	case "padlen":
		fill(byte(padLen), padLen+1)
		if len(tail) >= 256 {
			panic("pocraft: padlen 用例要求记录明文 < 256 字节，0xFF 才一定越界")
		}
		tail[len(tail)-1] = 0xFF
	case "maxpad":
		n := padLen + 1
		for n+blockSize <= 256 {
			n += blockSize
		}
		fill(byte(n-1), n)
	default:
		panic("pocraft: 未知 CRYPTOIMPL_PO_CASE=" + cs)
	}
	if len(tail)%blockSize != 0 {
		panic("pocraft: 构造后明文未按块对齐")
	}
	if os.Getenv("CRYPTOIMPL_PO_TRACE") != "" {
		fmt.Fprintf(os.Stderr, "POCRAFT case=%s body=%d mac=%d padbytes=%d plaintext=%d lastbyte=%02x\n",
			cs, body, macLen, len(tail)-body, len(tail), tail[len(tail)-1])
	}
	record = append(head[:len(head):len(head)], tail...)
	return record, record[len(head):]
}

// PoCraftAlert 从 Read/Write 返回的错误里取出对端的 fatal Alert 码；不是对端 Alert 时 ok=false。
func PoCraftAlert(err error) (code uint8, ok bool) {
	var oe *net.OpError
	if errors.As(err, &oe) && oe.Op == "remote error" {
		var a alert
		if errors.As(oe.Err, &a) {
			return uint8(a), true
		}
	}
	return 0, false
}
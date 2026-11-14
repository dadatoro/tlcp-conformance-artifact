// gotlcp_po_craft_client.go —— 确定性填充用例的**检查方客户端**（lab 用）。
//
// 以 /src/pocraft（原版 + pocraft 客户端 hook）为源树编译；用例由 CRYPTOIMPL_PO_CASE 选择（见 tlcp/pocraft.go）。
// 每次运行 = 一条独立 TCP 连接：握手 → 发一条应用数据（被 hook 改写）→ 观察服务端反应。
//
// 结果行（机器可解析，po_craft.sh 汇总）：
//
//	POCRAFT case=<c> hs=ok|fail resp=<r> close=<k>
//	  resp: alert:<十进制码> | data | eof | timeout | rst | err:<简述>
//	  close: 读到 Alert/EOF 之后，原始 TCP 上的收尾方式 fin | rst | open（2 s 内未关）| n/a
//
// 观测只用本方已持有的材料（客户端写密钥、服务端解密后的 Alert 明文），不涉及时序侧信道。
//
//	gotlcp_po_craft_client -host ts840-ecc -port 15621 -suite ECC_SM4_CBC_SM3 [-sig c,k -enc c,k]
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"time"

	"gitee.com/Trisia/gotlcp/tlcp"
)

func pair(s string) tlcp.Certificate {
	p := strings.SplitN(s, ",", 2)
	c, err := tlcp.LoadX509KeyPair(p[0], p[1])
	if err != nil {
		panic(fmt.Sprintf("load %s: %v", s, err))
	}
	return c
}

// classify 把 Read 的结果归一成 resp 字段
func classify(n int, err error) string {
	if n > 0 {
		return "data"
	}
	if code, ok := tlcp.PoCraftAlert(err); ok {
		return fmt.Sprintf("alert:%d", code)
	}
	var ne net.Error
	switch {
	case err == nil:
		return "data"
	case errors.Is(err, io.EOF):
		return "eof"
	case errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case errors.Is(err, syscall.ECONNRESET):
		return "rst"
	}
	s := strings.ReplaceAll(err.Error(), " ", "_")
	if len(s) > 60 {
		s = s[:60]
	}
	return "err:" + s
}

// tcpClose 在 TLCP 层已出错之后，直接读原始 socket，判断对端怎么收尾
func tcpClose(raw net.Conn) string {
	_ = raw.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 512)
	for {
		_, err := raw.Read(buf)
		if err == nil {
			continue // 对端可能还有残余记录，读干净
		}
		var ne net.Error
		switch {
		case errors.Is(err, io.EOF):
			return "fin"
		case errors.Is(err, syscall.ECONNRESET):
			return "rst"
		case errors.As(err, &ne) && ne.Timeout():
			return "open"
		}
		return "other"
	}
}

func main() {
	host := flag.String("host", "127.0.0.1", "")
	port := flag.Int("port", 0, "")
	sig := flag.String("sig", "", "cert,key（ECDHE 双向认证用）")
	enc := flag.String("enc", "", "cert,key")
	suite := flag.String("suite", "", "客户端限定的套件名")
	wait := flag.Duration("wait", 3*time.Second, "等待服务端反应的时长")
	flag.Parse()
	cs := os.Getenv("CRYPTOIMPL_PO_CASE")
	if cs == "" {
		cs = "none"
	}

	cfg := &tlcp.Config{InsecureSkipVerify: true}
	// 只给 -sig 时只发签名证书：ECC 套件的客户端认证只需签名证书，且部分服务端（如 GmSSL 3.1.1）
	// 按"实体证书 + CA 链"校验客户端证书消息，会把随后的加密证书当 CA 证书拒绝（2026-10-04 实测）。
	// ECDHE 仍须两者都给（GB/T 38636 §6.4.5.8 a）。
	if *sig != "" {
		cfg.Certificates = []tlcp.Certificate{pair(*sig)}
		if *enc != "" {
			cfg.Certificates = append(cfg.Certificates, pair(*enc))
		}
	}
	for _, s := range tlcp.CipherSuites() {
		if s.Name == *suite {
			cfg.CipherSuites = []uint16{s.ID}
		}
	}
	if cfg.CipherSuites == nil {
		panic("unknown suite " + *suite)
	}
	raw, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", *host, *port), 5*time.Second)
	if err != nil {
		fmt.Printf("POCRAFT case=%s hs=fail resp=err:dial close=n/a\n", cs)
		os.Exit(1)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	c := tlcp.Client(raw, cfg)
	if err := c.Handshake(); err != nil {
		fmt.Printf("POCRAFT case=%s hs=fail resp=%s close=n/a\n", cs, classify(0, err))
		os.Exit(1)
	}
	_ = raw.SetDeadline(time.Now().Add(*wait))
	if _, err := c.Write([]byte("GET / HTTP/1.0\r\n\r\n")); err != nil {
		fmt.Printf("POCRAFT case=%s hs=ok resp=%s close=n/a\n", cs, classify(0, err))
		return
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	resp := classify(n, err)
	cl := "n/a"
	if resp != "data" && resp != "timeout" {
		cl = tcpClose(raw)
	}
	fmt.Printf("POCRAFT case=%s hs=ok resp=%s close=%s\n", cs, resp, cl)
}

// gotlcp_po_server.go —— 填充预言机批量试验用的常驻 GoTLCP 服务端。
//
// 与 msverify/remote/gotlcp_keylog_peer.go 的区别：那个只接一条连接就退出，
// 这里循环 accept，每条连接各起一个 goroutine：握手 → 读一次 → 回显 → 关闭。
// keylog 由客户端（Tongsuo s_client -keylogfile）负责写，服务端不写。
//
// 本文件本身不含任何缺陷。阳性对照所需的"故意泄露"放在 fault_inject.patch 里，
// 只打在一份独立的 gotlcp 副本上（见 run_positive_control.sh），不污染阴性对照。
//
//   gotlcp_po_server -port P -sig ssign.crt,ssign.key -enc senc.crt,senc.key
package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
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

func serve(raw net.Conn, cfg *tlcp.Config) {
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	c := tlcp.Server(raw, cfg)
	if err := c.Handshake(); err != nil {
		return
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf) // 被篡改的记录在这里触发 Alert
	if err != nil {
		return
	}
	_, _ = c.Write(buf[:n])
	_ = c.Close()
}

func main() {
	port := flag.Int("port", 0, "")
	// Kali 上与中继同机，默认只听回环；tlcp-lab 容器里中继在 harness，需 -host 0.0.0.0
	host := flag.String("host", "127.0.0.1", "监听地址")
	sig := flag.String("sig", "", "cert,key")
	enc := flag.String("enc", "", "cert,key")
	reqClient := flag.Bool("request-client-cert", false, "ECDHE 分支用：请求但不校验客户端证书")
	flag.Parse()

	cfg := &tlcp.Config{
		Certificates: []tlcp.Certificate{pair(*sig), pair(*enc)},
		ClientAuth:   tlcp.NoClientCert,
	}
	// ECDHE 分支：GoTLCP 服务端会把认证策略自动升为 RequireAndVerifyClientCert（需配 ClientCAs）。
	// 显式设 RequestClientCert 保留"请求客户端证书"但不校验链——这里只关心记录层行为。
	if *reqClient {
		cfg.ClientAuth = tlcp.RequestClientCert
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", *host, *port))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("LISTENING", *port)
	for {
		raw, err := ln.Accept()
		if err != nil {
			continue
		}
		go serve(raw, cfg)
	}
}

// gotlcp_keylog_peer.go —— GoTLCP（已打 KeyLogWriter 补丁）作为服务端或客户端对打一次，
// 并把本端的 keylog 写到文件。用于 msverify 的三实现 keylog 交叉核对。
//
//   server: gotlcp_keylog_peer -mode server -port P -sig ssign.crt,ssign.key -enc senc.crt,senc.key -keylog K
//   client: gotlcp_keylog_peer -mode client -port P -suite ECC_SM4_GCM_SM3 -keylog K [-sig c,k -enc c,k]
package main

import (
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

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

func main() {
	mode := flag.String("mode", "server", "server|client")
	port := flag.Int("port", 0, "")
	sig := flag.String("sig", "", "cert,key")
	enc := flag.String("enc", "", "cert,key")
	suite := flag.String("suite", "", "客户端限定的套件名")
	kl := flag.String("keylog", "", "keylog 输出路径")
	flag.Parse()
	f, err := os.Create(*kl)
	if err != nil {
		panic(err)
	}
	defer f.Close()
	cfg := &tlcp.Config{KeyLogWriter: f, InsecureSkipVerify: true}
	addr := fmt.Sprintf("127.0.0.1:%d", *port)
	if *mode == "server" {
		cfg.Certificates = []tlcp.Certificate{pair(*sig), pair(*enc)}
		// ECDHE 时 GoTLCP 服务端会把认证策略强制升为 RequireAndVerifyClientCert（需配 ClientCAs）；
		// 显式设 RequestClientCert 可保留"请求客户端证书"但不校验链——这里只关心密钥推导。
		cfg.ClientAuth = tlcp.RequestClientCert
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			panic(err)
		}
		raw, err := ln.Accept()
		if err != nil {
			panic(err)
		}
		c := tlcp.Server(raw, cfg)
		if err := c.Handshake(); err != nil {
			fmt.Println("HANDSHAKE_FAIL", err)
			os.Exit(1)
		}
		buf := make([]byte, 256)
		n, _ := c.Read(buf)
		c.Write(buf[:n])
		c.Close()
		fmt.Println("SERVER_OK")
		return
	}
	// ECDHE 要求客户端发送证书（GB/T 38636 §6.4.5.8），客户端模式同样可带签名+加密证书
	// 只给 -sig 时只发签名证书：ECC 套件的客户端认证只需签名证书，且部分服务端（如 GmSSL 3.1.1）
	// 按"实体证书 + CA 链"校验客户端证书消息，会把随后的加密证书当 CA 证书拒绝（2026-10-04 实测）。
	// ECDHE 仍须两者都给（GB/T 38636 §6.4.5.8 a）。
	if *sig != "" {
		cfg.Certificates = []tlcp.Certificate{pair(*sig)}
		if *enc != "" {
			cfg.Certificates = append(cfg.Certificates, pair(*enc))
		}
	}
	for _, cs := range tlcp.CipherSuites() {
		if cs.Name == *suite {
			cfg.CipherSuites = []uint16{cs.ID}
		}
	}
	if *suite != "" && cfg.CipherSuites == nil {
		panic("unknown suite " + *suite)
	}
	c, err := tlcp.Dial("tcp", addr, cfg)
	if err != nil {
		fmt.Println("HANDSHAKE_FAIL", err)
		os.Exit(1)
	}
	c.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	io.Copy(io.Discard, c)
	c.Close()
	fmt.Println("CLIENT_OK")
}

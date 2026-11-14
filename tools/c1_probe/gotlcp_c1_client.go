// gotlcp_c1_client.go —— C₁ 核验探针的**检查方客户端**（lab 用）。
//
// 与 tools/msverify/remote/gotlcp_keylog_peer.go 的两处差异，都是为了 lab：
//   1. 加 -host（原版把地址硬编码成 127.0.0.1，lab 里要连 gotlcp-ecc / ts840-ecc 等容器名）
//   2. 握手成功即判定成功，不再等应用数据往返（Tongsuo 的 s_server 不是所有模式都会关连接，
//      原版在这里 io.Copy 会一直挂着）；应用数据往返只尽力而为，失败不影响结论
// 结果行是机器可解析的 C1RESULT ok|fail，便于 c1.sh 汇总。
//
// 二进制以 /src/c1（keylog 补丁 + c1inject 客户端 hook）为源树编译，
// 由环境变量 CRYPTOIMPL_C1_MODE 选择 C₁ 构造方式（none/offcurve/infinity/order2/order2e）。
//
//	client: gotlcp_c1_client -mode client -host gotlcp-ecc -port 15661 -suite ECC_SM4_CBC_SM3 [-keylog K] [-sig c,k -enc c,k]
//	server: gotlcp_c1_client -mode server -host 127.0.0.1 -port P -sig ssign.crt,ssign.key -enc senc.crt,senc.key
package main

import (
	"flag"
	"fmt"
	"io"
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

func main() {
	mode := flag.String("mode", "client", "server|client")
	host := flag.String("host", "127.0.0.1", "")
	port := flag.Int("port", 0, "")
	sig := flag.String("sig", "", "cert,key")
	enc := flag.String("enc", "", "cert,key")
	suite := flag.String("suite", "", "客户端限定的套件名")
	kl := flag.String("keylog", "", "keylog 输出路径（可选）")
	flag.Parse()

	cfg := &tlcp.Config{InsecureSkipVerify: true}
	if *kl != "" {
		f, err := os.Create(*kl)
		if err != nil {
			panic(err)
		}
		defer f.Close()
		cfg.KeyLogWriter = f
	}
	addr := fmt.Sprintf("%s:%d", *host, *port)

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
			fmt.Println("C1RESULT fail", err)
			os.Exit(1)
		}
		_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 256)
		n, _ := c.Read(buf)
		_, _ = c.Write(buf[:n])
		_ = c.Close()
		fmt.Println("C1RESULT ok")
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
		fmt.Println("C1RESULT fail", err)
		os.Exit(1)
	}
	fmt.Println("C1RESULT ok")
	// 握手已经完成；应用数据往返只尽力而为，超时不影响结论
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = c.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	_, _ = io.Copy(io.Discard, c)
	_ = c.Close()
}

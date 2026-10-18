// tls12_po_craft_client.go —— 确定性填充用例的 TLS 1.2 检查方客户端（计划 A：CVE-2016-2107 对照）。
//
// 与 gotlcp_po_craft_client.go 逐行对应，只把 gotlcp/tlcp 换成标准库 crypto/tls，
// 并去掉 TLCP 双证书参数。必须用 make_tls12_overlay.py 生成的 overlay 构建：
//
//	go build -overlay <out>/overlay.json -o tls12_po_craft_client tls12_po_craft_client.go
//
// 不带 overlay 构建时 tls.PoCraftAlert 不存在，编译直接失败（防止误用未打 hook 的客户端）。
// 输出格式与 TLCP 版相同（POCRAFT case=… hs=… resp=… close=…），judge_craft.py 可直接复用。
package main

import (
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"time"
)

func classify(n int, err error) string {
	if n > 0 {
		return "data"
	}
	if code, ok := tls.PoCraftAlert(err); ok {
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

// tcpClose 在 TLS 层已出错之后，直接读原始 socket，判断对端怎么收尾
func tcpClose(raw net.Conn) string {
	_ = raw.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 512)
	for {
		_, err := raw.Read(buf)
		if err == nil {
			continue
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
	suite := flag.String("suite", "", "客户端限定的套件名（Go 名，如 TLS_RSA_WITH_AES_128_CBC_SHA）")
	wait := flag.Duration("wait", 3*time.Second, "等待服务端反应的时长")
	flag.Parse()
	cs := os.Getenv("CRYPTOIMPL_PO_CASE")
	if cs == "" {
		cs = "none"
	}

	// 只协商 TLS 1.2；被测端每次启动现签自签名证书，检查方不校验（填充用例只看记录层）
	cfg := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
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
	c := tls.Client(raw, cfg)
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

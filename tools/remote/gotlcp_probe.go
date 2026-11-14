// gotlcp_probe —— 用 gotlcp 跑一次 TLCP ECDHE 握手，并把双向字节流录下来。
//
// 存在的理由：Tongsuo 的 ECDHE ClientKeyExchange 缺 GB/T 38636-2020 §6.4.5.8
// 规定的 2 字节向量长度前缀（Issue #838），而且它的服务端会**拒收**合规的 71 字节
// 编码，所以 Tongsuo 侧根本产不出合规样本。gotlcp 提供了显式开关
// ClientECDHEParamsAsVector，是目前唯一能产出真实（非合成）合规字节的实现。
//
//	go run . -mode both -pki <dir> -out <prefix>
//
// 录制方式说明：本沙箱里 tcpdump 没有 cap_net_raw，抓不了包，所以用**进程内中继**
// 代替 dumpcap：客户端连到中继，中继转发给真实的 gotlcp 服务端，并把两个方向的
// 字节与时间戳落成 JSON，再由 Python 侧用项目自己的 PcapWriter 合成 classic pcap。
// 落盘的握手字节是 gotlcp 真实产生的，只有 TCP/IP 封装是合成的——这一点必须在
// ground_truth 的 provenance 里如实写明，不能含糊成 "dumpcap 采集"。
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"gitee.com/Trisia/gotlcp/tlcp"
	"github.com/emmansun/gmsm/smx509"
)

type rec struct {
	FromClient bool    `json:"from_client"`
	TS         float64 `json:"ts"`
	Hex        string  `json:"hex"`
}

type recorder struct {
	mu   sync.Mutex
	recs []rec
}

func (r *recorder) add(fromClient bool, b []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.recs = append(r.recs, rec{
		FromClient: fromClient,
		TS:         float64(time.Now().UnixNano()) / 1e9,
		Hex:        fmt.Sprintf("%x", b),
	})
}

func loadPair(dir, name string) tlcp.Certificate {
	c, err := os.ReadFile(filepath.Join(dir, name+".crt"))
	must(err)
	k, err := os.ReadFile(filepath.Join(dir, name+".key"))
	must(err)
	pair, err := tlcp.X509KeyPair(c, k)
	must(err)
	return pair
}

func loadPool(dir, name string) *smx509.CertPool {
	p, err := os.ReadFile(filepath.Join(dir, name+".crt"))
	must(err)
	cert, err := smx509.ParseCertificatePEM(p)
	must(err)
	pool := smx509.NewCertPool()
	pool.AddCert(cert)
	return pool
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

// 中继：客户端 <-> 中继 <-> 服务端，逐段记录并原样转发。
func relay(listenAddr, upstreamAddr string, r *recorder, done chan<- struct{}) {
	ln, err := net.Listen("tcp", listenAddr)
	must(err)
	go func() {
		defer close(done)
		down, err := ln.Accept()
		if err != nil {
			return
		}
		up, err := net.Dial("tcp", upstreamAddr)
		if err != nil {
			return
		}
		var wg sync.WaitGroup
		wg.Add(2)
		pipe := func(dst io.Writer, src io.Reader, fromClient bool) {
			defer wg.Done()
			buf := make([]byte, 32*1024)
			for {
				n, err := src.Read(buf)
				if n > 0 {
					chunk := make([]byte, n)
					copy(chunk, buf[:n])
					r.add(fromClient, chunk)
					if _, werr := dst.Write(chunk); werr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}
		go pipe(up, down, true)
		go pipe(down, up, false)
		wg.Wait()
		_ = down.Close()
		_ = up.Close()
	}()
}

func main() {
	pki := flag.String("pki", "", "PKI 目录（含 sca/ssign/senc/cca/csign/cenc 的 .crt/.key）")
	out := flag.String("out", "/tmp/gotlcp_stream.json", "录制输出（JSON）")
	asVector := flag.Bool("as-vector", true,
		"ClientECDHEParamsAsVector：true=71 字节合规编码，false=69 字节裸结构（复现 Tongsuo #838）")
	suite := flag.String("suite", "gcm", "gcm | cbc")
	kx := flag.String("kx", "ecdhe", "ecdhe | ecc —— 密钥交换分支")
	flag.Parse()
	if *pki == "" {
		panic("需要 -pki")
	}

	// 四种组合：{ecdhe, ecc} × {gcm, cbc}。
	//
	// ECC 分支值得单独采，理由不是"多一个套件"：GB/T 38636 §6.4.5.8 给 ECC 分支
	// 规定的是 ECCEncryptedPreMasterSecret<0..2^16-1>，**同样是带 u16 前缀的向量**，
	// 而 Tongsuo 在 ECC 分支上是**合规**的（`00 9c|30 81 99…`）、只在 ECDHE 上缺前缀。
	// 采下 gotlcp 的 ECC 分支，就能回答"这种一对一错是否也出现在第二个实现上"——
	// 这是判断 #838 属局部实现疏忽还是共性理解偏差的直接证据。
	// ⚠ 注意 ECC 分支下 -as-vector 无意义（该开关只作用于 ClientECDHEParams）。
	var cs uint16
	switch *kx + "/" + *suite {
	case "ecdhe/gcm":
		cs = tlcp.ECDHE_SM4_GCM_SM3
	case "ecdhe/cbc":
		cs = tlcp.ECDHE_SM4_CBC_SM3
	case "ecc/gcm":
		cs = tlcp.ECC_SM4_GCM_SM3
	case "ecc/cbc":
		cs = tlcp.ECC_SM4_CBC_SM3
	default:
		panic("不支持的组合：-kx 取 ecdhe|ecc，-suite 取 gcm|cbc")
	}

	// ---- 服务端（真实 gotlcp）----
	srvCfg := &tlcp.Config{
		Certificates: []tlcp.Certificate{loadPair(*pki, "ssign"), loadPair(*pki, "senc")},
		ClientAuth:   tlcp.RequireAndVerifyClientCert,
		ClientCAs:    loadPool(*pki, "cca"),
		CipherSuites: []uint16{cs},
	}
	ln, err := tlcp.Listen("tcp", "127.0.0.1:18451", srvCfg)
	must(err)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 512)
		n, err := conn.Read(buf)
		if err != nil {
			fmt.Printf("[服务端] 读失败：%v\n", err)
			return
		}
		if _, err := conn.Write(buf[:n]); err != nil {
			fmt.Printf("[服务端] 写失败：%v\n", err)
		}
	}()

	// ---- 中继（录制）----
	r := &recorder{}
	relayDone := make(chan struct{})
	relay("127.0.0.1:18450", "127.0.0.1:18451", r, relayDone)
	time.Sleep(300 * time.Millisecond)

	// ---- 客户端（真实 gotlcp）----
	cliCfg := &tlcp.Config{
		RootCAs:      loadPool(*pki, "sca"),
		Certificates: []tlcp.Certificate{loadPair(*pki, "csign"), loadPair(*pki, "cenc")},
		CipherSuites: []uint16{cs},
	}
	cliCfg.ClientECDHEParamsAsVector = *asVector

	conn, err := tlcp.Dial("tcp", "127.0.0.1:18450", cliCfg)
	must(err)
	_, err = conn.Write([]byte("Hello Go TLCP!"))
	must(err)
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		// 握手已经完成（Dial 返回即代表完成），回显失败不影响样本：
		// 我们要的握手字节已经录下来了。只记录、不中断。
		fmt.Printf("回显读取失败（不影响握手样本）：%v\n", err)
	} else {
		fmt.Printf("握手成功，回显 %q\n", buf[:n])
	}
	st := conn.ConnectionState()
	// ECC 分支不打印 as-vector：该开关只作用于 ClientECDHEParams，
	// 在 ECC 分支下恒无效果。照打会让日志读起来像"设了但没生效"，
	// 进而让人怀疑样本本身——采集日志是要写进 provenance 的，不能有这种歧义。
	if *kx == "ecdhe" {
		fmt.Printf("版本=0x%04x 套件=0x%04x kx=ECDHE ClientECDHEParamsAsVector=%v\n",
			st.Version, st.CipherSuite, *asVector)
	} else {
		fmt.Printf("版本=0x%04x 套件=0x%04x kx=ECC（as-vector 不适用）\n",
			st.Version, st.CipherSuite)
	}
	_ = conn.Close()

	select {
	case <-relayDone:
	case <-time.After(2 * time.Second):
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	f, err := os.Create(*out)
	must(err)
	defer f.Close()
	must(json.NewEncoder(f).Encode(r.recs))
	fmt.Printf("已录制 %d 段，写入 %s\n", len(r.recs), *out)
}

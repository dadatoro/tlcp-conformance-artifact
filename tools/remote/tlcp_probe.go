// tlcp_probe —— TLCP 主动探测器：连接远端站点，录制真实握手字节。
//
// 与 gotlcp_probe.go 的分工
// ------------------------
// gotlcp_probe 是**实验室装置**：本地起服务端、本地起客户端、进程内中继录制，
// 用来在受控条件下产出特定形态的字节（如 -as-vector 开关对照）。
// 本工具是**测量装置**：只做客户端，连真实的远端站点，录下对方怎么应答。
// 两者不共用代码路径是刻意的——测量工具必须尽量像一个普通客户端，
// 不能带任何为造样本而加的开关。
//
// 采集边界（与《TLCP 测量伦理与数据集规范》一致，采集前必须先读那份文档）
// ----------------------------------------------------------------------
//   · 每个目标**只建立一次连接**，完成握手后立即关闭，不发送任何应用层数据；
//   · **不做任何探测性或诱导性请求**：不降级重试、不遍历套件、不畸形输入；
//   · 超时短、并发低，默认串行，避免对目标造成任何可感知负载；
//   · 不做客户端认证（不持有也不提交任何证书）。
//
// 为什么必须 InsecureSkipVerify
// -----------------------------
// 我们没有、也不应该去凑齐各家国密 CA 的根证书；本方法的判定**本来就不验签**
// （U15 已声明这条边界）。这里跳过验证只是为了让握手继续走完、把字节拿到手，
// **不构成对该站点证书有效性的任何结论**。证书链本身作为事实进入判定，
// 由 C/G 组规则按条款判定——那才是结论的来源。
//
// 失败必须分类，不能只记"失败"
// ----------------------------
// 测量论文里，"连不上"的**原因分布**本身就是结果：不支持 TLCP、只支持 RFC 8998、
// 端口不通、证书链异常、套件不匹配，含义完全不同。混成一个"失败"计数，
// 就等于把最有信息量的部分扔掉了。
//
// 为什么限速下限是硬编码而不是默认值（2026-09-26 补）
// --------------------------------------------------
// 课题负责人已决定：**不事先报备、从普通宽带出口采集**。
// 这个决定是正当的——单次连接、不发应用层数据、不做任何验证性探测，
// 行为与一次普通访问无异。但它同时意味着：伦理上的全部重量都压在
// 那几条行为约束上，**不再有"已报备"这层兜底**。
//
// 于是"默认 1.5 s + 注释写着勿调小"这种写法不够了。它与本项目反复
// 批评的失效模式是同一类：**纪律写在注释里，而注释拦不住任何人**
// ——赶进度的深夜、或者换个人来跑，`-pause 50ms` 敲下去不会有任何阻力。
// 现在改为：低于 MinPause 直接拒绝启动，并且**不提供绕过开关**。
// 没有开关这件事是刻意的：一个 `-i-know-what-im-doing` 标志等于没有约束。
// 要真正提速只能改源码，那是一次需要写进 commit 的、留痕的决定。
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"gitee.com/Trisia/gotlcp/tlcp"
)

// 采集边界的**机械下限**。这些不是默认值，是拒绝启动的阈值。
const (
	// MinPause 目标之间的最小间隔。1.5 s 的来历：它使单目标速率远低于
	// 任何一条常见的"扫描行为"判定线，且 1000 个目标约 25 分钟，
	// 对本研究的规模而言没有任何提速的必要——换言之，调小它不会换来
	// 值得一提的收益，只会换来风险，所以直接不允许。
	MinPause = 1500 * time.Millisecond
	// MaxTimeout 单次连接与握手的超时上限。长超时会让我们的连接在对端
	// 挂得更久，占用它的资源；这与"尽量像一次普通访问"相悖。
	MaxTimeout = 15 * time.Second
)

// 录制一个方向的字节段。与 gen_gotlcp_sample.py 消费的格式保持一致，
// 这样真实采集与实验室采集能走同一条入库流水线。
type seg struct {
	TS         float64 `json:"ts"`
	FromClient bool    `json:"from_client"`
	Hex        string  `json:"hex"`
}

// recordConn 包住 net.Conn，把两个方向的字节原样录下来。
// 录制发生在 TLS 记录层**之下**，所以拿到的是链路上的真实字节。
type recordConn struct {
	net.Conn
	segs  *[]seg
	start time.Time
}

func (c *recordConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		*c.segs = append(*c.segs, seg{
			TS:         c.start.Add(time.Since(c.start)).Sub(time.Unix(0, 0)).Seconds(),
			FromClient: false,
			Hex:        hex.EncodeToString(b[:n]),
		})
	}
	return n, err
}

func (c *recordConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if n > 0 {
		*c.segs = append(*c.segs, seg{
			TS:         c.start.Add(time.Since(c.start)).Sub(time.Unix(0, 0)).Seconds(),
			FromClient: true,
			Hex:        hex.EncodeToString(b[:n]),
		})
	}
	return n, err
}

// classify 把握手失败归因到可解释的类别。
// 归因依据是 gotlcp/标准库返回的错误文本——**这是启发式的**，
// 论文里必须如实说明，不能当成权威判定。
func classify(err error) string {
	if err == nil {
		return "ok"
	}
	// 解析失败先于超时判定。*net.DNSError 自己就实现了 net.Error，
	// 其 Timeout() 在解析超时时为 true——若先查 Timeout，
	// 一部分 DNS 失败会被误报成"对端超时"，而它们根本没到过对端。
	// 2026-09-26 试水中就有 2 例这样落进 timeout。用类型判定而非文本匹配，
	// 因为这一类**可以**被精确识别，不该退回启发式。
	var de *net.DNSError
	if errors.As(err, &de) {
		return "dns_error"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	s := strings.ToLower(err.Error())
	switch {
	// DNS 解析失败必须**单列**，不能落进 other。
	//
	// 2026-09-26 试水实测：200 个目标里 73 个死在解析上，其中 71 个被归进 other。
	// 这是最坏的一种错分——`other` 是"没匹配上任何模式"的兜底桶，内部笔记 §4.1
	// 已点名它是整份测量最大的不确定来源；把一批**连 SYN 都没发出去**的目标
	// 混进去，等于让一个纯粹的清单口径问题伪装成"探测器遇到了难以归类的异常"。
	//
	// 归类上的区别是实质性的：dns_error 意味着**该目标从未被探测**，
	// 它既不能算作"不支持 TLCP"，也不属于任何一类对端行为。
	// 渗透率的分母必须把它单独剔出来说明（见 resolve_targets.py）。
	case strings.Contains(s, "no such host"),
		strings.Contains(s, "server misbehaving"),
		strings.Contains(s, "dns"):
		return "dns_error"
	case strings.Contains(s, "connection refused"):
		return "conn_refused"
	case strings.Contains(s, "no route"), strings.Contains(s, "network is unreachable"):
		return "unreachable"
	case strings.Contains(s, "reset by peer"):
		return "conn_reset"
	// 对端**明确回了版本不支持**——这是"不支持 TLCP"最干净的一个信号，
	// 比 tls_alert 更明确（后者还可能是套件不匹配）。试水 200 个里有 25 例，
	// 此前全数落在 other 里，而 other 不是一个有含义的类别。
	// 渗透率的"不支持"一栏主要由这一类构成，必须能单独计数。
	case strings.Contains(s, "protocol version not supported"),
		strings.Contains(s, "protocol version"):
		return "version_unsupported"
	case strings.Contains(s, "handshake failure"), strings.Contains(s, "alert"):
		return "tls_alert"          // 对端明确拒绝：多为不支持 TLCP 或套件不匹配
	case strings.Contains(s, "cipher"), strings.Contains(s, "suite"):
		return "suite_mismatch"
	case strings.Contains(s, "certificate"), strings.Contains(s, "x509"):
		return "cert_error"
	case strings.Contains(s, "eof"):
		return "eof"               // 常见于对端是 TLS 而非 TLCP，读到非预期字节即断
	default:
		return "other"
	}
}

type result struct {
	Target    string  `json:"target"`
	Outcome   string  `json:"outcome"`
	Err       string  `json:"err,omitempty"`
	Version   string  `json:"version,omitempty"`
	Suite     string  `json:"suite,omitempty"`
	Segs      int     `json:"segments"`
	Bytes     int     `json:"bytes"`
	Stream    string  `json:"stream,omitempty"`
	ProbedAt  string  `json:"probed_at"`
	TargetKey string  `json:"target_key"` // 目标标识的哈希，用于匿名化呈现
	Elapsed   float64 `json:"elapsed_s"`
}

func probe(target string, timeout time.Duration, outDir string) result {
	now := time.Now()
	// 目标哈希：论文与数据集里默认只出现它，原始域名单独保管。
	// 聚合化/匿名化是采集规范的硬要求，不是事后再补的处理。
	h := sha256.Sum256([]byte(target))
	r := result{
		Target:    target,
		TargetKey: hex.EncodeToString(h[:])[:16],
		ProbedAt:  now.UTC().Format(time.RFC3339),
	}

	var segs []seg
	d := net.Dialer{Timeout: timeout}
	raw, err := d.Dial("tcp", target)
	if err != nil {
		r.Outcome, r.Err = classify(err), err.Error()
		r.Elapsed = time.Since(now).Seconds()
		return r
	}
	_ = raw.SetDeadline(time.Now().Add(timeout))
	rc := &recordConn{Conn: raw, segs: &segs, start: now}

	// 不提交客户端证书、不验证对端证书链（理由见文件头）。
	// CipherSuites 留空 = 用库的默认全集，**刻意不指定**：
	// 指定套件等于替站点做选择，测到的就不是它的真实偏好了。
	cfg := &tlcp.Config{InsecureSkipVerify: true}
	conn := tlcp.Client(rc, cfg)
	err = conn.Handshake()
	r.Elapsed = time.Since(now).Seconds()
	if err != nil {
		r.Outcome, r.Err = classify(err), err.Error()
	} else {
		st := conn.ConnectionState()
		r.Outcome = "ok"
		r.Version = fmt.Sprintf("0x%04x", st.Version)
		r.Suite = fmt.Sprintf("0x%04x", st.CipherSuite)
	}
	_ = conn.Close()

	for _, s := range segs {
		r.Bytes += len(s.Hex) / 2
	}
	r.Segs = len(segs)

	// 握手字节哪怕失败也值得留存：失败样本同样是测量结果，
	// 而且"对端回了什么才导致失败"往往比失败本身更有信息量。
	if len(segs) > 0 && outDir != "" {
		_ = os.MkdirAll(outDir, 0o755)
		p := fmt.Sprintf("%s/%s_stream.json", outDir, r.TargetKey)
		if b, e := json.MarshalIndent(segs, "", " "); e == nil {
			if os.WriteFile(p, b, 0o644) == nil {
				r.Stream = p
			}
		}
	}
	return r
}

func main() {
	targets := flag.String("targets", "", "目标清单文件，每行一个 host:port（# 开头为注释）")
	one := flag.String("target", "", "单个目标 host:port")
	outDir := flag.String("out-dir", "/tmp/tlcp_probe", "握手字节流输出目录")
	resOut := flag.String("result", "/tmp/tlcp_probe/results.json", "探测结果汇总")
	timeout := flag.Duration("timeout", 8*time.Second, "单次连接与握手超时")
	pause := flag.Duration("pause", 1500*time.Millisecond, "目标之间的间隔（限速，不得低于 1.5s）")
	keymap := flag.String("keymap", "", "目标明文↔target_key 对照表输出路径（**单独保管，不得入库**）；留空则不写")
	flag.Parse()

	// 采集边界的机械执行。放在读目标清单**之前**：参数不合规时一个包都不该发。
	if *pause < MinPause {
		fmt.Fprintf(os.Stderr,
			"拒绝启动：-pause=%v 低于硬下限 %v。\n"+
				"本工具不提供绕过开关——见文件头『为什么限速下限是硬编码』。\n"+
				"本研究规模下调小它不会换来值得一提的收益，只会换来风险。\n",
			*pause, MinPause)
		os.Exit(2)
	}
	if *timeout > MaxTimeout {
		fmt.Fprintf(os.Stderr,
			"拒绝启动：-timeout=%v 超过上限 %v（长超时会让连接在对端多挂一会儿）。\n",
			*timeout, MaxTimeout)
		os.Exit(2)
	}

	var list []string
	if *one != "" {
		list = append(list, *one)
	}
	if *targets != "" {
		b, err := os.ReadFile(*targets)
		if err != nil {
			fmt.Fprintln(os.Stderr, "读取目标清单失败：", err)
			os.Exit(1)
		}
		for _, ln := range strings.Split(string(b), "\n") {
			ln = strings.TrimSpace(ln)
			if ln == "" || strings.HasPrefix(ln, "#") {
				continue
			}
			if !strings.Contains(ln, ":") {
				ln += ":443"
			}
			list = append(list, ln)
		}
	}
	if len(list) == 0 {
		fmt.Fprintln(os.Stderr, "需要 -target 或 -targets")
		os.Exit(1)
	}

	var results []result
	tally := map[string]int{}
	for i, t := range list {
		if i > 0 {
			time.Sleep(*pause)                 // 串行 + 限速：见文件头的采集边界
		}
		r := probe(t, *timeout, *outDir)
		results = append(results, r)
		tally[r.Outcome]++
		if r.Outcome == "ok" {
			fmt.Printf("[%3d/%d] %-40s ok   版本=%s 套件=%s  %d 段/%d 字节\n",
				i+1, len(list), t, r.Version, r.Suite, r.Segs, r.Bytes)
		} else {
			fmt.Printf("[%3d/%d] %-40s %-14s %s\n",
				i+1, len(list), t, r.Outcome, truncate(r.Err, 60))
		}
	}

	// 结果落盘。**明文目标不进 results.json**。
	//
	// 课题负责人已决定：真实站点原始 pcap 不公开、按学术用途申请提供。
	// 那就意味着这批数据迟早会被打包发给某个申请者——而只要明文 `target`
	// 还留在 results.json 里，就一定会有某一次连同域名一起发出去。
	// 规范 §3 要求"原始域名清单单独保管、不进入数据集/论文/版本库"，
	// 这里把它做成物理分离：主结果只带 target_key，明文对照表要另外
	// 显式指定 -keymap 才会写出，且写的是一个独立文件，便于单独保管。
	pub := make([]result, len(results))
	copy(pub, results)
	for i := range pub {
		pub[i].Target = "" // 主结果里只留 target_key
	}
	if b, err := json.MarshalIndent(pub, "", " "); err == nil {
		_ = os.MkdirAll(dirOf(*resOut), 0o755)
		_ = os.WriteFile(*resOut, b, 0o644)
	}
	if *keymap != "" {
		m := make(map[string]string, len(results))
		for _, r := range results {
			m[r.TargetKey] = r.Target
		}
		if b, err := json.MarshalIndent(m, "", " "); err == nil {
			_ = os.MkdirAll(dirOf(*keymap), 0o755)
			// 0600：这份文件是全套匿名化里唯一能反推身份的东西
			_ = os.WriteFile(*keymap, b, 0o600)
			fmt.Printf("⚠ 明文对照表已写入 %s —— 单独保管，不得入库、不得随数据集分发\n",
				*keymap)
		}
	}
	fmt.Printf("\n结果分布：")
	for k, v := range tally {
		fmt.Printf(" %s=%d", k, v)
	}
	fmt.Printf("\n汇总写入 %s\n", *resOut)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func dirOf(p string) string {
	if i := strings.LastIndex(p, "/"); i > 0 {
		return p[:i]
	}
	return "."
}

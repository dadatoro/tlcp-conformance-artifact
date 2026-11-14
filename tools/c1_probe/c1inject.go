// c1inject.go —— 仅用于 tlcp-lab 的检查方客户端副本（绝不进入被测端构建）。
// 在 ECC 分支 ClientKeyExchange 的 SM2 密文里替换 C₁，用于核验接收方是否执行
// GB/T 32918.4 解密第一步"验证 C₁ 满足曲线方程 y² = x³ + ax + b"。
//
// 由环境变量 CRYPTOIMPL_C1_MODE 选择（未设置或 "none" 时原样返回，客户端行为与原版一致）：
//
//	none      不改（对照组：正常握手）
//	offcurve  C₁ 的 y 坐标最低位翻转 → 点不在 SM2 曲线上（x 不变，仍 < p）
//	infinity  C₁ 换成 (0,0)——gmsm 把 (0,0) **当作无穷远点**，根本没走到曲线校验
//	order2    C₁ 换成 2 阶点 (x₀, 0)
//	order2e   同上 C₁，但按"d 为偶数"构造 C₂、C₃（见下）
//
// 为什么 order2 能把判据变成"握手能否成功"：
//
//	(x₀, 0) 不在 SM2 曲线上，但标量乘公式只用 a、不用 b，所以只要实现**不校验**点，
//	它就会照常算 d·C₁——等价于在 E′ : y² = x³ + ax + b′（b′ = −(x₀³ + a·x₀)）上算。
//	(x₀, 0) 在 E′ 上 y = 0，故阶为 2，于是：
//	    d 为奇数 → d·C₁ = (x₀, 0)          → 共享点可预测 → C₂、C₃ 可算对 → 握手成功
//	    d 为偶数 → d·C₁ = 无穷远点         → gmsm 编码成单字节 0x00，x₂‖y₂ 变成空串
//	检查方据此把 C₂、C₃ 算对，接收方**只需不校验点**就会成功完成握手。走到 C₃ 比对这一步
//	才发现失败，说明它其实校验了点（offcurve/infinity 两个模式分不出这一点，见交接文档 §2）。
//
// order2 与 order2e 发出的 C₁ 完全相同，只差"假设的共享点"，因此一次连接用不了两种：
// 先试 order2，失败再重连试 order2e，两者都失败才判"接收方校验了 C₁"。同时这也顺带
// 暴露了服务端私钥 d 的奇偶性。
//
// 密文结构（GM/T 0009 ASN.1）：SEQUENCE { INTEGER x, INTEGER y, OCTET STRING C3, OCTET STRING C2 }
package tlcp

import (
	"encoding/hex"
	"math/big"
	"os"
	"strconv"

	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/sm3"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// order2X0 返回 2 阶点的 x 坐标。默认取 SM3("CRYPTOIMPL-C1-ORDER2")——确定性、可独立复现；
// 可用 CRYPTOIMPL_C1_X0（十六进制）覆盖，用于换点复测。
func order2X0() *big.Int {
	if s := os.Getenv("CRYPTOIMPL_C1_X0"); s != "" {
		s = trim0x(s)
		v, ok := new(big.Int).SetString(s, 16)
		if !ok {
			panic("c1inject: CRYPTOIMPL_C1_X0 不是十六进制整数")
		}
		return v
	}
	h := sm3.Sum([]byte("CRYPTOIMPL-C1-ORDER2"))
	return new(big.Int).SetBytes(h[:])
}

func trim0x(s string) string {
	if len(s) > 2 && (s[:2] == "0x" || s[:2] == "0X") {
		return s[2:]
	}
	return s
}

// fakeC2C3 由"接收方会算出的共享点" shared（x₂‖y₂，无穷远点则为空串）反算 C₂、C₃。
// 三处算式与 gmsm internal/sm2 的 Decrypt 逐句对齐，t 直接调用接收方同一个 sm3.Kdf，
// 以保证逐字节一致（否则差一个字节就会被误判成"校验了 C₁"）。
func fakeC2C3(shared, pms []byte) (c2, c3 []byte) {
	t := sm3.Kdf(shared, len(pms))
	c2 = make([]byte, len(pms))
	for i := range pms {
		c2[i] = pms[i] ^ t[i]
	}
	md := sm3.New()
	md.Write(shared[:len(shared)/2])
	md.Write(pms)
	md.Write(shared[len(shared)/2:])
	return c2, md.Sum(nil)
}

func c1InjectHook(der, pms []byte) []byte {
	mode := os.Getenv("CRYPTOIMPL_C1_MODE")
	if mode == "" || mode == "none" {
		return der
	}
	in := cryptobyte.String(der)
	var seq cryptobyte.String
	x, y := new(big.Int), new(big.Int)
	var c3, c2 []byte
	if !in.ReadASN1(&seq, cbasn1.SEQUENCE) || !seq.ReadASN1Integer(x) || !seq.ReadASN1Integer(y) ||
		!seq.ReadASN1Bytes(&c3, cbasn1.OCTET_STRING) || !seq.ReadASN1Bytes(&c2, cbasn1.OCTET_STRING) {
		panic("c1inject: 无法解析 SM2 密文 ASN.1")
	}
	switch mode {
	case "offcurve":
		y.SetBit(y, 0, y.Bit(0)^1)
	case "infinity":
		x.SetInt64(0)
		y.SetInt64(0)
	case "order2", "order2e":
		x = order2X0()
		if x.Sign() == 0 || x.Cmp(sm2.P256().Params().P) >= 0 {
			panic("c1inject: x₀ 必须满足 0 < x₀ < p")
		}
		y.SetInt64(0)
		var shared []byte
		if mode == "order2" {
			shared = make([]byte, 64) // x₂‖y₂，y₂ = 0
			x.FillBytes(shared[:32])
		} else {
			shared = []byte{} // d 偶：d·C₁ 为无穷远点，gmsm 编码成单字节 0x00，x₂‖y₂ 为空串
		}
		c2, c3 = fakeC2C3(shared, pms)
		if os.Getenv("CRYPTOIMPL_C1_TRACE") != "" {
			fprintTrace(mode, x, shared)
		}
	default:
		panic("c1inject: 未知 CRYPTOIMPL_C1_MODE=" + mode)
	}
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1BigInt(x)
		b.AddASN1BigInt(y)
		b.AddASN1OctetString(c3)
		b.AddASN1OctetString(c2)
	})
	out, err := b.Bytes()
	if err != nil {
		panic(err)
	}
	return out
}

func fprintTrace(mode string, x *big.Int, shared []byte) {
	buf := make([]byte, 32)
	x.FillBytes(buf)
	os.Stderr.WriteString("c1inject: mode=" + mode + " x0=" + hex.EncodeToString(buf) +
		" |shared|=" + strconv.Itoa(len(shared)) + "\n")
}

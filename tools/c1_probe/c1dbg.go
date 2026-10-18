// c1dbg —— 反查专用：不走握手，直接对 gmsm 的 C₁ 解密路径做单步核对。
//
//	c1dbg <d_hex> <x0_hex> <pms_hex> [assumed]
//
// 默认用**实现自己算出来的共享点**构造 C₂、C₃ 再调 Decrypt（构造正确性自证）；
// assumed 则强制按"d 为奇数 → 共享点 = (x₀,0)"构造。
//
// 三、四行：同一份内容分别套三种 SEQUENCE 头，用来查 gotlcp 的
// `length := 3 + int(cipher[2])` 与 gmsm 的严格解析各自接受哪些：
//
//	short  30 7A          最小 DER（内容 < 128 时的规范形式）
//	long1  30 81 7A       非最小长形式（gotlcp 期望的形式）
//	long2  30 82 00 7A    非最小长形式，且使 len(cipher) < 3+cipher[2]
package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math/big"
	"os"

	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/sm3"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// sharedFromAffine 复现 gmsm `C2.Bytes()[1:]`：无穷远点 → 空串，否则 x₂‖y₂。
func sharedFromAffine(x, y *big.Int) []byte {
	if x.Sign() == 0 && y.Sign() == 0 {
		return []byte{}
	}
	out := make([]byte, 64)
	x.FillBytes(out[:32])
	y.FillBytes(out[32:])
	return out
}

func c2c3(shared, pms []byte) (c2, c3 []byte) {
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

func main() {
	d, ok1 := new(big.Int).SetString(os.Args[1], 16)
	var x0 *big.Int
	var ok2 bool
	if os.Args[2] == "default" {
		// 与 c1inject.go 的 order2X0() 同一个默认值：SM3("CRYPTOIMPL-C1-ORDER2")
		h := sm3.Sum([]byte("CRYPTOIMPL-C1-ORDER2"))
		x0, ok2 = new(big.Int).SetBytes(h[:]), true
	} else {
		x0, ok2 = new(big.Int).SetString(os.Args[2], 16)
	}
	if !ok1 || !ok2 {
		panic("参数应为十六进制（x0 可写 default）")
	}
	pms := mustHex(os.Args[3])
	assumed := len(os.Args) > 4
	c := sm2.P256()
	priv, err := sm2.NewPrivateKeyFromInt(d)
	if err != nil {
		panic(err)
	}

	par := "偶"
	if d.Bit(0) == 1 {
		par = "奇"
	}
	fmt.Printf("d=%s…(d 为%s)\n", d.Text(16)[:8], par)
	sx, sy := c.ScalarMult(x0, big.NewInt(0), d.Bytes())
	shared := sharedFromAffine(sx, sy)
	fmt.Printf("实现: d·C1=(%x,%x) → |shared|=%d\n", sx, sy, len(shared))
	if assumed {
		shared = make([]byte, 64)
		x0.FillBytes(shared[:32])
		fmt.Printf("假设: 共享点=(x0,0)\n")
	}

	c2, c3 := c2c3(shared, pms)
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1BigInt(x0)
		b.AddASN1BigInt(big.NewInt(0))
		b.AddASN1OctetString(c3)
		b.AddASN1OctetString(c2)
	})
	der, err := b.Bytes()
	if err != nil {
		panic(err)
	}
	// cryptobyte 用最小形式，故 der[1] 就是内容长度（内容 < 128）
	inner := der[2:]
	n := byte(len(inner))
	fmt.Printf("ASN.1 内容长度 = %d，最小头 = %02x %02x\n", len(inner), der[0], der[1])

	// 供外部实测用：ASN.1（OpenSSL/Tongsuo 系）与 C1‖C3‖C2 平铺（GmSSL sm2decrypt 系）
	fmt.Printf("DER_ASN1=%x\n", der)
	plain := append([]byte{0x04}, x0.FillBytes(make([]byte, 32))...)
	plain = append(plain, make([]byte, 32)...) // y = 0
	plain = append(plain, c3...)
	plain = append(plain, c2...)
	fmt.Printf("PLAIN_C1C3C2=%x\n", plain)

	for _, h := range []struct {
		name string
		hdr  []byte
	}{
		{"short ", []byte{0x30, n}},
		{"long1 ", []byte{0x30, 0x81, n}},
		{"long2 ", []byte{0x30, 0x82, 0x00, n}},
	} {
		ct := append(append([]byte{}, h.hdr...), inner...)
		plain, err := priv.Decrypt(rand.Reader, ct, sm2.ASN1DecrypterOpts)
		ok := err == nil && hex.EncodeToString(plain) == hex.EncodeToString(pms)
		fmt.Printf("  %s len=%3d 解密 err=%-24v MATCH=%v\n", h.name, len(ct), err, ok)
	}
}

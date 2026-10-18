// mkpki —— 两件事：
//  1) 诊断：用 gmsm（独立第三方实现）验证 stock OpenSSL 签发的 SM2 证书自签名，
//     确认"OpenSSL 标称 SM2-with-SM3 的签名，别的实现认不认"。
//     这关系到既有 gs* 合成样本的外部有效性，值得单独查清。
//  2) 用 gmsm 自己签发一套 TLCP 双证书 PKI（根 CA + 签名/加密叶，服务端与客户端各一套），
//     KeyUsage 按 GM/T 0015-2023 表 C.3 / C.4 置位。
package main

import (
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/smx509"
)

func check(dir string) {
	for _, n := range []string{"sca", "ssign"} {
		p := filepath.Join(dir, n+".crt")
		b, err := os.ReadFile(p)
		if err != nil {
			fmt.Printf("  %-6s 读不到：%v\n", n, err)
			continue
		}
		c, err := smx509.ParseCertificatePEM(b)
		if err != nil {
			fmt.Printf("  %-6s 解析失败：%v\n", n, err)
			continue
		}
		fmt.Printf("  %-6s 解析成功 sigalg=%v pub=%T\n", n, c.SignatureAlgorithm, c.PublicKey)
		if n == "sca" {
			if err := c.CheckSignatureFrom(c); err != nil {
				fmt.Printf("         自签名验证**失败**：%v\n", err)
			} else {
				fmt.Printf("         自签名验证通过\n")
			}
		}
	}
}

func save(dir, name string, der []byte, key *sm2.PrivateKey) {
	must(os.WriteFile(filepath.Join(dir, name+".crt"),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644))
	kb, err := smx509.MarshalPKCS8PrivateKey(key)
	must(err)
	must(os.WriteFile(filepath.Join(dir, name+".key"),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600))
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

var serial int64 = 1000

func tmpl(cn string, ku smx509.KeyUsage, isCA bool) *smx509.Certificate {
	serial++
	return &smx509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject: pkix.Name{
			Country:      []string{"CN"},
			Organization: []string{"CryptoImpl-Bench A-P2"},
			CommonName:   cn,
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(2, 0, 0),
		KeyUsage:              ku,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
}

func main() {
	out := flag.String("out", "", "输出目录")
	diag := flag.String("diag", "", "诊断：检查该目录里 OpenSSL 签的证书")
	flag.Parse()

	if *diag != "" {
		fmt.Printf("== gmsm 对 stock OpenSSL 签发证书的验证结果（%s）==\n", *diag)
		check(*diag)
	}
	if *out == "" {
		return
	}
	must(os.MkdirAll(*out, 0o755))

	// GM/T 0015-2023 表 C.3：签名证书 digitalSignature + nonRepudiation（ContentCommitment）
	// 表 C.4：加密证书 keyEncipherment + dataEncipherment + keyAgreement
	kuSign := smx509.KeyUsageDigitalSignature | smx509.KeyUsageContentCommitment
	kuEnc := smx509.KeyUsageKeyEncipherment | smx509.KeyUsageDataEncipherment |
		smx509.KeyUsageKeyAgreement
	kuCA := smx509.KeyUsageCertSign | smx509.KeyUsageCRLSign

	mk := func(caName, caCN string, pairs [][3]string) {
		caKey, err := sm2.GenerateKey(rand.Reader)
		must(err)
		caT := tmpl(caCN, kuCA, true)
		caDER, err := smx509.CreateCertificate(rand.Reader, caT, caT, caKey.Public(), caKey)
		must(err)
		save(*out, caName, caDER, caKey)
		caCert, err := smx509.ParseCertificate(caDER)
		must(err)
		for _, p := range pairs {
			k, err := sm2.GenerateKey(rand.Reader)
			must(err)
			ku := kuSign
			if p[1] == "enc" {
				ku = kuEnc
			}
			t := tmpl(p[2], ku, false)
			t.DNSNames = []string{p[2]}
			der, err := smx509.CreateCertificate(rand.Reader, t, caCert, k.Public(), caKey)
			must(err)
			save(*out, p[0], der, k)
		}
	}

	mk("sca", "gm02 gotlcp server Root CA", [][3]string{
		{"ssign", "sign", "tlcp-srv.gm02.test"},
		{"senc", "enc", "tlcp-srv.gm02.test"},
	})
	mk("cca", "gm02 gotlcp client Root CA", [][3]string{
		{"csign", "sign", "tlcp-cli.gm02.test"},
		{"cenc", "enc", "tlcp-cli.gm02.test"},
	})
	fmt.Printf("已在 %s 生成 gmsm 原生 SM2 PKI（sca/ssign/senc/cca/csign/cenc）\n", *out)
}

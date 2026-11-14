# h2c —— RFC 9380 hash-to-curve（检测工具用）

纯 Python，不追求常数时间，**不是生产密码库**。用途有两个：给多曲线点合法性判据提供曲线参数和互校，给主动探针确定性地取点。

当前不在 `selftest.CODE_GLOBS` 内，接入判据或探针时再加入（加入后代码指纹会变）。

## 进度

| 步 | 内容 | 状态 |
|---|---|---|
| 1 | expand_message_xmd/xof、hash_to_field、sqrt_ratio（附录 F.2.1 通用版）、简化 SSWU、find_z_sswu（附录 H.2）；P-256/384/521 的 RO/NU 套件 | **完成** |
| 2 | secp256k1（3-同源，§6.6.3 / 附录 E.1） | **完成** |
| 3 | curve25519 / edwards25519、curve448 / edwards448（Elligator 2，§6.7.1；有理映射，附录 D） | **完成** |
| 4 | BLS12-381 G1（11-同源）/ G2（GF(p²)，3-同源，h_eff 清余因子） | **完成** |
| 5 | 自定义 SM2 套件 `sm2p256v1_XMD:SM3_SSWU_{RO,NU}_` | **完成**（结构性核对，无官方向量） |

**SM2 套件**：Z=−9，由 `find_z_sswu` 按附录 H.2 自算；同一代码对 P-256/384/521 分别得出 −10/−12/−4，与 RFC 一致。p≡3 mod 4，h=1。该套件是按 RFC 9380 §8.9 自行构造的，**不是任何标准规定的套件**。

## 测试

三个测试文件：`test_h2c.py`（P 曲线、secp256k1、Elligator 2）、`test_bls.py`（BLS12-381）、`test_sm2_suite.py`（SM2）。**RFC 9380 全部 20 个套件、20 个向量文件、100 条向量全部覆盖**，逐项比对 u、Q0、Q1、P。

- **expand_message**：6 个文件共 60 条。
- **套件**：16 个套件共 80 条向量，逐项比对 u、Q0、Q1、P，并检查 P 在曲线上。
- **find_z_sswu**：对三条 P 曲线回算出 RFC 规定的 Z。
- **变异**：15 个，全部被杀（每个源码变异都核过恰好命中一处）。曾试过"sgn0 取反"，它是等价变异（比较两侧同时取反），已从变异集中去掉。
- **sqrt_ratio**：官方向量只覆盖 p≡3 mod 4，所以另取 5 个 p≡1 mod 4 的素数（含 c1>1 的情况），对照直接开方做随机核对。

- **secp256k1（第 2 步）**：13 个同源常数是从 RFC 9380 文本（rfc-editor.org 的 txt 版，sha256 `a2e6ab02…6d`）程序化提取的，与代码里的常数逐个比对一致。E' 的 Z 用 find_z_sswu 回算为 −11，与 RFC 一致。另核对了两点：同源映射的群同态性（20 组随机点）；x_den 的根之上 E' 没有有理点，分母为零那一支只能直接喂点测试，返回单位元。

- **Elligator 2（第 3 步）**：map_to_curve_elligator2 按附录 F.3 写。edwards25519 用 RFC 7748 §4.1 的双有理映射，c1 = sqrt(−486664) 的符号按 §6.8.1 和 Err4730 取 sgn0 = 0，并核对了它把 curve25519 基点映到 edwards25519 基点。edwards448 用 RFC 7748 §4.2 的 4-同源，按附录 G.2.4 取 xd = yd = 1 后化简为仿射公式，核对了它保持加法（10 组随机点）。find_z_ell2 按附录 H.3 回算出 Z=2 和 Z=−1。例外分支 Z·u² = −1 只在 curve448 上出现（u=1）：此时 x1 = −J/K 处 gx1 非平方，于是取 x2 = 0，得到 2 阶点 (0,0)。测试最初把预期写成了 x = −J/K，错的是测试本身，已改。

- **SM2 套件（第 5 步，`test_sm2_suite.py`）**：没有官方向量，所以只能做结构性核对：曲线参数与 `cryptoimpl/eccurve.py` 一致；k=128、L=48 按 §8.9 推导；Z=−9 的 H.2 四项条件逐条成立，且 −9 之前的 17 个候选都不满足；expand_message_xmd(SM3) 与用仓库自带纯 Python SM3（`tools/msverify/sm3pure.py`，独立于 hashlib）重写的版本逐字节一致；RO 输出 P = Q0 + Q1、NU 输出 P = Q0，都在曲线上且阶为 n。5 条消息的 RO/NU 输出冻结在 `sm2_reference.json`（自算，非标准向量）。4 个变异（Z、L、SSWU 符号、曲线 b）全部被杀。

- **BLS12-381（第 4 步，`test_bls.py`）**：G1 复用 GF(p) 的 SSWU 加 11 次同源；G2 另写了 GF(p²)（`Fp2` 类）和域通用的 sqrt_ratio_F / map_to_curve_sswu_F / IsoMapF / WeierstrassF，与 GF(p) 版逐行对应。66 个同源常数从 RFC 文本程序化生成进源码，测试再独立提取一次比对。余因子清除直接乘 h_eff（§7 的定义），核对了输出阶为 r、清除前的 Q0 阶不整除 r。另核对两个同源的同态性、GF(p²) 的 sqrt_ratio_F 对直接判据、sgn0 的 m=2 定义。6 个变异全杀；其中"sgn0 忽略第二分量"这一支只在 x₀=0 时起作用，随机向量命中概率 1/p，**向量永远测不到**，只能用直接单测当预言机。官方向量 20 条首跑全过。

实现过程中被向量抓出 1 处缺陷：SSWU 里 `CMOV(Z, −tv2, tv2≠0)` 的方向写反了。RFC 的 CMOV(a,b,c) 在 c 为真时取 b。

## 向量来源

`vectors/` 来自 CFRG `draft-irtf-cfrg-hash-to-curve` 仓库的 `poc/vectors`，提交号和逐文件 sha256 见 `SOURCE.txt`。下载时每个文件都与 GitHub API 给出的 git blob SHA-1 核对过。文件名中的 `:` 换成了 `-`，因为 Windows 不允许。

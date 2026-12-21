# AVX-512 性能榨取方案（7zrpw）

## 目标

在保持正确性的前提下，把 AVX-512 路径的吞吐拉满。工作负载是 PBKDF2-HMAC-SHA1/SHA256 的 16 路 lane 并行（每次迭代内 16 个密码共用一条指令流），外加 7z 单密钥派生的 SHA-256 分块。

## 已确认的现状（事实）

### SHA-256 AVX-512（`client/fast_sha256_amd64.s`）
- `sha256Block16Way` / `pbkdf2SHA256Iter16Way`：Z0..Z7 状态、Z8..Z23 消息字、Z24..Z31 scratch，K 表用 `VPBROADCASTD koff(R12)` 逐轮广播。
- 每轮 1 条 `VPBROADCASTD` + 1 `VPADDD(K)` + 若干 `VPRORD`/`VPTERNLOGD`/`VPADDD`。全展开 64 轮无回边。
- pbkdf2 内层：W[0..7]=u，W[8]=0x80000000，W[9..14]=0，W[15]=768（SHA-256 块长 64B → bitLen 768）。外层同样布局但 W[0..7]=内层摘要。
- `pbkdf2SHA256Iter16Way` 每轮迭代做两次 64 轮压缩（inner+outer），Z30/Z31 预置 pad 常量，Z16..Z22 清零。

### SHA-1 AVX-512（`client/fast_sha1_amd64.s`）
- `pbkdf2SHA1Iter16Way(ipad,opad,u,acc *[5][16]uint32, iters)`、`sha1Block16Way(state *[5][16]uint32, w *[16][16]uint32)`。
- SHA-1 消息扩展是线性移位异或（`w[i]=rotl(w[i-3]^w[i-8]^w[i-14]^w[i-16],1)`），AVX-512 下可用 `VPRORD/VPSLLD/VPSRLD/VPXORD` 组合，比 SHA-256 的 σ 函数便宜。

### SHA-512（本次新增，`client/fast_sha512_amd64.s`）
- 状态/消息字均为 64-bit：Z0..Z7 为 a..h，Z8..Z23 为 W[0..15]，scratch Z24..Z31。
- `SHA512_NEXT_W`：σ0=ror1^ror8^shr7（VPRORD 63/56 + VPSRLQ 7 + VPTERNLOGQ 0x96），σ1=ror19^ror61^shr6（VPRORD 45/3 + VPSRLQ 6）。
- `SHA512_RND`：Σ1(e)=ror14^ror18^shr41（50/46/41），Ch=VPTERNLOGQ 0xCA，Σ0(a)=ror28^ror34^ror39（36/30/25），Maj=VPTERNLOGQ 0xE8，T1=h+Σ1+Ch+K+w → 新 e 写入 d 寄存器、T2=Σ0+Maj → 新 a 写入 h 寄存器（沿用 SHA-256 的参数轮换技巧）。
- `SHA512_ALL128()`：128 轮全展开。K 表 80×8B 用 `VPBROADCASTQ koff(R12)`，pad 用 `MOVQ+VMOVQ+VPBROADCASTQ` 预载 X30=0x8000000000000000、X31=1536。
- Go 侧 `client/fast_sha512_amd64.go`：标量 `sha512CompressScalar`、`sha512HMACInitStates`、`sha512HMACWithSaltAndBlock`、`pbkdf2SHA512SingleBlock`；asm 声明 `sha512Block16Way`、`pbkdf2SHA512Iter16Way`。
- 注意：Go 文件里**不能**同时保留 asm 函数的 Go fallback 实现（编译期 "defined in both Go and assembly"）；非 amd64 只有 stub 文件。

### 7z 派生（`client/fast_7z.go`）
- `derive7zKeyBatch16AVX512`（~line 833）：目前逐字节 Go copy 拼消息块，是明显瓶颈。
- `testBatchCPU`：AVX512F→16 路；SHANI→2 路；AVX2→8 路；否则标量。
- `testBatchSIMD` 按 UTF-16LE 长度分组。

## 已定位的性能缺口（按收益排序）

1. **`derive7zKeyBatch16AVX512` 消息装配**：逐字节 copy → 改成 SIMD gather/转置装配或直接在 asm 里做字节序交换+布局。预期收益最大（7z 场景）。
2. **`pbkdf2SHA256Iter16Way` 常量驻留**：ipad/opad 已在 Z0..Z7 重载但每轮从内存重读 state；可把外层初始状态、pad 常量全部预载进寄存器（当前 Z30/Z31 已做 pad，state 每轮重载 16×64B）。检查是否可省一次 `VMOVDQU32`。
3. **SHA-512 PBKDF2 16 路接入**：RAR5/ZIP 用 SHA-1/SHA-256，SHA-512 主要服务 7z 之外的引擎；若目标引擎用 SHA-512，收益直接 16×。先把正确性修好再谈性能。
4. **Go 侧分配**：`[8][16]uint32`、`[16][16]uint32` 参数按值传会 boxing → ~4 allocs/op。批量 wrapper 里复用数组、或改 asm 签名吃 `*[]uint32` 扁平指针。
5. **K 表广播**：`VPBROADCASTD koff(R12)` 每轮一次。若 K 表预转置成 `[64][16]uint32`（每 dword 复制 4 份/或干脆每 lane 一份），可用 `VMOVDQU32` 直接加载，省一次 broadcast。但 64×64B=4KB 表，L1 压力增大——需实测取舍。
6. **SHA-1 扩展优化**：`w[i]=rotl(w[i-3]^w[i-8]^w[i-14]^w[i-16],1)` 中 rotl1 可用 `VPRORD $31 + VPSLLD $1 + VPORD` 或 `VPROLD $1`（AVX-512 有 VPROLD），省一次。

## 待修的正确性 Bug（SHA-512）

`TestSHA512DebugOne`：`sha512Block16Way` 输出全错，包括本应等于初值的 state words 4..7——说明 Z4..Z7 对应 lane 的状态字从未被正确更新。嫌疑：
- `SHA512_RND` 的 `VPADDQ Z24, d, d` / `VPADDQ Z24, Z29, h` 写回目标与 SHA-256 的 `VPADDD Z24, d, d` / `VPADDD Z28, Z24, h` 顺序不同；64-bit 下 `VPADDQ` 是三操作数还是两操作数？Go asm 里 `VPADDQ src1, src2, dst` 是 AVX-512 三操作数形式，需确认顺序约定与 VPADDD 一致。
- `VMOVDQA64` vs `VMOVDQA32`：SHA-512 用 64-bit lane，`VMOVDQA64` 正确；但 `VPTERNLOGQ` 的 imm 语义对 Q 形式相同。
- `SHA512_NEXT_W` 的 w0/w1/w9/w14 参数映射：σ0 用 w1（即 W[i-15]），σ1 用 w14（即 W[i-2]）；核对 ALL128 里传参是否与 SHA-256 的 NEXT_W 约定一致（SHA-256 传的是 w0=W[i-16], w1=W[i-15], w9=W[i-7], w14=W[i-2]）。
- 备选：先只验证 rounds 0..15（纯压缩无扩展），若错则问题在 RND/state 装载；再验证扩展。

## 分工（子 Agent 任务包）

每个任务自包含、可独立验证：

- **Task A — SHA-512 正确性修复**：文件 `client/fast_sha512_amd64.s` + `client/fast_sha512_amd64.go` + `client/zz_dbg_test.go` + `client/zz_bench_test.go`。目标：`go test -run 'TestSHA512|TestPBKDF2SHA512' -v` 全绿，对照 `sha512CompressScalar` 逐 lane 比对。允许改 asm 和 Go 标量参考实现（标量必须与 `crypto/sha512` 一致）。
- **Task B — `derive7zKeyBatch16AVX512` 装配优化**：文件 `client/fast_7z.go`（~line 833）+ 可能新增 `client/fast_7z_avx512.s`。目标：消除逐字节 copy，用 SIMD/asm 完成 16 路消息块构造；保持 `testBatchCPU`/`testBatchSIMD` 接口不变。
- **Task C — `pbkdf2SHA256Iter16Way`/`sha256Block16Way` 常量驻留与 K 表广播取舍**：文件 `client/fast_sha256_amd64.s`。目标：减少每轮迭代的冗余 load；对比 `VPBROADCASTD koff(R12)` vs 预转置 K 表 `VMOVDQU32` 的性能，保留更快者。
- **Task D — Go 侧分配消除**：`client/fast_sha256.go`、`client/fast_sha1.go`（若存在）、`client/fast_7z.go` 中 batch wrapper。目标：`testing.AllocsPerRun` 从 ~4 降到 0-1，或证明不可避免。
- **Task E — SHA-1 扩展 VPROLD 优化**：`client/fast_sha1_amd64.s`。目标：消息扩展用 `VPROLD $1` 替代 rotate-left 组合，验证 `TestSHA1*`。

## 验证基线

- 正确性：`go test ./client -run 'SHA|PBKDF2|7z|RAR' -v`；SHA-512 需新增对照 `crypto/sha512` 的测试向量。
- 性能：`client/zz_bench_test.go`，`go test -bench . -benchtime=64x -count=3`；记录 SHA256 Batch16/Batch8/scalar、SHA1 Batch16/Batch8、7z batch 的 ns/op 与 allocs/op。
- CPU：确认 `cpuFeatures.hasAVX512F`；AVX-512 下调频风险存在，16 路吞吐仍应显著高于 8 路。

## 约束

- Go 1.21 module（不能用 `for i := range n` 整数 range，需 go1.22+；当前代码已用经典循环）。
- asm 用 Go plan9 汇编 + AVX-512 (EVEX)；现有宏风格 `VPRORD/VPSRLD/VPTERNLOGD/VPBROADCASTD` 必须保持一致。
- 不新增第三方依赖；不改 `api.vst110.cn` 相关代码（中转保护条款）。
- 每个 Task 完成后跑对应测试+bench，报告 ns/op 与 allocs/op 对比。

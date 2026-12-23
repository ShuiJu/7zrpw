# 7zrpw — 高速压缩文件密码恢复与自动解压工具

7zrpw 是一个面向 Windows 的高速压缩包密码尝试与自动解压工具（Go + Plan 9 汇编）。针对加密归档内置**原生零子进程 SIMD / SHA-NI 验证引擎**（AVX-512 16 路 / AVX2 8 路 / SHA-NI 2 路），命中候选后由 7-Zip 做权威确认并自动解压，同时支持前置伪装（图种 / 视频拼接）ZIP 归档的原生流式解压。

---

## 核心特性

- **原生零子进程密码验证引擎**
  - **7z-AES256**：AVX-512 16 路 / AVX2 8 路 / SHA-NI 2 路交错 KDF，配合**全局/窗口化 UTF-16LE 长度分桶调度**（满 16 路率 `98.97%`）、跨长度 2-way SHA-NI 尾池、`kShift` 无效高位字节剪枝与 per-worker 零分配 scratch。
  - **ZIP-AES256（WinZip AES）**：PBKDF2-HMAC-SHA1 AVX-512 16 路 / AVX2 8 路 + 2 字节 PVV 快速过滤 + HMAC 确认。
  - **ZIP-ZipCrypto**：原生头部密钥流快速校验 + 内联 CRC/Deflate 校验，支持 GBK/UTF-8 双编码自动尝试。
  - **RAR5 / RAR3**：内置原生密钥派生与校验路径，不依赖逐条拉起外部进程。
  - 所有原生引擎筛选命中后均走 `7z.exe` 或精确 HMAC 终验，保证 **0 假阳性**。
- **前置伪装与偏移 ZIP / ZIP64 原生支持**
  - 自动识别带有前置图片/视频/垃圾数据的 Polyglot ZIP 与偏移 ZIP64 归档，支持原生零拷贝流式解压，无需手动剥离前缀。
- **智能密码本与并发调度**
  - 自动按 CPU 核心数扩展并发 worker，空密码优先，密码本自动去重并将成功命中的密码前置保存至 `passwd.txt`。
  - 自动识别真实文件类型（文件头 + 扩展名）与分卷归档，覆盖 ZIP / 7Z / RAR / TAR / GZ / BZ2 / XZ / CAB / ISO / ARJ / LZH / WIM 等格式。
- **便捷交互与安全更新**
  - 支持双击交互、拖放文件、命令行传参以及 Windows 资源管理器右键菜单集成。
  - 内置 **Ed25519 签名验证**的异步安全自动更新机制。

---

## 实测性能（v0.3.0）

测试平台：**AMD Ryzen 5 9600X**（Zen 5，6 核 12 线程，原生 512-bit AVX-512 + SHA-NI + AES-NI），Windows x64，Go 1.26.0，12 workers，真实字典 `50,507` 条（正确密码位于字典末条，测试最坏全遍历路径）。

### 1. 端到端破解吞吐对比

| 归档类型 | 传统 `7z.exe` 子进程 | v0.2.0（AVX-512 局部批） | **v0.3.0（全局分桶 + 零分配）** | v0.3.0 相对传统子进程 |
| --- | ---: | ---: | ---: | ---: |
| **7z-AES256 (`test.7z`, pow19)** | `2m26.7s` · ~344 /s | `29.28s` · 1,725 /s | **`11.78s` · 4,289 /s** | **~12.5×**（较 v0.2.0 再快 **2.49×**） |
| **7z-AES256 (`nohit.7z`, 全遍历)** | `2m26.7s` · ~344 /s | `29.64s` · 1,704 /s | **`12.40s` · 4,074 /s** | **~11.8×**（较 v0.2.0 再快 **2.39×**） |
| **ZIP-AES256 (`test.zip`, 1000 轮)** | `1m43.0s` · 487 /s | `0.075s` · 673K /s | **`0.085s` · 596K /s** | **~1,220×**（`nohit.zip` 可达 840K /s） |
| **ZIP-ZipCrypto (`test_zipcrypto.zip`)** | `2m18.0s` · ~366 /s | `0.014s` · 3.65M /s | **`0.014s` · 3.51M /s** | **~9,600×** |

### 2. 单线程微基准（密码学内核）

PBKDF2 / 7z KDF（16 个密码 `"password"`，salt `{1..8}`，单位：`µs / 16 密码`；`0 allocs/op`）：

| 算法 | 纯标量 Go | SHA-NI 单路 | SHA-NI 2 路 | AVX2 8 路 | AVX-512VL 8 路 | AVX-512 16 路 |
| --- | :---: | :---: | :---: | :---: | :---: | :---: |
| SHA-256 PBKDF2 (RAR5, 1000 轮) | 4,488 µs | 836 µs | 532 µs | 908 µs | — | **253 µs** |
| SHA-1 PBKDF2 (ZIP-AES, 1000 轮) | 3,098 µs | — | — | 412 µs | 239 µs | **124 µs** |
| SHA-512 PBKDF2 (1000 轮) | 6,578 µs | — | — | — | — | **670 µs** |
| 7z 密钥派生 (pow14) | —¹ | 3,159 µs | 2,033 µs | 3,247 µs | — | **1,028 µs** |

¹ 7z 单密码回退到 Go 标准库 `crypto/sha256`，本机有 SHA-NI 时即硬件单路（3,147 µs）。

单块 SHA 压缩（单位：`ns / 块`，并行处理 16 / 8 块后折算单块）：

| 算法 | 纯标量 Go | SHA-NI 单路 | AVX2 8 路 | AVX-512 16 路 |
| --- | :---: | :---: | :---: | :---: |
| SHA-256 | 136.1 ns | 23.3 ns | 24.3 ns | **7.43 ns** |
| SHA-1 | 95.5 ns | — | 13.0 ns | **3.75 ns** |
| SHA-512 | 202.1 ns | — | — | **20.5 ns** |

> 程序启动时会自动检测 CPU 特性（AVX-512F/VL、AVX2、SHA-NI、AES-NI）并选择最优后端；不支持 AVX-512 的机器会自动回退到 SHA-NI 2 路 / AVX2 8 路 / 标量路径。

---

## 使用方法

### 1. 基本使用
- **直接拖放**：将压缩包直接拖到 `7zrpw.exe` 图标上即可自动识别、尝试密码并解压。
- **交互模式**：直接双击运行 `7zrpw.exe`，按提示输入或粘贴文件路径。
- **命令行**：
  ```powershell
  7zrpw.exe "C:\path\to\archive.7z"
  ```

### 2. 右键菜单集成（需管理员权限）
```powershell
# 安装右键菜单
7zrpw.exe --install

# 卸载右键菜单
7zrpw.exe --uninstall
```

### 3. 密码字典（`passwd.txt`）
程序按以下顺序自动查找 `passwd.txt`：
1. 压缩包所在当前目录
2. `7zrpw.exe` 所在目录

每行一个密码，自动兼容 UTF-8 与 GBK 编码；手动输入并成功解压的密码会自动去重并写入 `passwd.txt`。

---

## 从源码构建

需要 Go 1.21+（推荐 Go 1.24+），如需更新 Windows 版本资源可安装 `goversioninfo`：

```powershell
# 更新版本号（唯一来源：client/versioninfo.json）
.\bump-version.ps1 -NewVersion v0.3.0

# 可选：同步 Windows 版本信息资源
cd client
goversioninfo -64 -o resource_windows_amd64.syso versioninfo.json
cd ..

# 运行单元测试与编译
go test ./client/...
go build -ldflags="-s -w" -o 7zrpw.exe ./client
```

---

## 反馈与致谢

- 问题反馈：[GitHub Issues](https://github.com/ShuiJu/7zrpw/issues)
- 许可证：MIT（详见 [LICENSE](LICENSE)）
- 致谢：上游项目 [hillghost86/7zrpw](https://github.com/hillghost86/7zrpw)、[7-Zip](https://www.7-zip.org/) / [7-Zip-zstd](https://github.com/mcmilk/7-Zip-zstd)、[h2non/filetype](https://github.com/h2non/filetype)

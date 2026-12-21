# 7zrpw - 压缩文件密码解压工具

![7zrpw](https://github.com/hillghsot86/7zrpw/blob/main/7zrpw.png)
7zrpw 是一个基于 7-Zip 的压缩文件密码批量解压工具，支持多种压缩格式和中文界面。

## 功能特点

- 密码破解功能
  - 支持密码字典文件
  - 自动识别是否需要密码
  - 支持手动输入密码
  - 支持多线程密码尝试
  - 自动保存密码到passwd.txt文件

- 自动解压

- 支持多种压缩文件格式
  - ZIP (.zip 及其分卷)
  - RAR (.rar 及其分卷)
  - 7Z (.7z)
  - TAR (.tar, .tar.001)
  - GZ (.gz, .tar.gz, .tgz)
  - BZ2 (.bz2, .tar.bz2, .tbz2)
  - XZ (.xz, .tar.xz, .txz)
  - CAB (.cab)
  - ISO (.iso)
  - ARJ (.arj)
  - LZH (.lzh, .lha)
  - WIM (.wim, .swm)

- 智能文件类型检测
  - 通过文件头识别真实文件类型
  - 支持文件扩展名检测
  - 自动识别分卷文件

- 便捷操作
  - 支持右键菜单集成
  - 支持拖放文件
  - 自动处理中文编码

## 使用方法

### 基本使用

1. 直接运行程序，按提示选择要处理的文件

![7zrpw](https://github.com/hillghost86/7zrpw/blob/master/help/1.jpg)

2. 将文件拖放到程序图标上

3. 通过右键菜单选择文件

![7zrpw](https://github.com/hillghost86/7zrpw/blob/master/help/3.jpg)

### 密码字典

密码字典文件名：passwd.txt

程序会按以下顺序查找密码文件 `passwd.txt`：
1. 压缩文件所在当前目录
2. 程序所在目录


密码文件格式：
- 文本文件，每行一个密码
- 支持 UTF-8 和 GBK 编码

### 命令行参数

## 直接命令行使用

```bash
7zrpw.exe [文件路径]
```


## 安装右键菜单

```bash
7zrpw.exe --install
```


## 卸载右键菜单

```bash
7zrpw.exe --uninstall
```

## 密码测试速度可以达到每秒50个左右
![7zrpw](https://github.com/hillghost86/7zrpw/blob/master/help/4.jpg)

## AVX-512 硬件加速

本工具内置多层 SIMD 优化，在支持 AVX-512 的 CPU 上可显著提升密码破解速度。

### 加速路径

单线程，16 个密码 `password`，salt `{1..8}`；`—` = 无该实现。单位：µs / 16 密码。

| 算法 | 纯标量 Go | SHA-NI 单路 | SHA-NI 2 路 | AVX2 8 路 | AVX-512VL 8 路 | AVX-512 16 路 |
|------|:---:|:---:|:---:|:---:|:---:|:---:|
| SHA-256 PBKDF2 (RAR5) | 4,488 µs | 836 µs | 532 µs | 908 µs | — | **253 µs** |
| SHA-1 PBKDF2 (ZIP) | 3,098 µs | — | — | 412 µs | 239 µs | **124 µs** |
| SHA-512 PBKDF2 | 6,578 µs | — | — | — | — | **670 µs** |
| 7z 密钥派生 (pow14) | —¹ | 3,159 µs | 2,033 µs | 3,247 µs | — | **1,028 µs** |

¹ 7z 单密码回退到 Go 标准库 `crypto/sha256`，本机有 SHA-NI 时即硬件单路（3,147 µs），没有纯标量路径。

块压缩，单位：ns / 块（一次调用并行处理 16 / 8 块后除以块数）：

| 算法 | 纯标量 Go | SHA-NI 单路 | AVX2 8 路 | AVX-512 16 路 |
|------|:---:|:---:|:---:|:---:|
| SHA-256 | 136.1 ns | 23.3 ns | 24.3 ns | **7.43 ns** |
| SHA-1 | 95.5 ns | — | 13.0 ns | **3.75 ns** |
| SHA-512 | 202.1 ns | — | — | **20.5 ns** |

### 关键优化

- **16 路 SIMD 并行**：AVX-512 单条指令处理 16 个密码 lane
- **零堆分配**：所有批量路径 `0 allocs/op`
- **SHA-NI 硬件加速**：SHA-256 PBKDF2 单路与 2 路路径使用 Intel SHA 扩展指令
- **AVX-512VL**：SHA-1 8 路路径在支持 AVX-512VL 时用 VL 指令（有 AVX-512F 时直接走 16 路）
- **模板化消息装配**：7z KDF（8 路 / 16 路）使用模板+补丁替代逐字节拷贝
- **注意**：AVX2 8 路 SHA-256 的每 lane 成本（24.3 ns/块）只与 SHA-NI 单路（23.3 ns）持平，在有 SHA-NI 的 CPU 上不要指望 AVX2 相对标量有加速；AVX-512 才是代差

### CPU 特性检测

程序启动时自动检测 CPU 能力并选择最优路径：

```
AVX-512=true, AVX2=true, SHA-NI=true, AES-NI=true (SHA1=AVX-512 16-way, SHA256=AVX-512 16-way)
```

测试平台：AMD Ryzen 5 9600X (Zen 5, AVX-512 双倍 pumping)

## 注意事项

- 程序需要管理员权限才能安装/卸载右键菜单
- 部分压缩格式（如 TAR、ISO）本身不支持加密，会直接解压
- 密码尝试速度取决与字典文件的密码数量以及计算机性能

- 密码尝试结果仅供参考，请自行判断是否正确

## 技术支持
[GitHub Issues](https://github.com/hillghost86/7zrpw/issues)

## 许可证

本项目采用 MIT 许可证。详见 [LICENSE](LICENSE) 文件。

## 致谢

- [7-Zip](https://www.7-zip.org/) - 提供核心解压功能
- [h2non/filetype](https://github.com/h2non/filetype) - 提供文件类型检测


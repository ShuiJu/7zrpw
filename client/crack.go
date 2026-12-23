package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	passwordAttemptTimeout  = 30 * time.Second
	progressRefreshInterval = 100 * time.Millisecond
)

// 每次程序启动时根据可用逻辑 CPU 数确定本次运行的并发数。
var passwordWorkerCount = max(1, runtime.NumCPU())

var (
	sevenZipEnvOnce sync.Once
	sevenZipEnvVal  []string
)

func getSevenZipEnv() []string {
	sevenZipEnvOnce.Do(func() {
		sevenZipEnvVal = append(os.Environ(), "LANG=C.UTF-8")
	})
	return sevenZipEnvVal
}

func selectPasswordWorkerCount(cpuCount, candidateCount int) int {
	return max(1, min(max(1, cpuCount), max(1, candidateCount)))
}

// archiveEncryptionInfo 是一次快速目录探测得到的加密信息。
// 头加密时可通过列出目录快速验密；否则只测试最小的加密文件。
type archiveEncryptionInfo struct {
	encrypted        bool
	headersEncrypted bool
	testTarget       string
	nativeZipOnly    bool // 7z 无法打开的前置伪装/偏移 ZIP（如视频种/图种/ZIP64偏移），由原生引擎探测、验密并解压
}

// format7zPasswordArg 返回 7z 的密码参数。exec.Command 会负责参数转义，不能手动添加引号。
func format7zPasswordArg(password string) string {
	return "-p" + password
}

// inspectArchiveEncryption 只读取压缩包目录，避免为了判断无密码而完整测试整个压缩包。
func inspectArchiveEncryption(ctx context.Context, archivePath string) (archiveEncryptionInfo, error) {
	args := []string{
		"l", "-slt", "-ba", "-bd", "-sccUTF-8",
		format7zPasswordArg(""), archivePath,
	}
	cmd := exec.CommandContext(ctx, getSevenZipPath(), args...)
	cmd.Env = getSevenZipEnv()
	output, err := cmd.CombinedOutput()
	if err != nil {
		lowerOutput := strings.ToLower(string(output))
		if strings.Contains(lowerOutput, "wrong password") ||
			strings.Contains(lowerOutput, "cannot open encrypted archive") {
			return archiveEncryptionInfo{encrypted: true, headersEncrypted: true}, nil
		}
		// 7z 无法打开时，自动回退到原生容错 ZIP 解析（支持大偏移视频种/图种及偏移 ZIP64）
		if c, zipErr := parseZipContainer(archivePath); zipErr == nil && len(c.entries) > 0 {
			if c.baseOffset > 0 {
				fmt.Printf("检测到前置伪装/偏移 ZIP 压缩包（前缀大小 %s），启用原生容错引擎。\n", formatFileSize(c.baseOffset))
			} else if c.trailingBytes > 0 {
				fmt.Printf("检测到尾部含附加数据的 ZIP 压缩包（尾部 %s），启用原生容错引擎。\n", formatFileSize(c.trailingBytes))
			}
			return archiveEncryptionInfo{
				encrypted:     c.hasEncrypted,
				nativeZipOnly: true,
			}, nil
		}
		return archiveEncryptionInfo{}, fmt.Errorf("读取压缩包目录失败: %w", err)
	}

	return parseArchiveEncryptionOutput(string(output)), nil
}

// parseArchiveEncryptionOutput 解析 7z l -slt 输出，并选择最小的加密文件用于验密。
func parseArchiveEncryptionOutput(output string) archiveEncryptionInfo {
	info := archiveEncryptionInfo{}
	current := make(map[string]string)
	bestSize := int64(-1)

	flushEntry := func() {
		if current["Encrypted"] != "+" {
			clear(current)
			return
		}

		info.encrypted = true
		path := current["Path"]
		if path != "" && current["Folder"] != "+" {
			size, err := strconv.ParseInt(current["Size"], 10, 64)
			if err != nil {
				size = 1<<63 - 1
			}
			if info.testTarget == "" || size < bestSize {
				info.testTarget = path
				bestSize = size
			}
		}
		clear(current)
	}

	normalized := strings.ReplaceAll(output, "\r\n", "\n")
	for _, line := range strings.Split(normalized, "\n") {
		if strings.TrimSpace(line) == "" {
			flushEntry()
			continue
		}
		if key, value, ok := strings.Cut(line, " = "); ok {
			current[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
	}
	flushEntry()
	return info
}

// testPassword 使用 7z 退出码判断密码，并允许找到密码后取消其他进程。
// 对 7z 无法打开的前置伪装/偏移 ZIP，自动使用原生 ZIP 校验。
func testPassword(parent context.Context, archivePath, password string, info archiveEncryptionInfo) bool {
	if info.nativeZipOnly {
		return verifyZipPasswordNative(archivePath, password)
	}
	ctx, cancel := context.WithTimeout(parent, passwordAttemptTimeout)
	defer cancel()

	var args []string
	if info.headersEncrypted {
		args = []string{
			"l", "-slt", "-ba", "-bd", "-sccUTF-8",
			format7zPasswordArg(password), archivePath,
		}
	} else {
		args = []string{
			"t", "-bd", "-y", "-sccUTF-8",
			format7zPasswordArg(password), archivePath,
		}
		if info.testTarget != "" {
			// -spd 禁用通配符，确保文件名中的 * 和 ? 按字面值处理。
			args = append(args, "-spd", info.testTarget)
		}
	}

	cmd := exec.CommandContext(ctx, getSevenZipPath(), args...)
	cmd.Env = getSevenZipEnv()
	err := cmd.Run()
	return err == nil && ctx.Err() == nil
}

// nativeFastEngine encapsulates a native, zero-subprocess archive password verifier.
type nativeFastEngine struct {
	name       string
	batchSize  int
	testBatch  func(ctx context.Context, archivePath string, info archiveEncryptionInfo, candidates []string, scratch *[]byte) (int, bool)
	runPlanned func(ctx context.Context, archivePath string, info archiveEncryptionInfo, candidates []string, workerCount int, testedCount *atomic.Int64, lastTestedIdx *atomic.Int64) (int, bool)
}

func openNativeFastEngine(archivePath string) *nativeFastEngine {
	// Peek first 8 bytes to pick the right parser with minimal I/O
	f, err := os.Open(archivePath)
	if err != nil {
		return nil
	}
	var magic [8]byte
	n, _ := f.Read(magic[:])
	f.Close()
	if n < 4 {
		return nil
	}

	// 1. 7z signature: 37 7A BC AF 27 1C
	if n >= 6 && magic[0] == '7' && magic[1] == 'z' && magic[2] == 0xBC && magic[3] == 0xAF && magic[4] == 0x27 && magic[5] == 0x1C {
		if f7, err := parseFast7z(archivePath); err == nil {
			backend := detectedCPU.sha256BackendName()
			if detectedCPU.hasSHANI && !detectedCPU.hasAVX512F {
				backend = "SHA-NI 2-way"
			}
			var runPlanned func(context.Context, string, archiveEncryptionInfo, []string, int, *atomic.Int64, *atomic.Int64) (int, bool)
			if detectedCPU.hasAVX512F {
				runPlanned = func(ctx context.Context, path string, info archiveEncryptionInfo, cands []string, workers int, testedCount, lastTestedIdx *atomic.Int64) (int, bool) {
					return f7.runPlannedSIMD(ctx, path, info, cands, workers, 16, testedCount, lastTestedIdx)
				}
			} else if !detectedCPU.hasSHANI && detectedCPU.hasAVX2 {
				runPlanned = func(ctx context.Context, path string, info archiveEncryptionInfo, cands []string, workers int, testedCount, lastTestedIdx *atomic.Int64) (int, bool) {
					return f7.runPlannedSIMD(ctx, path, info, cands, workers, 8, testedCount, lastTestedIdx)
				}
			}
			batch := 32
			return &nativeFastEngine{
				name:      fmt.Sprintf("7z 原生引擎 (%s)", backend),
				batchSize: batch,
				testBatch: func(ctx context.Context, path string, info archiveEncryptionInfo, cands []string, _ *[]byte) (int, bool) {
					return f7.testBatchCPU(ctx, path, info, cands)
				},
				runPlanned: runPlanned,
			}
		}
	}

	// 2. RAR5 signature: Rar!\x1a\x07\x01\x00
	if n >= 8 && magic == rar5Signature {
		if fr5, err := parseFastRAR5(archivePath); err == nil {
			backend := detectedCPU.sha256BackendName()
			if detectedCPU.hasSHANI && !detectedCPU.hasAVX512F {
				backend = "SHA-NI 2-way"
			}
			return &nativeFastEngine{
				name:      fmt.Sprintf("RAR5 原生引擎 (%s)", backend),
				batchSize: 32,
				testBatch: func(ctx context.Context, path string, info archiveEncryptionInfo, cands []string, _ *[]byte) (int, bool) {
					return fr5.testBatchCPU(ctx, path, info, cands)
				},
			}
		}
	}

	// 3. RAR3 signature: Rar!\x1a\x07\x00
	if n >= 7 && magic[0] == 0x52 && magic[1] == 0x61 && magic[2] == 0x72 && magic[3] == 0x21 && magic[4] == 0x1A && magic[5] == 0x07 && magic[6] == 0x00 {
		if fr3, err := parseFastRAR3(archivePath); err == nil {
			return &nativeFastEngine{
				name:      "RAR3 原生引擎",
				batchSize: 16,
				testBatch: func(ctx context.Context, path string, info archiveEncryptionInfo, cands []string, _ *[]byte) (int, bool) {
					return fr3.testBatchCPU(ctx, path, info, cands)
				},
			}
		}
	}

	// 4. ZIP (including prepended polyglot/video/image+ZIP and shifted ZIP64 where magic[0..1] != "PK")
	if fz, err := parseFastZip(archivePath); err == nil {
		suffix := ""
		if fz.baseOffset > 0 {
			suffix = fmt.Sprintf(", 前置偏移 %s", formatFileSize(fz.baseOffset))
		}
		if fz.isAES {
			return &nativeFastEngine{
				name:      fmt.Sprintf("ZIP-AES 原生引擎 (%s%s)", detectedCPU.sha1BackendName(), suffix),
				batchSize: 128,
				testBatch: func(ctx context.Context, path string, info archiveEncryptionInfo, cands []string, _ *[]byte) (int, bool) {
					return fz.testZipAESBatch(ctx, path, info, cands)
				},
			}
		}
		return &nativeFastEngine{
			name:      fmt.Sprintf("ZIP-ZipCrypto 原生引擎%s", suffix),
			batchSize: 2048,
			testBatch: func(ctx context.Context, path string, info archiveEncryptionInfo, cands []string, scratch *[]byte) (int, bool) {
				return fz.testZipCryptoBatch(ctx, path, info, cands, scratch)
			},
		}
	}

	return nil
}

// formatProgress 格式化密码测试进度。
var progressClearSpaces = strings.Repeat(" ", 100)

func truncateDisplayRunes(s string, maxRunes int) string {
	count := 0
	for i := range s {
		if count == maxRunes {
			return s[:i] + "..."
		}
		count++
	}
	return s
}

func formatProgress(current, total int, currentPass string) string {
	percent := float64(current) * 100.0 / float64(total)
	cleanPass := truncateDisplayRunes(decodeGBK(currentPass), 40)
	return fmt.Sprintf("\r%s\r正在尝试密码... %d/%d （%.1f%%） [%s]",
		progressClearSpaces, current, total, percent, cleanPass)
}

// crackArchive 使用受控并发测试密码。空密码优先，密码本原始顺序不变。
func crackArchive(archivePath string, passwords []string, info archiveEncryptionInfo) (string, error) {
	workerCount := selectPasswordWorkerCount(passwordWorkerCount, len(passwords)+1)
	return crackArchiveWithWorkers(archivePath, passwords, info, workerCount)
}

func crackArchiveWithWorkers(archivePath string, passwords []string, info archiveEncryptionInfo, workerCount int) (string, error) {
	startTime := time.Now()
	candidates := make([]string, 0, len(passwords)+1)
	candidates = append(candidates, "")
	for _, password := range passwords {
		if password != "" {
			candidates = append(candidates, password)
		}
	}
	total := len(candidates)
	workerCount = selectPasswordWorkerCount(workerCount, total)

	engine := openNativeFastEngine(archivePath)
	batchSize := 1
	if engine != nil {
		// Scale batch size down for small dictionaries so all workers stay busy
		batchSize = engine.batchSize
		maxBalanced := max(1, total/(workerCount*4))
		if batchSize > maxBalanced {
			batchSize = maxBalanced
		}
		fmt.Printf("使用 %d 个 worker 并行测试密码 [%s]。\n", workerCount, engine.name)
	} else {
		fmt.Printf("使用 %d 个 worker 并行测试密码 [7z 兼容模式]。\n", workerCount)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var nextIdx atomic.Int64
	var testedCount atomic.Int64
	var lastTestedIdx atomic.Int64
	lastTestedIdx.Store(-1)

	foundCh := make(chan string, 1)
	doneCh := make(chan struct{})

	if engine != nil && engine.runPlanned != nil {
		go func() {
			defer close(doneCh)
			if hitIdx, ok := engine.runPlanned(ctx, archivePath, info, candidates, workerCount, &testedCount, &lastTestedIdx); ok {
				if hitIdx >= 0 && hitIdx < total {
					select {
					case foundCh <- candidates[hitIdx]:
					default:
					}
				}
				cancel()
			}
		}()
	} else {
		var wg sync.WaitGroup
		for w := 0; w < workerCount; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				var scratch []byte
				for {
					if ctx.Err() != nil {
						return
					}
					start := int(nextIdx.Add(int64(batchSize)) - int64(batchSize))
					if start >= total {
						return
					}
					end := start + batchSize
					if end > total {
						end = total
					}
					chunk := candidates[start:end]

					if engine != nil {
						if relIdx, ok := engine.testBatch(ctx, archivePath, info, chunk, &scratch); ok {
							testedCount.Add(int64(relIdx + 1))
							lastTestedIdx.Store(int64(start + relIdx))
							select {
							case foundCh <- chunk[relIdx]:
							default:
							}
							cancel()
							return
						}
						testedCount.Add(int64(len(chunk)))
						lastTestedIdx.Store(int64(end - 1))
					} else {
						for i, pw := range chunk {
							if ctx.Err() != nil {
								return
							}
							ok := testPassword(ctx, archivePath, pw, info)
							testedCount.Add(1)
							lastTestedIdx.Store(int64(start + i))
							if ok {
								select {
								case foundCh <- pw:
								default:
								}
								cancel()
								return
							}
						}
					}
				}
			}()
		}

		go func() {
			wg.Wait()
			close(doneCh)
		}()
	}

	ticker := time.NewTicker(progressRefreshInterval)
	defer ticker.Stop()

	printProgress := func() {
		cur := int(testedCount.Load())
		idx := int(lastTestedIdx.Load())
		if cur == 0 || idx < 0 || idx >= total {
			return
		}
		displayPassword := candidates[idx]
		if displayPassword == "" {
			displayPassword = "<空密码>"
		}
		fmt.Print(formatProgress(cur, total, displayPassword))
	}

	for {
		select {
		case found := <-foundCh:
			cancel()
			<-doneCh
			elapsed := time.Since(startTime)
			tested := int(testedCount.Load())
			speed := float64(tested) / max(elapsed.Seconds(), 0.0001)
			fmt.Printf("\n破解用时: %s (平均 %.1f 密码/秒)\n", formatDuration(elapsed), speed)
			return found, nil

		case <-doneCh:
			select {
			case found := <-foundCh:
				elapsed := time.Since(startTime)
				tested := int(testedCount.Load())
				speed := float64(tested) / max(elapsed.Seconds(), 0.0001)
				fmt.Printf("\n破解用时: %s (平均 %.1f 密码/秒)\n", formatDuration(elapsed), speed)
				return found, nil
			default:
			}
			elapsed := time.Since(startTime)
			tested := int(testedCount.Load())
			speed := float64(tested) / max(elapsed.Seconds(), 0.0001)
			fmt.Printf("\n破解用时: %s (平均 %.1f 密码/秒)\n", formatDuration(elapsed), speed)
			return "", fmt.Errorf("未找到正确密码")

		case <-ticker.C:
			printProgress()
		}
	}
}

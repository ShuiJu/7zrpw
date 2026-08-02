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
	"time"
)

const (
	passwordAttemptTimeout  = 30 * time.Second
	progressRefreshInterval = 100 * time.Millisecond
)

// 每次程序启动时根据可用逻辑 CPU 数确定本次运行的并发数。
var passwordWorkerCount = max(1, runtime.NumCPU())

func selectPasswordWorkerCount(cpuCount, candidateCount int) int {
	return max(1, min(max(1, cpuCount), max(1, candidateCount)))
}

// archiveEncryptionInfo 是一次快速目录探测得到的加密信息。
// 头加密时可通过列出目录快速验密；否则只测试最小的加密文件。
type archiveEncryptionInfo struct {
	encrypted        bool
	headersEncrypted bool
	testTarget       string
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
	cmd.Env = append(os.Environ(), "LANG=C.UTF-8")
	output, err := cmd.CombinedOutput()
	if err != nil {
		lowerOutput := strings.ToLower(string(output))
		if strings.Contains(lowerOutput, "wrong password") ||
			strings.Contains(lowerOutput, "cannot open encrypted archive") {
			return archiveEncryptionInfo{encrypted: true, headersEncrypted: true}, nil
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
func testPassword(parent context.Context, archivePath, password string, info archiveEncryptionInfo) bool {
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
	cmd.Env = append(os.Environ(), "LANG=C.UTF-8")
	err := cmd.Run()
	return err == nil && ctx.Err() == nil
}

type passwordAttempt struct {
	password string
	correct  bool
}

func passwordWorker(ctx context.Context, archivePath string, info archiveEncryptionInfo, jobs <-chan string, results chan<- passwordAttempt, wg *sync.WaitGroup) {
	defer wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case password, ok := <-jobs:
			if !ok {
				return
			}
			result := passwordAttempt{
				password: password,
				correct:  testPassword(ctx, archivePath, password, info),
			}
			select {
			case results <- result:
			case <-ctx.Done():
				return
			}
		}
	}
}

// formatProgress 格式化密码测试进度。
func formatProgress(current, total int, currentPass string) string {
	percent := float64(current) * 100.0 / float64(total)
	cleanPass := decodeGBK(currentPass)
	return fmt.Sprintf("\r%s\r正在尝试密码... %d/%d （%.1f%%） [%s]",
		strings.Repeat(" ", 100), current, total, percent, cleanPass)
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

	workerCount = selectPasswordWorkerCount(workerCount, len(candidates))
	fmt.Printf("使用 %d 个 worker 并行测试密码。\n", workerCount)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	jobs := make(chan string)
	results := make(chan passwordAttempt, workerCount)
	var wg sync.WaitGroup
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go passwordWorker(ctx, archivePath, info, jobs, results, &wg)
	}

	go func() {
		defer close(jobs)
		for _, password := range candidates {
			select {
			case jobs <- password:
			case <-ctx.Done():
				return
			}
		}
	}()

	go func() {
		wg.Wait()
		close(results)
	}()

	testedCount := 0
	lastProgress := time.Time{}
	for result := range results {
		testedCount++
		if result.correct {
			cancel()
			elapsed := time.Since(startTime)
			speed := float64(testedCount) / max(elapsed.Seconds(), 0.001)
			fmt.Printf("\n破解用时: %s (平均 %.1f 密码/秒)\n", formatDuration(elapsed), speed)
			return result.password, nil
		}

		if time.Since(lastProgress) >= progressRefreshInterval || testedCount == len(candidates) {
			displayPassword := result.password
			if displayPassword == "" {
				displayPassword = "<空密码>"
			}
			fmt.Print(formatProgress(testedCount, len(candidates), displayPassword))
			lastProgress = time.Now()
		}
	}

	elapsed := time.Since(startTime)
	speed := float64(testedCount) / max(elapsed.Seconds(), 0.001)
	fmt.Printf("\n破解用时: %s (平均 %.1f 密码/秒)\n", formatDuration(elapsed), speed)
	return "", fmt.Errorf("未找到正确密码")
}

package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/text/encoding/simplifiedchinese"
)

// 定义文件大小阈值(10MB)
const FILE_SIZE_THRESHOLD = 10 * 1024 * 1024

type passwordFileEncoding int

const (
	passwordUTF8 passwordFileEncoding = iota
	passwordUTF8BOM
	passwordGBK
)

func decodePasswordFile(data []byte) (string, passwordFileEncoding, error) {
	if bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}) {
		return string(data[3:]), passwordUTF8BOM, nil
	}
	if utf8.Valid(data) {
		return string(data), passwordUTF8, nil
	}
	decoded, err := simplifiedchinese.GBK.NewDecoder().Bytes(data)
	if err != nil {
		return "", passwordGBK, fmt.Errorf("GBK 解码失败: %v", err)
	}
	return string(decoded), passwordGBK, nil
}

func encodePasswordFile(content string, encoding passwordFileEncoding) ([]byte, error) {
	switch encoding {
	case passwordUTF8BOM:
		return append([]byte{0xEF, 0xBB, 0xBF}, []byte(content)...), nil
	case passwordGBK:
		encoded, err := simplifiedchinese.GBK.NewEncoder().Bytes([]byte(content))
		if err != nil {
			return nil, fmt.Errorf("GBK 编码失败: %v", err)
		}
		return encoded, nil
	default:
		return []byte(content), nil
	}
}

func passwordBookPaths() []string {
	exePath, _ := os.Executable()
	exeDir := filepath.Dir(exePath)
	currentDir, _ := os.Getwd()
	candidates := []string{
		filepath.Join(currentDir, "passwd.txt"),
		filepath.Join(exeDir, "passwd.txt"),
	}

	paths := make([]string, 0, len(candidates))
	seen := make(map[string]bool)
	for _, path := range candidates {
		absPath, err := filepath.Abs(path)
		if err != nil {
			continue
		}
		key := strings.ToLower(filepath.Clean(absPath))
		if !seen[key] {
			seen[key] = true
			paths = append(paths, path)
		}
	}
	return paths
}

// 函数说明：读取密码文件
// 参数：
// path: 密码文件路径
// 返回：密码列表，密码数量，错误信息
func readPasswordFile(path string) ([]string, int, error) {
	// 获取文件信息和大小
	fileInfo, err := os.Stat(path)
	if err != nil {
		return nil, 0, fmt.Errorf("获取文件信息失败: %v", err)
	}

	// 小文件直接读取
	if fileInfo.Size() <= FILE_SIZE_THRESHOLD {
		passwords, err := scanPasswords(path)
		if err != nil {
			return nil, 0, err
		}
		return passwords, len(passwords), nil
	}

	// 大文件用 goroutine 读取并加超时，避免慢盘长时间阻塞
	resultChan := make(chan []string, 1)
	errorChan := make(chan error, 1)
	go func() {
		passwords, err := scanPasswords(path)
		if err != nil {
			errorChan <- err
			return
		}
		resultChan <- passwords
	}()

	select {
	case passwords := <-resultChan:
		return passwords, len(passwords), nil
	case err := <-errorChan:
		return nil, 0, err
	case <-time.After(30 * time.Second): // 兜底：读取超时
		return nil, 0, fmt.Errorf("读取文件超时")
	}
}

// scanPasswords 逐行读取密码文件，去除空白行
func scanPasswords(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	content, _, err := decodePasswordFile(data)
	if err != nil {
		return nil, err
	}

	lineCount := strings.Count(content, "\n") + 1
	passwords := make([]string, 0, lineCount)
	rest := content
	for len(rest) > 0 {
		var line string
		if idx := strings.IndexByte(rest, '\n'); idx >= 0 {
			line = rest[:idx]
			rest = rest[idx+1:]
		} else {
			line = rest
			rest = ""
		}
		if password := strings.TrimSpace(line); password != "" {
			passwords = append(passwords, password)
		}
	}

	return passwords, nil
}

// deduplicatePasswordFile removes duplicate passwords from one password book and
// passwords already kept by earlier books. The first occurrence keeps its
// original line, encoding, newline style, and relative order. Any change is
// written atomically before the in-memory list is returned.
func deduplicatePasswordFile(path string, alreadySeen map[string]struct{}) ([]string, int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, err
	}
	content, encoding, err := decodePasswordFile(data)
	if err != nil {
		return nil, 0, err
	}

	newline := "\n"
	hasCRLF := strings.Contains(content, "\r\n")
	if hasCRLF {
		newline = "\r\n"
	}
	normalized := content
	if hasCRLF {
		normalized = strings.ReplaceAll(content, "\r\n", "\n")
	}
	hasTrailingNewline := strings.HasSuffix(normalized, "\n")
	if hasTrailingNewline {
		normalized = normalized[:len(normalized)-1]
	}

	estLines := strings.Count(normalized, "\n") + 1
	localSeen := make(map[string]struct{}, estLines)
	passwords := make([]string, 0, estLines)
	var keptLines []string
	removed := 0

	// Single pass: only allocate keptLines when a duplicate is actually encountered.
	rest := normalized
	lineIdx := 0
	for {
		var line string
		idx := strings.IndexByte(rest, '\n')
		if idx >= 0 {
			line = rest[:idx]
			rest = rest[idx+1:]
		} else {
			line = rest
			rest = ""
		}

		password := strings.TrimSpace(line)
		isDup := false
		if password != "" {
			if _, exists := alreadySeen[password]; exists {
				isDup = true
			} else if _, exists := localSeen[password]; exists {
				isDup = true
			} else {
				localSeen[password] = struct{}{}
				passwords = append(passwords, password)
			}
		}

		if isDup {
			if removed == 0 {
				// First duplicate found: retroactively capture kept lines before lineIdx
				keptLines = make([]string, 0, estLines)
				prev := normalized
				for k := 0; k < lineIdx; k++ {
					ni := strings.IndexByte(prev, '\n')
					keptLines = append(keptLines, prev[:ni])
					prev = prev[ni+1:]
				}
			}
			removed++
		} else if removed > 0 {
			keptLines = append(keptLines, line)
		}

		lineIdx++
		if idx < 0 {
			break
		}
	}

	if removed == 0 {
		return passwords, 0, nil
	}
	updated := strings.Join(keptLines, newline)
	if hasTrailingNewline {
		updated += newline
	}
	encoded, err := encodePasswordFile(updated, encoding)
	if err != nil {
		return nil, 0, err
	}
	fileInfo, err := os.Stat(path)
	if err != nil {
		return nil, 0, err
	}
	if err := writePasswordFileAtomic(path, encoded, fileInfo.Mode()); err != nil {
		return nil, 0, err
	}
	return passwords, removed, nil
}

// 函数说明：获取所有密码
func getAllPasswords() ([]string, string, error) {
	uniquePaths := passwordBookPaths()

	// 保持密码文件原始顺序去重，并把结果写回文件，确保后续启动使用同一顺序。
	passwordMap := make(map[string]struct{})
	var uniquePasswords []string
	var usedPaths []string
	filePasswords := make(map[string]int)
	fileDuplicates := make(map[string]int)

	// 读取所有密码文件
	for _, path := range uniquePaths {
		passwords, removed, err := deduplicatePasswordFile(path, passwordMap)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, "", fmt.Errorf("读取并保存去重密码文件失败 (%s): %v", path, err)
		}
		if len(passwords) > 0 {
			usedPaths = append(usedPaths, path)
			filePasswords[path] = len(passwords)
			fileDuplicates[path] = removed
			// 首次出现时立即追加，不能在最后遍历顺序不稳定的 map。
			for _, password := range passwords {
				if _, exists := passwordMap[password]; !exists {
					passwordMap[password] = struct{}{}
					uniquePasswords = append(uniquePasswords, password)
				}
			}
		}
	}

	// 如果没有找到任何密码
	if len(passwordMap) == 0 {
		return nil, "", fmt.Errorf("未找到密码文件或密码为空")
	}

	// 生成使用的密码文件信息
	var usedPathsInfo string
	if len(usedPaths) > 0 {
		usedPathsInfo = "使用的密码文件:\n"
		for i, path := range usedPaths {
			if fileDuplicates[path] > 0 {
				usedPathsInfo += fmt.Sprintf("%d. %s (包含 %d 个密码，已删除并保存 %d 个重复项)\n", i+1, path, filePasswords[path], fileDuplicates[path])
			} else {
				usedPathsInfo += fmt.Sprintf("%d. %s (包含 %d 个密码)\n", i+1, path, filePasswords[path])
			}
		}
		usedPathsInfo += fmt.Sprintf("\n去重后共 %d 个密码", len(uniquePasswords))
	}

	return uniquePasswords, usedPathsInfo, nil
}

// promotePasswordInFile 将成功密码与前一个有效密码交换，并保留原编码、换行符和末尾换行。
func promotePasswordInFile(path, password string) (bool, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return false, false, err
	}
	content, encoding, err := decodePasswordFile(data)
	if err != nil {
		return false, false, err
	}

	newline := "\n"
	if strings.Contains(content, "\r\n") {
		newline = "\r\n"
	}
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	hasTrailingNewline := strings.HasSuffix(normalized, "\n")
	lines := strings.Split(normalized, "\n")
	if hasTrailingNewline {
		lines = lines[:len(lines)-1]
	}

	passwordIndex := -1
	previousIndex := -1
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if trimmed == password {
			passwordIndex = i
			break
		}
		previousIndex = i
	}
	if passwordIndex < 0 {
		return false, false, nil
	}
	if previousIndex < 0 {
		return true, false, nil
	}

	lines[previousIndex], lines[passwordIndex] = lines[passwordIndex], lines[previousIndex]
	updated := strings.Join(lines, newline)
	if hasTrailingNewline {
		updated += newline
	}
	encoded, err := encodePasswordFile(updated, encoding)
	if err != nil {
		return true, false, err
	}

	fileInfo, err := os.Stat(path)
	if err != nil {
		return true, false, err
	}
	if err := writePasswordFileAtomic(path, encoded, fileInfo.Mode()); err != nil {
		return true, false, err
	}
	return true, true, nil
}

func writePasswordFileAtomic(path string, data []byte, mode os.FileMode) error {
	tempFile, err := os.CreateTemp(filepath.Dir(path), ".passwd-*.tmp")
	if err != nil {
		return err
	}
	tempPath := tempFile.Name()
	defer os.Remove(tempPath)

	if err := tempFile.Chmod(mode); err != nil {
		tempFile.Close()
		return err
	}
	if _, err := tempFile.Write(data); err != nil {
		tempFile.Close()
		return err
	}
	if err := tempFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tempPath, path); err != nil {
		return err
	}
	return nil
}

// promotePasswordInBooks 只调整优先命中的密码本，避免同时重排多份字典。
func promotePasswordInBooks(password string) (bool, error) {
	if password == "" {
		return false, nil
	}
	for _, path := range passwordBookPaths() {
		found, promoted, err := promotePasswordInFile(path, password)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return false, fmt.Errorf("调整密码顺序失败 (%s): %v", path, err)
		}
		if found {
			return promoted, nil
		}
	}
	return false, nil
}

// 函数说明：保存密码到passwd.txt文件
// 参数：
// password: 密码
// 返回：错误信息
func savePasswordToFile(password string) error {
	// 获取程序路径
	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("获取程序路径失败: %v", err)
	}

	// 构建密码文件路径
	passwdPath := filepath.Join(filepath.Dir(exePath), "passwd.txt")
	return savePasswordToPath(passwdPath, password)
}

func savePasswordToPath(passwdPath, password string) error {
	// 检查密码是否已存在，并保留原密码本编码。
	data, err := os.ReadFile(passwdPath)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("读取密码文件失败: %v", err)
	}
	content := ""
	encoding := passwordUTF8
	mode := os.FileMode(0644)
	if err == nil {
		content, encoding, err = decodePasswordFile(data)
		if err != nil {
			return err
		}
		if fileInfo, statErr := os.Stat(passwdPath); statErr == nil {
			mode = fileInfo.Mode()
		}
	}

	// 如果文件存在，检查密码是否已在文件中（按行精确匹配）
	if content != "" {
		// 将内容分割成行
		lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
		for _, line := range lines {
			// 去除每行前后的空白字符
			trimmedLine := strings.TrimSpace(line)
			// 精确匹配整行
			if trimmedLine == password {
				return nil
			}
		}
	}

	newline := "\n"
	if strings.Contains(content, "\r\n") {
		newline = "\r\n"
	}
	if content != "" && !strings.HasSuffix(content, "\n") && !strings.HasSuffix(content, "\r") {
		content += newline
	}
	content += password + newline
	encoded, err := encodePasswordFile(content, encoding)
	if err != nil {
		return err
	}
	if err := writePasswordFileAtomic(passwdPath, encoded, mode); err != nil {
		return fmt.Errorf("写入密码失败: %v", err)
	}
	return nil
}

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestParseArchiveEncryptionOutput(t *testing.T) {
	plain := "Path = plain.txt\r\nSize = 10\r\nEncrypted = -\r\n\r\n"
	if info := parseArchiveEncryptionOutput(plain); info.encrypted {
		t.Fatal("plain archive was detected as encrypted")
	}

	encrypted := "Path = large.bin\r\nSize = 1000\r\nEncrypted = +\r\n\r\n" +
		"Path = 中文 小文件.txt\r\nSize = 12\r\nEncrypted = +\r\n\r\n"
	info := parseArchiveEncryptionOutput(encrypted)
	if !info.encrypted {
		t.Fatal("encrypted archive was detected as plain")
	}
	if info.testTarget != "中文 小文件.txt" {
		t.Fatalf("test target = %q, want smallest encrypted file", info.testTarget)
	}
}

func TestFormat7zPasswordArgPreservesUnicodeAndSpecialCharacters(t *testing.T) {
	password := `中文 密码\with"quote`
	if got, want := format7zPasswordArg(password), "-p"+password; got != want {
		t.Fatalf("format7zPasswordArg() = %q, want %q", got, want)
	}
}

func TestPasswordWorkerCountScalesBeyond16(t *testing.T) {
	tests := []struct {
		cpus       int
		candidates int
		want       int
	}{
		{cpus: 32, candidates: 1000, want: 32},
		{cpus: 64, candidates: 1000, want: 64},
		{cpus: 128, candidates: 20, want: 20},
		{cpus: 0, candidates: 0, want: 1},
	}
	for _, tc := range tests {
		if got := selectPasswordWorkerCount(tc.cpus, tc.candidates); got != tc.want {
			t.Errorf("selectPasswordWorkerCount(%d, %d) = %d, want %d", tc.cpus, tc.candidates, got, tc.want)
		}
	}
}

func createEncryptedTestArchive(t testing.TB, password string) string {
	t.Helper()
	dir := t.TempDir()
	sourcePath := filepath.Join(dir, "中文 文件.txt")
	if err := os.WriteFile(sourcePath, []byte("integration test"), 0600); err != nil {
		t.Fatal(err)
	}
	archivePath := filepath.Join(dir, "encrypted.7z")
	cmd := exec.Command(getSevenZipPath(),
		"a", "-bd", "-y", "-mhe=on", format7zPasswordArg(password), archivePath, sourcePath)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("create archive: %v\n%s", err, output)
	}
	return archivePath
}

func TestEncryptedArchiveSupportsChineseAndSpecialPassword(t *testing.T) {
	password := `中文 密码\with"quote`
	archivePath := createEncryptedTestArchive(t, password)

	info, err := inspectArchiveEncryption(context.Background(), archivePath)
	if err != nil {
		t.Fatal(err)
	}
	if !info.encrypted || !info.headersEncrypted {
		t.Fatalf("unexpected encryption info: %+v", info)
	}
	if testPassword(context.Background(), archivePath, "错误密码", info) {
		t.Fatal("wrong Chinese password was accepted")
	}
	if !testPassword(context.Background(), archivePath, password, info) {
		t.Fatal("correct Chinese/special password was rejected")
	}
}

func TestDataEncrypted7zAndZIPValidateSmallestEntry(t *testing.T) {
	for _, tc := range []struct {
		name       string
		extension  string
		formatArgs []string
		password   string
	}{
		{name: "7z", extension: ".7z", password: "中文数据密码"},
		{name: "zip", extension: ".zip", formatArgs: []string{"-tzip", "-mem=AES256"}, password: "zip password"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			sourcePath := filepath.Join(dir, "中文 小文件.txt")
			if err := os.WriteFile(sourcePath, []byte("data encrypted test"), 0600); err != nil {
				t.Fatal(err)
			}
			archivePath := filepath.Join(dir, "encrypted"+tc.extension)
			args := []string{"a", "-bd", "-y"}
			args = append(args, tc.formatArgs...)
			args = append(args, format7zPasswordArg(tc.password), archivePath, sourcePath)
			if output, err := exec.Command(getSevenZipPath(), args...).CombinedOutput(); err != nil {
				t.Fatalf("create archive: %v\n%s", err, output)
			}

			info, err := inspectArchiveEncryption(context.Background(), archivePath)
			if err != nil {
				t.Fatal(err)
			}
			if !info.encrypted || info.headersEncrypted || info.testTarget == "" {
				t.Fatalf("unexpected encryption info: %+v", info)
			}
			if testPassword(context.Background(), archivePath, "错误密码", info) {
				t.Fatal("wrong password was accepted")
			}
			if !testPassword(context.Background(), archivePath, tc.password, info) {
				t.Fatal("correct password was rejected")
			}
		})
	}
}

func TestConcurrentCrackingFindsChinesePassword(t *testing.T) {
	password := "最终中文密码"
	archivePath := createEncryptedTestArchive(t, password)
	info, err := inspectArchiveEncryption(context.Background(), archivePath)
	if err != nil {
		t.Fatal(err)
	}

	passwords := make([]string, 0, 41)
	for i := 0; i < 40; i++ {
		passwords = append(passwords, fmt.Sprintf("错误密码-%d", i))
	}
	passwords = append(passwords, password)

	start := time.Now()
	got, err := crackArchive(archivePath, passwords, info)
	if err != nil {
		t.Fatal(err)
	}
	if got != password {
		t.Fatalf("crackArchive() = %q, want %q", got, password)
	}
	t.Logf("tested %d dictionary passwords in %s", len(passwords), time.Since(start))
}

func BenchmarkPasswordWorkerScaling(b *testing.B) {
	archivePath := createEncryptedTestArchive(b, "benchmark-password")
	info, err := inspectArchiveEncryption(context.Background(), archivePath)
	if err != nil {
		b.Fatal(err)
	}
	passwords := make([]string, 80)
	for i := range passwords {
		passwords[i] = fmt.Sprintf("wrong-%d", i)
	}

	for _, workers := range []int{1, 2, 4, 8, 12, 16} {
		b.Run(fmt.Sprintf("workers-%d", workers), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_, _ = crackArchiveWithWorkers(archivePath, passwords, info, workers)
			}
		})
	}
}

package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPolyglotPrependedAndTrailingGarbageZip(t *testing.T) {
	dir := t.TempDir()
	srcDir := filepath.Join(dir, "src")
	if err := os.MkdirAll(filepath.Join(srcDir, "子目录"), 0755); err != nil {
		t.Fatal(err)
	}
	payload1 := []byte(strings.Repeat("异世界树的巫女-测试数据0123456789\n", 500))
	payload2 := []byte("stored small file")
	f1 := filepath.Join(srcDir, "子目录", "说明文档.txt")
	f2 := filepath.Join(srcDir, "tiny.txt")
	if err := os.WriteFile(f1, payload1, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f2, payload2, 0600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name         string
		zipArgs      []string
		password     string
		prefixHeader []byte
		prefixSize   int
		suffixBytes  []byte
		outExt       string
	}{
		{
			name:         "MKV-9MB-prefix-AES256",
			zipArgs:      []string{"a", "-bd", "-y", "-tzip", "-mem=AES256"},
			password:     "112233",
			prefixHeader: []byte{0x1a, 0x45, 0xdf, 0xa3, 0x93, 0x42, 0x82, 0x88, 'm', 'a', 't', 'r', 'o', 's', 'k', 'a'},
			prefixSize:   9 * 1024 * 1024, // > 7z's 4MB/8MB prefix limit!
			outExt:       ".zip",
		},
		{
			name:         "WebP-prefix-ZipCrypto-unrenamed",
			zipArgs:      []string{"a", "-bd", "-y", "-tzip", "-mem=ZipCrypto"},
			password:     "ZipSecret!99",
			prefixHeader: []byte("RIFF\xd0\x56\x00\x00WEBPVP8 "),
			prefixSize:   32 * 1024,
			outExt:       ".webp", // test getFileType auto-detection without renaming to .zip
		},
		{
			name:         "Trailing-garbage-after-EOCD-AES256",
			zipArgs:      []string{"a", "-bd", "-y", "-tzip", "-mem=AES256"},
			password:     "TrailPass42",
			prefixHeader: []byte{0x1a, 0x45, 0xdf, 0xa3},
			prefixSize:   64 * 1024,
			suffixBytes:  bytes.Repeat([]byte("GARBAGE"), 200),
			outExt:       ".zip",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rawZip := filepath.Join(dir, tc.name+"_raw.zip")
			args := append(append([]string{}, tc.zipArgs...), format7zPasswordArg(tc.password), rawZip, filepath.Join(srcDir, "*"))
			if out, err := exec.Command(getSevenZipPath(), args...).CombinedOutput(); err != nil {
				t.Fatalf("7z create failed: %v\n%s", err, out)
			}
			zipBytes, err := os.ReadFile(rawZip)
			if err != nil {
				t.Fatal(err)
			}

			// Build polyglot file: prefix + zipBytes + suffixBytes
			polyPath := filepath.Join(dir, tc.name+tc.outExt)
			prefix := make([]byte, tc.prefixSize)
			copy(prefix, tc.prefixHeader)
			outFile, err := os.Create(polyPath)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := outFile.Write(prefix); err != nil {
				outFile.Close()
				t.Fatal(err)
			}
			if _, err := outFile.Write(zipBytes); err != nil {
				outFile.Close()
				t.Fatal(err)
			}
			if len(tc.suffixBytes) > 0 {
				if _, err := outFile.Write(tc.suffixBytes); err != nil {
					outFile.Close()
					t.Fatal(err)
				}
			}
			outFile.Close()

			// 1. Verify getFileType recognizes it as TYPE_ZIP even for .webp
			if ft := getFileType(polyPath); ft != TYPE_ZIP {
				t.Fatalf("getFileType(%s) = %d, want TYPE_ZIP (%d)", polyPath, ft, TYPE_ZIP)
			}

			// 2. Verify container parser detects exact baseOffset & trailingBytes
			c, err := parseZipContainer(polyPath)
			if err != nil {
				t.Fatalf("parseZipContainer failed: %v", err)
			}
			if c.baseOffset != int64(tc.prefixSize) {
				t.Fatalf("baseOffset = %d, want %d", c.baseOffset, tc.prefixSize)
			}
			if c.trailingBytes != int64(len(tc.suffixBytes)) {
				t.Fatalf("trailingBytes = %d, want %d", c.trailingBytes, len(tc.suffixBytes))
			}

			// 3. Verify inspectArchiveEncryption succeeds even when 7z fails
			info, err := inspectArchiveEncryption(context.Background(), polyPath)
			if err != nil {
				t.Fatalf("inspectArchiveEncryption failed: %v", err)
			}
			if !info.encrypted {
				t.Fatal("expected encrypted=true")
			}

			// 4. Verify wrong password rejected & correct password found via crackArchive
			if testPassword(context.Background(), polyPath, "wrong-pass", info) {
				t.Fatal("wrong password was accepted")
			}
			gotPw, err := crackArchive(polyPath, []string{"bad1", "bad2", tc.password, "bad3"}, info)
			if err != nil {
				t.Fatalf("crackArchive failed: %v", err)
			}
			if gotPw != tc.password {
				t.Fatalf("crackArchive = %q, want %q", gotPw, tc.password)
			}

			// 5. Verify full extraction restores exact contents and Chinese paths
			outDir := filepath.Join(dir, "out_"+tc.name)
			if err := extractArchive(polyPath, gotPw, outDir); err != nil {
				t.Fatalf("extractArchive failed: %v", err)
			}
			got1, err := os.ReadFile(filepath.Join(outDir, "子目录", "说明文档.txt"))
			if err != nil {
				t.Fatalf("read extracted Chinese file: %v", err)
			}
			if !bytes.Equal(got1, payload1) {
				t.Fatalf("extracted payload1 mismatch (%d vs %d bytes)", len(got1), len(payload1))
			}
			got2, err := os.ReadFile(filepath.Join(outDir, "tiny.txt"))
			if err != nil {
				t.Fatalf("read extracted tiny.txt: %v", err)
			}
			if !bytes.Equal(got2, payload2) {
				t.Fatalf("extracted payload2 mismatch: %q vs %q", got2, payload2)
			}
		})
	}
}

func TestSafeJoinExtractPathBlocksTraversal(t *testing.T) {
	root := t.TempDir()
	for _, bad := range []string{"../evil.txt", "a/../../evil.txt", "..\\evil.txt"} {
		if _, err := safeJoinExtractPath(root, bad); err == nil {
			t.Fatalf("expected traversal error for %q", bad)
		}
	}
	okPath, err := safeJoinExtractPath(root, "dir/中文 文件.txt")
	if err != nil {
		t.Fatalf("valid path rejected: %v", err)
	}
	if !strings.HasSuffix(okPath, filepath.Join("dir", "中文 文件.txt")) {
		t.Fatalf("unexpected resolved path: %q", okPath)
	}
}

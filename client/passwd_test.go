package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/text/encoding/simplifiedchinese"
)

func TestScanPasswordsSupportsUTF8BOMAndKeepsOrder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passwd.txt")
	data := append([]byte{0xEF, 0xBB, 0xBF}, []byte("第一密码\n中文 密码\nthird\n")...)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}

	got, err := scanPasswords(path)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"第一密码", "中文 密码", "third"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("passwords = %#v, want %#v", got, want)
	}
}

func TestScanPasswordsSupportsGBK(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passwd.txt")
	data, err := simplifiedchinese.GBK.NewEncoder().Bytes([]byte("中文密码\n第二个\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}

	got, err := scanPasswords(path)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"中文密码", "第二个"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("passwords = %#v, want %#v", got, want)
	}
}

func TestDeduplicatePasswordFilePersistsUTF8BOMAndOrder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passwd.txt")
	original := append([]byte{0xEF, 0xBB, 0xBF}, []byte("first\r\n中文密码\r\nfirst\r\n\r\nthird\r\n中文密码\r\n")...)
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}

	passwords, removed, err := deduplicatePasswordFile(path, map[string]struct{}{})
	if err != nil {
		t.Fatal(err)
	}
	if removed != 2 {
		t.Fatalf("removed = %d, want 2", removed)
	}
	wantPasswords := []string{"first", "中文密码", "third"}
	if !reflect.DeepEqual(passwords, wantPasswords) {
		t.Fatalf("passwords = %#v, want %#v", passwords, wantPasswords)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	wantFile := append([]byte{0xEF, 0xBB, 0xBF}, []byte("first\r\n中文密码\r\n\r\nthird\r\n")...)
	if !bytes.Equal(data, wantFile) {
		t.Fatalf("deduplicated file = %q, want %q", data, wantFile)
	}
}

func TestDeduplicatePasswordFileRemovesPasswordsSeenInEarlierBookAndPreservesGBK(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passwd.txt")
	original, err := simplifiedchinese.GBK.NewEncoder().Bytes([]byte("共享密码\n本地密码\n共享密码\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}

	passwords, removed, err := deduplicatePasswordFile(path, map[string]struct{}{"共享密码": {}})
	if err != nil {
		t.Fatal(err)
	}
	if removed != 2 {
		t.Fatalf("removed = %d, want 2", removed)
	}
	if !reflect.DeepEqual(passwords, []string{"本地密码"}) {
		t.Fatalf("passwords = %#v", passwords)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	content, encoding, err := decodePasswordFile(data)
	if err != nil {
		t.Fatal(err)
	}
	if encoding != passwordGBK {
		t.Fatalf("encoding = %v, want GBK", encoding)
	}
	if content != "本地密码\n" {
		t.Fatalf("content = %q", content)
	}
}

func TestPromotePasswordMovesOnePositionAndPreservesEncoding(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passwd.txt")
	original := append([]byte{0xEF, 0xBB, 0xBF}, []byte("first\r\n中文密码\r\nthird\r\n")...)
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}

	found, promoted, err := promotePasswordInFile(path, "中文密码")
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatal("expected password to be found")
	}
	if !promoted {
		t.Fatal("expected password to be promoted")
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}) {
		t.Fatal("UTF-8 BOM was not preserved")
	}
	want := append([]byte{0xEF, 0xBB, 0xBF}, []byte("中文密码\r\nfirst\r\nthird\r\n")...)
	if !bytes.Equal(data, want) {
		t.Fatalf("promoted file = %q, want %q", data, want)
	}

	found, promoted, err = promotePasswordInFile(path, "中文密码")
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatal("expected first password to be found")
	}
	if promoted {
		t.Fatal("first password must not move")
	}
}

func TestSaveChinesePasswordPreservesGBK(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passwd.txt")
	original, err := simplifiedchinese.GBK.NewEncoder().Bytes([]byte("第一个\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}

	if err := savePasswordToPath(path, "新增中文密码"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("新增中文密码")) {
		t.Fatal("GBK password book was rewritten with mixed UTF-8 bytes")
	}
	content, encoding, err := decodePasswordFile(data)
	if err != nil {
		t.Fatal(err)
	}
	if encoding != passwordGBK {
		t.Fatalf("encoding = %v, want GBK", encoding)
	}
	if content != "第一个\r\n新增中文密码\r\n" {
		t.Fatalf("content = %q", content)
	}
}

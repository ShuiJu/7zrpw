package main

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/pbkdf2"
)

func TestFastSHA1MatchesStdlibAndPBKDF2(t *testing.T) {
	passwords := [][]byte{
		[]byte(""),
		[]byte("123456"),
		[]byte("password"),
		[]byte("中文密码测试"),
		[]byte(strings.Repeat("a", 63)),
		[]byte(strings.Repeat("b", 64)),
		[]byte(strings.Repeat("c", 65)),
		[]byte(strings.Repeat("中文", 50)),
		[]byte("hello world!"),
		[]byte("test-10"),
	}
	salts := [][]byte{
		[]byte("12345678"),
		[]byte("123456789012"),
		[]byte("1234567890123456"),
	}

	for _, salt := range salts {
		for _, blockIdx := range []uint32{1, 2, 3, 4} {
			// Verify scalar
			for _, pw := range passwords {
				full := pbkdf2.Key(pw, salt, 1000, int(blockIdx)*20, sha1.New)
				want := full[(blockIdx-1)*20 : blockIdx*20]
				got := pbkdf2SHA1SingleBlockScalar(pw, salt, 1000, blockIdx)
				if !bytes.Equal(got[:], want) {
					t.Fatalf("scalar PBKDF2-SHA1 mismatch pw=%q saltLen=%d block=%d:\ngot  %x\nwant %x", pw, len(salt), blockIdx, got, want)
				}
			}

			// Verify AVX2 8-way batch
			if detectedCPU.hasAVX2 {
				out := make([][20]byte, len(passwords))
				pbkdf2SHA1SingleBlockBatch8(passwords[:8], salt, 1000, blockIdx, out[:8])
				for i := 0; i < 8; i++ {
					full := pbkdf2.Key(passwords[i], salt, 1000, int(blockIdx)*20, sha1.New)
					want := full[(blockIdx-1)*20 : blockIdx*20]
					if !bytes.Equal(out[i][:], want) {
						t.Fatalf("AVX2 PBKDF2-SHA1 mismatch lane=%d pw=%q saltLen=%d block=%d:\ngot  %x\nwant %x", i, passwords[i], len(salt), blockIdx, out[i], want)
					}
				}
			}
		}
	}

	// Verify sha1Block8Way directly
	if detectedCPU.hasAVX2 {
		var st8 [5][8]uint32
		var w8 [16][8]uint32
		for lane := 0; lane < 8; lane++ {
			for k := 0; k < 5; k++ {
				st8[k][lane] = sha1InitState[k]
			}
			for k := 0; k < 16; k++ {
				w8[k][lane] = uint32(lane*100 + k*7 + 0x12345678)
			}
		}
		sha1Block8Way(&st8, &w8)
		for lane := 0; lane < 8; lane++ {
			st := sha1InitState
			var w [16]uint32
			for k := 0; k < 16; k++ {
				w[k] = w8[k][lane]
			}
			sha1CompressScalar(&st, &w)
			for k := 0; k < 5; k++ {
				if st8[k][lane] != st[k] {
					t.Fatalf("sha1Block8Way lane=%d word=%d got=%08x want=%08x", lane, k, st8[k][lane], st[k])
				}
			}
		}
	}
}

func TestFastSHA256MatchesStdlibAndPBKDF2(t *testing.T) {
	// 1. Test sha256BlocksSHANI on multi-block input
	if detectedCPU.hasSHANI {
		msg := make([]byte, 64*17)
		for i := range msg {
			msg[i] = byte(i*31 + 17)
		}
		// Add SHA-256 padding as an extra block
		padBlock := make([]byte, 64)
		padBlock[0] = 0x80
		binary.BigEndian.PutUint64(padBlock[56:64], uint64(len(msg))*8)
		full := append(append([]byte{}, msg...), padBlock...)

		st := sha256InitState
		sha256BlocksSHANI(&st, &full[0], len(full)/64)

		var got [32]byte
		for i := 0; i < 8; i++ {
			binary.BigEndian.PutUint32(got[i*4:], st[i])
		}
		want := sha256.Sum256(msg)
		if got != want {
			t.Fatalf("sha256BlocksSHANI mismatch:\ngot  %x\nwant %x", got, want)
		}
	}

	// 2. Test RAR5 PBKDF2-HMAC-SHA256 across SHA-NI, AVX2, and Scalar
	passwords := [][]byte{
		[]byte(""),
		[]byte("123456"),
		[]byte("中文密码RAR5"),
		[]byte(strings.Repeat("x", 64)),
		[]byte(strings.Repeat("y", 80)),
		[]byte("alpha"),
		[]byte("beta"),
		[]byte("gamma"),
	}
	salt := []byte("0123456789abcdef")
	const iters = 128

	for _, pw := range passwords {
		wantKey := pbkdf2.Key(pw, salt, iters, 32, sha256.New)
		wantHashKey := pbkdf2.Key(pw, salt, iters+16, 32, sha256.New)
		wantPCV := pbkdf2.Key(pw, salt, iters+32, 32, sha256.New)
		key, hashKey, pcv := pbkdf2SHA256RAR5Single(pw, salt, iters)
		if !bytes.Equal(key[:], wantKey) {
			t.Fatalf("RAR5 key mismatch pw=%q:\ngot  %x\nwant %x", pw, key, wantKey)
		}
		if !bytes.Equal(hashKey[:], wantHashKey) {
			t.Fatalf("RAR5 hashKey mismatch pw=%q:\ngot  %x\nwant %x", pw, hashKey, wantHashKey)
		}
		if !bytes.Equal(pcv[:], wantPCV) {
			t.Fatalf("RAR5 pswCheckVal mismatch pw=%q:\ngot  %x\nwant %x", pw, pcv, wantPCV)
		}
	}

	if detectedCPU.hasAVX2 {
		outChecks := make([][8]byte, 8)
		pbkdf2SHA256RAR5Batch8(passwords, salt, iters, outChecks)
		for i, pw := range passwords {
			wantPCV := pbkdf2.Key(pw, salt, iters+32, 32, sha256.New)
			var wantCheck [8]byte
			var arr [32]byte
			copy(arr[:], wantPCV)
			foldRAR5PswCheck(&wantCheck, &arr)
			if outChecks[i] != wantCheck {
				t.Fatalf("AVX2 RAR5 pswCheck mismatch lane=%d pw=%q:\ngot  %x\nwant %x", i, pw, outChecks[i], wantCheck)
			}
		}

		// Direct sha256Block8Way check
		var st8 [8][8]uint32
		var w8 [16][8]uint32
		for lane := 0; lane < 8; lane++ {
			for k := 0; k < 8; k++ {
				st8[k][lane] = sha256InitState[k]
			}
			for k := 0; k < 16; k++ {
				w8[k][lane] = uint32(lane*97 + k*13 + 0x9e3779b9)
			}
		}
		sha256Block8Way(&st8, &w8)
		for lane := 0; lane < 8; lane++ {
			st := sha256InitState
			var w [16]uint32
			for k := 0; k < 16; k++ {
				w[k] = w8[k][lane]
			}
			sha256CompressScalar(&st, &w)
			for k := 0; k < 8; k++ {
				if st8[k][lane] != st[k] {
					t.Fatalf("sha256Block8Way lane=%d word=%d got=%08x want=%08x", lane, k, st8[k][lane], st[k])
				}
			}
		}
	}

	// Keep AVX-512 symbols reachable for objdump verification (guarded by runtime CPU flag)
	if detectedCPU.hasAVX512F {
		var st16 [5][16]uint32
		var w16 [16][16]uint32
		sha1Block16Way(&st16, &w16)
		var st256 [8][16]uint32
		var w256 [16][16]uint32
		sha256Block16Way(&st256, &w256)
		out16 := make([][20]byte, 16)
		pbkdf2SHA1SingleBlockBatch16(passwords[:8], salt, 10, 1, out16)
		chk16 := make([][8]byte, 16)
		pbkdf2SHA256RAR5Batch16(passwords[:8], salt, 16, chk16)
	}

	fmt.Printf("CPU Features: %s (SHA1=%s, SHA256=%s)\n",
		detectedCPU.summary(), detectedCPU.sha1BackendName(), detectedCPU.sha256BackendName())
}

func TestNativeEnginesEndToEnd(t *testing.T) {
	dir := t.TempDir()
	// Create multiple files so 7z -mhe=on uses LZMA-compressed headers as well
	var srcFiles []string
	for i := 0; i < 12; i++ {
		p := filepath.Join(dir, fmt.Sprintf("中文测试文件_%02d.txt", i))
		content := fmt.Sprintf("File %d payload: %s\n", i, strings.Repeat("abcdef0123456789", 20))
		if err := os.WriteFile(p, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		srcFiles = append(srcFiles, p)
	}

	cases := []struct {
		name      string
		file      string
		pw        string
		args      []string
		multiFile bool
	}{
		{"zip-zipcrypto", "zc.zip", "ZipPass!2026", []string{"a", "-bd", "-y", "-tzip", "-mem=ZipCrypto"}, false},
		{"zip-zipcrypto-multi", "zc_multi.zip", "MultiZip#99", []string{"a", "-bd", "-y", "-tzip", "-mem=ZipCrypto"}, true},
		{"zip-aes128", "aes128.zip", "Aes128Secret", []string{"a", "-bd", "-y", "-tzip", "-mem=AES128"}, false},
		{"zip-aes192", "aes192.zip", "Aes192Secret", []string{"a", "-bd", "-y", "-tzip", "-mem=AES192"}, false},
		{"zip-aes256", "aes256.zip", "Aes256Secret!", []string{"a", "-bd", "-y", "-tzip", "-mem=AES256"}, false},
		{"7z-mhe-small", "mhe_small.7z", `中文 密码\with"quote`, []string{"a", "-bd", "-y", "-mhe=on"}, false},
		{"7z-mhe-lzma-hdr", "mhe_lzma.7z", "多层中文密码!@#", []string{"a", "-bd", "-y", "-mhe=on"}, true},
		{"7z-data-lzma2", "data_lzma2.7z", "数据加密中文", []string{"a", "-bd", "-y", "-mhe=off"}, false},
		{"7z-data-copy", "data_copy.7z", "存储加密密码", []string{"a", "-bd", "-y", "-mhe=off", "-mx=0"}, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			arc := filepath.Join(dir, tc.file)
			args := append(append([]string{}, tc.args...), format7zPasswordArg(tc.pw), arc)
			if tc.multiFile {
				args = append(args, srcFiles...)
			} else {
				args = append(args, srcFiles[0])
			}
			if out, err := exec.Command(getSevenZipPath(), args...).CombinedOutput(); err != nil {
				t.Fatalf("create archive failed: %v\n%s", err, out)
			}

			eng := openNativeFastEngine(arc)
			if eng == nil {
				t.Fatalf("expected native fast engine for %s, got nil", tc.name)
			}

			info, err := inspectArchiveEncryption(context.Background(), arc)
			if err != nil {
				t.Fatal(err)
			}

			dict := make([]string, 0, 65)
			for i := 0; i < 64; i++ {
				dict = append(dict, fmt.Sprintf("错误候选-%d", i))
			}
			dict = append(dict, tc.pw)

			got, err := crackArchive(arc, dict, info)
			if err != nil {
				t.Fatalf("crackArchive failed: %v", err)
			}
			if got != tc.pw {
				t.Fatalf("crackArchive() = %q, want %q", got, tc.pw)
			}
		})
	}
}

func TestParseFastRAR5HeaderAndPswCheck(t *testing.T) {
	// Build a minimal valid RAR5 Archive Encryption Header (Type 4) with known password & salt
	pw := "RAR5中文测试密码"
	var salt [16]byte
	for i := range salt {
		salt[i] = byte(0xA0 + i)
	}
	lg2 := uint8(6) // 64 iterations for fast unit test
	pcv := pbkdf2.Key([]byte(pw), salt[:], (1<<lg2)+32, 32, sha256.New)
	var pcvArr [32]byte
	copy(pcvArr[:], pcv)
	var expectedCheck [8]byte
	foldRAR5PswCheck(&expectedCheck, &pcvArr)

	// Header body: HeadType=4, HeadFlags=0, EncVer=0, EncFlags=1, KdfCount=lg2, Salt(16), PswCheck(8)
	body := []byte{4, 0, 0, 1, lg2}
	body = append(body, salt[:]...)
	body = append(body, expectedCheck[:]...)

	var fileBuf []byte
	fileBuf = append(fileBuf, rar5Signature[:]...)
	fileBuf = append(fileBuf, 0, 0, 0, 0) // HeadCRC placeholder
	fileBuf = append(fileBuf, byte(len(body)))
	fileBuf = append(fileBuf, body...)

	arcPath := filepath.Join(t.TempDir(), "synthetic.rar")
	if err := os.WriteFile(arcPath, fileBuf, 0600); err != nil {
		t.Fatal(err)
	}

	fr5, err := parseFastRAR5(arcPath)
	if err != nil {
		t.Fatalf("parseFastRAR5 failed: %v", err)
	}
	if !fr5.headersEncrypted || fr5.iterations != 64 || fr5.salt != salt || fr5.pswCheck != expectedCheck {
		t.Fatalf("unexpected RAR5 parse result: %+v", fr5)
	}

	cands := [][]byte{[]byte("wrong1"), []byte("wrong2"), []byte(pw), []byte("wrong3")}
	checks := make([][8]byte, len(cands))
	pbkdf2SHA256RAR5Batch(cands, fr5.salt[:], fr5.iterations, checks)
	if checks[2] != fr5.pswCheck {
		t.Fatalf("RAR5 batch check failed: got %x want %x", checks[2], fr5.pswCheck)
	}
	if checks[0] == fr5.pswCheck || checks[1] == fr5.pswCheck || checks[3] == fr5.pswCheck {
		t.Fatal("RAR5 batch produced unexpected match on wrong password")
	}
}

func Test7zSHANI2WayMatchesSingle(t *testing.T) {
	if !detectedCPU.hasSHANI {
		t.Skip("CPU has no SHA-NI")
	}
	salt := []byte{0x11, 0x22, 0x33, 0x44}
	pairs := [][2]string{
		{"", "a"},
		{"123456", "中文密码测试"},
		{"short", strings.Repeat("longpass", 8)},
	}
	for _, pair := range pairs {
		uA := encodeUTF16LE(pair[0], nil)
		uB := encodeUTF16LE(pair[1], nil)
		wA := derive7zKeySingle(salt, uA, 14)
		wB := derive7zKeySingle(salt, uB, 14)
		gA, gB := derive7zKeyPairSHANI(salt, uA, uB, 14)
		if gA != wA || gB != wB {
			t.Fatalf("2-way SHA-NI mismatch for %q / %q", pair[0], pair[1])
		}
	}
}

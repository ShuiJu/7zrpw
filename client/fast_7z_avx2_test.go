package main

import (
	"fmt"
	"testing"
)

func Test7zBatch8AVX2MatchesSingle(t *testing.T) {
	salt23 := make([]byte, 23)
	for i := range salt23 {
		salt23[i] = byte(i*13 + 5)
	}
	cases := []struct {
		name  string
		salt  []byte
		pwLen int
		n     int
		pow   uint8
	}{
		{"empty-pw", nil, 0, 8, 2},
		{"short-pw-pow5", nil, 2, 8, 5},
		{"len4-pow8", nil, 4, 8, 8},
		{"odd-unit-tile", []byte{1}, 4, 8, 8},
		{"odd-unit-tail", []byte{1}, 4, 8, 5},
		{"heap-tile", []byte{1, 2, 3}, 6, 8, 7},
		{"heap-tile-tail", []byte{1, 2, 3}, 6, 8, 5},
		{"partial-lanes", []byte{1, 2, 3, 4}, 8, 5, 10},
		{"single-lane", []byte{1, 2}, 0, 1, 5},
		{"pad-one-block-rem55", salt23, 24, 8, 0},
		{"pad-two-block-rem56", nil, 48, 8, 0},
		{"pad-two-block-after-full-rem56", nil, 70, 8, 2},
		{"pad-two-block-rem63", []byte{7}, 54, 8, 0},
		{"exact-block-rem0", nil, 56, 8, 2},
		{"pow63", []byte{9, 8, 7, 6}, 8, 8, 63},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pws := make7zTestPasswords(tc.n, tc.pwLen)
			got := make([][32]byte, tc.n)
			derive7zKeyBatch8AVX2(tc.salt, pws, tc.pow, got)
			for lane := range pws {
				want := derive7zKeySingle(tc.salt, pws[lane], tc.pow)
				if got[lane] != want {
					t.Fatalf("lane %d: got %x want %x", lane, got[lane], want)
				}
			}
		})
	}
}

func Benchmark7zBatch8AVX2(b *testing.B) {
	if !detectedCPU.hasAVX2 {
		b.Skip("no AVX2")
	}
	salt := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	for _, pw := range []string{"pw", "password", "longer-password-中文"} {
		p := encodeUTF16LE(pw, nil)
		pws := make([][]byte, 8)
		for i := range pws {
			pws[i] = p
		}
		out := make([][32]byte, 8)
		b.Run(fmt.Sprintf("len%d", len(p)), func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			for n := 0; n < b.N; n++ {
				derive7zKeyBatch8AVX2(salt, pws, 14, out)
			}
			bench7zBatchKeys = out
		})
	}
}

func Benchmark7zSingle(b *testing.B) {
	salt := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	p := encodeUTF16LE("password", nil)
	b.ReportAllocs()
	for n := 0; n < b.N; n++ {
		_ = derive7zKeySingle(salt, p, 14)
	}
}

func Benchmark7zBatch16AVX512ForCompare(b *testing.B) {
	if !detectedCPU.hasAVX512F {
		b.Skip("no AVX512F")
	}
	salt := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	p := encodeUTF16LE("password", nil)
	pws := make([][]byte, 16)
	for i := range pws {
		pws[i] = p
	}
	out := make([][32]byte, 16)
	b.ReportAllocs()
	for n := 0; n < b.N; n++ {
		derive7zKeyBatch16AVX512(salt, pws, 14, out)
	}
	bench7zBatchKeys = out
}

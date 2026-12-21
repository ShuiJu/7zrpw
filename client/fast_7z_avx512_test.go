package main

import (
	"fmt"
	"testing"
)

func make7zTestPasswords(n, pwLen int) [][]byte {
	pws := make([][]byte, n)
	for lane := 0; lane < n; lane++ {
		p := make([]byte, pwLen)
		for i := range p {
			p[i] = byte((lane+1)*37 + i*11 + (i >> 1))
		}
		pws[lane] = p
	}
	return pws
}

func Test7zBatch16AVX512MatchesSingle(t *testing.T) {
	if !detectedCPU.hasAVX512F {
		t.Skip("no AVX512F")
	}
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
		{"empty-pw", nil, 0, 16, 2},
		{"short-pw-pow5", nil, 2, 16, 5},
		{"len4-pow8", nil, 4, 16, 8},
		{"odd-unit-tile", []byte{1}, 4, 16, 8},
		{"odd-unit-tail", []byte{1}, 4, 16, 5},
		{"heap-tile", []byte{1, 2, 3}, 6, 16, 7},
		{"heap-tile-tail", []byte{1, 2, 3}, 6, 16, 5},
		{"partial-lanes", []byte{1, 2, 3, 4}, 8, 7, 10},
		{"single-lane", []byte{1, 2}, 0, 1, 5},
		{"pad-one-block-rem55", salt23, 24, 16, 0},
		{"pad-two-block-rem56", nil, 48, 16, 0},
		{"pad-two-block-after-full-rem56", nil, 70, 16, 2},
		{"pad-two-block-rem63", []byte{7}, 54, 16, 0},
		{"exact-block-rem0", nil, 56, 16, 2},
		{"pow63", []byte{9, 8, 7, 6}, 8, 16, 63},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pws := make7zTestPasswords(tc.n, tc.pwLen)
			got := make([][32]byte, tc.n)
			derive7zKeyBatch16AVX512(tc.salt, pws, tc.pow, got)
			for lane := range pws {
				want := derive7zKeySingle(tc.salt, pws[lane], tc.pow)
				if got[lane] != want {
					t.Fatalf("lane %d: got %x want %x", lane, got[lane], want)
				}
			}
		})
	}
}

func Benchmark7zBatch16AVX512(b *testing.B) {
	if !detectedCPU.hasAVX512F {
		b.Skip("no AVX512F")
	}
	salt := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	for _, pw := range []string{"pw", "password", "longer-password-中文"} {
		p := encodeUTF16LE(pw, nil)
		pws := make([][]byte, 16)
		for i := range pws {
			pws[i] = p
		}
		out := make([][32]byte, 16)
		b.Run(fmt.Sprintf("len%d", len(p)), func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			for n := 0; n < b.N; n++ {
				derive7zKeyBatch16AVX512(salt, pws, 14, out)
			}
			bench7zBatchKeys = out
		})
	}
}

var bench7zBatchKeys [][32]byte

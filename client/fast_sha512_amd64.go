//go:build amd64

package main

import (
	"crypto/sha512"
	"encoding/binary"
	"math/bits"
)

var sha512InitState = [8]uint64{
	0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
	0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
}

var sha512K = [80]uint64{
	0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
	0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
	0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
	0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
	0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
	0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
	0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
	0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
	0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
	0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
	0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
	0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
	0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
	0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
	0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
	0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
	0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
	0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
	0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
	0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
}

func sha512CompressScalar(state *[8]uint64, w *[16]uint64) {
	var m [80]uint64
	copy(m[:16], w[:])
	for i := 16; i < 80; i++ {
		s0 := bits.RotateLeft64(m[i-15], -1) ^ bits.RotateLeft64(m[i-15], -8) ^ (m[i-15] >> 7)
		s1 := bits.RotateLeft64(m[i-2], -19) ^ bits.RotateLeft64(m[i-2], -61) ^ (m[i-2] >> 6)
		m[i] = m[i-16] + s0 + m[i-7] + s1
	}
	a, b, c, d, e, f, g, h := state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7]
	for i := 0; i < 80; i++ {
		S1 := bits.RotateLeft64(e, -14) ^ bits.RotateLeft64(e, -18) ^ bits.RotateLeft64(e, -41)
		ch := (e & f) ^ (^e & g)
		t1 := h + S1 + ch + sha512K[i] + m[i]
		S0 := bits.RotateLeft64(a, -28) ^ bits.RotateLeft64(a, -34) ^ bits.RotateLeft64(a, -39)
		maj := (a & b) ^ (a & c) ^ (b & c)
		t2 := S0 + maj
		h, g, f, e, d, c, b, a = g, f, e, d+t1, c, b, a, t1+t2
	}
	state[0] += a
	state[1] += b
	state[2] += c
	state[3] += d
	state[4] += e
	state[5] += f
	state[6] += g
	state[7] += h
}

func sha512BlocksGeneric(state *[8]uint64, data []byte) {
	var w [16]uint64
	for len(data) >= 128 {
		for i := 0; i < 16; i++ {
			w[i] = binary.BigEndian.Uint64(data[i*8:])
		}
		sha512CompressScalar(state, &w)
		data = data[128:]
	}
}

func sha512HMACInitStates(password []byte) (ipadState, opadState [8]uint64) {
	var keyBlock [128]byte
	if len(password) > 128 {
		sum := sha512.Sum512(password)
		copy(keyBlock[:], sum[:])
	} else {
		copy(keyBlock[:], password)
	}
	var ipad, opad [16]uint64
	for i := 0; i < 16; i++ {
		word := binary.BigEndian.Uint64(keyBlock[i*8:])
		ipad[i] = word ^ 0x3636363636363636
		opad[i] = word ^ 0x5c5c5c5c5c5c5c5c
	}
	ipadState = sha512InitState
	opadState = sha512InitState
	sha512CompressScalar(&ipadState, &ipad)
	sha512CompressScalar(&opadState, &opad)
	return
}

func sha512HMACWithSaltAndBlock(ipadState, opadState [8]uint64, salt []byte, blockIndex uint64) [8]uint64 {
	st := ipadState
	var buf [128]byte
	pos := 0
	totalBytes := uint64(128 + len(salt) + 8)
	feed := func(p []byte) {
		for len(p) > 0 {
			n := copy(buf[pos:], p)
			pos += n
			p = p[n:]
			if pos == 128 {
				var w [16]uint64
				for i := 0; i < 16; i++ {
					w[i] = binary.BigEndian.Uint64(buf[i*8:])
				}
				sha512CompressScalar(&st, &w)
				pos = 0
			}
		}
	}
	feed(salt)
	var idxBytes [8]byte
	binary.BigEndian.PutUint64(idxBytes[:], blockIndex)
	feed(idxBytes[:])
	buf[pos] = 0x80
	pos++
	if pos > 112 {
		clear(buf[pos:])
		var w [16]uint64
		for i := 0; i < 16; i++ {
			w[i] = binary.BigEndian.Uint64(buf[i*8:])
		}
		sha512CompressScalar(&st, &w)
		pos = 0
	}
	clear(buf[pos:112])
	binary.BigEndian.PutUint64(buf[112:120], 0)
	binary.BigEndian.PutUint64(buf[120:128], totalBytes*8)
	var w [16]uint64
	for i := 0; i < 16; i++ {
		w[i] = binary.BigEndian.Uint64(buf[i*8:])
	}
	sha512CompressScalar(&st, &w)

	out := opadState
	var ow [16]uint64
	for i := 0; i < 8; i++ {
		ow[i] = st[i]
	}
	ow[8] = 0x8000000000000000
	ow[15] = 1536 // (128 + 64) * 8
	sha512CompressScalar(&out, &ow)
	return out
}

func pbkdf2SHA512SingleBlock(password, salt []byte, iterations int, blockIndex uint64) [64]byte {
	ipad, opad := sha512HMACInitStates(password)
	u := sha512HMACWithSaltAndBlock(ipad, opad, salt, blockIndex)
	acc := u
	var w [16]uint64
	w[8] = 0x8000000000000000
	w[15] = 1536
	for i := 1; i < iterations; i++ {
		st := ipad
		for k := 0; k < 8; k++ {
			w[k] = u[k]
		}
		sha512CompressScalar(&st, &w)
		u = opad
		for k := 0; k < 8; k++ {
			w[k] = st[k]
		}
		sha512CompressScalar(&u, &w)
		for k := 0; k < 8; k++ {
			acc[k] ^= u[k]
		}
	}
	var out [64]byte
	for i := 0; i < 8; i++ {
		binary.BigEndian.PutUint64(out[i*8:], acc[i])
	}
	return out
}

//go:noescape
func sha512Block16Way(state *[8][16]uint64, w *[16][16]uint64)

//go:noescape
func pbkdf2SHA512Iter16Way(ipad, opad, u, acc *[8][16]uint64, iters int)

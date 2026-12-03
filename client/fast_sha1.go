package main

import (
	"crypto/sha1"
	"encoding/binary"
	"math/bits"
)

var sha1InitState = [5]uint32{
	0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0,
}

// sha1CompressScalar compresses one 64-byte block (16 big-endian uint32 words) into state.
func sha1CompressScalar(state *[5]uint32, w *[16]uint32) {
	var m [16]uint32
	m = *w

	a, b, c, d, e := state[0], state[1], state[2], state[3], state[4]

	for i := 0; i < 80; i++ {
		var wi uint32
		if i < 16 {
			wi = m[i]
		} else {
			wi = bits.RotateLeft32(m[(i-3)&15]^m[(i-8)&15]^m[(i-14)&15]^m[i&15], 1)
			m[i&15] = wi
		}
		var f, k uint32
		switch {
		case i < 20:
			f = (b & c) | (^b & d)
			k = 0x5A827999
		case i < 40:
			f = b ^ c ^ d
			k = 0x6ED9EBA1
		case i < 60:
			f = (b & c) | (b & d) | (c & d)
			k = 0x8F1BBCDC
		default:
			f = b ^ c ^ d
			k = 0xCA62C1D6
		}
		tmp := bits.RotateLeft32(a, 5) + f + e + k + wi
		e = d
		d = c
		c = bits.RotateLeft32(b, 30)
		b = a
		a = tmp
	}

	state[0] += a
	state[1] += b
	state[2] += c
	state[3] += d
	state[4] += e
}

// sha1HMACInitStates computes the pre-hashed SHA-1 midstates for HMAC ipad and opad.
func sha1HMACInitStates(password []byte) (ipadState, opadState [5]uint32) {
	var keyBlock [64]byte
	if len(password) > 64 {
		sum := sha1.Sum(password)
		copy(keyBlock[:], sum[:])
	} else {
		copy(keyBlock[:], password)
	}

	var ipad, opad [16]uint32
	for i := 0; i < 16; i++ {
		word := binary.BigEndian.Uint32(keyBlock[i*4:])
		ipad[i] = word ^ 0x36363636
		opad[i] = word ^ 0x5C5C5C5C
	}

	ipadState = sha1InitState
	opadState = sha1InitState
	sha1CompressScalar(&ipadState, &ipad)
	sha1CompressScalar(&opadState, &opad)
	return
}

// sha1HMACWithSaltAndBlock computes U_1 = HMAC-SHA1(key, salt || BE32(blockIndex)) using precomputed midstates.
// Supports arbitrary salt lengths (standard WinZip AES salts are 8, 12, or 16 bytes).
func sha1HMACWithSaltAndBlock(ipadState, opadState [5]uint32, salt []byte, blockIndex uint32) [5]uint32 {
	st := ipadState
	var buf [64]byte
	pos := 0
	totalBytes := uint64(64 + len(salt) + 4)

	feed := func(p []byte) {
		for len(p) > 0 {
			n := copy(buf[pos:], p)
			pos += n
			p = p[n:]
			if pos == 64 {
				var w [16]uint32
				for i := 0; i < 16; i++ {
					w[i] = binary.BigEndian.Uint32(buf[i*4:])
				}
				sha1CompressScalar(&st, &w)
				pos = 0
			}
		}
	}

	feed(salt)
	var idxBytes [4]byte
	binary.BigEndian.PutUint32(idxBytes[:], blockIndex)
	feed(idxBytes[:])

	// Pad final block
	buf[pos] = 0x80
	pos++
	if pos > 56 {
		clear(buf[pos:])
		var w [16]uint32
		for i := 0; i < 16; i++ {
			w[i] = binary.BigEndian.Uint32(buf[i*4:])
		}
		sha1CompressScalar(&st, &w)
		pos = 0
	}
	clear(buf[pos:56])
	binary.BigEndian.PutUint64(buf[56:64], totalBytes*8)
	var w [16]uint32
	for i := 0; i < 16; i++ {
		w[i] = binary.BigEndian.Uint32(buf[i*4:])
	}
	sha1CompressScalar(&st, &w)

	// Outer hash: opadState + 20-byte inner digest
	out := opadState
	var ow [16]uint32
	ow[0] = st[0]
	ow[1] = st[1]
	ow[2] = st[2]
	ow[3] = st[3]
	ow[4] = st[4]
	ow[5] = 0x80000000
	ow[15] = 672 // (64 + 20) * 8
	sha1CompressScalar(&out, &ow)
	return out
}

// pbkdf2SHA1SingleBlockScalar computes one 20-byte PBKDF2-HMAC-SHA1 block (1-based blockIndex).
func pbkdf2SHA1SingleBlockScalar(password, salt []byte, iterations int, blockIndex uint32) [20]byte {
	ipadState, opadState := sha1HMACInitStates(password)
	u := sha1HMACWithSaltAndBlock(ipadState, opadState, salt, blockIndex)
	acc := u

	var w [16]uint32
	w[5] = 0x80000000
	w[15] = 672

	for i := 1; i < iterations; i++ {
		st := ipadState
		w[0], w[1], w[2], w[3], w[4] = u[0], u[1], u[2], u[3], u[4]
		sha1CompressScalar(&st, &w)

		u = opadState
		w[0], w[1], w[2], w[3], w[4] = st[0], st[1], st[2], st[3], st[4]
		sha1CompressScalar(&u, &w)

		acc[0] ^= u[0]
		acc[1] ^= u[1]
		acc[2] ^= u[2]
		acc[3] ^= u[3]
		acc[4] ^= u[4]
	}

	var out [20]byte
	for i := 0; i < 5; i++ {
		binary.BigEndian.PutUint32(out[i*4:], acc[i])
	}
	return out
}

// pbkdf2SHA1SingleBlockBatch8 computes one PBKDF2-HMAC-SHA1 block for up to 8 passwords using AVX2.
func pbkdf2SHA1SingleBlockBatch8(passwords [][]byte, salt []byte, iterations int, blockIndex uint32, out [][20]byte) {
	var ipad [5][8]uint32
	var opad [5][8]uint32
	var u [5][8]uint32
	var acc [5][8]uint32

	n := len(passwords)
	for lane := 0; lane < n; lane++ {
		ip, op := sha1HMACInitStates(passwords[lane])
		u1 := sha1HMACWithSaltAndBlock(ip, op, salt, blockIndex)
		for k := 0; k < 5; k++ {
			ipad[k][lane] = ip[k]
			opad[k][lane] = op[k]
			u[k][lane] = u1[k]
			acc[k][lane] = u1[k]
		}
	}

	if iterations > 1 {
		pbkdf2SHA1Iter8Way(&ipad, &opad, &u, &acc, iterations-1)
	}

	for lane := 0; lane < n; lane++ {
		for k := 0; k < 5; k++ {
			binary.BigEndian.PutUint32(out[lane][k*4:], acc[k][lane])
		}
	}
}

// pbkdf2SHA1SingleBlockBatch16 computes one PBKDF2-HMAC-SHA1 block for up to 16 passwords using AVX-512.
func pbkdf2SHA1SingleBlockBatch16(passwords [][]byte, salt []byte, iterations int, blockIndex uint32, out [][20]byte) {
	var ipad [5][16]uint32
	var opad [5][16]uint32
	var u [5][16]uint32
	var acc [5][16]uint32

	n := len(passwords)
	for lane := 0; lane < n; lane++ {
		ip, op := sha1HMACInitStates(passwords[lane])
		u1 := sha1HMACWithSaltAndBlock(ip, op, salt, blockIndex)
		for k := 0; k < 5; k++ {
			ipad[k][lane] = ip[k]
			opad[k][lane] = op[k]
			u[k][lane] = u1[k]
			acc[k][lane] = u1[k]
		}
	}

	if iterations > 1 {
		pbkdf2SHA1Iter16Way(&ipad, &opad, &u, &acc, iterations-1)
	}

	for lane := 0; lane < n; lane++ {
		for k := 0; k < 5; k++ {
			binary.BigEndian.PutUint32(out[lane][k*4:], acc[k][lane])
		}
	}
}

// pbkdf2SHA1SingleBlockBatch dispatches automatically: AVX-512 16-way -> AVX2 8-way -> Scalar.
func pbkdf2SHA1SingleBlockBatch(passwords [][]byte, salt []byte, iterations int, blockIndex uint32, out [][20]byte) {
	i := 0
	n := len(passwords)
	if detectedCPU.hasAVX512F {
		for ; i+16 <= n; i += 16 {
			pbkdf2SHA1SingleBlockBatch16(passwords[i:i+16], salt, iterations, blockIndex, out[i:i+16])
		}
		if n-i >= 9 {
			pbkdf2SHA1SingleBlockBatch16(passwords[i:n], salt, iterations, blockIndex, out[i:n])
			return
		}
	}
	if detectedCPU.hasAVX2 {
		for ; i+8 <= n; i += 8 {
			pbkdf2SHA1SingleBlockBatch8(passwords[i:i+8], salt, iterations, blockIndex, out[i:i+8])
		}
		if n-i >= 3 {
			pbkdf2SHA1SingleBlockBatch8(passwords[i:n], salt, iterations, blockIndex, out[i:n])
			return
		}
	}
	for ; i < n; i++ {
		out[i] = pbkdf2SHA1SingleBlockScalar(passwords[i], salt, iterations, blockIndex)
	}
}

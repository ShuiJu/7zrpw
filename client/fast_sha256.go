package main

import (
	"crypto/sha256"
	"encoding/binary"
	"math/bits"
)

var sha256InitState = [8]uint32{
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
	0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
}

var sha256K = [64]uint32{
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}

func sha256CompressScalar(state *[8]uint32, w *[16]uint32) {
	var m [16]uint32
	m = *w
	a, b, c, d, e, f, g, h := state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7]

	for i := 0; i < 64; i++ {
		var wi uint32
		if i < 16 {
			wi = m[i]
		} else {
			w15 := m[(i-15)&15]
			w2 := m[(i-2)&15]
			s0 := bits.RotateLeft32(w15, -7) ^ bits.RotateLeft32(w15, -18) ^ (w15 >> 3)
			s1 := bits.RotateLeft32(w2, -17) ^ bits.RotateLeft32(w2, -19) ^ (w2 >> 10)
			wi = m[i&15] + s0 + m[(i-7)&15] + s1
			m[i&15] = wi
		}
		S1 := bits.RotateLeft32(e, -6) ^ bits.RotateLeft32(e, -11) ^ bits.RotateLeft32(e, -25)
		ch := (e & f) ^ (^e & g)
		temp1 := h + S1 + ch + sha256K[i] + wi
		S0 := bits.RotateLeft32(a, -2) ^ bits.RotateLeft32(a, -13) ^ bits.RotateLeft32(a, -22)
		maj := (a & b) ^ (a & c) ^ (b & c)
		temp2 := S0 + maj

		h = g
		g = f
		f = e
		e = d + temp1
		d = c
		c = b
		b = a
		a = temp1 + temp2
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

func sha256BlocksGeneric(state *[8]uint32, data []byte) {
	var w [16]uint32
	for len(data) >= 64 {
		for i := 0; i < 16; i++ {
			w[i] = binary.BigEndian.Uint32(data[i*4:])
		}
		sha256CompressScalar(state, &w)
		data = data[64:]
	}
}

func sha256HMACInitStates(password []byte) (ipadState, opadState [8]uint32) {
	var keyBlock [64]byte
	if len(password) > 64 {
		sum := sha256.Sum256(password)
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

	ipadState = sha256InitState
	opadState = sha256InitState
	sha256CompressScalar(&ipadState, &ipad)
	sha256CompressScalar(&opadState, &opad)
	return
}

func sha256HMACWithSaltAndBlock(ipadState, opadState [8]uint32, salt []byte, blockIndex uint32) [8]uint32 {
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
				sha256CompressScalar(&st, &w)
				pos = 0
			}
		}
	}

	feed(salt)
	var idxBytes [4]byte
	binary.BigEndian.PutUint32(idxBytes[:], blockIndex)
	feed(idxBytes[:])

	buf[pos] = 0x80
	pos++
	if pos > 56 {
		clear(buf[pos:])
		var w [16]uint32
		for i := 0; i < 16; i++ {
			w[i] = binary.BigEndian.Uint32(buf[i*4:])
		}
		sha256CompressScalar(&st, &w)
		pos = 0
	}
	clear(buf[pos:56])
	binary.BigEndian.PutUint64(buf[56:64], totalBytes*8)
	var w [16]uint32
	for i := 0; i < 16; i++ {
		w[i] = binary.BigEndian.Uint32(buf[i*4:])
	}
	sha256CompressScalar(&st, &w)

	out := opadState
	var ow [16]uint32
	for i := 0; i < 8; i++ {
		ow[i] = st[i]
	}
	ow[8] = 0x80000000
	ow[15] = 768 // (64 + 32) * 8
	sha256CompressScalar(&out, &ow)
	return out
}

// pbkdf2SHA256RAR5Derive computes RAR5 key (at count), hashKey (+16), and pswCheckValue (+32)
// for a single password using the best available scalar/SHA-NI backend.
func pbkdf2SHA256RAR5Single(password, salt []byte, count int) (key, hashKey, pswCheckVal [32]byte) {
	ipad, opad := sha256HMACInitStates(password)
	u := sha256HMACWithSaltAndBlock(ipad, opad, salt, 1)
	acc := u

	runIters := func(n int) {
		if n <= 0 {
			return
		}
		if detectedCPU.hasSHANI {
			pbkdf2SHA256IterSHANI(&ipad, &opad, &u, &acc, n)
			return
		}
		var w [16]uint32
		w[8] = 0x80000000
		w[15] = 768
		for i := 0; i < n; i++ {
			st := ipad
			for k := 0; k < 8; k++ {
				w[k] = u[k]
			}
			sha256CompressScalar(&st, &w)
			u = opad
			for k := 0; k < 8; k++ {
				w[k] = st[k]
			}
			sha256CompressScalar(&u, &w)
			for k := 0; k < 8; k++ {
				acc[k] ^= u[k]
			}
		}
	}

	runIters(count - 1)
	for k := 0; k < 8; k++ {
		binary.BigEndian.PutUint32(key[k*4:], acc[k])
	}
	runIters(16)
	for k := 0; k < 8; k++ {
		binary.BigEndian.PutUint32(hashKey[k*4:], acc[k])
	}
	runIters(16)
	for k := 0; k < 8; k++ {
		binary.BigEndian.PutUint32(pswCheckVal[k*4:], acc[k])
	}
	return
}

// pbkdf2SHA256RAR5Batch computes RAR5 pswCheck (8-byte folded) for a batch of passwords,
// prioritizing AVX-512 16-way -> SHA-NI -> AVX2 8-way -> Generic.
func pbkdf2SHA256RAR5Batch(passwords [][]byte, salt []byte, count int, outChecks [][8]byte) {
	n := len(passwords)
	i := 0
	if detectedCPU.hasAVX512F {
		for ; i+16 <= n; i += 16 {
			pbkdf2SHA256RAR5Batch16(passwords[i:i+16], salt, count, outChecks[i:i+16])
		}
		if n-i >= 9 {
			pbkdf2SHA256RAR5Batch16(passwords[i:n], salt, count, outChecks[i:n])
			return
		}
	}
	if detectedCPU.hasSHANI {
		for ; i+1 < n; i += 2 {
			ipadA, opadA := sha256HMACInitStates(passwords[i])
			uA := sha256HMACWithSaltAndBlock(ipadA, opadA, salt, 1)
			accA := uA
			ipadB, opadB := sha256HMACInitStates(passwords[i+1])
			uB := sha256HMACWithSaltAndBlock(ipadB, opadB, salt, 1)
			accB := uB
			pbkdf2SHA256IterSHANI2Way(&ipadA, &opadA, &uA, &accA, &ipadB, &opadB, &uB, &accB, count+31)
			var pcvA, pcvB [32]byte
			for k := 0; k < 8; k++ {
				binary.BigEndian.PutUint32(pcvA[k*4:], accA[k])
				binary.BigEndian.PutUint32(pcvB[k*4:], accB[k])
			}
			foldRAR5PswCheck(&outChecks[i], &pcvA)
			foldRAR5PswCheck(&outChecks[i+1], &pcvB)
		}
		if i < n {
			_, _, pcv := pbkdf2SHA256RAR5Single(passwords[i], salt, count)
			foldRAR5PswCheck(&outChecks[i], &pcv)
		}
		return
	}
	if detectedCPU.hasAVX2 {
		for ; i+8 <= n; i += 8 {
			pbkdf2SHA256RAR5Batch8(passwords[i:i+8], salt, count, outChecks[i:i+8])
		}
		if n-i >= 3 {
			pbkdf2SHA256RAR5Batch8(passwords[i:n], salt, count, outChecks[i:n])
			return
		}
	}
	for ; i < n; i++ {
		_, _, pcv := pbkdf2SHA256RAR5Single(passwords[i], salt, count)
		foldRAR5PswCheck(&outChecks[i], &pcv)
	}
}

func foldRAR5PswCheck(dst *[8]byte, pcv *[32]byte) {
	for j := 0; j < 8; j++ {
		dst[j] = pcv[j] ^ pcv[j+8] ^ pcv[j+16] ^ pcv[j+24]
	}
}

func pbkdf2SHA256RAR5Batch8(passwords [][]byte, salt []byte, count int, outChecks [][8]byte) {
	var ipad, opad, u, acc [8][8]uint32
	n := len(passwords)
	for lane := 0; lane < n; lane++ {
		ip, op := sha256HMACInitStates(passwords[lane])
		u1 := sha256HMACWithSaltAndBlock(ip, op, salt, 1)
		for k := 0; k < 8; k++ {
			ipad[k][lane] = ip[k]
			opad[k][lane] = op[k]
			u[k][lane] = u1[k]
			acc[k][lane] = u1[k]
		}
	}
	pbkdf2SHA256Iter8Way(&ipad, &opad, &u, &acc, count+31)
	for lane := 0; lane < n; lane++ {
		var pcv [32]byte
		for k := 0; k < 8; k++ {
			binary.BigEndian.PutUint32(pcv[k*4:], acc[k][lane])
		}
		foldRAR5PswCheck(&outChecks[lane], &pcv)
	}
}

func pbkdf2SHA256RAR5Batch16(passwords [][]byte, salt []byte, count int, outChecks [][8]byte) {
	var ipad, opad, u, acc [8][16]uint32
	n := len(passwords)
	for lane := 0; lane < n; lane++ {
		ip, op := sha256HMACInitStates(passwords[lane])
		u1 := sha256HMACWithSaltAndBlock(ip, op, salt, 1)
		for k := 0; k < 8; k++ {
			ipad[k][lane] = ip[k]
			opad[k][lane] = op[k]
			u[k][lane] = u1[k]
			acc[k][lane] = u1[k]
		}
	}
	pbkdf2SHA256Iter16Way(&ipad, &opad, &u, &acc, count+31)
	for lane := 0; lane < n; lane++ {
		var pcv [32]byte
		for k := 0; k < 8; k++ {
			binary.BigEndian.PutUint32(pcv[k*4:], acc[k][lane])
		}
		foldRAR5PswCheck(&outChecks[lane], &pcv)
	}
}

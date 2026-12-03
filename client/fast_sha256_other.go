//go:build !amd64

package main

import "encoding/binary"

func sha256BlocksSHANI(state *[8]uint32, blocks *byte, numBlocks int) {
	// Never called on non-amd64 since detectedCPU.hasSHANI is false.
}

func sha256BlocksSHANI2Way(stateA, stateB *[8]uint32, blocksA, blocksB *byte, numBlocks int) {
	// Never called on non-amd64 since detectedCPU.hasSHANI is false.
}

func pbkdf2SHA256IterSHANI(ipad, opad, u, acc *[8]uint32, iters int) {
	var w [16]uint32
	w[8] = 0x80000000
	w[15] = 768
	for i := 0; i < iters; i++ {
		st := *ipad
		for k := 0; k < 8; k++ {
			w[k] = u[k]
		}
		sha256CompressScalar(&st, &w)
		*u = *opad
		for k := 0; k < 8; k++ {
			w[k] = st[k]
		}
		sha256CompressScalar(u, &w)
		for k := 0; k < 8; k++ {
			acc[k] ^= u[k]
		}
	}
}

func pbkdf2SHA256IterSHANI2Way(ipadA, opadA, uA, accA, ipadB, opadB, uB, accB *[8]uint32, iters int) {
	pbkdf2SHA256IterSHANI(ipadA, opadA, uA, accA, iters)
	pbkdf2SHA256IterSHANI(ipadB, opadB, uB, accB, iters)
}

func sha256Block8Way(state *[8][8]uint32, w *[16][8]uint32) {
	for lane := 0; lane < 8; lane++ {
		var st [8]uint32
		var blk [16]uint32
		for k := 0; k < 8; k++ {
			st[k] = state[k][lane]
		}
		for k := 0; k < 16; k++ {
			blk[k] = w[k][lane]
		}
		sha256CompressScalar(&st, &blk)
		for k := 0; k < 8; k++ {
			state[k][lane] = st[k]
		}
	}
}

func pbkdf2SHA256Iter8Way(ipad, opad, u, acc *[8][8]uint32, iters int) {
	for lane := 0; lane < 8; lane++ {
		var ip, op, cur, ac [8]uint32
		for k := 0; k < 8; k++ {
			ip[k] = ipad[k][lane]
			op[k] = opad[k][lane]
			cur[k] = u[k][lane]
			ac[k] = acc[k][lane]
		}
		pbkdf2SHA256IterSHANI(&ip, &op, &cur, &ac, iters)
		for k := 0; k < 8; k++ {
			u[k][lane] = cur[k]
			acc[k][lane] = ac[k]
		}
	}
}

func sha256Block16Way(state *[8][16]uint32, w *[16][16]uint32) {
	for lane := 0; lane < 16; lane++ {
		var st [8]uint32
		var blk [16]uint32
		for k := 0; k < 8; k++ {
			st[k] = state[k][lane]
		}
		for k := 0; k < 16; k++ {
			blk[k] = w[k][lane]
		}
		sha256CompressScalar(&st, &blk)
		for k := 0; k < 8; k++ {
			state[k][lane] = st[k]
		}
	}
}

func pbkdf2SHA256Iter16Way(ipad, opad, u, acc *[8][16]uint32, iters int) {
	for lane := 0; lane < 16; lane++ {
		var ip, op, cur, ac [8]uint32
		for k := 0; k < 8; k++ {
			ip[k] = ipad[k][lane]
			op[k] = opad[k][lane]
			cur[k] = u[k][lane]
			ac[k] = acc[k][lane]
		}
		pbkdf2SHA256IterSHANI(&ip, &op, &cur, &ac, iters)
		for k := 0; k < 8; k++ {
			u[k][lane] = cur[k]
			acc[k][lane] = ac[k]
		}
	}
}

var _ = binary.BigEndian

//go:build !amd64

package main

func pbkdf2SHA1Iter8Way(ipad, opad, u, acc *[5][8]uint32, iters int) {
	for lane := 0; lane < 8; lane++ {
		var ip, op, cur, ac [5]uint32
		for k := 0; k < 5; k++ {
			ip[k] = ipad[k][lane]
			op[k] = opad[k][lane]
			cur[k] = u[k][lane]
			ac[k] = acc[k][lane]
		}
		var w [16]uint32
		w[5] = 0x80000000
		w[15] = 672
		for i := 0; i < iters; i++ {
			st := ip
			w[0], w[1], w[2], w[3], w[4] = cur[0], cur[1], cur[2], cur[3], cur[4]
			sha1CompressScalar(&st, &w)
			cur = op
			w[0], w[1], w[2], w[3], w[4] = st[0], st[1], st[2], st[3], st[4]
			sha1CompressScalar(&cur, &w)
			for k := 0; k < 5; k++ {
				ac[k] ^= cur[k]
			}
		}
		for k := 0; k < 5; k++ {
			u[k][lane] = cur[k]
			acc[k][lane] = ac[k]
		}
	}
}

func pbkdf2SHA1Iter16Way(ipad, opad, u, acc *[5][16]uint32, iters int) {
	for lane := 0; lane < 16; lane++ {
		var ip, op, cur, ac [5]uint32
		for k := 0; k < 5; k++ {
			ip[k] = ipad[k][lane]
			op[k] = opad[k][lane]
			cur[k] = u[k][lane]
			ac[k] = acc[k][lane]
		}
		var w [16]uint32
		w[5] = 0x80000000
		w[15] = 672
		for i := 0; i < iters; i++ {
			st := ip
			w[0], w[1], w[2], w[3], w[4] = cur[0], cur[1], cur[2], cur[3], cur[4]
			sha1CompressScalar(&st, &w)
			cur = op
			w[0], w[1], w[2], w[3], w[4] = st[0], st[1], st[2], st[3], st[4]
			sha1CompressScalar(&cur, &w)
			for k := 0; k < 5; k++ {
				ac[k] ^= cur[k]
			}
		}
		for k := 0; k < 5; k++ {
			u[k][lane] = cur[k]
			acc[k][lane] = ac[k]
		}
	}
}

func sha1Block8Way(state *[5][8]uint32, w *[16][8]uint32) {
	for lane := 0; lane < 8; lane++ {
		var st [5]uint32
		var blk [16]uint32
		for k := 0; k < 5; k++ {
			st[k] = state[k][lane]
		}
		for k := 0; k < 16; k++ {
			blk[k] = w[k][lane]
		}
		sha1CompressScalar(&st, &blk)
		for k := 0; k < 5; k++ {
			state[k][lane] = st[k]
		}
	}
}

func sha1Block16Way(state *[5][16]uint32, w *[16][16]uint32) {
	for lane := 0; lane < 16; lane++ {
		var st [5]uint32
		var blk [16]uint32
		for k := 0; k < 5; k++ {
			st[k] = state[k][lane]
		}
		for k := 0; k < 16; k++ {
			blk[k] = w[k][lane]
		}
		sha1CompressScalar(&st, &blk)
		for k := 0; k < 5; k++ {
			state[k][lane] = st[k]
		}
	}
}

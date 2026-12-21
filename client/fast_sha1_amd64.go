//go:build amd64

package main

//go:noescape
func pbkdf2SHA1Iter8WayAVX2(ipad, opad, u, acc *[5][8]uint32, iters int)

//go:noescape
func pbkdf2SHA1Iter8WayAVX512VL(ipad, opad, u, acc *[5][8]uint32, iters int)

//go:noescape
func pbkdf2SHA1Iter16Way(ipad, opad, u, acc *[5][16]uint32, iters int)

//go:noescape
func sha1Block8WayAVX2(state *[5][8]uint32, w *[16][8]uint32)

//go:noescape
func sha1Block8WayAVX512VL(state *[5][8]uint32, w *[16][8]uint32)

//go:noescape
func sha1Block16Way(state *[5][16]uint32, w *[16][16]uint32)

func pbkdf2SHA1Iter8Way(ipad, opad, u, acc *[5][8]uint32, iters int) {
	if detectedCPU.hasAVX512VL {
		pbkdf2SHA1Iter8WayAVX512VL(ipad, opad, u, acc, iters)
		return
	}
	pbkdf2SHA1Iter8WayAVX2(ipad, opad, u, acc, iters)
}

func sha1Block8Way(state *[5][8]uint32, w *[16][8]uint32) {
	if detectedCPU.hasAVX512VL {
		sha1Block8WayAVX512VL(state, w)
		return
	}
	sha1Block8WayAVX2(state, w)
}

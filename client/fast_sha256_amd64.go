//go:build amd64

package main

//go:noescape
func sha256BlocksSHANI(state *[8]uint32, blocks *byte, numBlocks int)

//go:noescape
func sha256BlocksSHANI2Way(stateA, stateB *[8]uint32, blocksA, blocksB *byte, numBlocks int)

//go:noescape
func pbkdf2SHA256IterSHANI(ipad, opad, u, acc *[8]uint32, iters int)

//go:noescape
func pbkdf2SHA256IterSHANI2Way(ipadA, opadA, uA, accA, ipadB, opadB, uB, accB *[8]uint32, iters int)

//go:noescape
func sha256Block8Way(state *[8][8]uint32, w *[16][8]uint32)

//go:noescape
func pbkdf2SHA256Iter8Way(ipad, opad, u, acc *[8][8]uint32, iters int)

//go:noescape
func sha256Block16Way(state *[8][16]uint32, w *[16][16]uint32)

//go:noescape
func pbkdf2SHA256Iter16Way(ipad, opad, u, acc *[8][16]uint32, iters int)

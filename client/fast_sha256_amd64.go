//go:build amd64

package main

func sha256BlocksSHANI(state *[8]uint32, blocks *byte, numBlocks int)
func sha256BlocksSHANI2Way(stateA, stateB *[8]uint32, blocksA, blocksB *byte, numBlocks int)
func pbkdf2SHA256IterSHANI(ipad, opad, u, acc *[8]uint32, iters int)
func pbkdf2SHA256IterSHANI2Way(ipadA, opadA, uA, accA, ipadB, opadB, uB, accB *[8]uint32, iters int)
func sha256Block8Way(state *[8][8]uint32, w *[16][8]uint32)
func pbkdf2SHA256Iter8Way(ipad, opad, u, acc *[8][8]uint32, iters int)
func sha256Block16Way(state *[8][16]uint32, w *[16][16]uint32)
func pbkdf2SHA256Iter16Way(ipad, opad, u, acc *[8][16]uint32, iters int)

//go:build amd64

package main

func pbkdf2SHA1Iter8Way(ipad, opad, u, acc *[5][8]uint32, iters int)
func pbkdf2SHA1Iter16Way(ipad, opad, u, acc *[5][16]uint32, iters int)
func sha1Block8Way(state *[5][8]uint32, w *[16][8]uint32)
func sha1Block16Way(state *[5][16]uint32, w *[16][16]uint32)

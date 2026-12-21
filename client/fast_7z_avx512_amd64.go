//go:build amd64

package main

//go:noescape
func patch7zTileAVX512(tile []uint32, entries []z7PatchEntry, baseRound uint64)

//go:noescape
func patch7zTileAVX2(tile []uint32, entries []z7PatchEntry, baseRound uint64)

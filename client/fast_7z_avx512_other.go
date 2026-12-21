//go:build !amd64

package main

import "encoding/binary"

// patch7zTileAVX512 mirrors the amd64 assembly implementation for non-amd64 builds.
func patch7zTileAVX512(tile []uint32, entries []z7PatchEntry, baseRound uint64) {
	patch7zTileLanes(tile, entries, baseRound, 16)
}

// patch7zTileAVX2 mirrors the amd64 assembly implementation for non-amd64 builds.
func patch7zTileAVX2(tile []uint32, entries []z7PatchEntry, baseRound uint64) {
	patch7zTileLanes(tile, entries, baseRound, 8)
}

func patch7zTileLanes(tile []uint32, entries []z7PatchEntry, baseRound uint64, lanes int) {
	for i := range entries {
		e := entries[i]
		r := baseRound + uint64(e.roundOff)
		r >>= e.kShift
		var cnt [4]byte
		binary.LittleEndian.PutUint32(cnt[:], uint32(r))
		v := (uint32(cnt[0]) << 24) | (uint32(cnt[1]) << 16) | (uint32(cnt[2]) << 8) | uint32(cnt[3])
		v >>= e.jShift
		v &= e.mask
		di := int(e.dstOff >> 2)
		keep := ^e.mask
		for lane := 0; lane < lanes; lane++ {
			tile[di+lane] = (tile[di+lane] & keep) | v
		}
	}
}

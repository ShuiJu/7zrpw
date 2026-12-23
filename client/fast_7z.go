package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"unicode/utf16"
	"unsafe"
)

// z7PatchEntry describes a contiguous run of 8-byte round counter bytes inside
// one 4-byte word of a SHA-256 message block template.
type z7PatchEntry struct {
	dstOff   uint32 // byte offset of the word vector (lanes × 4 bytes stride) in the tile
	mask     uint32 // big-endian byte positions occupied by counter bytes
	roundOff uint32 // unit (round) index inside the tile
	kShift   uint32 // bit shift selecting the first counter byte
	jShift   uint32 // bit shift placing it at the first word byte position
}

var sevenZipSignature = [6]byte{'7', 'z', 0xBC, 0xAF, 0x27, 0x1C}

// 7z Property IDs
const (
	szkEnd                   = 0x00
	szkHeader                = 0x01
	szkArchiveProperties     = 0x02
	szkAdditionalStreamsInfo = 0x03
	szkMainStreamsInfo       = 0x04
	szkFilesInfo             = 0x05
	szkPackInfo              = 0x06
	szkUnpackInfo            = 0x07
	szkSubStreamsInfo        = 0x08
	szkSize                  = 0x09
	szkCRC                   = 0x0A
	szkFolder                = 0x0B
	szkCodersUnpackSize      = 0x0C
	szkNumUnpackStream       = 0x0D
	szkEncodedHeader         = 0x17
)

var (
	codec7zAES = []byte{0x06, 0xF1, 0x07, 0x01}
	codecLZMA  = []byte{0x03, 0x01, 0x01}
	codecLZMA2 = []byte{0x21}
	codecCopy  = []byte{0x00}
)

type sevenZipInnerCodec int

const (
	szInnerUnknown sevenZipInnerCodec = iota
	szInnerCopy
	szInnerLZMA
	szInnerLZMA2
)

type fast7zArchive struct {
	headersEncrypted bool
	numCyclesPower   uint8
	salt             []byte
	iv               [16]byte
	innerCodec       sevenZipInnerCodec
	encHead          [64]byte // first up to 64 bytes of encrypted stream
	encHeadLen       int
	encTail          [32]byte // last 32 bytes (prev cipher block + last cipher block) for zero-pad check
	hasTailPadCheck  bool
	padZeroLen       int // number of trailing 0x00 bytes expected in last AES block (0..15)
	packSize         uint64
	aesUnpackSize    uint64
	finalUnpackSize  uint64
	hasCRC           bool
	expectedCRC      uint32
	fullEncData      []byte // populated only for Copy inner codec <= 256KB with CRC
}

type szReader struct {
	data []byte
	pos  int
}

func (r *szReader) readByte() (byte, error) {
	if r.pos >= len(r.data) {
		return 0, fmt.Errorf("unexpected EOF")
	}
	b := r.data[r.pos]
	r.pos++
	return b, nil
}

func (r *szReader) readBytes(n int) ([]byte, error) {
	if n < 0 || r.pos+n > len(r.data) {
		return nil, fmt.Errorf("unexpected EOF reading %d bytes", n)
	}
	b := r.data[r.pos : r.pos+n]
	r.pos += n
	return b, nil
}

func (r *szReader) readUint32LE() (uint32, error) {
	b, err := r.readBytes(4)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b), nil
}

func (r *szReader) readUint64() (uint64, error) {
	first, err := r.readByte()
	if err != nil {
		return 0, err
	}
	mask := byte(0x80)
	var value uint64
	for i := 0; i < 8; i++ {
		if (first & mask) == 0 {
			high := uint64(first & (mask - 1))
			value |= high << uint(8*i)
			return value, nil
		}
		b, err := r.readByte()
		if err != nil {
			return 0, err
		}
		value |= uint64(b) << uint(8*i)
		mask >>= 1
	}
	return value, nil
}

type szCoder struct {
	codecID       []byte
	numInStreams  uint64
	numOutStreams uint64
	props         []byte
}

type szBindPair struct {
	inIndex  uint64
	outIndex uint64
}

type szFolder struct {
	coders          []szCoder
	bindPairs       []szBindPair
	packedStreams   []uint64
	totalInStreams  uint64
	totalOutStreams uint64
	unpackSizes     []uint64
	hasCRC          bool
	crc             uint32
}

type szStreamsInfo struct {
	packPos   uint64
	packSizes []uint64
	folders   []szFolder
}

func parseSZDigests(r *szReader, count int) ([]bool, []uint32, error) {
	allDefined, err := r.readByte()
	if err != nil {
		return nil, nil, err
	}
	defined := make([]bool, count)
	if allDefined != 0 {
		for i := range defined {
			defined[i] = true
		}
	} else {
		var cur byte
		mask := byte(0)
		for i := 0; i < count; i++ {
			if mask == 0 {
				cur, err = r.readByte()
				if err != nil {
					return nil, nil, err
				}
				mask = 0x80
			}
			defined[i] = (cur & mask) != 0
			mask >>= 1
		}
	}
	crcs := make([]uint32, count)
	for i := 0; i < count; i++ {
		if defined[i] {
			crcs[i], err = r.readUint32LE()
			if err != nil {
				return nil, nil, err
			}
		}
	}
	return defined, crcs, nil
}

func parseSZStreamsInfo(r *szReader) (*szStreamsInfo, error) {
	info := &szStreamsInfo{}
	for {
		id, err := r.readByte()
		if err != nil {
			return nil, err
		}
		switch id {
		case szkEnd:
			return info, nil
		case szkPackInfo:
			info.packPos, err = r.readUint64()
			if err != nil {
				return nil, err
			}
			numPackStreams, err := r.readUint64()
			if err != nil || numPackStreams > 1000000 {
				return nil, fmt.Errorf("invalid pack stream count")
			}
			for {
				pid, err := r.readByte()
				if err != nil {
					return nil, err
				}
				if pid == szkEnd {
					break
				}
				switch pid {
				case szkSize:
					info.packSizes = make([]uint64, numPackStreams)
					for i := uint64(0); i < numPackStreams; i++ {
						info.packSizes[i], err = r.readUint64()
						if err != nil {
							return nil, err
						}
					}
				case szkCRC:
					if _, _, err := parseSZDigests(r, int(numPackStreams)); err != nil {
						return nil, err
					}
				default:
					return nil, fmt.Errorf("unknown PackInfo id 0x%x", pid)
				}
			}
		case szkUnpackInfo:
			for {
				uid, err := r.readByte()
				if err != nil {
					return nil, err
				}
				if uid == szkEnd {
					break
				}
				switch uid {
				case szkFolder:
					numFolders, err := r.readUint64()
					if err != nil || numFolders > 1000000 {
						return nil, fmt.Errorf("invalid folder count")
					}
					external, err := r.readByte()
					if err != nil || external != 0 {
						return nil, fmt.Errorf("external folders unsupported")
					}
					info.folders = make([]szFolder, numFolders)
					for fi := uint64(0); fi < numFolders; fi++ {
						f, err := parseSZFolder(r)
						if err != nil {
							return nil, err
						}
						info.folders[fi] = f
					}
				case szkCodersUnpackSize:
					for fi := range info.folders {
						f := &info.folders[fi]
						f.unpackSizes = make([]uint64, f.totalOutStreams)
						for oi := uint64(0); oi < f.totalOutStreams; oi++ {
							f.unpackSizes[oi], err = r.readUint64()
							if err != nil {
								return nil, err
							}
						}
					}
				case szkCRC:
					defined, crcs, err := parseSZDigests(r, len(info.folders))
					if err != nil {
						return nil, err
					}
					for fi := range info.folders {
						info.folders[fi].hasCRC = defined[fi]
						info.folders[fi].crc = crcs[fi]
					}
				default:
					return nil, fmt.Errorf("unknown UnpackInfo id 0x%x", uid)
				}
			}
		case szkSubStreamsInfo:
			// We only need PackInfo & UnpackInfo to locate and inspect encrypted folders; stop here.
			return info, nil
		default:
			return nil, fmt.Errorf("unknown StreamsInfo id 0x%x", id)
		}
	}
}

func parseSZFolder(r *szReader) (szFolder, error) {
	var f szFolder
	numCoders, err := r.readUint64()
	if err != nil || numCoders == 0 || numCoders > 64 {
		return f, fmt.Errorf("invalid coder count")
	}
	f.coders = make([]szCoder, numCoders)
	for i := uint64(0); i < numCoders; i++ {
		flags, err := r.readByte()
		if err != nil {
			return f, err
		}
		idSize := int(flags & 0x0F)
		isComplex := (flags & 0x10) != 0
		hasAttrs := (flags & 0x20) != 0
		if (flags & 0x80) != 0 {
			return f, fmt.Errorf("alternative coders unsupported")
		}
		cid, err := r.readBytes(idSize)
		if err != nil {
			return f, err
		}
		c := szCoder{
			codecID:       append([]byte(nil), cid...),
			numInStreams:  1,
			numOutStreams: 1,
		}
		if isComplex {
			c.numInStreams, err = r.readUint64()
			if err != nil {
				return f, err
			}
			c.numOutStreams, err = r.readUint64()
			if err != nil {
				return f, err
			}
		}
		if hasAttrs {
			psize, err := r.readUint64()
			if err != nil || psize > 65536 {
				return f, fmt.Errorf("invalid coder props size")
			}
			p, err := r.readBytes(int(psize))
			if err != nil {
				return f, err
			}
			c.props = append([]byte(nil), p...)
		}
		f.coders[i] = c
		f.totalInStreams += c.numInStreams
		f.totalOutStreams += c.numOutStreams
	}

	numBindPairs := int(f.totalOutStreams) - 1
	if numBindPairs > 0 {
		f.bindPairs = make([]szBindPair, numBindPairs)
		for i := 0; i < numBindPairs; i++ {
			inIdx, err := r.readUint64()
			if err != nil {
				return f, err
			}
			outIdx, err := r.readUint64()
			if err != nil {
				return f, err
			}
			f.bindPairs[i] = szBindPair{inIndex: inIdx, outIndex: outIdx}
		}
	}

	numPackedStreams := int(f.totalInStreams) - numBindPairs
	if numPackedStreams < 1 {
		return f, fmt.Errorf("invalid packed stream count")
	}
	if numPackedStreams == 1 {
		// Find the single unbound input stream
		bound := make([]bool, f.totalInStreams)
		for _, bp := range f.bindPairs {
			if bp.inIndex < f.totalInStreams {
				bound[bp.inIndex] = true
			}
		}
		for i := uint64(0); i < f.totalInStreams; i++ {
			if !bound[i] {
				f.packedStreams = []uint64{i}
				break
			}
		}
	} else {
		f.packedStreams = make([]uint64, numPackedStreams)
		for i := 0; i < numPackedStreams; i++ {
			f.packedStreams[i], err = r.readUint64()
			if err != nil {
				return f, err
			}
		}
	}
	return f, nil
}

func parse7zAESProps(props []byte) (numCyclesPower uint8, salt []byte, iv [16]byte, err error) {
	if len(props) == 0 {
		return 0, nil, iv, fmt.Errorf("empty 7zAES properties")
	}
	first := props[0]
	numCyclesPower = first & 0x3F
	if numCyclesPower > 24 && numCyclesPower != 63 {
		return 0, nil, iv, fmt.Errorf("unsupported NumCyclesPower=%d", numCyclesPower)
	}
	if (first & 0xC0) == 0 {
		return numCyclesPower, nil, iv, nil
	}
	if len(props) < 2 {
		return 0, nil, iv, fmt.Errorf("truncated 7zAES properties")
	}
	second := props[1]
	saltSize := int((first>>7)&1) + int(second>>4)
	ivSize := int((first>>6)&1) + int(second&0x0F)
	if len(props) < 2+saltSize+ivSize || ivSize > 16 {
		return 0, nil, iv, fmt.Errorf("invalid 7zAES salt/iv sizes (%d, %d)", saltSize, ivSize)
	}
	if saltSize > 0 {
		salt = append([]byte(nil), props[2:2+saltSize]...)
	}
	copy(iv[:], props[2+saltSize:2+saltSize+ivSize])
	return numCyclesPower, salt, iv, nil
}

func classify7zInnerCodec(id []byte) sevenZipInnerCodec {
	switch {
	case bytes.Equal(id, codecLZMA):
		return szInnerLZMA
	case bytes.Equal(id, codecLZMA2):
		return szInnerLZMA2
	case bytes.Equal(id, codecCopy):
		return szInnerCopy
	default:
		return szInnerUnknown
	}
}

// extract7zFolderTarget inspects a folder to see if 7zAES directly wraps its single packed stream.
func extract7zFolderTarget(f *os.File, fileSize int64, folder *szFolder, packOffset, packSize uint64, headersEncrypted bool) (*fast7zArchive, error) {
	if len(folder.packedStreams) != 1 || packSize == 0 || packSize%16 != 0 {
		return nil, fmt.Errorf("folder not simple 7zAES stream")
	}
	if packOffset+packSize > uint64(fileSize) {
		return nil, fmt.Errorf("encrypted stream out of file bounds")
	}

	// Map each coder's input/output stream index ranges
	packInIdx := folder.packedStreams[0]
	aesCoderIdx := -1
	aesOutIdx := uint64(0)
	curIn := uint64(0)
	curOut := uint64(0)
	for ci, c := range folder.coders {
		if packInIdx >= curIn && packInIdx < curIn+c.numInStreams {
			if bytes.Equal(c.codecID, codec7zAES) && c.numInStreams == 1 && c.numOutStreams == 1 {
				aesCoderIdx = ci
				aesOutIdx = curOut
			}
			break
		}
		curIn += c.numInStreams
		curOut += c.numOutStreams
	}
	if aesCoderIdx < 0 {
		return nil, fmt.Errorf("outer coder is not 7zAES")
	}

	numCyclesPower, salt, iv, err := parse7zAESProps(folder.coders[aesCoderIdx].props)
	if err != nil {
		return nil, err
	}

	aesUnpackSize := uint64(0)
	if aesOutIdx < uint64(len(folder.unpackSizes)) {
		aesUnpackSize = folder.unpackSizes[aesOutIdx]
	}

	// Find which coder consumes aesOutIdx (inner codec)
	innerCodec := szInnerCopy
	finalUnpackSize := aesUnpackSize
	if len(folder.coders) > 1 {
		innerCodec = szInnerUnknown
		for _, bp := range folder.bindPairs {
			if bp.outIndex == aesOutIdx {
				// Find coder owning bp.inIndex
				ciIn := uint64(0)
				ciOut := uint64(0)
				for _, c := range folder.coders {
					if bp.inIndex >= ciIn && bp.inIndex < ciIn+c.numInStreams {
						innerCodec = classify7zInnerCodec(c.codecID)
						if ciOut < uint64(len(folder.unpackSizes)) {
							finalUnpackSize = folder.unpackSizes[ciOut]
						}
						break
					}
					ciIn += c.numInStreams
					ciOut += c.numOutStreams
				}
				break
			}
		}
	}

	// Must have at least one reliable fast filter (LZMA, LZMA2, Copy+header/CRC, or AES zero padding >= 1 byte)
	padZeroLen := 0
	if aesUnpackSize > 0 && aesUnpackSize < packSize && packSize-aesUnpackSize < 16 {
		padZeroLen = int(packSize - aesUnpackSize)
	}
	if innerCodec == szInnerUnknown && padZeroLen == 0 {
		return nil, fmt.Errorf("no fast native filter for inner codec")
	}

	target := &fast7zArchive{
		headersEncrypted: headersEncrypted,
		numCyclesPower:   numCyclesPower,
		salt:             salt,
		iv:               iv,
		innerCodec:       innerCodec,
		packSize:         packSize,
		aesUnpackSize:    aesUnpackSize,
		finalUnpackSize:  finalUnpackSize,
		hasCRC:           folder.hasCRC,
		expectedCRC:      folder.crc,
		padZeroLen:       padZeroLen,
	}

	headLen := int(packSize)
	if headLen > 64 {
		headLen = 64
	}
	if _, err := f.ReadAt(target.encHead[:headLen], int64(packOffset)); err != nil {
		return nil, err
	}
	target.encHeadLen = headLen

	if padZeroLen > 0 {
		if packSize >= 32 {
			if _, err := f.ReadAt(target.encTail[:32], int64(packOffset+packSize-32)); err == nil {
				target.hasTailPadCheck = true
			}
		} else {
			// Single 16-byte block: IV is the previous block!
			copy(target.encTail[:16], iv[:])
			copy(target.encTail[16:32], target.encHead[:16])
			target.hasTailPadCheck = true
		}
	}

	if innerCodec == szInnerCopy && folder.hasCRC && packSize <= 256*1024 {
		buf := make([]byte, packSize)
		if _, err := f.ReadAt(buf, int64(packOffset)); err == nil {
			target.fullEncData = buf
		}
	}

	return target, nil
}

func parseFast7z(archivePath string) (*fast7zArchive, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	stat, err := f.Stat()
	if err != nil {
		return nil, err
	}
	fileSize := stat.Size()
	if fileSize < 32 {
		return nil, fmt.Errorf("file too small for 7z")
	}

	var sigHdr [32]byte
	if _, err := f.ReadAt(sigHdr[:], 0); err != nil {
		return nil, err
	}
	if !bytes.Equal(sigHdr[:6], sevenZipSignature[:]) {
		return nil, fmt.Errorf("not a 7z file")
	}

	nextHeaderOffset := binary.LittleEndian.Uint64(sigHdr[12:20])
	nextHeaderSize := binary.LittleEndian.Uint64(sigHdr[20:28])
	if nextHeaderSize == 0 || nextHeaderSize > 64*1024*1024 || 32+nextHeaderOffset+nextHeaderSize > uint64(fileSize) {
		return nil, fmt.Errorf("7z next header out of bounds")
	}

	hdrBytes := make([]byte, nextHeaderSize)
	if _, err := f.ReadAt(hdrBytes, int64(32+nextHeaderOffset)); err != nil {
		return nil, err
	}

	r := &szReader{data: hdrBytes}
	topID, err := r.readByte()
	if err != nil {
		return nil, err
	}

	switch topID {
	case szkEncodedHeader:
		si, err := parseSZStreamsInfo(r)
		if err != nil {
			return nil, err
		}
		if len(si.folders) == 0 || len(si.packSizes) == 0 {
			return nil, fmt.Errorf("encoded header missing folder/packSize")
		}
		return extract7zFolderTarget(f, fileSize, &si.folders[0], 32+si.packPos, si.packSizes[0], true)

	case szkHeader:
		// Scan top-level sections until kMainStreamsInfo
		for {
			secID, err := r.readByte()
			if err != nil {
				return nil, err
			}
			switch secID {
			case szkEnd:
				return nil, fmt.Errorf("no encrypted streams in 7z header")
			case szkArchiveProperties:
				for {
					pid, err := r.readByte()
					if err != nil {
						return nil, err
					}
					if pid == szkEnd {
						break
					}
					psize, err := r.readUint64()
					if err != nil {
						return nil, err
					}
					if _, err := r.readBytes(int(psize)); err != nil {
						return nil, err
					}
				}
			case szkAdditionalStreamsInfo:
				if _, err := parseSZStreamsInfo(r); err != nil {
					return nil, err
				}
			case szkMainStreamsInfo:
				si, err := parseSZStreamsInfo(r)
				if err != nil {
					return nil, err
				}
				var best *fast7zArchive
				packStreamIdx := 0
				curOff := uint64(32) + si.packPos
				for fi := range si.folders {
					folder := &si.folders[fi]
					numPacks := len(folder.packedStreams)
					if packStreamIdx+numPacks > len(si.packSizes) {
						break
					}
					if numPacks == 1 {
						pSize := si.packSizes[packStreamIdx]
						if cand, err := extract7zFolderTarget(f, fileSize, folder, curOff, pSize, false); err == nil {
							if best == nil || cand.packSize < best.packSize {
								best = cand
							}
						}
					}
					for k := 0; k < numPacks; k++ {
						curOff += si.packSizes[packStreamIdx+k]
					}
					packStreamIdx += numPacks
				}
				if best != nil {
					return best, nil
				}
				return nil, fmt.Errorf("no natively supported encrypted folder in 7z")
			default:
				return nil, fmt.Errorf("unexpected 7z header section 0x%x", secID)
			}
		}

	default:
		return nil, fmt.Errorf("unexpected 7z header ID 0x%x", topID)
	}
}

// encodeUTF16LE encodes a UTF-8 Go string into UTF-16LE bytes (exact 7-Zip password encoding).
func encodeUTF16LE(s string, dst []byte) []byte {
	return appendUTF16LE(s, dst[:0])
}

func appendUTF16LE(s string, dst []byte) []byte {
	for _, r := range s {
		if r <= 0xFFFF {
			dst = append(dst, byte(r), byte(r>>8))
		} else {
			r1, r2 := utf16.EncodeRune(r)
			dst = append(dst, byte(r1), byte(r1>>8), byte(r2), byte(r2>>8))
		}
	}
	return dst
}

func gcdInt(a, b int) int {
	for b != 0 {
		a, b = b, a%b
	}
	return a
}

// derive7zKeySingle computes the 32-byte AES-256 key for one password using 7z's SHA-256 KDF.
// Uses pre-tiled L1 buffer + SHA-NI hardware acceleration when available.
func derive7zKeySingle(salt, pwUTF16 []byte, numCyclesPower uint8) [32]byte {
	if numCyclesPower == 63 {
		var key [32]byte
		n := copy(key[:], salt)
		copy(key[n:], pwUTF16)
		return key
	}

	numRounds := uint64(1) << numCyclesPower
	baseLen := len(salt) + len(pwUTF16)
	unitLen := baseLen + 8
	totalBytes := uint64(unitLen) * numRounds

	// Prepare base = salt || pwUTF16 on stack if small
	var baseStack [256]byte
	var base []byte
	if baseLen <= len(baseStack) {
		base = baseStack[:baseLen]
	} else {
		base = make([]byte, baseLen)
	}
	copy(base, salt)
	copy(base[len(salt):], pwUTF16)

	// Fast SHA-NI path with pre-tiled L1 block buffer (zero per-iteration password copying!)
	if detectedCPU.hasSHANI && unitLen <= 512 {
		state := sha256InitState
		// Compute exact tile size aligned to 64-byte SHA-256 blocks
		minTileIters := 64 / gcdInt(unitLen, 64)
		minTileBytes := minTileIters * unitLen

		var buf [4096]byte
		if minTileBytes <= len(buf) {
			reps := len(buf) / minTileBytes
			tileIters := uint64(minTileIters * reps)
			tileBytes := int(tileIters) * unitLen
			tileBlocks := tileBytes / 64

			// Pre-populate base once across the entire tile!
			for k := uint64(0); k < tileIters; k++ {
				copy(buf[int(k)*unitLen:], base)
			}

			var round uint64
			for round+tileIters <= numRounds {
				off := baseLen
				for k := uint64(0); k < tileIters; k++ {
					binary.LittleEndian.PutUint64(buf[off:], round+k)
					off += unitLen
				}
				sha256BlocksSHANI(&state, &buf[0], tileBlocks)
				round += tileIters
			}

			// Remaining rounds + SHA-256 final padding
			remPos := 0
			for ; round < numRounds; round++ {
				remPos += copy(buf[remPos:], base)
				binary.LittleEndian.PutUint64(buf[remPos:], round)
				remPos += 8
				if remPos >= 3968 {
					blks := remPos / 64
					sha256BlocksSHANI(&state, &buf[0], blks)
					left := remPos - blks*64
					copy(buf[:left], buf[blks*64:remPos])
					remPos = left
				}
			}
			// Final padding
			buf[remPos] = 0x80
			remPos++
			remMod := remPos % 64
			padZeros := (56 - remMod + 64) % 64
			clear(buf[remPos : remPos+padZeros])
			remPos += padZeros
			binary.BigEndian.PutUint64(buf[remPos:], totalBytes*8)
			remPos += 8
			sha256BlocksSHANI(&state, &buf[0], remPos/64)

			var key [32]byte
			for i := 0; i < 8; i++ {
				binary.BigEndian.PutUint32(key[i*4:], state[i])
			}
			return key
		}
	}

	// Streaming SHA-256 fallback (uses Go stdlib hardware-accelerated SHA-256)
	h := sha256.New()
	var chunk [4096]byte
	chunkIters := uint64(len(chunk) / unitLen)
	if chunkIters == 0 {
		var cnt [8]byte
		for r := uint64(0); r < numRounds; r++ {
			h.Write(base)
			binary.LittleEndian.PutUint64(cnt[:], r)
			h.Write(cnt[:])
		}
	} else {
		chunkBytes := int(chunkIters) * unitLen
		for k := uint64(0); k < chunkIters; k++ {
			copy(chunk[int(k)*unitLen:], base)
		}
		var round uint64
		for round+chunkIters <= numRounds {
			off := baseLen
			for k := uint64(0); k < chunkIters; k++ {
				binary.LittleEndian.PutUint64(chunk[off:], round+k)
				off += unitLen
			}
			h.Write(chunk[:chunkBytes])
			round += chunkIters
		}
		for ; round < numRounds; round++ {
			off := 0
			off += copy(chunk[off:], base)
			binary.LittleEndian.PutUint64(chunk[off:], round)
			h.Write(chunk[:unitLen])
		}
	}
	var key [32]byte
	h.Sum(key[:0])
	return key
}

// z7WorkerScratch holds per-worker reusable buffers for derive7zKeyBatchWithScratch
// and planned SIMD task execution, eliminating per-batch heap allocations.
type z7WorkerScratch struct {
	tile []uint32
	plan []z7PatchEntry
	keys [][32]byte
	pws  [][]byte
}

// derive7zKeyBatch16AVX512 computes 16 keys of identical UTF-16LE byte length simultaneously using AVX-512F.
func derive7zKeyBatch16AVX512(salt []byte, pwUTF16s [][]byte, numCyclesPower uint8, outKeys [][32]byte) {
	derive7zKeyBatchWithScratch(salt, pwUTF16s, numCyclesPower, outKeys, 16, nil)
}

// derive7zKeyBatch8AVX2 computes 8 keys of identical UTF-16LE byte length simultaneously using AVX2.
func derive7zKeyBatch8AVX2(salt []byte, pwUTF16s [][]byte, numCyclesPower uint8, outKeys [][32]byte) {
	derive7zKeyBatchWithScratch(salt, pwUTF16s, numCyclesPower, outKeys, 8, nil)
}

// derive7zKeyBatch computes one 7z SHA-256 KDF key per lane for passwords of identical UTF-16LE
// byte length, using the 16-lane AVX-512F kernel (lanes == 16) or the 8-lane AVX2 kernel (lanes == 8).
func derive7zKeyBatch(salt []byte, pwUTF16s [][]byte, numCyclesPower uint8, outKeys [][32]byte, lanes int) {
	derive7zKeyBatchWithScratch(salt, pwUTF16s, numCyclesPower, outKeys, lanes, nil)
}

// derive7zKeyBatchWithScratch is the scratch-reusing implementation of derive7zKeyBatch.
// Because all lanes share the same base length, the SHA-256 message stream for every lane has
// identical base/counter byte layout. A per-call template tile holds the base bytes of all lanes
// in the block kernel's word-major layout; each tile is reused for whole rounds and only its
// active counter-byte lanes (kShift < numCyclesPower) are patched with a single broadcast per
// contiguous run.
func derive7zKeyBatchWithScratch(salt []byte, pwUTF16s [][]byte, numCyclesPower uint8, outKeys [][32]byte, lanes int, scratch *z7WorkerScratch) {
	n := len(pwUTF16s)
	if n == 0 {
		return
	}
	if numCyclesPower == 63 || len(salt)+len(pwUTF16s[0])+8 > 512 {
		for lane := 0; lane < n; lane++ {
			outKeys[lane] = derive7zKeySingle(salt, pwUTF16s[lane], numCyclesPower)
		}
		return
	}

	pwLen := len(pwUTF16s[0])
	baseLen := len(salt) + pwLen
	unitLen := baseLen + 8

	// Tile size: a multiple of both unitLen and 64 bytes, targeting ~1KB of stream
	// bytes when the minimal alignment allows it.
	tileRoundsPer := 64 / gcdInt(unitLen, 64)
	minTileBytes := unitLen * tileRoundsPer
	reps := 1
	if minTileBytes <= 1024 {
		reps = 1024 / minTileBytes
	}
	tileRounds := tileRoundsPer * reps
	tileBytes := tileRounds * unitLen
	tileBlocks := tileBytes / 64
	tileWords := tileBlocks * 16
	needTile := tileWords * lanes

	if scratch != nil {
		if cap(scratch.tile) < needTile {
			scratch.tile = make([]uint32, needTile)
		}
		tile := scratch.tile[:needTile]
		plan := scratch.plan[:0]
		scratch.plan = derive7zKeyBatchCore(salt, pwUTF16s, numCyclesPower, outKeys, lanes, tile, plan, tileRounds, tileBlocks, tileWords)
		return
	}

	var tileStack [4096]uint32
	var tile []uint32
	if needTile <= len(tileStack) {
		tile = tileStack[:needTile]
	} else {
		tile = make([]uint32, needTile)
	}

	var planStack [512]z7PatchEntry
	var plan []z7PatchEntry
	if tileBlocks <= 16 {
		plan = planStack[:0]
	} else {
		plan = make([]z7PatchEntry, 0, tileRounds*3)
	}

	_ = derive7zKeyBatchCore(salt, pwUTF16s, numCyclesPower, outKeys, lanes, tile, plan, tileRounds, tileBlocks, tileWords)
}

func derive7zKeyBatchCore(salt []byte, pwUTF16s [][]byte, numCyclesPower uint8, outKeys [][32]byte, lanes int, tile []uint32, plan []z7PatchEntry, tileRounds, tileBlocks, tileWords int) []z7PatchEntry {
	n := len(pwUTF16s)
	pwLen := len(pwUTF16s[0])
	baseLen := len(salt) + pwLen
	unitLen := baseLen + 8
	numRounds := uint64(1) << numCyclesPower
	totalBytes := uint64(unitLen) * numRounds

	var state [8 * 16]uint32
	for k := 0; k < 8; k++ {
		for lane := 0; lane < lanes; lane++ {
			state[k*lanes+lane] = sha256InitState[k]
		}
	}

	// Build the base-byte template and the counter patch plan once per call.
	pw0 := pwUTF16s[0]
	off := 0
	roundIdx := uint32(0)
	cyclesPow := uint32(numCyclesPower)
	for w := 0; w < tileWords; w++ {
		var bOff [4]int
		var bUnit [4]uint32
		for j := 0; j < 4; j++ {
			bOff[j] = off
			bUnit[j] = roundIdx
			off++
			if off == unitLen {
				off = 0
				roundIdx++
			}
		}
		// Base bytes for all lanes (counter bytes stay zero in the template).
		for lane := 0; lane < lanes; lane++ {
			p := pw0
			if lane < n {
				p = pwUTF16s[lane]
			}
			var word uint32
			for j := 0; j < 4; j++ {
				o := bOff[j]
				if o < baseLen {
					var b byte
					if o < len(salt) {
						b = salt[o]
					} else {
						b = p[o-len(salt)]
					}
					word |= uint32(b) << (24 - 8*uint32(j))
				}
			}
			tile[w*lanes+lane] = word
		}
		// Counter byte runs within this word. Skip high counter bytes whose bit offset
		// is >= numCyclesPower because they remain identically 0 for all rounds.
		have := false
		var cur z7PatchEntry
		for j := 0; j < 4; j++ {
			o := bOff[j]
			if o >= baseLen && uint32(o-baseLen)*8 < cyclesPow {
				if !have || cur.roundOff != bUnit[j] {
					if have {
						plan = append(plan, cur)
					}
					cur = z7PatchEntry{
						dstOff:   uint32(w * lanes * 4),
						roundOff: bUnit[j],
						kShift:   8 * uint32(o-baseLen),
						jShift:   8 * uint32(j),
					}
					have = true
				}
				cur.mask |= uint32(0xFF) << (24 - 8*uint32(j))
			} else if have {
				plan = append(plan, cur)
				have = false
			}
		}
		if have {
			plan = append(plan, cur)
		}
	}

	blockStride := 16 * lanes // uint32 words per message block in the tile
	numTiles := numRounds / uint64(tileRounds)
	tileRoundsU64 := uint64(tileRounds)
	if lanes == 16 {
		for t := uint64(0); t < numTiles; t++ {
			patch7zTileAVX512(tile, plan, t*tileRoundsU64)
			run7zBlocks(16, &state, tile, 0, tileBlocks)
		}
	} else {
		for t := uint64(0); t < numTiles; t++ {
			patch7zTileAVX2(tile, plan, t*tileRoundsU64)
			run7zBlocks(8, &state, tile, 0, tileBlocks)
		}
	}

	tailRounds := numRounds - numTiles*tileRoundsU64
	rem := 0
	tailFullBlocks := 0
	if tailRounds > 0 {
		if lanes == 16 {
			patch7zTileAVX512(tile, plan, numTiles*tileRoundsU64)
		} else {
			patch7zTileAVX2(tile, plan, numTiles*tileRoundsU64)
		}
		tailBytes := int(tailRounds) * unitLen
		tailFullBlocks = tailBytes / 64
		rem = tailBytes % 64
		run7zBlocks(lanes, &state, tile, 0, tailFullBlocks)
	}

	// Build the final padded block(s) from the (at most) 64 trailing stream bytes.
	var fin [2 * 16 * 16]uint32
	padWord := rem / 4
	partial := rem % 4
	if rem > 0 {
		tileOff := tailFullBlocks * blockStride
		copy(fin[:padWord*lanes], tile[tileOff:tileOff+padWord*lanes])
		if partial > 0 {
			mask := ^uint32(0) << (32 - 8*uint32(partial))
			for lane := 0; lane < lanes; lane++ {
				fin[padWord*lanes+lane] = tile[tileOff+padWord*lanes+lane] & mask
			}
		}
	}
	padBit := uint32(0x80) << (24 - 8*uint32(partial))
	for lane := 0; lane < lanes; lane++ {
		fin[padWord*lanes+lane] |= padBit
	}
	bitLen := totalBytes * 8
	hi := uint32(bitLen >> 32)
	lo := uint32(bitLen)
	bitBase := 0
	if rem >= 56 {
		bitBase = 16 * lanes
	}
	for lane := 0; lane < lanes; lane++ {
		fin[bitBase+14*lanes+lane] = hi
		fin[bitBase+15*lanes+lane] = lo
	}
	if lanes == 16 {
		st := (*[8][16]uint32)(unsafe.Pointer(&state[0]))
		sha256Block16Way(st, (*[16][16]uint32)(unsafe.Pointer(&fin[0])))
		if rem >= 56 {
			sha256Block16Way(st, (*[16][16]uint32)(unsafe.Pointer(&fin[16*lanes])))
		}
	} else {
		st := (*[8][8]uint32)(unsafe.Pointer(&state[0]))
		sha256Block8Way(st, (*[16][8]uint32)(unsafe.Pointer(&fin[0])))
		if rem >= 56 {
			sha256Block8Way(st, (*[16][8]uint32)(unsafe.Pointer(&fin[16*lanes])))
		}
	}

	for lane := 0; lane < n; lane++ {
		for k := 0; k < 8; k++ {
			binary.BigEndian.PutUint32(outKeys[lane][k*4:], state[k*lanes+lane])
		}
	}
	return plan
}

// run7zBlocks compresses count message blocks from the word-major tile into state.
func run7zBlocks(lanes int, state *[8 * 16]uint32, tile []uint32, first, count int) {
	blockStride := 16 * lanes
	if lanes == 16 {
		st := (*[8][16]uint32)(unsafe.Pointer(state))
		for b := first; b < first+count; b++ {
			sha256Block16Way(st, (*[16][16]uint32)(unsafe.Pointer(&tile[b*blockStride])))
		}
		return
	}
	st := (*[8][8]uint32)(unsafe.Pointer(state))
	for b := first; b < first+count; b++ {
		sha256Block8Way(st, (*[16][8]uint32)(unsafe.Pointer(&tile[b*blockStride])))
	}
}

// check7zCandidateKey decrypts the stream head/tail with key and runs mathematically sound filters
// (zero false negatives; eliminates 99.6% to 99.9999% of wrong keys).
func (z *fast7zArchive) checkCandidateKey(key [32]byte) bool {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return false
	}

	// 1. If 7zAES zero-padding exists on the final 16-byte block, verify it first (only 1 AES decrypt!)
	if z.hasTailPadCheck && z.padZeroLen > 0 {
		var lastPlain [16]byte
		block.Decrypt(lastPlain[:], z.encTail[16:32])
		for i := 16 - z.padZeroLen; i < 16; i++ {
			if (lastPlain[i] ^ z.encTail[i]) != 0 {
				return false
			}
		}
	}

	// 2. Decrypt first block (16 bytes) via AES-256-CBC with IV
	var plain [16]byte
	block.Decrypt(plain[:], z.encHead[:16])
	for i := 0; i < 16; i++ {
		plain[i] ^= z.iv[i]
	}

	switch z.innerCodec {
	case szInnerLZMA:
		// LZMA range decoder ALWAYS requires byte 0 == 0x00
		if plain[0] != 0x00 {
			return false
		}
		return true

	case szInnerLZMA2:
		b0 := plain[0]
		if b0 == 0x00 {
			return z.finalUnpackSize == 0
		}
		if b0 == 0x01 || b0 == 0x02 {
			// Uncompressed chunk: uint16 BE chunk size - 1
			chunkLen := uint64(binary.BigEndian.Uint16(plain[1:3])) + 1
			if z.finalUnpackSize > 0 && chunkLen > z.finalUnpackSize {
				return false
			}
			if z.aesUnpackSize > 0 && chunkLen+3 > z.aesUnpackSize {
				return false
			}
			return true
		}
		if b0 >= 0xE0 {
			// First LZMA2 compressed chunk MUST reset dict+state+props (0xE0..0xFF)
			unpackChunk := (uint64(b0&0x1F)<<16 | uint64(plain[1])<<8 | uint64(plain[2])) + 1
			packChunk := uint64(binary.BigEndian.Uint16(plain[3:5])) + 1
			prop := plain[5]
			rcFirst := plain[6]
			if prop >= 225 || rcFirst != 0x00 {
				return false
			}
			if z.finalUnpackSize > 0 && unpackChunk > z.finalUnpackSize {
				return false
			}
			if z.aesUnpackSize > 0 && packChunk+6 > z.aesUnpackSize {
				return false
			}
			return true
		}
		return false

	case szInnerCopy:
		if z.headersEncrypted {
			if plain[0] != szkHeader {
				return false
			}
		}
		if len(z.fullEncData) > 0 && z.hasCRC && z.aesUnpackSize <= uint64(len(z.fullEncData)) {
			dec := make([]byte, len(z.fullEncData))
			cbc := cipher.NewCBCDecrypter(block, z.iv[:])
			cbc.CryptBlocks(dec, z.fullEncData)
			return crc32.ChecksumIEEE(dec[:z.aesUnpackSize]) == z.expectedCRC
		}
		return true

	default:
		return z.hasTailPadCheck && z.padZeroLen > 0
	}
}

// szStreamFiller streams 64-byte SHA-256 blocks (including final padding) for one 7z KDF password.
type szStreamFiller struct {
	baseBuf    [512]byte
	base       []byte
	baseLen    int
	unitLen    int
	numRounds  uint64
	round      uint64
	totalBits  uint64
	tileBuf    [8192]byte
	tileIters  uint64
	tileBlocks int
	remPos     int
	done       bool
}

func (s *szStreamFiller) init(salt, pwUTF16 []byte, numCyclesPower uint8) {
	s.numRounds = uint64(1) << numCyclesPower
	s.baseLen = len(salt) + len(pwUTF16)
	s.unitLen = s.baseLen + 8
	s.totalBits = uint64(s.unitLen) * s.numRounds * 8
	if s.baseLen <= len(s.baseBuf) {
		s.base = s.baseBuf[:s.baseLen]
	} else {
		s.base = make([]byte, s.baseLen)
	}
	copy(s.base, salt)
	copy(s.base[len(salt):], pwUTF16)

	minTileIters := 64 / gcdInt(s.unitLen, 64)
	minTileBytes := minTileIters * s.unitLen
	if minTileBytes <= len(s.tileBuf) {
		reps := len(s.tileBuf) / minTileBytes
		s.tileIters = uint64(minTileIters * reps)
		s.tileBlocks = int(s.tileIters) * s.unitLen / 64
		for k := uint64(0); k < s.tileIters; k++ {
			copy(s.tileBuf[int(k)*s.unitLen:], s.base)
		}
	}
}

// nextBlocks fills tileBuf with up to 64 contiguous 64-byte SHA-256 blocks and returns the block count.
func (s *szStreamFiller) nextBlocks() int {
	if s.done {
		return 0
	}
	if s.tileIters > 0 && s.round+s.tileIters <= s.numRounds {
		off := s.baseLen
		r := s.round
		end := r + s.tileIters
		u := s.unitLen
		for ; r < end; r++ {
			binary.LittleEndian.PutUint64(s.tileBuf[off:], r)
			off += u
		}
		s.round = end
		return s.tileBlocks
	}

	// Tail rounds + SHA-256 final padding (non-tiled fallback or final partial tile)
	pos := s.remPos
	for s.round < s.numRounds && pos+s.unitLen <= len(s.tileBuf)-72 {
		pos += copy(s.tileBuf[pos:], s.base)
		binary.LittleEndian.PutUint64(s.tileBuf[pos:], s.round)
		pos += 8
		s.round++
	}
	if s.round < s.numRounds {
		blks := pos / 64
		s.remPos = pos - blks*64
		if blks > 0 {
			return blks
		}
	}

	// All rounds consumed; append SHA-256 padding
	s.tileBuf[pos] = 0x80
	pos++
	remMod := pos % 64
	padZeros := (56 - remMod + 64) % 64
	clear(s.tileBuf[pos : pos+padZeros])
	pos += padZeros
	binary.BigEndian.PutUint64(s.tileBuf[pos:], s.totalBits)
	pos += 8
	s.done = true
	s.remPos = 0
	return pos / 64
}

func (s *szStreamFiller) shiftTail(blks int) {
	if !s.done && s.remPos > 0 {
		copy(s.tileBuf[:s.remPos], s.tileBuf[blks*64:blks*64+s.remPos])
	}
}

// derive7zKeyPairSHANI computes two 7z AES-256 keys simultaneously using 2-way interleaved SHA-NI,
// hiding SHA256RNDS2 instruction latency for ~1.7x-2.0x higher per-core throughput.
func derive7zKeyPairSHANI(salt, pwA, pwB []byte, numCyclesPower uint8) (keyA, keyB [32]byte) {
	if numCyclesPower == 63 || len(salt)+len(pwA)+8 > 512 || len(salt)+len(pwB)+8 > 512 {
		return derive7zKeySingle(salt, pwA, numCyclesPower), derive7zKeySingle(salt, pwB, numCyclesPower)
	}

	var fa, fb szStreamFiller
	fa.init(salt, pwA, numCyclesPower)
	fb.init(salt, pwB, numCyclesPower)

	stA := sha256InitState
	stB := sha256InitState

	blksA := fa.nextBlocks()
	blksB := fb.nextBlocks()
	offA, offB := 0, 0

	for blksA > 0 && blksB > 0 {
		n := blksA
		if blksB < n {
			n = blksB
		}
		sha256BlocksSHANI2Way(&stA, &stB, &fa.tileBuf[offA*64], &fb.tileBuf[offB*64], n)
		offA += n
		blksA -= n
		offB += n
		blksB -= n
		if blksA == 0 {
			fa.shiftTail(offA)
			blksA = fa.nextBlocks()
			offA = 0
		}
		if blksB == 0 {
			fb.shiftTail(offB)
			blksB = fb.nextBlocks()
			offB = 0
		}
	}

	for blksA > 0 {
		sha256BlocksSHANI(&stA, &fa.tileBuf[offA*64], blksA)
		fa.shiftTail(offA + blksA)
		blksA = fa.nextBlocks()
		offA = 0
	}
	for blksB > 0 {
		sha256BlocksSHANI(&stB, &fb.tileBuf[offB*64], blksB)
		fb.shiftTail(offB + blksB)
		blksB = fb.nextBlocks()
		offB = 0
	}

	for i := 0; i < 8; i++ {
		binary.BigEndian.PutUint32(keyA[i*4:], stA[i])
		binary.BigEndian.PutUint32(keyB[i*4:], stB[i])
	}
	return keyA, keyB
}

// test7zBatchCPU tests a slice of candidate passwords on CPU, prioritizing AVX-512 -> 2-way SHA-NI -> AVX2 -> Generic.
func (z *fast7zArchive) testBatchCPU(ctx context.Context, archivePath string, info archiveEncryptionInfo, candidates []string) (int, bool) {
	if detectedCPU.hasAVX512F && len(candidates) >= 16 {
		return z.testBatchSIMD(ctx, archivePath, info, candidates, 16)
	}
	if detectedCPU.hasSHANI {
		// Pair candidates with similar UTF-16LE lengths so both SHA-NI lanes finish
		// at nearly the exact same block count (maximizing 2-way interleaving).
		type pwEntry struct {
			origIdx int
			start   int
			end     int
		}
		var stackEntries [64]pwEntry
		var entries []pwEntry
		if len(candidates) <= len(stackEntries) {
			entries = stackEntries[:len(candidates)]
		} else {
			entries = make([]pwEntry, len(candidates))
		}
		var u16Pool [2048]byte
		pool := u16Pool[:0]
		for i, pw := range candidates {
			start := len(pool)
			pool = appendUTF16LE(pw, pool)
			entries[i] = pwEntry{origIdx: i, start: start, end: len(pool)}
		}
		// Insertion sort by UTF-16LE byte length so paired streams finish together
		for i := 1; i < len(entries); i++ {
			cur := entries[i]
			curLen := cur.end - cur.start
			j := i - 1
			for j >= 0 && (entries[j].end-entries[j].start) > curLen {
				entries[j+1] = entries[j]
				j--
			}
			entries[j+1] = cur
		}

		i := 0
		for ; i+1 < len(entries); i += 2 {
			if ctx.Err() != nil {
				return -1, false
			}
			keyA, keyB := derive7zKeyPairSHANI(z.salt, pool[entries[i].start:entries[i].end], pool[entries[i+1].start:entries[i+1].end], z.numCyclesPower)
			if z.checkCandidateKey(keyA) {
				orig := entries[i].origIdx
				if testPassword(ctx, archivePath, candidates[orig], info) {
					return orig, true
				}
			}
			if z.checkCandidateKey(keyB) {
				orig := entries[i+1].origIdx
				if testPassword(ctx, archivePath, candidates[orig], info) {
					return orig, true
				}
			}
		}
		if i < len(entries) {
			if ctx.Err() != nil {
				return -1, false
			}
			keyA := derive7zKeySingle(z.salt, pool[entries[i].start:entries[i].end], z.numCyclesPower)
			if z.checkCandidateKey(keyA) {
				orig := entries[i].origIdx
				if testPassword(ctx, archivePath, candidates[orig], info) {
					return orig, true
				}
			}
		}
		return -1, false
	}
	if detectedCPU.hasAVX2 && len(candidates) >= 8 {
		return z.testBatchSIMD(ctx, archivePath, info, candidates, 8)
	}
	var utf16Buf [256]byte
	for i, pw := range candidates {
		if ctx.Err() != nil {
			return -1, false
		}
		pwU16 := encodeUTF16LE(pw, utf16Buf[:0])
		key := derive7zKeySingle(z.salt, pwU16, z.numCyclesPower)
		if z.checkCandidateKey(key) {
			if testPassword(ctx, archivePath, pw, info) {
				return i, true
			}
		}
	}
	return -1, false
}

// testBatchSIMD groups candidates by UTF-16LE length so all SIMD lanes execute identically without divergence.
func (z *fast7zArchive) testBatchSIMD(ctx context.Context, archivePath string, info archiveEncryptionInfo, candidates []string, lanes int) (int, bool) {
	type item struct {
		origIdx int
		utf16   []byte
	}
	buckets := make(map[int][]item)
	for i, pw := range candidates {
		u16 := encodeUTF16LE(pw, nil)
		buckets[len(u16)] = append(buckets[len(u16)], item{origIdx: i, utf16: u16})
	}

	keys := make([][32]byte, lanes)
	pws := make([][]byte, lanes)
	for _, group := range buckets {
		j := 0
		for j < len(group) {
			if ctx.Err() != nil {
				return -1, false
			}
			rem := len(group) - j
			if rem >= lanes || rem >= lanes/2 {
				take := rem
				if take > lanes {
					take = lanes
				}
				for k := 0; k < take; k++ {
					pws[k] = group[j+k].utf16
				}
				if lanes == 16 {
					derive7zKeyBatch16AVX512(z.salt, pws[:take], z.numCyclesPower, keys[:take])
				} else {
					derive7zKeyBatch8AVX2(z.salt, pws[:take], z.numCyclesPower, keys[:take])
				}
				for k := 0; k < take; k++ {
					if z.checkCandidateKey(keys[k]) {
						orig := group[j+k].origIdx
						if testPassword(ctx, archivePath, candidates[orig], info) {
							return orig, true
						}
					}
				}
				j += take
			} else {
				for ; j < len(group); j++ {
					key := derive7zKeySingle(z.salt, group[j].utf16, z.numCyclesPower)
					if z.checkCandidateKey(key) {
						orig := group[j].origIdx
						if testPassword(ctx, archivePath, candidates[orig], info) {
							return orig, true
						}
					}
				}
			}
		}
	}
	return -1, false
}

const z7PlannerWindowSize = 65536

type z7TaskKind uint8

const (
	z7TaskSIMD z7TaskKind = iota
	z7TaskPair
	z7TaskSingle
)

type z7PWEntry struct {
	origIdx int
	start   int
	end     int
}

type z7Task struct {
	kind       z7TaskKind
	realCount  uint8
	minOrigIdx int
	entryOff   int
}

type z7WindowPlan struct {
	arena       []byte
	tasks       []z7Task
	taskEntries []z7PWEntry
}

type z7TailCarry struct {
	valid   bool
	origIdx int
	pw      string
}

func z7PadMinThreshold(lanes int) int {
	switch lanes {
	case 16:
		return 9
	case 8:
		return 4
	default:
		return lanes
	}
}

// plan7zWindow encodes candidates[winStart:winEnd] once into a contiguous UTF-16LE arena,
// buckets them by UTF-16LE byte length while preserving ascending origIdx inside each bucket,
// emits full SIMD tasks sorted by minOrigIdx, pads medium tails (rem >= 9 for 16-way, rem >= 4 for 8-way),
// and pairs small tails across lengths (sorted by UTF-16LE length) so at most 1 entry falls back to single.
// If flushTail is false, an odd trailing entry is returned in nextCarry for the following window.
func plan7zWindow(candidates []string, winStart, winEnd, saltLen, lanes int, carry z7TailCarry, flushTail bool) (z7WindowPlan, z7TailCarry) {
	count := winEnd - winStart
	var plan z7WindowPlan
	if count <= 0 && !carry.valid {
		return plan, z7TailCarry{}
	}

	plan.arena = make([]byte, 0, max(0, count)*16)
	plan.taskEntries = make([]z7PWEntry, 0, count+1)

	var emptyTask *z7Task
	i := winStart
	if winStart == 0 && winEnd > 0 && candidates[0] == "" {
		entryOff := len(plan.taskEntries)
		plan.taskEntries = append(plan.taskEntries, z7PWEntry{origIdx: 0, start: 0, end: 0})
		t := z7Task{
			kind:       z7TaskSingle,
			realCount:  1,
			minOrigIdx: 0,
			entryOff:   entryOff,
		}
		emptyTask = &t
		i = 1
	}

	maxPWLen := 512 - saltLen - 8
	if maxPWLen < 0 {
		maxPWLen = 0
	}
	buckets := make([][]z7PWEntry, maxPWLen+1)
	maxSeenLen := -1
	var oversize []z7PWEntry

	for ; i < winEnd; i++ {
		start := len(plan.arena)
		plan.arena = appendUTF16LE(candidates[i], plan.arena)
		end := len(plan.arena)
		pwLen := end - start
		entry := z7PWEntry{origIdx: i, start: start, end: end}
		if pwLen > maxPWLen {
			oversize = append(oversize, entry)
			continue
		}
		buckets[pwLen] = append(buckets[pwLen], entry)
		if pwLen > maxSeenLen {
			maxSeenLen = pwLen
		}
	}

	padMin := z7PadMinThreshold(lanes)
	var fullTasks []z7Task
	var paddedTasks []z7Task
	var tailPool []z7PWEntry

	if carry.valid {
		start := len(plan.arena)
		plan.arena = appendUTF16LE(carry.pw, plan.arena)
		end := len(plan.arena)
		entry := z7PWEntry{origIdx: carry.origIdx, start: start, end: end}
		if end-start > maxPWLen {
			oversize = append(oversize, entry)
		} else {
			tailPool = append(tailPool, entry)
		}
	}

	for pwLen := 0; pwLen <= maxSeenLen; pwLen++ {
		group := buckets[pwLen]
		if len(group) == 0 {
			continue
		}
		pos := 0
		for len(group)-pos >= lanes {
			entryOff := len(plan.taskEntries)
			plan.taskEntries = append(plan.taskEntries, group[pos:pos+lanes]...)
			fullTasks = append(fullTasks, z7Task{
				kind:       z7TaskSIMD,
				realCount:  uint8(lanes),
				minOrigIdx: group[pos].origIdx,
				entryOff:   entryOff,
			})
			pos += lanes
		}
		rem := len(group) - pos
		if rem >= padMin {
			entryOff := len(plan.taskEntries)
			plan.taskEntries = append(plan.taskEntries, group[pos:]...)
			paddedTasks = append(paddedTasks, z7Task{
				kind:       z7TaskSIMD,
				realCount:  uint8(rem),
				minOrigIdx: group[pos].origIdx,
				entryOff:   entryOff,
			})
		} else if rem > 0 {
			tailPool = append(tailPool, group[pos:]...)
		}
	}

	sort.Slice(fullTasks, func(a, b int) bool {
		return fullTasks[a].minOrigIdx < fullTasks[b].minOrigIdx
	})
	sort.Slice(paddedTasks, func(a, b int) bool {
		return paddedTasks[a].minOrigIdx < paddedTasks[b].minOrigIdx
	})
	sort.Slice(tailPool, func(a, b int) bool {
		la := tailPool[a].end - tailPool[a].start
		lb := tailPool[b].end - tailPool[b].start
		if la != lb {
			return la < lb
		}
		return tailPool[a].origIdx < tailPool[b].origIdx
	})

	totalTasks := len(fullTasks) + len(paddedTasks) + len(tailPool)/2 + len(oversize) + 2
	plan.tasks = make([]z7Task, 0, totalTasks)
	if emptyTask != nil {
		plan.tasks = append(plan.tasks, *emptyTask)
	}
	plan.tasks = append(plan.tasks, fullTasks...)
	plan.tasks = append(plan.tasks, paddedTasks...)

	var nextCarry z7TailCarry
	ti := 0
	for ; ti+1 < len(tailPool); ti += 2 {
		entryOff := len(plan.taskEntries)
		plan.taskEntries = append(plan.taskEntries, tailPool[ti], tailPool[ti+1])
		minIdx := tailPool[ti].origIdx
		if tailPool[ti+1].origIdx < minIdx {
			minIdx = tailPool[ti+1].origIdx
		}
		plan.tasks = append(plan.tasks, z7Task{
			kind:       z7TaskPair,
			realCount:  2,
			minOrigIdx: minIdx,
			entryOff:   entryOff,
		})
	}
	if ti < len(tailPool) {
		last := tailPool[ti]
		if flushTail {
			entryOff := len(plan.taskEntries)
			plan.taskEntries = append(plan.taskEntries, last)
			plan.tasks = append(plan.tasks, z7Task{
				kind:       z7TaskSingle,
				realCount:  1,
				minOrigIdx: last.origIdx,
				entryOff:   entryOff,
			})
		} else {
			nextCarry = z7TailCarry{
				valid:   true,
				origIdx: last.origIdx,
				pw:      candidates[last.origIdx],
			}
		}
	}

	for _, e := range oversize {
		entryOff := len(plan.taskEntries)
		plan.taskEntries = append(plan.taskEntries, e)
		plan.tasks = append(plan.tasks, z7Task{
			kind:       z7TaskSingle,
			realCount:  1,
			minOrigIdx: e.origIdx,
			entryOff:   entryOff,
		})
	}

	return plan, nextCarry
}

func (z *fast7zArchive) runPlannedSIMD(ctx context.Context, archivePath string, info archiveEncryptionInfo, candidates []string, workerCount, lanes int, testedCount, lastTestedIdx *atomic.Int64) (int, bool) {
	total := len(candidates)
	if total == 0 {
		return -1, false
	}

	// Empty password priority contract: test candidates[0] == "" before any parallel work begins.
	startIdx := 0
	if candidates[0] == "" {
		if ctx.Err() != nil {
			return -1, false
		}
		key := derive7zKeySingle(z.salt, nil, z.numCyclesPower)
		if z.checkCandidateKey(key) && testPassword(ctx, archivePath, "", info) {
			testedCount.Add(1)
			lastTestedIdx.Store(0)
			return 0, true
		}
		if ctx.Err() != nil {
			return -1, false
		}
		testedCount.Add(1)
		lastTestedIdx.Store(0)
		startIdx = 1
	}

	if startIdx >= total {
		return -1, false
	}

	scratches := make([]z7WorkerScratch, max(1, workerCount))
	var carry z7TailCarry

	for winStart := startIdx; winStart < total; winStart += z7PlannerWindowSize {
		if ctx.Err() != nil {
			return -1, false
		}
		winEnd := winStart + z7PlannerWindowSize
		if winEnd > total {
			winEnd = total
		}
		flushTail := winEnd == total
		plan, nextCarry := plan7zWindow(candidates, winStart, winEnd, len(z.salt), lanes, carry, flushTail)
		carry = nextCarry
		if len(plan.tasks) == 0 {
			continue
		}

		workers := workerCount
		if workers > len(plan.tasks) {
			workers = len(plan.tasks)
		}
		if workers < 1 {
			workers = 1
		}

		winCtx, winCancel := context.WithCancel(ctx)
		var nextTask atomic.Int64
		var foundIdx atomic.Int64
		foundIdx.Store(-1)

		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(scratch *z7WorkerScratch) {
				defer wg.Done()
				for {
					if winCtx.Err() != nil {
						return
					}
					ti := int(nextTask.Add(1) - 1)
					if ti >= len(plan.tasks) {
						return
					}
					task := plan.tasks[ti]
					entries := plan.taskEntries[task.entryOff : task.entryOff+int(task.realCount)]
					hitOrig := z.execPlannedTask(winCtx, archivePath, info, candidates, &plan, task, entries, lanes, scratch, testedCount, lastTestedIdx)
					if hitOrig >= 0 {
						if foundIdx.CompareAndSwap(-1, int64(hitOrig)) {
							winCancel()
						}
						return
					}
				}
			}(&scratches[w])
		}

		wg.Wait()
		winCancel()

		if hit := foundIdx.Load(); hit >= 0 {
			return int(hit), true
		}
	}

	return -1, false
}

func (z *fast7zArchive) execPlannedTask(ctx context.Context, archivePath string, info archiveEncryptionInfo, candidates []string, plan *z7WindowPlan, task z7Task, entries []z7PWEntry, lanes int, scratch *z7WorkerScratch, testedCount, lastTestedIdx *atomic.Int64) int {
	if ctx.Err() != nil {
		return -1
	}

	switch task.kind {
	case z7TaskSIMD:
		realCount := int(task.realCount)
		if cap(scratch.pws) < lanes {
			scratch.pws = make([][]byte, lanes)
		} else {
			scratch.pws = scratch.pws[:lanes]
		}
		if cap(scratch.keys) < lanes {
			scratch.keys = make([][32]byte, lanes)
		} else {
			scratch.keys = scratch.keys[:lanes]
		}
		pws := scratch.pws
		keys := scratch.keys
		first := plan.arena[entries[0].start:entries[0].end]
		for k := 0; k < realCount; k++ {
			e := entries[k]
			pws[k] = plan.arena[e.start:e.end]
		}
		for k := realCount; k < lanes; k++ {
			pws[k] = first
		}
		derive7zKeyBatchWithScratch(z.salt, pws, z.numCyclesPower, keys, lanes, scratch)
		// Only verify real lanes [0, realCount); never verify padded copies.
		for k := 0; k < realCount; k++ {
			if ctx.Err() != nil {
				return -1
			}
			if z.checkCandidateKey(keys[k]) {
				orig := entries[k].origIdx
				if testPassword(ctx, archivePath, candidates[orig], info) {
					testedCount.Add(int64(k + 1))
					lastTestedIdx.Store(int64(orig))
					return orig
				}
			}
		}
		if ctx.Err() != nil {
			return -1
		}
		testedCount.Add(int64(realCount))
		lastTestedIdx.Store(int64(entries[realCount-1].origIdx))
		return -1

	case z7TaskPair:
		pwA := plan.arena[entries[0].start:entries[0].end]
		pwB := plan.arena[entries[1].start:entries[1].end]
		var keyA, keyB [32]byte
		if detectedCPU.hasSHANI {
			keyA, keyB = derive7zKeyPairSHANI(z.salt, pwA, pwB, z.numCyclesPower)
		} else {
			keyA = derive7zKeySingle(z.salt, pwA, z.numCyclesPower)
			if ctx.Err() != nil {
				return -1
			}
			keyB = derive7zKeySingle(z.salt, pwB, z.numCyclesPower)
		}
		if ctx.Err() != nil {
			return -1
		}
		if z.checkCandidateKey(keyA) {
			orig := entries[0].origIdx
			if testPassword(ctx, archivePath, candidates[orig], info) {
				testedCount.Add(1)
				lastTestedIdx.Store(int64(orig))
				return orig
			}
		}
		if ctx.Err() != nil {
			return -1
		}
		if z.checkCandidateKey(keyB) {
			orig := entries[1].origIdx
			if testPassword(ctx, archivePath, candidates[orig], info) {
				testedCount.Add(2)
				lastTestedIdx.Store(int64(orig))
				return orig
			}
		}
		if ctx.Err() != nil {
			return -1
		}
		testedCount.Add(2)
		lastTestedIdx.Store(int64(entries[1].origIdx))
		return -1

	default:
		pw := plan.arena[entries[0].start:entries[0].end]
		key := derive7zKeySingle(z.salt, pw, z.numCyclesPower)
		if ctx.Err() != nil {
			return -1
		}
		if z.checkCandidateKey(key) {
			orig := entries[0].origIdx
			if testPassword(ctx, archivePath, candidates[orig], info) {
				testedCount.Add(1)
				lastTestedIdx.Store(int64(orig))
				return orig
			}
		}
		if ctx.Err() != nil {
			return -1
		}
		testedCount.Add(1)
		lastTestedIdx.Store(int64(entries[0].origIdx))
		return -1
	}
}

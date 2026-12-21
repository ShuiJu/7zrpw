package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"os"
	"unsafe"
)

var (
	rar5Signature = [8]byte{0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00}
	rar3Signature = [7]byte{0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00}
)

type fastRAR5Archive struct {
	headersEncrypted bool
	lg2Count         uint8
	iterations       int
	salt             [16]byte
	pswCheck         [8]byte
}

func readRar5VInt(data []byte, pos int) (uint64, int, error) {
	var val uint64
	var shift uint
	for i := 0; i < 10; i++ {
		if pos >= len(data) {
			return 0, pos, fmt.Errorf("truncated vint")
		}
		b := data[pos]
		pos++
		val |= uint64(b&0x7F) << shift
		if (b & 0x80) == 0 {
			return val, pos, nil
		}
		shift += 7
	}
	return 0, pos, fmt.Errorf("vint overflow")
}

func parseFastRAR5(archivePath string) (*fastRAR5Archive, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	// Read first 256KB (more than enough to find archive encryption block or first file header)
	buf := make([]byte, 256*1024)
	n, err := f.ReadAt(buf, 0)
	if err != nil && n < 32 {
		return nil, err
	}
	data := buf[:n]

	// Locate RAR5 signature (supports SFX stubs too within first 256KB)
	sigIdx := bytes.Index(data, rar5Signature[:])
	if sigIdx < 0 {
		return nil, fmt.Errorf("not a RAR5 archive")
	}
	pos := sigIdx + len(rar5Signature)

	// Walk RAR5 blocks
	for pos+8 <= len(data) {
		// 4-byte HeadCRC
		pos += 4
		headSize, nextPos, err := readRar5VInt(data, pos)
		if err != nil || headSize == 0 || nextPos+int(headSize) > len(data) {
			break
		}
		body := data[nextPos : nextPos+int(headSize)]
		pos = nextPos + int(headSize)

		bp := 0
		headType, bp, err := readRar5VInt(body, bp)
		if err != nil {
			break
		}
		headFlags, bp, err := readRar5VInt(body, bp)
		if err != nil {
			break
		}

		var extraSize, dataSize uint64
		if (headFlags & 0x0001) != 0 {
			extraSize, bp, err = readRar5VInt(body, bp)
			if err != nil {
				break
			}
		}
		if (headFlags & 0x0002) != 0 {
			dataSize, bp, err = readRar5VInt(body, bp)
			if err != nil {
				break
			}
		}

		// Block Type 4: Archive Encryption Header (-hp)
		if headType == 4 {
			encVer, bp, err := readRar5VInt(body, bp)
			if err != nil || encVer != 0 {
				return nil, fmt.Errorf("unsupported RAR5 encryption version %d", encVer)
			}
			encFlags, bp, err := readRar5VInt(body, bp)
			if err != nil {
				return nil, err
			}
			if (encFlags & 0x0001) == 0 {
				return nil, fmt.Errorf("RAR5 encryption header has no PswCheck")
			}
			if bp+1+16+8 > len(body) {
				return nil, fmt.Errorf("truncated RAR5 encryption header")
			}
			lg2Count := body[bp]
			if lg2Count == 0 || lg2Count > 24 {
				return nil, fmt.Errorf("unsupported RAR5 lg2Count=%d", lg2Count)
			}
			res := &fastRAR5Archive{
				headersEncrypted: true,
				lg2Count:         lg2Count,
				iterations:       1 << lg2Count,
			}
			copy(res.salt[:], body[bp+1:bp+17])
			copy(res.pswCheck[:], body[bp+17:bp+25])
			return res, nil
		}

		// Block Type 2: File Header (look for Encryption Extra Record 0x01)
		if headType == 2 && extraSize > 0 && extraSize <= uint64(len(body)-bp) {
			extra := body[len(body)-int(extraSize):]
			ep := 0
			for ep < len(extra) {
				recSize, ep2, err := readRar5VInt(extra, ep)
				if err != nil || recSize == 0 || ep2+int(recSize) > len(extra) {
					break
				}
				rec := extra[ep2 : ep2+int(recSize)]
				ep = ep2 + int(recSize)

				rp := 0
				recType, rp, err := readRar5VInt(rec, rp)
				if err != nil {
					continue
				}
				if recType != 0x01 {
					continue
				}
				encVer, rp, err := readRar5VInt(rec, rp)
				if err != nil || encVer != 0 {
					continue
				}
				encFlags, rp, err := readRar5VInt(rec, rp)
				if err != nil || (encFlags&0x0001) == 0 {
					continue
				}
				// KdfCount (1) + Salt (16) + IV (16) + PswCheck (8)
				if rp+1+16+16+8 > len(rec) {
					continue
				}
				lg2Count := rec[rp]
				if lg2Count == 0 || lg2Count > 24 {
					continue
				}
				res := &fastRAR5Archive{
					headersEncrypted: false,
					lg2Count:         lg2Count,
					iterations:       1 << lg2Count,
				}
				copy(res.salt[:], rec[rp+1:rp+17])
				copy(res.pswCheck[:], rec[rp+33:rp+41])
				return res, nil
			}
		}

		if headType == 5 {
			break // End of archive
		}

		// Skip data area
		if dataSize > uint64(len(data)-pos) {
			break
		}
		pos += int(dataSize)
	}

	return nil, fmt.Errorf("no supported RAR5 encryption record found")
}

func (r *fastRAR5Archive) testBatchCPU(ctx context.Context, archivePath string, info archiveEncryptionInfo, candidates []string) (int, bool) {
	const maxChunk = 32
	var pwBuf [maxChunk][]byte
	var checks [maxChunk][8]byte

	for base := 0; base < len(candidates); base += maxChunk {
		if ctx.Err() != nil {
			return -1, false
		}
		end := base + maxChunk
		if end > len(candidates) {
			end = len(candidates)
		}
		cnt := end - base
		for k := 0; k < cnt; k++ {
			s := candidates[base+k]
			pwBuf[k] = unsafe.Slice(unsafe.StringData(s), len(s))
		}
		pbkdf2SHA256RAR5Batch(pwBuf[:cnt], r.salt[:], r.iterations, checks[:cnt])
		for k := 0; k < cnt; k++ {
			if checks[k] == r.pswCheck {
				if testPassword(ctx, archivePath, candidates[base+k], info) {
					return base + k, true
				}
			}
		}
	}
	return -1, false
}

// ============================================================================
// RAR3 / RAR4 Header-Encrypted (-hp) Native Engine
// ============================================================================

type fastRAR3Archive struct {
	salt       [8]byte
	encBlock   [16]byte
	encHdrData []byte // up to 64 bytes for full CRC16 header verification
}

func parseFastRAR3(archivePath string) (*fastRAR3Archive, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	buf := make([]byte, 4096)
	n, err := f.ReadAt(buf, 0)
	if err != nil && n < 64 {
		return nil, err
	}
	data := buf[:n]

	// Must match RAR3 signature (and NOT RAR5)
	if len(data) < 44 || !bytes.Equal(data[:7], rar3Signature[:]) {
		return nil, fmt.Errorf("not a RAR3 archive")
	}
	// Main header starts at offset 7: HEAD_CRC(2), HEAD_TYPE(1)=0x73, HEAD_FLAGS(2), HEAD_SIZE(2)
	if data[9] != 0x73 {
		return nil, fmt.Errorf("unexpected RAR3 main header type 0x%x", data[9])
	}
	mainFlags := binary.LittleEndian.Uint16(data[10:12])
	mainSize := int(binary.LittleEndian.Uint16(data[12:14]))
	if (mainFlags & 0x0080) == 0 {
		// Data-only encrypted RAR3 without -hp: let 7z handle it
		return nil, fmt.Errorf("RAR3 without encrypted headers")
	}
	off := 7 + mainSize
	if off+8+16 > len(data) {
		return nil, fmt.Errorf("truncated RAR3 encrypted header")
	}
	res := &fastRAR3Archive{}
	copy(res.salt[:], data[off:off+8])
	copy(res.encBlock[:], data[off+8:off+24])
	avail := len(data) - (off + 8)
	avail = (avail / 16) * 16
	if avail > 512 {
		avail = 512
	}
	res.encHdrData = append([]byte(nil), data[off+8:off+8+avail]...)
	return res, nil
}

// deriveRAR3KeyIV implements the RAR 2.9/3.x 262,144-iteration SHA-1 KDF.
func deriveRAR3KeyIV(pwUTF16 []byte, salt [8]byte) (key [16]byte, iv [16]byte) {
	const rounds = 0x40000
	baseLen := len(pwUTF16) + 8
	unitLen := baseLen + 3

	var baseStack [264]byte
	var base []byte
	if baseLen <= len(baseStack) {
		base = baseStack[:baseLen]
	} else {
		base = make([]byte, baseLen)
	}
	copy(base, pwUTF16)
	copy(base[len(pwUTF16):], salt[:])

	state := sha1InitState
	var blk [64]byte
	var w [16]uint32
	pos := 0
	var totalBytes uint64

	flushBlock := func() {
		for i := 0; i < 16; i++ {
			w[i] = binary.BigEndian.Uint32(blk[i*4:])
		}
		sha1CompressScalar(&state, &w)
		pos = 0
	}

	writeBytes := func(p []byte) {
		for len(p) > 0 {
			n := copy(blk[pos:], p)
			pos += n
			totalBytes += uint64(n)
			p = p[n:]
			if pos == 64 {
				flushBlock()
			}
		}
	}

	snapshotIVByte := func() byte {
		st := state
		var pblk [64]byte
		copy(pblk[:pos], blk[:pos])
		p := pos
		pblk[p] = 0x80
		p++
		var pw [16]uint32
		if p > 56 {
			clear(pblk[p:])
			for i := 0; i < 16; i++ {
				pw[i] = binary.BigEndian.Uint32(pblk[i*4:])
			}
			sha1CompressScalar(&st, &pw)
			p = 0
		}
		clear(pblk[p:56])
		binary.BigEndian.PutUint64(pblk[56:64], totalBytes*8)
		for i := 0; i < 16; i++ {
			pw[i] = binary.BigEndian.Uint32(pblk[i*4:])
		}
		sha1CompressScalar(&st, &pw)
		return byte(st[4])
	}

	var cnt [3]byte
	for i := 0; i < rounds; i++ {
		writeBytes(base)
		cnt[0] = byte(i)
		cnt[1] = byte(i >> 8)
		cnt[2] = byte(i >> 16)
		writeBytes(cnt[:])
		if (i & 0x3FFF) == 0 {
			iv[i>>14] = snapshotIVByte()
		}
	}

	// Finalize SHA-1
	blk[pos] = 0x80
	pos++
	if pos > 56 {
		clear(blk[pos:])
		flushBlock()
	}
	clear(blk[pos:56])
	binary.BigEndian.PutUint64(blk[56:64], totalBytes*8)
	flushBlock()

	// RAR3 stores key words in little-endian order
	for i := 0; i < 4; i++ {
		binary.LittleEndian.PutUint32(key[i*4:], state[i])
	}
	_ = unitLen
	return key, iv
}

func (r *fastRAR3Archive) checkCandidateKeyIV(key, iv [16]byte) bool {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return false
	}
	var plain [16]byte
	block.Decrypt(plain[:], r.encBlock[:])
	for i := 0; i < 16; i++ {
		plain[i] ^= iv[i]
	}

	// First encrypted block in RAR3 -hp must start with a valid RAR3 block header (typically FILE_HEAD 0x74)
	headType := plain[2]
	if headType != 0x74 && headType != 0x7A && headType != 0x7B {
		return false
	}
	headSize := int(binary.LittleEndian.Uint16(plain[5:7]))
	if headSize < 7 || headSize > 4096 {
		return false
	}
	if headSize <= len(r.encHdrData) {
		// Decrypt full header and verify CRC16!
		need := ((headSize + 15) / 16) * 16
		dec := make([]byte, need)
		prev := iv
		for off := 0; off < need; off += 16 {
			block.Decrypt(dec[off:off+16], r.encHdrData[off:off+16])
			for j := 0; j < 16; j++ {
				dec[off+j] ^= prev[j]
			}
			copy(prev[:], r.encHdrData[off:off+16])
		}
		wantCRC := binary.LittleEndian.Uint16(dec[0:2])
		gotCRC := uint16(crc32.ChecksumIEEE(dec[2:headSize]))
		return gotCRC == wantCRC
	}
	return true
}

func (r *fastRAR3Archive) testBatchCPU(ctx context.Context, archivePath string, info archiveEncryptionInfo, candidates []string) (int, bool) {
	var u16Buf [256]byte
	for i, pw := range candidates {
		if ctx.Err() != nil {
			return -1, false
		}
		u16 := encodeUTF16LE(pw, u16Buf[:0])
		key, iv := deriveRAR3KeyIV(u16, r.salt)
		if r.checkCandidateKeyIV(key, iv) {
			if testPassword(ctx, archivePath, pw, info) {
				return i, true
			}
		}
	}
	return -1, false
}

package main

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"sort"

	"golang.org/x/crypto/pbkdf2"
	"golang.org/x/text/encoding/simplifiedchinese"
)

const (
	zipLocalFileHeaderSig  = 0x04034b50
	zipCentralDirHeaderSig = 0x02014b50
	zipEOCDSig             = 0x06054b50
	zip64EOCDLocatorSig    = 0x07064b50
	zip64EOCDSig           = 0x06064b50
)

// zipCryptoCRC32Table is IEEE CRC-32 polynomial 0xEDB88320 used by PKWARE ZipCrypto.
var zipCryptoCRC32Table = crc32.MakeTable(crc32.IEEE)

type zipCryptoEntry struct {
	encHeader      [12]byte
	checkByte      byte
	altCheckByte   byte
	hasAltCheck    bool
	method         uint16
	crc32          uint32
	uncompSize     uint64
	compData       []byte // encrypted payload after 12-byte header (only for smallest entry if <= 2MB)
	hasInlineCheck bool
}

type zipAESTarget struct {
	keyStrength byte   // 1=AES-128, 2=AES-192, 3=AES-256
	keyLen      int    // 16, 24, 32
	saltLen     int    // 8, 12, 16
	pvvBlock    uint32 // 2, 3, or 4
	pvvOffset   int    // byte offset inside the 20-byte pvvBlock
	salt        []byte
	pvv         [2]byte
	encData     []byte // encrypted payload (excluding salt, pvv, authCode) if <= 4MB
	authCode    [10]byte
	hasAuthData bool
}

type fastZipArchive struct {
	isAES        bool
	aesTarget    zipAESTarget
	cryptoChecks []zipCryptoEntry
}

func parseFastZip(archivePath string) (*fastZipArchive, error) {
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
	if fileSize < 22 {
		return nil, fmt.Errorf("file too small for ZIP")
	}

	// Search backwards for EOCD (up to 65557 bytes)
	searchLen := int64(65557)
	if fileSize < searchLen {
		searchLen = fileSize
	}
	tail := make([]byte, searchLen)
	if _, err := f.ReadAt(tail, fileSize-searchLen); err != nil {
		return nil, err
	}

	eocdIdx := -1
	for i := len(tail) - 22; i >= 0; i-- {
		if binary.LittleEndian.Uint32(tail[i:i+4]) == zipEOCDSig {
			commentLen := int(binary.LittleEndian.Uint16(tail[i+20 : i+22]))
			if i+22+commentLen == len(tail) {
				eocdIdx = i
				break
			}
		}
	}
	if eocdIdx < 0 {
		return nil, fmt.Errorf("EOCD not found")
	}

	eocdOff := fileSize - searchLen + int64(eocdIdx)
	eocd := tail[eocdIdx:]
	diskNum := binary.LittleEndian.Uint16(eocd[4:6])
	cdDisk := binary.LittleEndian.Uint16(eocd[6:8])
	cdEntries := uint64(binary.LittleEndian.Uint16(eocd[10:12]))
	cdSize := uint64(binary.LittleEndian.Uint32(eocd[12:16]))
	cdOffset := uint64(binary.LittleEndian.Uint32(eocd[16:20]))

	// Handle ZIP64 EOCD if needed
	if diskNum == 0xFFFF || cdDisk == 0xFFFF || cdEntries == 0xFFFF || cdSize == 0xFFFFFFFF || cdOffset == 0xFFFFFFFF {
		if eocdOff < 20 {
			return nil, fmt.Errorf("invalid ZIP64 locator offset")
		}
		var loc [20]byte
		if _, err := f.ReadAt(loc[:], eocdOff-20); err != nil {
			return nil, err
		}
		if binary.LittleEndian.Uint32(loc[0:4]) != zip64EOCDLocatorSig {
			return nil, fmt.Errorf("ZIP64 locator signature mismatch")
		}
		if binary.LittleEndian.Uint32(loc[4:8]) != 0 || binary.LittleEndian.Uint32(loc[16:20]) > 1 {
			return nil, fmt.Errorf("multi-volume ZIP64 unsupported natively")
		}
		z64Off := int64(binary.LittleEndian.Uint64(loc[8:16]))
		var z64 [56]byte
		if _, err := f.ReadAt(z64[:], z64Off); err != nil {
			return nil, err
		}
		if binary.LittleEndian.Uint32(z64[0:4]) != zip64EOCDSig {
			return nil, fmt.Errorf("ZIP64 EOCD signature mismatch")
		}
		if binary.LittleEndian.Uint32(z64[16:20]) != 0 || binary.LittleEndian.Uint32(z64[20:24]) != 0 {
			return nil, fmt.Errorf("multi-volume ZIP64 unsupported natively")
		}
		cdEntries = binary.LittleEndian.Uint64(z64[32:40])
		cdSize = binary.LittleEndian.Uint64(z64[40:48])
		cdOffset = binary.LittleEndian.Uint64(z64[48:56])
	} else if diskNum != 0 || cdDisk != 0 {
		return nil, fmt.Errorf("multi-volume ZIP unsupported natively")
	}

	if cdSize == 0 || cdSize > 64*1024*1024 || int64(cdOffset+cdSize) > fileSize {
		return nil, fmt.Errorf("central directory out of bounds")
	}

	cdBuf := make([]byte, cdSize)
	if _, err := f.ReadAt(cdBuf, int64(cdOffset)); err != nil {
		return nil, err
	}

	type rawEntry struct {
		flags       uint16
		method      uint16
		modTime     uint16
		crc32       uint32
		compSize    uint64
		uncompSize  uint64
		localOffset uint64
		aesStrength byte
		isAES       bool
	}

	var encryptedEntries []rawEntry
	pos := 0
	for uint64(len(encryptedEntries)) < cdEntries && pos+46 <= len(cdBuf) {
		if binary.LittleEndian.Uint32(cdBuf[pos:pos+4]) != zipCentralDirHeaderSig {
			break
		}
		flags := binary.LittleEndian.Uint16(cdBuf[pos+8 : pos+10])
		method := binary.LittleEndian.Uint16(cdBuf[pos+10 : pos+12])
		modTime := binary.LittleEndian.Uint16(cdBuf[pos+12 : pos+14])
		entryCRC := binary.LittleEndian.Uint32(cdBuf[pos+16 : pos+20])
		compSize := uint64(binary.LittleEndian.Uint32(cdBuf[pos+20 : pos+24]))
		uncompSize := uint64(binary.LittleEndian.Uint32(cdBuf[pos+24 : pos+28]))
		nameLen := int(binary.LittleEndian.Uint16(cdBuf[pos+28 : pos+30]))
		extraLen := int(binary.LittleEndian.Uint16(cdBuf[pos+30 : pos+32]))
		commentLen := int(binary.LittleEndian.Uint16(cdBuf[pos+32 : pos+34]))
		localOff := uint64(binary.LittleEndian.Uint32(cdBuf[pos+42 : pos+46]))

		nextPos := pos + 46 + nameLen + extraLen + commentLen
		if nextPos > len(cdBuf) {
			break
		}
		extra := cdBuf[pos+46+nameLen : pos+46+nameLen+extraLen]
		pos = nextPos

		// Skip unencrypted entries
		if (flags & 0x01) == 0 {
			continue
		}
		// Skip strong encryption (PKWARE flag bit 6) — let 7z handle it
		if (flags & 0x40) != 0 {
			return nil, fmt.Errorf("PKWARE strong encryption unsupported natively")
		}

		// Parse extra fields for ZIP64 & WinZip AES (0x9901)
		var aesStrength byte
		isAES := false
		for ep := 0; ep+4 <= len(extra); {
			hdrID := binary.LittleEndian.Uint16(extra[ep : ep+2])
			hdrLen := int(binary.LittleEndian.Uint16(extra[ep+2 : ep+4]))
			ep += 4
			if ep+hdrLen > len(extra) {
				break
			}
			field := extra[ep : ep+hdrLen]
			ep += hdrLen

			switch hdrID {
			case 0x0001: // ZIP64 extended info
				fp := 0
				if uncompSize == 0xFFFFFFFF && fp+8 <= len(field) {
					uncompSize = binary.LittleEndian.Uint64(field[fp : fp+8])
					fp += 8
				}
				if compSize == 0xFFFFFFFF && fp+8 <= len(field) {
					compSize = binary.LittleEndian.Uint64(field[fp : fp+8])
					fp += 8
				}
				if localOff == 0xFFFFFFFF && fp+8 <= len(field) {
					localOff = binary.LittleEndian.Uint64(field[fp : fp+8])
				}
			case 0x9901: // WinZip AES extra field
				if len(field) >= 7 && field[2] == 'A' && field[3] == 'E' {
					aesStrength = field[4]
					isAES = (method == 99)
				}
			}
		}

		if compSize == 0 {
			continue
		}

		encryptedEntries = append(encryptedEntries, rawEntry{
			flags:       flags,
			method:      method,
			modTime:     modTime,
			crc32:       entryCRC,
			compSize:    compSize,
			uncompSize:  uncompSize,
			localOffset: localOff,
			aesStrength: aesStrength,
			isAES:       isAES,
		})
	}

	if len(encryptedEntries) == 0 {
		return nil, fmt.Errorf("no encrypted entries found in ZIP")
	}

	// Sort by compressed size ascending so we always verify the smallest entry first
	sort.Slice(encryptedEntries, func(i, j int) bool {
		return encryptedEntries[i].compSize < encryptedEntries[j].compSize
	})

	// Helper to locate local file data offset & local extra field
	readLocalDataOffset := func(e rawEntry) (int64, byte, error) {
		var lh [30]byte
		if _, err := f.ReadAt(lh[:], int64(e.localOffset)); err != nil {
			return 0, 0, err
		}
		if binary.LittleEndian.Uint32(lh[0:4]) != zipLocalFileHeaderSig {
			return 0, 0, fmt.Errorf("invalid local file header signature")
		}
		lNameLen := int64(binary.LittleEndian.Uint16(lh[26:28]))
		lExtraLen := int64(binary.LittleEndian.Uint16(lh[28:30]))
		strength := e.aesStrength
		if e.method == 99 && strength == 0 && lExtraLen > 0 && lExtraLen <= 4096 {
			lExtra := make([]byte, lExtraLen)
			if _, err := f.ReadAt(lExtra, int64(e.localOffset)+30+lNameLen); err == nil {
				for ep := 0; ep+4 <= len(lExtra); {
					hdrID := binary.LittleEndian.Uint16(lExtra[ep : ep+2])
					hdrLen := int(binary.LittleEndian.Uint16(lExtra[ep+2 : ep+4]))
					ep += 4
					if ep+hdrLen > len(lExtra) {
						break
					}
					if hdrID == 0x9901 && hdrLen >= 7 && lExtra[ep+2] == 'A' && lExtra[ep+3] == 'E' {
						strength = lExtra[ep+4]
					}
					ep += hdrLen
				}
			}
		}
		return int64(e.localOffset) + 30 + lNameLen + lExtraLen, strength, nil
	}

	first := encryptedEntries[0]
	if first.method == 99 || first.isAES {
		dataOff, strength, err := readLocalDataOffset(first)
		if err != nil {
			return nil, err
		}
		var keyLen, saltLen int
		var pvvBlock uint32
		var pvvOffset int
		switch strength {
		case 1: // AES-128: derived 16+16+2=34 bytes -> block 2 (bytes 20..39), PVV at 12..13
			keyLen, saltLen, pvvBlock, pvvOffset = 16, 8, 2, 12
		case 2: // AES-192: derived 24+24+2=50 bytes -> block 3 (bytes 40..59), PVV at 8..9
			keyLen, saltLen, pvvBlock, pvvOffset = 24, 12, 3, 8
		case 3: // AES-256: derived 32+32+2=66 bytes -> block 4 (bytes 60..79), PVV at 4..5
			keyLen, saltLen, pvvBlock, pvvOffset = 32, 16, 4, 4
		default:
			return nil, fmt.Errorf("unsupported WinZip AES strength: %d", strength)
		}

		minOverhead := uint64(saltLen + 2 + 10)
		if first.compSize < minOverhead || dataOff+int64(first.compSize) > fileSize {
			return nil, fmt.Errorf("invalid AES entry size")
		}

		hdr := make([]byte, saltLen+2)
		if _, err := f.ReadAt(hdr, dataOff); err != nil {
			return nil, err
		}

		target := zipAESTarget{
			keyStrength: strength,
			keyLen:      keyLen,
			saltLen:     saltLen,
			pvvBlock:    pvvBlock,
			pvvOffset:   pvvOffset,
			salt:        append([]byte(nil), hdr[:saltLen]...),
		}
		target.pvv[0] = hdr[saltLen]
		target.pvv[1] = hdr[saltLen+1]

		encPayloadLen := first.compSize - minOverhead
		if encPayloadLen <= 4*1024*1024 {
			buf := make([]byte, encPayloadLen+10)
			if _, err := f.ReadAt(buf, dataOff+int64(saltLen+2)); err == nil {
				target.encData = buf[:encPayloadLen]
				copy(target.authCode[:], buf[encPayloadLen:])
				target.hasAuthData = true
			}
		}

		return &fastZipArchive{
			isAES:     true,
			aesTarget: target,
		}, nil
	}

	// Traditional PKWARE ZipCrypto: collect up to 4 smallest ZipCrypto entries
	var checks []zipCryptoEntry
	for _, e := range encryptedEntries {
		if e.method == 99 || e.isAES || e.compSize < 12 {
			continue
		}
		dataOff, _, err := readLocalDataOffset(e)
		if err != nil || dataOff+12 > fileSize {
			continue
		}
		var encHdr [12]byte
		if _, err := f.ReadAt(encHdr[:], dataOff); err != nil {
			continue
		}

		ce := zipCryptoEntry{
			encHeader:  encHdr,
			method:     e.method,
			crc32:      e.crc32,
			uncompSize: e.uncompSize,
		}
		// Per PKWARE APPNOTE: when bit 3 (data descriptor) is set, byte 11 is high byte of modTime;
		// otherwise byte 11 is high byte of CRC-32. Some legacy encoders use CRC even with bit 3,
		// so when bit 3 is set we accept either to guarantee zero false negatives.
		if (e.flags & 0x08) != 0 {
			ce.checkByte = byte(e.modTime >> 8)
			if e.crc32 != 0 && byte(e.crc32>>24) != ce.checkByte {
				ce.altCheckByte = byte(e.crc32 >> 24)
				ce.hasAltCheck = true
			}
		} else {
			ce.checkByte = byte(e.crc32 >> 24)
		}

		// Buffer payload for the very first (smallest) entry if <= 2MB and method is Store(0) or Deflate(8)
		if len(checks) == 0 && (e.method == 0 || e.method == 8) && e.compSize-12 <= 2*1024*1024 && dataOff+int64(e.compSize) <= fileSize {
			payload := make([]byte, e.compSize-12)
			if _, err := f.ReadAt(payload, dataOff+12); err == nil {
				ce.compData = payload
				ce.hasInlineCheck = true
			}
		}

		checks = append(checks, ce)
		if len(checks) >= 4 {
			break
		}
	}

	if len(checks) == 0 {
		return nil, fmt.Errorf("no valid ZipCrypto entries found")
	}

	return &fastZipArchive{
		isAES:        false,
		cryptoChecks: checks,
	}, nil
}

// zipCryptoCheckHeader checks the 12-byte PKWARE ZipCrypto header in ~20ns (zero allocations).
func zipCryptoCheckHeader(pw []byte, e *zipCryptoEntry) (ok bool, k0, k1, k2 uint32) {
	k0 = 0x12345678
	k1 = 0x23456789
	k2 = 0x34567890
	tbl := zipCryptoCRC32Table

	for i := 0; i < len(pw); i++ {
		k0 = tbl[(k0^uint32(pw[i]))&0xff] ^ (k0 >> 8)
		k1 = (k1+(k0&0xff))*134775813 + 1
		k2 = tbl[(k2^(k1>>24))&0xff] ^ (k2 >> 8)
	}

	var b byte
	for i := 0; i < 12; i++ {
		temp := uint16(k2) | 2
		b = e.encHeader[i] ^ byte((temp*(temp^1))>>8)
		k0 = tbl[(k0^uint32(b))&0xff] ^ (k0 >> 8)
		k1 = (k1+(k0&0xff))*134775813 + 1
		k2 = tbl[(k2^(k1>>24))&0xff] ^ (k2 >> 8)
	}

	if b == e.checkByte || (e.hasAltCheck && b == e.altCheckByte) {
		return true, k0, k1, k2
	}
	return false, 0, 0, 0
}

// zipCryptoVerifyInline decrypts the smallest buffered entry in RAM and checks CRC32.
func zipCryptoVerifyInline(e *zipCryptoEntry, k0, k1, k2 uint32, decBuf []byte) bool {
	if !e.hasInlineCheck {
		return true
	}
	tbl := zipCryptoCRC32Table
	src := e.compData
	if cap(decBuf) < len(src) {
		decBuf = make([]byte, len(src))
	}
	dec := decBuf[:len(src)]

	for i := 0; i < len(src); i++ {
		temp := uint16(k2) | 2
		b := src[i] ^ byte((temp*(temp^1))>>8)
		dec[i] = b
		k0 = tbl[(k0^uint32(b))&0xff] ^ (k0 >> 8)
		k1 = (k1+(k0&0xff))*134775813 + 1
		k2 = tbl[(k2^(k1>>24))&0xff] ^ (k2 >> 8)
	}

	switch e.method {
	case 0: // Store
		if uint64(len(dec)) != e.uncompSize {
			return false
		}
		return crc32.ChecksumIEEE(dec) == e.crc32
	case 8: // Deflate
		r := flate.NewReader(bytes.NewReader(dec))
		h := crc32.NewIEEE()
		n, err := io.Copy(h, io.LimitReader(r, int64(e.uncompSize)+1))
		_ = r.Close()
		if err != nil {
			return false
		}
		if uint64(n) != e.uncompSize {
			return false
		}
		return h.Sum32() == e.crc32
	default:
		return true
	}
}

func (z *fastZipArchive) testZipCryptoBytes(pw []byte, decBuf *[]byte) bool {
	ok, k0, k1, k2 := zipCryptoCheckHeader(pw, &z.cryptoChecks[0])
	if !ok {
		return false
	}
	for i := 1; i < len(z.cryptoChecks); i++ {
		if ok2, _, _, _ := zipCryptoCheckHeader(pw, &z.cryptoChecks[i]); !ok2 {
			return false
		}
	}
	if z.cryptoChecks[0].hasInlineCheck {
		if cap(*decBuf) < len(z.cryptoChecks[0].compData) {
			*decBuf = make([]byte, len(z.cryptoChecks[0].compData))
		}
		return zipCryptoVerifyInline(&z.cryptoChecks[0], k0, k1, k2, *decBuf)
	}
	return true
}

func (z *fastZipArchive) verifyAESAuthCode(pw []byte) bool {
	t := &z.aesTarget
	if !t.hasAuthData {
		return true
	}
	dk := pbkdf2.Key(pw, t.salt, 1000, 2*t.keyLen+2, sha1.New)
	if dk[2*t.keyLen] != t.pvv[0] || dk[2*t.keyLen+1] != t.pvv[1] {
		return false
	}
	authKey := dk[t.keyLen : 2*t.keyLen]
	mac := hmac.New(sha1.New, authKey)
	mac.Write(t.encData)
	sum := mac.Sum(nil)
	return bytes.Equal(sum[:10], t.authCode[:])
}

func isPureASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func encodeGBKBytes(s string) ([]byte, bool) {
	if isPureASCII(s) {
		return nil, false
	}
	b, err := simplifiedchinese.GBK.NewEncoder().Bytes([]byte(s))
	if err != nil || bytes.Equal(b, []byte(s)) {
		return nil, false
	}
	return b, true
}

// testZipCryptoBatch tests a slice of password strings against ZipCrypto and returns the matched index or -1.
func (z *fastZipArchive) testZipCryptoBatch(ctx context.Context, archivePath string, info archiveEncryptionInfo, candidates []string, decBuf *[]byte) (int, bool) {
	for i, pw := range candidates {
		matched := z.testZipCryptoBytes([]byte(pw), decBuf)
		if !matched && !isPureASCII(pw) {
			if gbk, ok := encodeGBKBytes(pw); ok {
				matched = z.testZipCryptoBytes(gbk, decBuf)
			}
		}
		if matched {
			// Final 100% confirmation with 7z to guarantee zero false positives
			if testPassword(ctx, archivePath, pw, info) {
				return i, true
			}
		}
	}
	return -1, false
}

// testZipAESBatch tests a slice of password strings against WinZip AES using SIMD PBKDF2-HMAC-SHA1.
func (z *fastZipArchive) testZipAESBatch(ctx context.Context, archivePath string, info archiveEncryptionInfo, candidates []string) (int, bool) {
	t := &z.aesTarget
	const maxChunk = 32
	var pwBuf [maxChunk][]byte
	var idxMap [maxChunk]int
	var outBuf [maxChunk][20]byte

	flush := func(count int) (int, bool) {
		if count == 0 {
			return -1, false
		}
		pbkdf2SHA1SingleBlockBatch(pwBuf[:count], t.salt, 1000, t.pvvBlock, outBuf[:count])
		for k := 0; k < count; k++ {
			if outBuf[k][t.pvvOffset] == t.pvv[0] && outBuf[k][t.pvvOffset+1] == t.pvv[1] {
				if z.verifyAESAuthCode(pwBuf[k]) {
					origIdx := idxMap[k]
					if testPassword(ctx, archivePath, candidates[origIdx], info) {
						return origIdx, true
					}
				}
			}
		}
		return -1, false
	}

	n := 0
	for i, pw := range candidates {
		pwBuf[n] = []byte(pw)
		idxMap[n] = i
		n++
		if n == maxChunk {
			if idx, ok := flush(n); ok {
				return idx, true
			}
			n = 0
		}
		if !isPureASCII(pw) {
			if gbk, ok := encodeGBKBytes(pw); ok {
				pwBuf[n] = gbk
				idxMap[n] = i
				n++
				if n == maxChunk {
					if idx, ok := flush(n); ok {
						return idx, true
					}
					n = 0
				}
			}
		}
	}
	return flush(n)
}

package main

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/hmac"
	"crypto/sha1"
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
	isPolyglot   bool
	baseOffset   int64
	aesTarget    zipAESTarget
	cryptoChecks []zipCryptoEntry
}

func parseFastZip(archivePath string) (*fastZipArchive, error) {
	c, err := parseZipContainer(archivePath)
	if err != nil {
		return nil, err
	}

	var encryptedEntries []zipCentralEntry
	for _, e := range c.entries {
		if !e.encrypted || e.isDir || e.compSize == 0 {
			continue
		}
		if e.hasStrongCrypto {
			return nil, fmt.Errorf("PKWARE strong encryption unsupported natively")
		}
		encryptedEntries = append(encryptedEntries, e)
	}
	if len(encryptedEntries) == 0 {
		return nil, fmt.Errorf("no encrypted entries found in ZIP")
	}

	// Sort by compressed size ascending so we always verify the smallest entry first
	sort.Slice(encryptedEntries, func(i, j int) bool {
		return encryptedEntries[i].compSize < encryptedEntries[j].compSize
	})

	f, err := os.Open(archivePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	first := encryptedEntries[0]
	if first.method == 99 || first.isAES {
		dataOff, strength, _, err := readZipLocalDataOffset(f, c.baseOffset, &first)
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
		if first.compSize < minOverhead || dataOff+int64(first.compSize) > c.fileSize {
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
			isAES:      true,
			isPolyglot: c.isPolyglotOrShifted(),
			baseOffset: c.baseOffset,
			aesTarget:  target,
		}, nil
	}

	// Traditional PKWARE ZipCrypto: collect up to 4 smallest ZipCrypto entries
	var checks []zipCryptoEntry
	for i := range encryptedEntries {
		e := &encryptedEntries[i]
		if e.method == 99 || e.isAES || e.compSize < 12 {
			continue
		}
		dataOff, _, _, err := readZipLocalDataOffset(f, c.baseOffset, e)
		if err != nil || dataOff+12 > c.fileSize {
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
		if (e.flags & 0x08) != 0 {
			ce.checkByte = byte(e.modTime >> 8)
			if e.crc32 != 0 && byte(e.crc32>>24) != ce.checkByte {
				ce.altCheckByte = byte(e.crc32 >> 24)
				ce.hasAltCheck = true
			}
		} else {
			ce.checkByte = byte(e.crc32 >> 24)
		}

		// Buffer payload for the very first (smallest) entry if <= 2MB and Store/Deflate
		if len(checks) == 0 && (e.method == 0 || e.method == 8) && e.compSize-12 <= 2*1024*1024 && dataOff+int64(e.compSize) <= c.fileSize {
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
		isPolyglot:   c.isPolyglotOrShifted(),
		baseOffset:   c.baseOffset,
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

func (z *fastZipArchive) confirmPassword(ctx context.Context, archivePath, pw string, info archiveEncryptionInfo) bool {
	if info.nativeZipOnly || z.isPolyglot {
		return verifyZipPasswordNative(archivePath, pw)
	}
	return testPassword(ctx, archivePath, pw, info)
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
			if z.confirmPassword(ctx, archivePath, pw, info) {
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
					if z.confirmPassword(ctx, archivePath, candidates[origIdx], info) {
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

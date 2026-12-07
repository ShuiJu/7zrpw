package main

import (
	"bufio"
	"bytes"
	"compress/flate"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/pbkdf2"
	"golang.org/x/text/encoding/simplifiedchinese"
)

type zipCentralEntry struct {
	name            string
	isDir           bool
	flags           uint16
	method          uint16
	actualMethod    uint16
	modTime         uint16
	modDate         uint16
	mtime           time.Time
	crc32           uint32
	compSize        uint64
	uncompSize      uint64
	localOffset     uint64
	encrypted       bool
	isAES           bool
	aeVersion       uint16
	aesStrength     byte
	hasStrongCrypto bool
}

type zipContainer struct {
	fileSize        int64
	baseOffset      int64
	trailingBytes   int64
	actualCDOffset  int64
	entries         []zipCentralEntry
	hasEncrypted    bool
	allStandardComp bool // true if every non-dir entry uses Store(0) or Deflate(8)
}

func (c *zipContainer) isPolyglotOrShifted() bool {
	return c.baseOffset > 0 || c.trailingBytes > 0
}

// parseZipContainer parses a ZIP archive with WinRAR-level tolerance:
//   - supports arbitrary prepended prefix (polyglot MKV/MP4/JPG/PNG + ZIP, even > 4GB)
//   - supports both standard ZIP and prepended ZIP64 archives
//   - tolerates trailing data appended after EOCD by cross-checking CD & LFH signatures
//   - decodes Info-ZIP Unicode Path (0x7075), UTF-8 bit 11, and GBK filenames
func parseZipContainer(archivePath string) (*zipContainer, error) {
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

	// Search backwards up to 256 KiB (covers max 64 KiB comment + trailing garbage)
	searchLen := int64(256 * 1024)
	if fileSize < searchLen {
		searchLen = fileSize
	}
	tail := make([]byte, searchLen)
	if _, err := f.ReadAt(tail, fileSize-searchLen); err != nil {
		return nil, err
	}
	tailStart := fileSize - searchLen

	type eocdMatch struct {
		eocdAbsOff     int64
		trailingBytes  int64
		baseOffset     int64
		actualCDOffset int64
		cdSize         uint64
		cdEntries      uint64
		exactEOF       bool
	}

	validateEOCD := func(i int) (*eocdMatch, bool) {
		eocdAbsOff := tailStart + int64(i)
		eocd := tail[i:]
		if len(eocd) < 22 {
			return nil, false
		}
		diskNum := binary.LittleEndian.Uint16(eocd[4:6])
		cdDisk := binary.LittleEndian.Uint16(eocd[6:8])
		cdEntries := uint64(binary.LittleEndian.Uint16(eocd[10:12]))
		cdSize := uint64(binary.LittleEndian.Uint32(eocd[12:16]))
		cdOffsetStored := uint64(binary.LittleEndian.Uint32(eocd[16:20]))
		commentLen := int64(binary.LittleEndian.Uint16(eocd[20:22]))
		if eocdAbsOff+22+commentLen > fileSize {
			return nil, false
		}
		exactEOF := (eocdAbsOff + 22 + commentLen) == fileSize
		trailing := fileSize - (eocdAbsOff + 22 + commentLen)

		isZip64 := diskNum == 0xFFFF || cdDisk == 0xFFFF ||
			cdEntries == 0xFFFF || cdSize == 0xFFFFFFFF || cdOffsetStored == 0xFFFFFFFF

		var baseOffset int64
		var actualCDOff int64

		if isZip64 {
			if eocdAbsOff < 20+56 {
				return nil, false
			}
			locOff := eocdAbsOff - 20
			var loc [20]byte
			if _, err := f.ReadAt(loc[:], locOff); err != nil {
				return nil, false
			}
			if binary.LittleEndian.Uint32(loc[0:4]) != zip64EOCDLocatorSig {
				return nil, false
			}
			if binary.LittleEndian.Uint32(loc[4:8]) != 0 || binary.LittleEndian.Uint32(loc[16:20]) > 1 {
				return nil, false
			}
			z64OffStored := binary.LittleEndian.Uint64(loc[8:16])

			// Locate actual ZIP64 EOCD record directly before the locator (tolerates prepended prefix!)
			z64ActualOff := int64(-1)
			scanBack := int64(4096)
			if locOff < scanBack {
				scanBack = locOff
			}
			z64Scan := make([]byte, scanBack)
			if _, err := f.ReadAt(z64Scan, locOff-scanBack); err != nil {
				return nil, false
			}
			for j := len(z64Scan) - 56; j >= 0; j-- {
				if binary.LittleEndian.Uint32(z64Scan[j:j+4]) == zip64EOCDSig {
					recSize := binary.LittleEndian.Uint64(z64Scan[j+4 : j+12])
					candOff := (locOff - scanBack) + int64(j)
					if candOff+12+int64(recSize) == locOff {
						z64ActualOff = candOff
						break
					}
				}
			}
			if z64ActualOff < 0 {
				// Fall back to direct stored offset
				if int64(z64OffStored)+56 <= locOff {
					z64ActualOff = int64(z64OffStored)
				} else {
					return nil, false
				}
			}

			var z64 [56]byte
			if _, err := f.ReadAt(z64[:], z64ActualOff); err != nil {
				return nil, false
			}
			if binary.LittleEndian.Uint32(z64[0:4]) != zip64EOCDSig {
				return nil, false
			}
			if binary.LittleEndian.Uint32(z64[16:20]) != 0 || binary.LittleEndian.Uint32(z64[20:24]) != 0 {
				return nil, false
			}
			cdEntries = binary.LittleEndian.Uint64(z64[32:40])
			cdSize = binary.LittleEndian.Uint64(z64[40:48])
			cdOffsetStored = binary.LittleEndian.Uint64(z64[48:56])

			if z64ActualOff < int64(z64OffStored) {
				return nil, false
			}
			baseOffset = z64ActualOff - int64(z64OffStored)
			actualCDOff = baseOffset + int64(cdOffsetStored)
			if actualCDOff < 0 || actualCDOff+int64(cdSize) > z64ActualOff {
				// Fallback: CD directly precedes ZIP64 EOCD
				candCD := z64ActualOff - int64(cdSize)
				if candCD >= int64(cdOffsetStored) {
					actualCDOff = candCD
					baseOffset = actualCDOff - int64(cdOffsetStored)
				} else {
					return nil, false
				}
			}
		} else {
			if diskNum != 0 || cdDisk != 0 {
				return nil, false
			}
			// Primary calculation (matches WinRAR): CD sits immediately before EOCD
			candCD := eocdAbsOff - int64(cdSize)
			if candCD >= 0 && uint64(candCD) >= cdOffsetStored {
				actualCDOff = candCD
				baseOffset = candCD - int64(cdOffsetStored)
			} else if int64(cdOffsetStored)+int64(cdSize) <= eocdAbsOff {
				actualCDOff = int64(cdOffsetStored)
				baseOffset = 0
			} else {
				return nil, false
			}
		}

		if cdSize > 256*1024*1024 || actualCDOff < 0 || actualCDOff+int64(cdSize) > eocdAbsOff {
			return nil, false
		}

		// Cross-check Central Directory magic signature (PK\x01\x02)
		if cdEntries > 0 {
			if cdSize < 46 {
				return nil, false
			}
			var sig [4]byte
			if _, err := f.ReadAt(sig[:], actualCDOff); err != nil {
				return nil, false
			}
			if binary.LittleEndian.Uint32(sig[:]) != zipCentralDirHeaderSig {
				// If shifted candCD didn't match, try unshifted cdOffsetStored
				if baseOffset != 0 && int64(cdOffsetStored)+int64(cdSize) <= eocdAbsOff {
					if _, err := f.ReadAt(sig[:], int64(cdOffsetStored)); err == nil &&
						binary.LittleEndian.Uint32(sig[:]) == zipCentralDirHeaderSig {
						actualCDOff = int64(cdOffsetStored)
						baseOffset = 0
					} else {
						return nil, false
					}
				} else {
					return nil, false
				}
			}
		}

		return &eocdMatch{
			eocdAbsOff:     eocdAbsOff,
			trailingBytes:  trailing,
			baseOffset:     baseOffset,
			actualCDOffset: actualCDOff,
			cdSize:         cdSize,
			cdEntries:      cdEntries,
			exactEOF:       exactEOF,
		}, true
	}

	var best *eocdMatch
	for i := len(tail) - 22; i >= 0; i-- {
		if binary.LittleEndian.Uint32(tail[i:i+4]) != zipEOCDSig {
			continue
		}
		if m, ok := validateEOCD(i); ok {
			if m.exactEOF {
				best = m
				break
			}
			if best == nil {
				best = m
			}
		}
	}
	if best == nil {
		return nil, fmt.Errorf("valid ZIP EOCD not found")
	}

	cdBuf := make([]byte, best.cdSize)
	if _, err := f.ReadAt(cdBuf, best.actualCDOffset); err != nil {
		return nil, err
	}

	container := &zipContainer{
		fileSize:        fileSize,
		baseOffset:      best.baseOffset,
		trailingBytes:   best.trailingBytes,
		actualCDOffset:  best.actualCDOffset,
		entries:         make([]zipCentralEntry, 0, min(best.cdEntries, 100000)),
		allStandardComp: true,
	}

	pos := 0
	for pos+46 <= len(cdBuf) {
		if binary.LittleEndian.Uint32(cdBuf[pos:pos+4]) != zipCentralDirHeaderSig {
			break
		}
		flags := binary.LittleEndian.Uint16(cdBuf[pos+8 : pos+10])
		method := binary.LittleEndian.Uint16(cdBuf[pos+10 : pos+12])
		modTime := binary.LittleEndian.Uint16(cdBuf[pos+12 : pos+14])
		modDate := binary.LittleEndian.Uint16(cdBuf[pos+14 : pos+16])
		entryCRC := binary.LittleEndian.Uint32(cdBuf[pos+16 : pos+20])
		compSize := uint64(binary.LittleEndian.Uint32(cdBuf[pos+20 : pos+24]))
		uncompSize := uint64(binary.LittleEndian.Uint32(cdBuf[pos+24 : pos+28]))
		nameLen := int(binary.LittleEndian.Uint16(cdBuf[pos+28 : pos+30]))
		extraLen := int(binary.LittleEndian.Uint16(cdBuf[pos+30 : pos+32]))
		commentLen := int(binary.LittleEndian.Uint16(cdBuf[pos+32 : pos+34]))
		extAttr := binary.LittleEndian.Uint32(cdBuf[pos+38 : pos+42])
		localOff := uint64(binary.LittleEndian.Uint32(cdBuf[pos+42 : pos+46]))

		nextPos := pos + 46 + nameLen + extraLen + commentLen
		if nextPos > len(cdBuf) {
			break
		}
		rawName := cdBuf[pos+46 : pos+46+nameLen]
		extra := cdBuf[pos+46+nameLen : pos+46+nameLen+extraLen]
		pos = nextPos

		entry := zipCentralEntry{
			flags:           flags,
			method:          method,
			actualMethod:    method,
			modTime:         modTime,
			modDate:         modDate,
			mtime:           dosDateTimeToTime(modDate, modTime),
			crc32:           entryCRC,
			compSize:        compSize,
			uncompSize:      uncompSize,
			localOffset:     localOff,
			encrypted:       (flags & 0x01) != 0,
			hasStrongCrypto: (flags & 0x40) != 0,
		}

		var unicodePath string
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
				if entry.uncompSize == 0xFFFFFFFF && fp+8 <= len(field) {
					entry.uncompSize = binary.LittleEndian.Uint64(field[fp : fp+8])
					fp += 8
				}
				if entry.compSize == 0xFFFFFFFF && fp+8 <= len(field) {
					entry.compSize = binary.LittleEndian.Uint64(field[fp : fp+8])
					fp += 8
				}
				if entry.localOffset == 0xFFFFFFFF && fp+8 <= len(field) {
					entry.localOffset = binary.LittleEndian.Uint64(field[fp : fp+8])
				}
			case 0x9901: // WinZip AES
				if len(field) >= 7 && field[2] == 'A' && field[3] == 'E' {
					entry.aeVersion = binary.LittleEndian.Uint16(field[0:2])
					entry.aesStrength = field[4]
					entry.actualMethod = binary.LittleEndian.Uint16(field[5:7])
					entry.isAES = (method == 99)
				}
			case 0x7075: // Info-ZIP Unicode Path Extra Field
				if len(field) > 5 && field[0] == 1 {
					nameCRC := binary.LittleEndian.Uint32(field[1:5])
					cand := field[5:]
					if crc32.ChecksumIEEE(rawName) == nameCRC && utf8.Valid(cand) {
						unicodePath = string(cand)
					}
				}
			case 0x000A: // NTFS Timestamps
				if len(field) >= 32 {
					tag := binary.LittleEndian.Uint16(field[4:6])
					tagSize := binary.LittleEndian.Uint16(field[6:8])
					if tag == 0x0001 && tagSize >= 24 {
						ft := binary.LittleEndian.Uint64(field[8:16])
						if t := windowsFiletimeToTime(ft); !t.IsZero() {
							entry.mtime = t
						}
					}
				}
			case 0x5455: // Extended Timestamp
				if len(field) >= 5 && (field[0]&1) != 0 {
					sec := int64(int32(binary.LittleEndian.Uint32(field[1:5])))
					entry.mtime = time.Unix(sec, 0)
				}
			}
		}

		entry.name = decodeZipEntryName(rawName, unicodePath, flags)
		entry.isDir = strings.HasSuffix(entry.name, "/") || strings.HasSuffix(entry.name, "\\") ||
			((extAttr&0x10) != 0 && entry.uncompSize == 0 && entry.compSize == 0)

		if entry.encrypted && !entry.isDir {
			container.hasEncrypted = true
		}
		if !entry.isDir {
			m := entry.actualMethod
			if entry.hasStrongCrypto || (m != 0 && m != 8) {
				container.allStandardComp = false
			}
		}

		container.entries = append(container.entries, entry)
	}

	if len(container.entries) == 0 && best.cdEntries > 0 {
		return nil, fmt.Errorf("failed to parse ZIP central directory entries")
	}

	// Sanity-verify the first entry's local file header exists at baseOffset + localOffset!
	if len(container.entries) > 0 {
		lhOff := container.baseOffset + int64(container.entries[0].localOffset)
		if lhOff < 0 || lhOff+30 > fileSize {
			return nil, fmt.Errorf("ZIP local file header out of bounds")
		}
		var lhSig [4]byte
		if _, err := f.ReadAt(lhSig[:], lhOff); err != nil {
			return nil, err
		}
		if binary.LittleEndian.Uint32(lhSig[:]) != zipLocalFileHeaderSig {
			return nil, fmt.Errorf("ZIP local file header signature mismatch at 0x%x", lhOff)
		}
	}

	return container, nil
}

func decodeZipEntryName(rawName []byte, unicodePath string, flags uint16) string {
	if unicodePath != "" {
		return unicodePath
	}
	if (flags&0x0800) != 0 || utf8.Valid(rawName) {
		return string(rawName)
	}
	if decoded, err := simplifiedchinese.GBK.NewDecoder().Bytes(rawName); err == nil {
		return string(decoded)
	}
	return string(rawName)
}

func dosDateTimeToTime(dosDate, dosTime uint16) time.Time {
	year := int(dosDate>>9) + 1980
	month := time.Month((dosDate >> 5) & 0x0F)
	day := int(dosDate & 0x1F)
	hour := int(dosTime >> 11)
	min := int((dosTime >> 5) & 0x3F)
	sec := int((dosTime & 0x1F) * 2)
	if month < 1 || month > 12 || day < 1 || day > 31 {
		return time.Time{}
	}
	return time.Date(year, month, day, hour, min, sec, 0, time.Local)
}

func windowsFiletimeToTime(ft uint64) time.Time {
	const epochDiff = 116444736000000000 // 100ns intervals between 1601-01-01 and 1970-01-01
	if ft < epochDiff {
		return time.Time{}
	}
	ns := int64((ft - epochDiff) * 100)
	return time.Unix(0, ns)
}

// isPolyglotZipFile quickly checks whether a file (even with a non-ZIP header like MKV/MP4/JPG)
// contains a valid ZIP archive at the end.
func isPolyglotZipFile(path string) bool {
	c, err := parseZipContainer(path)
	return err == nil && len(c.entries) > 0
}

// readZipLocalDataOffset locates the encrypted/compressed payload offset for a Central Directory entry.
func readZipLocalDataOffset(f *os.File, baseOffset int64, e *zipCentralEntry) (int64, byte, uint16, error) {
	lhOff := baseOffset + int64(e.localOffset)
	var lh [30]byte
	if _, err := f.ReadAt(lh[:], lhOff); err != nil {
		return 0, 0, 0, err
	}
	if binary.LittleEndian.Uint32(lh[0:4]) != zipLocalFileHeaderSig {
		return 0, 0, 0, fmt.Errorf("invalid local file header signature at 0x%x", lhOff)
	}
	lNameLen := int64(binary.LittleEndian.Uint16(lh[26:28]))
	lExtraLen := int64(binary.LittleEndian.Uint16(lh[28:30]))

	strength := e.aesStrength
	actualMethod := e.actualMethod
	if e.method == 99 && strength == 0 && lExtraLen > 0 && lExtraLen <= 4096 {
		lExtra := make([]byte, lExtraLen)
		if _, err := f.ReadAt(lExtra, lhOff+30+lNameLen); err == nil {
			for ep := 0; ep+4 <= len(lExtra); {
				hdrID := binary.LittleEndian.Uint16(lExtra[ep : ep+2])
				hdrLen := int(binary.LittleEndian.Uint16(lExtra[ep+2 : ep+4]))
				ep += 4
				if ep+hdrLen > len(lExtra) {
					break
				}
				if hdrID == 0x9901 && hdrLen >= 7 && lExtra[ep+2] == 'A' && lExtra[ep+3] == 'E' {
					strength = lExtra[ep+4]
					actualMethod = binary.LittleEndian.Uint16(lExtra[ep+5 : ep+7])
				}
				ep += hdrLen
			}
		}
	}
	return lhOff + 30 + lNameLen + lExtraLen, strength, actualMethod, nil
}

// ============================================================================
// Streaming WinZip AES-CTR + HMAC-SHA1 Reader
// ============================================================================

type winzipAESReader struct {
	src     io.Reader
	block   cipher.Block
	mac     hash.Hash
	counter [16]byte
	ks      [16]byte
	ksPos   int
	authExp [10]byte
	eof     bool
}

func newWinZipAESReader(f *os.File, dataOff int64, compSize uint64, strength byte, password string) (*winzipAESReader, error) {
	var keyLen, saltLen int
	switch strength {
	case 1:
		keyLen, saltLen = 16, 8
	case 2:
		keyLen, saltLen = 24, 12
	case 3:
		keyLen, saltLen = 32, 16
	default:
		return nil, fmt.Errorf("unsupported WinZip AES strength: %d", strength)
	}

	overhead := uint64(saltLen + 2 + 10)
	if compSize < overhead {
		return nil, fmt.Errorf("truncated WinZip AES stream")
	}

	hdr := make([]byte, saltLen+2)
	if _, err := f.ReadAt(hdr, dataOff); err != nil {
		return nil, err
	}
	salt := hdr[:saltLen]
	pvv := hdr[saltLen : saltLen+2]

	// Try UTF-8 password first, then GBK fallback for non-ASCII passwords
	pwCandidates := [][]byte{[]byte(password)}
	if gbk, ok := encodeGBKBytes(password); ok {
		pwCandidates = append(pwCandidates, gbk)
	}

	var encKey, authKey []byte
	matched := false
	for _, pwBytes := range pwCandidates {
		dk := pbkdf2.Key(pwBytes, salt, 1000, 2*keyLen+2, sha1.New)
		if dk[2*keyLen] == pvv[0] && dk[2*keyLen+1] == pvv[1] {
			encKey = dk[:keyLen]
			authKey = dk[keyLen : 2*keyLen]
			matched = true
			break
		}
	}
	if !matched {
		return nil, fmt.Errorf("密码错误 (WinZip AES PVV 校验失败)")
	}

	blk, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, err
	}

	encLen := int64(compSize - overhead)
	var authExp [10]byte
	if _, err := f.ReadAt(authExp[:], dataOff+int64(saltLen+2)+encLen); err != nil {
		return nil, err
	}

	return &winzipAESReader{
		src:     io.NewSectionReader(f, dataOff+int64(saltLen+2), encLen),
		block:   blk,
		mac:     hmac.New(sha1.New, authKey),
		ksPos:   16,
		authExp: authExp,
	}, nil
}

func (r *winzipAESReader) nextKeystream() {
	// WinZip AES-CTR increments a 128-bit little-endian counter starting at 1.
	for i := 0; i < 16; i++ {
		r.counter[i]++
		if r.counter[i] != 0 {
			break
		}
	}
	r.block.Encrypt(r.ks[:], r.counter[:])
	r.ksPos = 0
}

func (r *winzipAESReader) Read(p []byte) (int, error) {
	n, err := r.src.Read(p)
	if n > 0 {
		// Authenticate raw ciphertext BEFORE decrypting in-place!
		r.mac.Write(p[:n])
		i := 0
		for i < n {
			if r.ksPos == 16 {
				r.nextKeystream()
			}
			take := 16 - r.ksPos
			if take > n-i {
				take = n - i
			}
			for j := 0; j < take; j++ {
				p[i+j] ^= r.ks[r.ksPos+j]
			}
			r.ksPos += take
			i += take
		}
	}
	if err == io.EOF {
		r.eof = true
	}
	return n, err
}

func (r *winzipAESReader) verifyAuth() error {
	if !r.eof {
		// Drain any unread padding/bytes so HMAC covers the entire ciphertext
		_, _ = io.Copy(io.Discard, r)
	}
	sum := r.mac.Sum(nil)
	if !bytes.Equal(sum[:10], r.authExp[:]) {
		return fmt.Errorf("WinZip AES HMAC-SHA1 校验失败（密码错误或数据损坏）")
	}
	return nil
}

// ============================================================================
// Streaming PKWARE ZipCrypto Reader
// ============================================================================

type zipCryptoStreamReader struct {
	src        io.Reader
	k0, k1, k2 uint32
}

func newZipCryptoStreamReader(f *os.File, dataOff int64, e *zipCentralEntry, password string) (*zipCryptoStreamReader, error) {
	if e.compSize < 12 {
		return nil, fmt.Errorf("truncated ZipCrypto stream")
	}
	var encHdr [12]byte
	if _, err := f.ReadAt(encHdr[:], dataOff); err != nil {
		return nil, err
	}

	ce := zipCryptoEntry{encHeader: encHdr}
	if (e.flags & 0x08) != 0 {
		ce.checkByte = byte(e.modTime >> 8)
		if e.crc32 != 0 && byte(e.crc32>>24) != ce.checkByte {
			ce.altCheckByte = byte(e.crc32 >> 24)
			ce.hasAltCheck = true
		}
	} else {
		ce.checkByte = byte(e.crc32 >> 24)
	}

	pwCandidates := [][]byte{[]byte(password)}
	if gbk, ok := encodeGBKBytes(password); ok {
		pwCandidates = append(pwCandidates, gbk)
	}
	for _, pwBytes := range pwCandidates {
		if ok, k0, k1, k2 := zipCryptoCheckHeader(pwBytes, &ce); ok {
			return &zipCryptoStreamReader{
				src: io.NewSectionReader(f, dataOff+12, int64(e.compSize-12)),
				k0:  k0,
				k1:  k1,
				k2:  k2,
			}, nil
		}
	}
	return nil, fmt.Errorf("密码错误 (ZipCrypto 校验头不匹配)")
}

func (r *zipCryptoStreamReader) Read(p []byte) (int, error) {
	n, err := r.src.Read(p)
	tbl := zipCryptoCRC32Table
	k0, k1, k2 := r.k0, r.k1, r.k2
	for i := 0; i < n; i++ {
		temp := uint16(k2) | 2
		b := p[i] ^ byte((temp*(temp^1))>>8)
		p[i] = b
		k0 = tbl[(k0^uint32(b))&0xff] ^ (k0 >> 8)
		k1 = (k1+(k0&0xff))*134775813 + 1
		k2 = tbl[(k2^(k1>>24))&0xff] ^ (k2 >> 8)
	}
	r.k0, r.k1, r.k2 = k0, k1, k2
	return n, err
}

// ============================================================================
// Safe Path Resolution & Multi-Core Streaming Extraction
// ============================================================================

func safeJoinExtractPath(extractRoot, entryName string) (string, error) {
	cleaned := strings.ReplaceAll(entryName, "\\", "/")
	cleaned = strings.TrimLeft(cleaned, "/")
	if cleaned == "" {
		return "", fmt.Errorf("empty entry path")
	}

	parts := strings.Split(cleaned, "/")
	safeParts := make([]string, 0, len(parts))
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			return "", fmt.Errorf("unsafe path traversal in archive entry: %q", entryName)
		}
		// Replace characters illegal in Windows filenames
		part = sanitizeWindowsSegment(part)
		if part == "" {
			continue
		}
		safeParts = append(safeParts, part)
	}
	if len(safeParts) == 0 {
		return "", fmt.Errorf("empty sanitized path for %q", entryName)
	}

	absRoot, err := filepath.Abs(extractRoot)
	if err != nil {
		return "", err
	}
	dest := filepath.Join(append([]string{absRoot}, safeParts...)...)
	rel, err := filepath.Rel(absRoot, dest)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("archive entry escapes target directory: %q", entryName)
	}
	return dest, nil
}

func sanitizeWindowsSegment(seg string) string {
	var b strings.Builder
	b.Grow(len(seg))
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		switch c {
		case '<', '>', ':', '"', '|', '?', '*':
			b.WriteByte('_')
		default:
			if c < 0x20 {
				b.WriteByte('_')
			} else {
				b.WriteByte(c)
			}
		}
	}
	// Windows rejects trailing spaces or dots in path components
	return strings.TrimRight(b.String(), " .")
}

// verifyZipPasswordNative verifies password directly in-process against the ZIP container
// (used when 7z.exe cannot open polyglot/prepended ZIP archives).
func verifyZipPasswordNative(archivePath, password string) bool {
	c, err := parseZipContainer(archivePath)
	if err != nil {
		return false
	}
	if !c.hasEncrypted {
		return true
	}
	f, err := os.Open(archivePath)
	if err != nil {
		return false
	}
	defer f.Close()

	// Pick the smallest encrypted non-dir entry
	var target *zipCentralEntry
	for i := range c.entries {
		e := &c.entries[i]
		if !e.isDir && e.encrypted && e.compSize > 0 {
			if target == nil || e.compSize < target.compSize {
				target = e
			}
		}
	}
	if target == nil {
		return true
	}

	dataOff, strength, actualMethod, err := readZipLocalDataOffset(f, c.baseOffset, target)
	if err != nil {
		return false
	}

	if target.isAES || target.method == 99 {
		ar, err := newWinZipAESReader(f, dataOff, target.compSize, strength, password)
		if err != nil {
			return false
		}
		if err := ar.verifyAuth(); err != nil {
			return false
		}
		return true
	}

	zr, err := newZipCryptoStreamReader(f, dataOff, target, password)
	if err != nil {
		return false
	}
	var plainReader io.Reader = zr
	if actualMethod == 8 {
		fr := flate.NewReader(zr)
		defer fr.Close()
		plainReader = fr
	} else if actualMethod != 0 {
		return false
	}
	h := crc32.NewIEEE()
	n, err := io.Copy(h, plainReader)
	if err != nil || uint64(n) != target.uncompSize {
		return false
	}
	return h.Sum32() == target.crc32
}

// extractZipNative extracts a ZIP archive (including polyglot/prepended-prefix ZIPs like MKV+ZIP)
// directly from baseOffset with zero temporary full-file copying and multi-core concurrency.
func extractZipNative(archivePath, password, extractPath string) error {
	c, err := parseZipContainer(archivePath)
	if err != nil {
		return fmt.Errorf("原生 ZIP 解析失败: %w", err)
	}
	if !c.allStandardComp {
		return fmt.Errorf("原生 ZIP 解压器暂不支持 Store/Deflate 以外的压缩算法")
	}

	if err := os.MkdirAll(extractPath, 0755); err != nil {
		return fmt.Errorf("创建解压目录失败: %w", err)
	}

	f, err := os.Open(archivePath)
	if err != nil {
		return fmt.Errorf("打开压缩包失败: %w", err)
	}
	defer f.Close()

	if c.baseOffset > 0 {
		fmt.Printf("检测到前置伪装/混合数据（偏移 %s），启用原生零拷贝流式解压引擎...\n", formatFileSize(c.baseOffset))
	}

	// Separate directories and files, compute total uncompressed size
	var files []zipCentralEntry
	var totalBytes uint64
	for _, e := range c.entries {
		if e.isDir {
			dest, err := safeJoinExtractPath(extractPath, e.name)
			if err != nil {
				return err
			}
			if err := os.MkdirAll(dest, 0755); err != nil {
				return fmt.Errorf("创建目录失败 (%s): %w", dest, err)
			}
		} else {
			files = append(files, e)
			totalBytes += e.uncompSize
		}
	}

	// Sort largest files first to minimize multi-core tail latency
	sort.Slice(files, func(i, j int) bool {
		return files[i].compSize > files[j].compSize
	})

	startTime := time.Now()
	var doneFiles atomic.Int64
	var doneBytes atomic.Int64
	totalFiles := int64(len(files))

	progressDone := make(chan struct{})
	go func() {
		ticker := time.NewTicker(200 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-progressDone:
				return
			case <-ticker.C:
				el := time.Since(startTime)
				b := doneBytes.Load()
				df := doneFiles.Load()
				mbps := float64(b) / (1024 * 1024) / max(el.Seconds(), 0.001)
				pct := 100.0
				if totalBytes > 0 {
					pct = float64(b) * 100.0 / float64(totalBytes)
				}
				fmt.Printf("\r解压中... %d/%d 文件 (%.1f%%) %.1f MB/s 已用时: %s   ",
					df, totalFiles, pct, mbps, formatDuration(el))
			}
		}
	}()

	workerCount := min(max(1, runtime.NumCPU()), 8)
	if len(files) < workerCount {
		workerCount = max(1, len(files))
	}

	var nextIdx atomic.Int64
	var firstErr error
	var errOnce sync.Once
	var failed atomic.Bool

	var wg sync.WaitGroup
	for w := 0; w < workerCount; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			copyBuf := make([]byte, 256*1024)
			for {
				if failed.Load() {
					return
				}
				idx := int(nextIdx.Add(1) - 1)
				if idx >= len(files) {
					return
				}
				if err := extractSingleZipEntry(f, c.baseOffset, &files[idx], password, extractPath, copyBuf, &doneBytes); err != nil {
					failed.Store(true)
					errOnce.Do(func() {
						firstErr = fmt.Errorf("解压文件 %s 失败: %w", files[idx].name, err)
					})
					return
				}
				doneFiles.Add(1)
			}
		}()
	}

	wg.Wait()
	close(progressDone)
	fmt.Println()

	if firstErr != nil {
		return firstErr
	}

	totalTime := time.Since(startTime)
	avgMBps := float64(totalBytes) / (1024 * 1024) / max(totalTime.Seconds(), 0.001)
	fmt.Printf("\n解压完成，共 %d 个文件 (%s)，总用时: %s (平均 %.1f MB/s)\n",
		len(files), formatFileSize(int64(totalBytes)), formatDuration(totalTime), avgMBps)
	reportPassword(archivePath, password)
	return nil
}

type countingWriter struct {
	w       io.Writer
	h       hash.Hash32
	counter *atomic.Int64
}

func (cw *countingWriter) Write(p []byte) (int, error) {
	n, err := cw.w.Write(p)
	if n > 0 {
		if cw.h != nil {
			_, _ = cw.h.Write(p[:n])
		}
		cw.counter.Add(int64(n))
	}
	return n, err
}

func extractSingleZipEntry(f *os.File, baseOffset int64, e *zipCentralEntry, password, extractPath string, copyBuf []byte, doneBytes *atomic.Int64) error {
	destPath, err := safeJoinExtractPath(extractPath, e.name)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(destPath), 0755); err != nil {
		return err
	}

	dataOff, strength, actualMethod, err := readZipLocalDataOffset(f, baseOffset, e)
	if err != nil {
		return err
	}

	var dataReader io.Reader
	var aesReader *winzipAESReader

	if e.encrypted {
		if e.isAES || e.method == 99 {
			aesReader, err = newWinZipAESReader(f, dataOff, e.compSize, strength, password)
			if err != nil {
				return err
			}
			dataReader = aesReader
		} else {
			zr, err := newZipCryptoStreamReader(f, dataOff, e, password)
			if err != nil {
				return err
			}
			dataReader = zr
		}
	} else {
		dataReader = io.NewSectionReader(f, dataOff, int64(e.compSize))
	}

	var plainReader io.Reader
	switch actualMethod {
	case 0: // Store
		plainReader = dataReader
	case 8: // Deflate
		fr := flate.NewReader(bufio.NewReaderSize(dataReader, 256*1024))
		defer fr.Close()
		plainReader = fr
	default:
		return fmt.Errorf("不支持的 ZIP 压缩方式: %d", actualMethod)
	}

	outFile, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return err
	}
	bw := bufio.NewWriterSize(outFile, 1024*1024)

	checkCRC := !(e.isAES && (e.aeVersion == 2 || e.crc32 == 0))
	var crcH hash.Hash32
	if checkCRC {
		crcH = crc32.NewIEEE()
	}

	cw := &countingWriter{w: bw, h: crcH, counter: doneBytes}
	written, copyErr := io.CopyBuffer(cw, plainReader, copyBuf)
	flushErr := bw.Flush()
	closeErr := outFile.Close()

	if copyErr != nil {
		_ = os.Remove(destPath)
		return copyErr
	}
	if flushErr != nil {
		_ = os.Remove(destPath)
		return flushErr
	}
	if closeErr != nil {
		_ = os.Remove(destPath)
		return closeErr
	}

	if aesReader != nil {
		if err := aesReader.verifyAuth(); err != nil {
			_ = os.Remove(destPath)
			return err
		}
	}
	if uint64(written) != e.uncompSize {
		_ = os.Remove(destPath)
		return fmt.Errorf("解压字节数不匹配: got %d, want %d", written, e.uncompSize)
	}
	if checkCRC && crcH.Sum32() != e.crc32 {
		_ = os.Remove(destPath)
		return fmt.Errorf("CRC32 校验失败: got 0x%08x, want 0x%08x", crcH.Sum32(), e.crc32)
	}

	if !e.mtime.IsZero() {
		_ = os.Chtimes(destPath, e.mtime, e.mtime)
	}
	return nil
}

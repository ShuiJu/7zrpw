package main

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
)

func TestPlan7zWindowCoverageAndOrdering(t *testing.T) {
	candidates := make([]string, 0, 2001)
	candidates = append(candidates, "")
	// Create 40 distinct lengths including BMP CJK and non-BMP surrogate pairs (emoji).
	for i := 0; i < 2000; i++ {
		length := 1 + (i % 40)
		var pw string
		switch i % 5 {
		case 0:
			pw = fmt.Sprintf("a%0*d", max(0, length-1), i)
		case 1:
			pw = strings.Repeat("中", max(1, length/2))
		case 2:
			pw = strings.Repeat("🔑", max(1, length/4)) + fmt.Sprintf("%d", i%10)
		default:
			pw = strings.Repeat("x", length)
		}
		candidates = append(candidates, pw)
	}

	plan, carry := plan7zWindow(candidates, 0, len(candidates), 0, 16, z7TailCarry{}, true)
	if carry.valid {
		t.Fatal("expected carry to be flushed when flushTail=true")
	}
	if len(plan.tasks) == 0 {
		t.Fatal("expected non-empty plan")
	}
	if plan.tasks[0].kind != z7TaskSingle || plan.tasks[0].realCount != 1 || plan.tasks[0].minOrigIdx != 0 {
		t.Fatalf("empty password must be tasks[0], got %+v", plan.tasks[0])
	}

	seen := make([]int, len(candidates))
	prevFullMin := -1
	inFull := true
	fullCount := 0
	paddedCount := 0
	pairCount := 0
	singleNonEmpty := 0
	oversizeCount := 0

	for ti, task := range plan.tasks {
		entries := plan.taskEntries[task.entryOff : task.entryOff+int(task.realCount)]
		if len(entries) != int(task.realCount) {
			t.Fatalf("task %d: entry count %d != realCount %d", ti, len(entries), task.realCount)
		}
		for _, e := range entries {
			if e.origIdx < 0 || e.origIdx >= len(candidates) {
				t.Fatalf("task %d: origIdx out of bounds: %d", ti, e.origIdx)
			}
			seen[e.origIdx]++
			gotUTF16 := plan.arena[e.start:e.end]
			wantUTF16 := encodeUTF16LE(candidates[e.origIdx], nil)
			if string(gotUTF16) != string(wantUTF16) {
				t.Fatalf("origIdx %d: utf16 mismatch", e.origIdx)
			}
		}

		switch task.kind {
		case z7TaskSIMD:
			if task.realCount == 16 {
				if !inFull {
					t.Fatalf("full SIMD task %d appeared after non-full tasks", ti)
				}
				if task.minOrigIdx <= prevFullMin {
					t.Fatalf("full SIMD tasks not strictly ordered by minOrigIdx: %d <= %d", task.minOrigIdx, prevFullMin)
				}
				prevFullMin = task.minOrigIdx
				fullCount += int(task.realCount)
			} else {
				inFull = false
				if task.realCount < 9 || task.realCount > 15 {
					t.Fatalf("unexpected padded realCount=%d (want 9..15)", task.realCount)
				}
				paddedCount += int(task.realCount)
			}
			// Bucket internal order must be strictly ascending origIdx, identical UTF-16LE length.
			firstLen := entries[0].end - entries[0].start
			for k := 1; k < len(entries); k++ {
				if entries[k].origIdx <= entries[k-1].origIdx {
					t.Fatalf("task %d: bucket order violated at %d: %d <= %d", ti, k, entries[k].origIdx, entries[k-1].origIdx)
				}
				if entries[k].end-entries[k].start != firstLen {
					t.Fatalf("task %d: mismatched UTF-16LE length in SIMD task", ti)
				}
			}
		case z7TaskPair:
			inFull = false
			if task.realCount != 2 {
				t.Fatalf("pair task realCount=%d, want 2", task.realCount)
			}
			pairCount += 2
		case z7TaskSingle:
			if ti == 0 {
				continue
			}
			inFull = false
			if entries[0].end-entries[0].start+8 > 512 {
				oversizeCount++
			} else {
				singleNonEmpty++
			}
		}
	}

	for idx, c := range seen {
		if c != 1 {
			t.Fatalf("origIdx %d seen %d times, want 1", idx, c)
		}
	}
	if singleNonEmpty > 1 {
		t.Fatalf("non-oversize single tail count = %d, want <= 1", singleNonEmpty)
	}
	t.Logf("plan coverage OK: total=%d full=%d padded=%d pair=%d single=%d oversize=%d",
		len(candidates), fullCount, paddedCount, pairCount, singleNonEmpty, oversizeCount)
}

func TestPlan7zMultiWindowCarryAtMostOneSingle(t *testing.T) {
	// Construct 5 windows that each leave an odd tail pool.
	var candidates []string
	for i := 0; i < 50; i++ {
		candidates = append(candidates, strings.Repeat("a", 1+i))
	}
	seen := make([]int, len(candidates))
	var carry z7TailCarry
	singles := 0
	for start := 0; start < len(candidates); start += 10 {
		end := min(len(candidates), start+10)
		flush := end == len(candidates)
		plan, next := plan7zWindow(candidates, start, end, 0, 16, carry, flush)
		carry = next
		for _, task := range plan.tasks {
			if task.kind == z7TaskSingle {
				singles++
			}
			entries := plan.taskEntries[task.entryOff : task.entryOff+int(task.realCount)]
			for _, e := range entries {
				seen[e.origIdx]++
			}
		}
	}
	if carry.valid {
		t.Fatal("carry should be empty after final flush")
	}
	for i, c := range seen {
		if c != 1 {
			t.Fatalf("origIdx %d seen %d times, want 1", i, c)
		}
	}
	if singles > 1 {
		t.Fatalf("got %d single tasks across windows, want <= 1", singles)
	}
}

func TestPlan7zOversizeFallbackAndSurrogatePairs(t *testing.T) {
	candidates := []string{
		"",
		"🔑🚀𝄞", // non-BMP surrogate pairs
		strings.Repeat("L", 260), // UTF-16LE = 520 bytes, unitLen > 512
		"ok",
	}
	plan, _ := plan7zWindow(candidates, 0, len(candidates), 0, 16, z7TailCarry{}, true)
	seen := make([]int, len(candidates))
	oversizeSingle := 0
	for _, task := range plan.tasks {
		entries := plan.taskEntries[task.entryOff : task.entryOff+int(task.realCount)]
		for _, e := range entries {
			seen[e.origIdx]++
			if e.origIdx == 2 {
				if task.kind != z7TaskSingle {
					t.Fatalf("oversize password must be z7TaskSingle, got %v", task.kind)
				}
				oversizeSingle++
			}
			if e.origIdx == 1 {
				want := encodeUTF16LE(candidates[1], nil)
				if string(plan.arena[e.start:e.end]) != string(want) {
					t.Fatalf("surrogate pair UTF-16LE mismatch")
				}
			}
		}
	}
	for i, c := range seen {
		if c != 1 {
			t.Fatalf("origIdx %d seen %d times, want 1", i, c)
		}
	}
	if oversizeSingle != 1 {
		t.Fatalf("oversizeSingle=%d, want 1", oversizeSingle)
	}
}

func Test7zPaddedBatchMatchesSingle(t *testing.T) {
	salt := []byte{1, 3, 5, 7, 9, 11, 13}
	if detectedCPU.hasAVX512F {
		for rem := 9; rem <= 15; rem++ {
			t.Run(fmt.Sprintf("avx512-rem%d", rem), func(t *testing.T) {
				realPWs := make7zTestPasswords(rem, 12)
				padded := make([][]byte, 16)
				for k := 0; k < rem; k++ {
					padded[k] = realPWs[k]
				}
				for k := rem; k < 16; k++ {
					padded[k] = realPWs[0]
				}
				var scratch z7WorkerScratch
				got := make([][32]byte, 16)
				derive7zKeyBatchWithScratch(salt, padded, 10, got, 16, &scratch)
				for k := 0; k < rem; k++ {
					want := derive7zKeySingle(salt, realPWs[k], 10)
					if got[k] != want {
						t.Fatalf("real lane %d: got %x want %x", k, got[k], want)
					}
				}
			})
		}
	}
	if detectedCPU.hasAVX2 {
		for rem := 4; rem <= 7; rem++ {
			t.Run(fmt.Sprintf("avx2-rem%d", rem), func(t *testing.T) {
				realPWs := make7zTestPasswords(rem, 12)
				padded := make([][]byte, 8)
				for k := 0; k < rem; k++ {
					padded[k] = realPWs[k]
				}
				for k := rem; k < 8; k++ {
					padded[k] = realPWs[0]
				}
				var scratch z7WorkerScratch
				got := make([][32]byte, 8)
				derive7zKeyBatchWithScratch(salt, padded, 10, got, 8, &scratch)
				for k := 0; k < rem; k++ {
					want := derive7zKeySingle(salt, realPWs[k], 10)
					if got[k] != want {
						t.Fatalf("real lane %d: got %x want %x", k, got[k], want)
					}
				}
			})
		}
	}
}

func Test7zKShiftPruningBoundaryPowers(t *testing.T) {
	powers := []uint8{0, 1, 8, 9, 16, 17, 19, 24, 63}
	salts := [][]byte{
		nil,
		{0x42},
		{1, 2, 3, 4, 5},
		{9, 8, 7, 6, 5, 4, 3, 2, 1},
	}
	pwLens := []int{0, 2, 6, 14, 24, 34} // includes tileBlocks > 16 cases

	run := func(t *testing.T, lanes int) {
		var scratch z7WorkerScratch
		for _, pow := range powers {
			for si, salt := range salts {
				for _, pwLen := range pwLens {
					// Skip huge runtime tests for pow=19/24 across every combo; keep thorough coverage on pow=19/24 once.
					if pow >= 19 && pow != 63 && (si > 0 || pwLen != 14) {
						continue
					}
					name := fmt.Sprintf("l%d-pow%d-salt%d-pw%d", lanes, pow, len(salt), pwLen)
					t.Run(name, func(t *testing.T) {
						pws := make7zTestPasswords(lanes, pwLen)
						got := make([][32]byte, lanes)
						derive7zKeyBatchWithScratch(salt, pws, pow, got, lanes, &scratch)
						if pow == 0 && len(scratch.plan) != 0 {
							t.Fatalf("pow=0 emitted %d patch entries, want 0", len(scratch.plan))
						}
						if pow != 63 {
							for _, e := range scratch.plan {
								if e.kShift >= uint32(pow) {
									t.Fatalf("unpruned patch entry: kShift=%d >= pow=%d", e.kShift, pow)
								}
							}
						}
						for lane := 0; lane < lanes; lane++ {
							want := derive7zKeySingle(salt, pws[lane], pow)
							if got[lane] != want {
								t.Fatalf("lane %d: got %x want %x", lane, got[lane], want)
							}
						}
					})
				}
			}
		}
	}

	if detectedCPU.hasAVX512F {
		run(t, 16)
	}
	if detectedCPU.hasAVX2 {
		run(t, 8)
	}
}

func Test7zScratchReuseZeroAllocsLongPassword(t *testing.T) {
	if !detectedCPU.hasAVX512F {
		t.Skip("no AVX512F")
	}
	// pwLen=34, salt=nil -> unitLen=42 -> tileBlocks > 16 (previously heap-allocated tile and plan every call).
	salt := []byte(nil)
	pws := make7zTestPasswords(16, 34)
	out := make([][32]byte, 16)
	var scratch z7WorkerScratch
	// Warm up scratch buffers.
	derive7zKeyBatchWithScratch(salt, pws, 8, out, 16, &scratch)
	allocs := testing.AllocsPerRun(20, func() {
		derive7zKeyBatchWithScratch(salt, pws, 8, out, 16, &scratch)
	})
	if allocs != 0 {
		t.Fatalf("expected 0 allocs with scratch reuse, got %.2f", allocs)
	}
}

func Test7zRunPlannedSIMDNoRaceAndHits(t *testing.T) {
	if !detectedCPU.hasAVX512F && !detectedCPU.hasAVX2 {
		t.Skip("no AVX512F or AVX2")
	}
	password := "中文规划器密码🔑"
	archivePath := createEncryptedTestArchive(t, password)
	info, err := inspectArchiveEncryption(context.Background(), archivePath)
	if err != nil {
		t.Fatal(err)
	}
	f7, err := parseFast7z(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	lanes := 8
	if detectedCPU.hasAVX512F {
		lanes = 16
	}

	// Build mixed-length candidates ending with the real password.
	candidates := make([]string, 0, 120)
	candidates = append(candidates, "")
	for i := 0; i < 118; i++ {
		candidates = append(candidates, fmt.Sprintf("wrong-%s-%d", strings.Repeat("x", i%25), i))
	}
	candidates = append(candidates, password)

	var tested, lastIdx atomic.Int64
	lastIdx.Store(-1)
	hitIdx, ok := f7.runPlannedSIMD(context.Background(), archivePath, info, candidates, 12, lanes, &tested, &lastIdx)
	if !ok || hitIdx != len(candidates)-1 {
		t.Fatalf("runPlannedSIMD() = (%d, %v), want (%d, true)", hitIdx, ok, len(candidates)-1)
	}
	if tested.Load() <= 0 || lastIdx.Load() < 0 {
		t.Fatalf("invalid progress counters: tested=%d lastIdx=%d", tested.Load(), lastIdx.Load())
	}

	// Test cancelled context.
	cCtx, cCancel := context.WithCancel(context.Background())
	cCancel()
	if idx, ok := f7.runPlannedSIMD(cCtx, archivePath, info, candidates, 4, lanes, &tested, &lastIdx); ok || idx != -1 {
		t.Fatalf("cancelled runPlannedSIMD() = (%d, %v), want (-1, false)", idx, ok)
	}
}


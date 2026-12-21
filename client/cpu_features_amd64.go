//go:build amd64

package main

import "golang.org/x/sys/cpu"

func cpuidAMD64(eaxArg, ecxArg uint32) (eax, ebx, ecx, edx uint32)

func detectCPUFeatures() cpuFeatures {
	f := cpuFeatures{
		// golang.org/x/sys/cpu already verifies OSXSAVE + XGETBV ZMM/YMM OS support.
		hasAVX512F:  cpu.X86.HasAVX512F,
		hasAVX512VL: cpu.X86.HasAVX512F && cpu.X86.HasAVX512VL,
		hasAVX2:     cpu.X86.HasAVX2,
		hasAESNI:    cpu.X86.HasAES,
	}
	maxLeaf, _, _, _ := cpuidAMD64(0, 0)
	if maxLeaf >= 7 && cpu.X86.HasSSE41 && cpu.X86.HasSSSE3 {
		_, ebx, _, _ := cpuidAMD64(7, 0)
		f.hasSHANI = (ebx & (1 << 29)) != 0
	}
	return f
}

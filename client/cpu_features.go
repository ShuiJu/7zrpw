package main

import "fmt"

type cpuFeatures struct {
	hasAVX512F  bool
	hasAVX512VL bool
	hasAVX2     bool
	hasSHANI    bool
	hasAESNI    bool
}

var detectedCPU = detectCPUFeatures()

func (f cpuFeatures) sha1BackendName() string {
	if f.hasAVX512F {
		return "AVX-512 16-way"
	}
	if f.hasAVX2 {
		return "AVX2 8-way"
	}
	return "Generic"
}

func (f cpuFeatures) sha256BackendName() string {
	if f.hasAVX512F {
		return "AVX-512 16-way"
	}
	if f.hasSHANI {
		return "SHA-NI"
	}
	if f.hasAVX2 {
		return "AVX2 8-way"
	}
	return "Generic"
}

func (f cpuFeatures) summary() string {
	return fmt.Sprintf("AVX-512=%v, AVX2=%v, SHA-NI=%v, AES-NI=%v",
		f.hasAVX512F, f.hasAVX2, f.hasSHANI, f.hasAESNI)
}

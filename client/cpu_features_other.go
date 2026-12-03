//go:build !amd64

package main

func detectCPUFeatures() cpuFeatures {
	return cpuFeatures{}
}

package main

import (
	"path/filepath"
	"testing"
)

func TestGetDefaultExtractPathUsesArchiveDirectory(t *testing.T) {
	archiveDir := filepath.Join("testdata", "archives")

	tests := []string{
		"example.zip",
		"example.part1.rar",
		"example.7z.001",
	}

	for _, name := range tests {
		archivePath := filepath.Join(archiveDir, name)
		if got := getDefaultExtractPath(archivePath); got != archiveDir {
			t.Errorf("getDefaultExtractPath(%q) = %q, want %q", archivePath, got, archiveDir)
		}
	}
}

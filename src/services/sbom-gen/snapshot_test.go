package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"eth-adam/services/pkg/crypto"
)

func prepare(t *testing.T, files map[string]string, lim limits, mutate func(src string)) error {
	t.Helper()
	src, dst := t.TempDir(), t.TempDir()
	writeFiles(t, src, files)
	digest, err := crypto.ComputeSourceDigest(src)
	if err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(src)
	}
	return prepareSnapshot(src, dst, digest, lim)
}

func TestPrepareSnapshot(t *testing.T) {
	files := map[string]string{"a.py": "x = 1\n", "d/b.txt": "hello", ".git/HEAD": "ref"}
	if err := prepare(t, files, defaultLimits, nil); err != nil {
		t.Fatalf("a good snapshot is refused: %v", err)
	}
	tests := map[string]struct {
		lim    limits
		mutate func(string)
	}{
		"file changed after the digest": {defaultLimits, func(src string) { _ = os.WriteFile(filepath.Join(src, "a.py"), []byte("x = 2\n"), 0o644) }},
		"file added":                    {defaultLimits, func(src string) { _ = os.WriteFile(filepath.Join(src, "new.py"), []byte("1"), 0o644) }},
		"symlink":                       {defaultLimits, func(src string) { _ = os.Symlink("/etc/passwd", filepath.Join(src, "link")) }},
		"too many files":                {limits{maxBytes: 1 << 20, maxFiles: 1}, nil},
		"too large":                     {limits{maxBytes: 3, maxFiles: 10}, nil},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			err := prepare(t, files, tt.lim, tt.mutate)
			if !errors.Is(err, errBadSnapshot) {
				t.Fatalf("got %v, want errBadSnapshot", err)
			}
		})
	}
}

func TestPrepareSnapshotNeedsADirectory(t *testing.T) {
	file := filepath.Join(t.TempDir(), "f")
	_ = os.WriteFile(file, nil, 0o644)
	if err := prepareSnapshot(file, t.TempDir(), strings.Repeat("0", 64), defaultLimits); !errors.Is(err, errBadSnapshot) {
		t.Errorf("got %v", err)
	}
	if err := prepareSnapshot(filepath.Join(t.TempDir(), "missing"), t.TempDir(), strings.Repeat("0", 64), defaultLimits); err == nil {
		t.Error("a missing snapshot was accepted")
	}
}

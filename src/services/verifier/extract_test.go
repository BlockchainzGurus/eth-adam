package main

import (
	"archive/tar"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

var smallLimits = limits{maxBytes: 1000, maxFiles: 3, maxCompressed: 1 << 20, maxDepth: 3, maxPathLen: 60}

func TestExtractNormalisesModes(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	dir := t.TempDir()
	if err := extractTarGz(bytes.NewReader(repoArchive(t, sampleFiles)), dir, defaultLimits); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]os.FileMode{".": 0o755, "pkg": 0o755, "pkg/sub": 0o755, "app.py": 0o644, "pkg/sub/mod.py": 0o644} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || info.Mode().Perm() != want {
			t.Errorf("%s: mode %v, err %v", name, info.Mode(), err)
		}
	}
	got, err := os.ReadFile(filepath.Join(dir, "pkg/sub/mod.py"))
	if err != nil || string(got) != sampleFiles["pkg/sub/mod.py"] {
		t.Errorf("content %q, err %v", got, err)
	}
}

func TestExtractRejectsHostileArchives(t *testing.T) {
	top := entry{name: "r/", typ: tar.TypeDir}
	file := func(name, body string) entry { return entry{name: name, typ: tar.TypeReg, body: body} }
	cases := map[string]struct {
		entries []entry
		want    error
	}{
		"dotdot":         {[]entry{top, file("r/../../evil", "x")}, errUnsafeArchive},
		"dotdot top":     {[]entry{file("../evil", "x")}, errUnsafeArchive},
		"absolute":       {[]entry{file("/etc/evil", "x")}, errUnsafeArchive},
		"dot component":  {[]entry{top, file("r/./x", "x")}, errUnsafeArchive},
		"symlink":        {[]entry{top, {name: "r/l", typ: tar.TypeSymlink, link: "/etc"}}, errUnsafeArchive},
		"hardlink":       {[]entry{top, file("r/a", "x"), {name: "r/l", typ: tar.TypeLink, link: "r/a"}}, errUnsafeArchive},
		"char device":    {[]entry{top, {name: "r/d", typ: tar.TypeChar}}, errUnsafeArchive},
		"fifo":           {[]entry{top, {name: "r/f", typ: tar.TypeFifo}}, errUnsafeArchive},
		"duplicate":      {[]entry{top, file("r/a", "x"), file("r/a", "y")}, errUnsafeArchive},
		"file and dir":   {[]entry{top, file("r/a", "x"), file("r/a/b", "y")}, errUnsafeArchive},
		"two roots":      {[]entry{top, file("s/a", "x")}, errUnsafeArchive},
		"file as root":   {[]entry{file("r", "x")}, errUnsafeArchive},
		"missing parent": {[]entry{top, file("r/a/b", "x")}, errUnsafeArchive},
		"too many files": {[]entry{top, file("r/a", ""), file("r/b", ""), file("r/c", ""), file("r/d", "")}, errTooLarge},
		"too many bytes": {[]entry{top, file("r/a", strings.Repeat("x", 600)), file("r/b", strings.Repeat("x", 401))}, errTooLarge},
		"too deep":       {[]entry{top, file("r/a/b/c/d", "x")}, errTooLarge},
		"long path":      {[]entry{top, file("r/"+strings.Repeat("a", 61), "x")}, errTooLarge},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			dir := filepath.Join(parent, "snap")
			if err := os.Mkdir(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			err := extractTarGz(bytes.NewReader(makeTarGz(t, tc.entries...)), dir, smallLimits)
			if !errors.Is(err, tc.want) {
				t.Errorf("got %v, want %v", err, tc.want)
			}
			if out, _ := os.ReadDir(parent); len(out) != 1 {
				t.Errorf("something was written outside: %v", out)
			}
		})
	}
}

func TestExtractBoundsStreams(t *testing.T) {
	top := entry{name: "r/", typ: tar.TypeDir}
	bomb := makeTarGz(t, top, entry{name: "r/a", typ: tar.TypeReg, body: strings.Repeat("\x00", 50<<20)})
	if len(bomb) > 1<<20 {
		t.Fatalf("not a bomb: %d bytes", len(bomb))
	}
	if err := extractTarGz(bytes.NewReader(bomb), t.TempDir(), smallLimits); !errors.Is(err, errTooLarge) {
		t.Errorf("bomb: %v", err)
	}
	// The decompressed stream is bounded even when the entries themselves are ignored.
	many := []entry{top}
	for range 3000 {
		many = append(many, entry{typ: tar.TypeXGlobalHeader})
	}
	if err := extractTarGz(bytes.NewReader(makeTarGz(t, many...)), t.TempDir(), smallLimits); !errors.Is(err, errTooLarge) {
		t.Errorf("headers: %v", err)
	}
	lim := defaultLimits
	lim.maxCompressed = 100
	if err := extractTarGz(bytes.NewReader(repoArchive(t, sampleFiles)), t.TempDir(), lim); !errors.Is(err, errTooLarge) {
		t.Errorf("compressed: %v", err)
	}
	dirs := []entry{top}
	for i := range 2*smallLimits.maxFiles + 16 {
		dirs = append(dirs, entry{name: "r/d" + strings.Repeat("x", i) + "/", typ: tar.TypeDir})
	}
	if err := extractTarGz(bytes.NewReader(makeTarGz(t, dirs...)), t.TempDir(), smallLimits); !errors.Is(err, errTooLarge) {
		t.Errorf("directories: %v", err)
	}
}

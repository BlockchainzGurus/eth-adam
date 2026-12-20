package crypto

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
)

// Golden digests were computed with an independent implementation (python3 hashlib over the canonical
// stream described in ComputeSourceDigest), not with this package.
const (
	goldenBasic   = "0d7be845bfdb067791348105cafbe4eb7aa937ecd37d8704ad8e18b49eedce84"
	goldenOrder   = "12b8324ff1902dfc67b09ac5414a75100cb981b5fa7087b168a8fa287b1fd8f5"
	goldenUnicode = "d211df559d0d8bccea36facc873b43ed384c852b5b67ce690ab68f89bf6fc06d"
)

var (
	basicTree = map[string]string{"a.txt": "hello", "empty": "", "sub/b": "x\n"}
	// Byte order: "B" < "_" < "a b" < "a.txt" < "a/b" < "z" < "é". A per-directory walk or a locale sort differs.
	orderTree = map[string]string{
		"B": "1", "_": "2", "a.txt": "3", "a/b": "4", "z": "5", "\u00e9": "6", "a b": "7",
	}
	unicodeTree = map[string]string{
		"caf\u00e9":  "nfc",
		"cafe\u0301": "nfd",
		"\u65e5\u672c\u8a9e/\u30d5\u30a1\u30a4\u30eb.txt": "jp",
		"new\nline":   "nl",
		"\xff\xfebad": "raw",
	}
)

// writeTree creates the files under root, in sorted order or in reverse order.
func writeTree(t *testing.T, root string, files map[string]string, reverse bool) {
	t.Helper()
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	if reverse {
		for i, j := 0, len(names)-1; i < j; i, j = i+1, j-1 {
			names[i], names[j] = names[j], names[i]
		}
	}
	for _, name := range names {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(path, []byte(files[name]), 0o600); err != nil {
			t.Skipf("filesystem cannot create %q: %v", name, err)
		}
	}
}

func newTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	writeTree(t, root, files, false)
	return root
}

func TestComputeSourceDigestGolden(t *testing.T) {
	for name, tc := range map[string]struct {
		files map[string]string
		want  string
	}{
		"basic with empty file and trailing newline": {basicTree, goldenBasic},
		"bytewise ordering":                          {orderTree, goldenOrder},
		"unicode, newline and non-UTF-8 names":       {unicodeTree, goldenUnicode},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := ComputeSourceDigest(newTree(t, tc.files))
			if err != nil {
				t.Fatalf("ComputeSourceDigest: %v", err)
			}
			if got != tc.want {
				t.Fatalf("digest %s, want %s", got, tc.want)
			}
		})
	}
}

func TestComputeSourceDigestIgnoresCreationOrderModeAndRootGit(t *testing.T) {
	forward := t.TempDir()
	writeTree(t, forward, orderTree, false)
	backward := t.TempDir()
	writeTree(t, backward, orderTree, true)
	// Metadata that is not part of the stream must not matter.
	if err := os.Chmod(filepath.Join(backward, "z"), 0o755); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	// A root .git directory (clone metadata) is ignored, whatever it contains.
	if err := os.MkdirAll(filepath.Join(backward, ".git", "hooks"), 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(backward, ".git", "hooks", "post-checkout"), []byte("#!/bin/sh\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	a, errA := ComputeSourceDigest(forward)
	b, errB := ComputeSourceDigest(backward)
	if errA != nil || errB != nil {
		t.Fatalf("unexpected errors: %v, %v", errA, errB)
	}
	if a != b || a != goldenOrder {
		t.Fatalf("digests differ: %s vs %s (want %s)", a, b, goldenOrder)
	}

	// A root .git file (worktree/submodule checkout pointer) is ignored too.
	withGitFile := newTree(t, orderTree)
	if err := os.WriteFile(filepath.Join(withGitFile, ".git"), []byte("gitdir: ../elsewhere\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if got, err := ComputeSourceDigest(withGitFile); err != nil || got != goldenOrder {
		t.Fatalf("root .git file: got %s, %v", got, err)
	}
}

func TestComputeSourceDigestSensitiveToContentNameAndSize(t *testing.T) {
	base, err := ComputeSourceDigest(newTree(t, map[string]string{"a": "x\n"}))
	if err != nil {
		t.Fatalf("base: %v", err)
	}
	for name, files := range map[string]map[string]string{
		"content":          {"a": "y\n"},
		"missing newline":  {"a": "x"},
		"extra newline":    {"a": "x\n\n"},
		"renamed":          {"b": "x\n"},
		"extra empty file": {"a": "x\n", "b": ""},
		"moved to subdir":  {"d/a": "x\n"},
	} {
		got, err := ComputeSourceDigest(newTree(t, files))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got == base {
			t.Fatalf("%s: digest did not change", name)
		}
	}
}

func TestComputeSourceDigestRejectsUnsafeEntries(t *testing.T) {
	tests := map[string]func(t *testing.T, root string){
		"symlink to file": func(t *testing.T, root string) {
			mustSymlink(t, "a.txt", filepath.Join(root, "link"))
		},
		"symlink to directory": func(t *testing.T, root string) {
			mustSymlink(t, "sub", filepath.Join(root, "dirlink"))
		},
		"dangling symlink": func(t *testing.T, root string) {
			mustSymlink(t, "does-not-exist", filepath.Join(root, "dangling"))
		},
		"symlink outside the root": func(t *testing.T, root string) {
			mustSymlink(t, t.TempDir(), filepath.Join(root, "sub", "escape"))
		},
		"named pipe": func(t *testing.T, root string) {
			if err := syscall.Mkfifo(filepath.Join(root, "pipe"), 0o600); err != nil {
				t.Skipf("mkfifo: %v", err)
			}
		},
		"nested .git directory": func(t *testing.T, root string) {
			writeTree(t, root, map[string]string{"sub/.git/HEAD": "ref: refs/heads/main\n"}, false)
		},
		"nested .git file": func(t *testing.T, root string) {
			writeTree(t, root, map[string]string{"sub/.git": "gitdir: ../x\n"}, false)
		},
		"nested empty .git directory": func(t *testing.T, root string) {
			if err := os.MkdirAll(filepath.Join(root, "sub", ".git"), 0o750); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			root := newTree(t, basicTree)
			mutate(t, root)
			if got, err := ComputeSourceDigest(root); err == nil {
				t.Fatalf("expected an error, got digest %s", got)
			}
		})
	}
}

func TestComputeSourceDigestRejectsBadRoot(t *testing.T) {
	dir := newTree(t, basicTree)
	link := filepath.Join(t.TempDir(), "rootlink")
	mustSymlink(t, dir, link)

	for name, root := range map[string]string{
		"missing":      filepath.Join(dir, "nope"),
		"regular file": filepath.Join(dir, "a.txt"),
		"root symlink": link,
	} {
		if got, err := ComputeSourceDigest(root); err == nil {
			t.Fatalf("%s: expected an error, got digest %s", name, got)
		}
	}
}

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink: %v", err)
	}
}

// --- Parity with scripts/compute-source-digest.sh ---

func scriptPath(t *testing.T) string {
	t.Helper()
	abs, err := filepath.Abs(filepath.Join("..", "..", "..", "..", "scripts", "compute-source-digest.sh"))
	if err != nil {
		t.Fatalf("abs: %v", err)
	}
	info, err := os.Stat(abs)
	if err != nil {
		t.Fatalf("script not found: %v", err)
	}
	if info.Mode()&0o111 == 0 {
		t.Fatalf("%s must be executable", abs)
	}
	return abs
}

// runScript returns the trimmed stdout of the CLI. It skips the test when bash or python3 are unavailable
// (e.g. a minimal build image): the golden digests above still pin the Go implementation there.
func runScript(t *testing.T, args ...string) (string, error) {
	t.Helper()
	for _, bin := range []string{"bash", "python3"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s not available: %v", bin, err)
		}
	}
	// #nosec G204 -- fixed interpreter and repository script, arguments are test fixtures
	cmd := exec.Command("bash", append([]string{scriptPath(t)}, args...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Logf("script stderr: %s", stderr.String())
	}
	return strings.TrimSpace(string(out)), err
}

func TestScriptMatchesGoImplementation(t *testing.T) {
	large := strings.Repeat("0123456789abcdef", 1<<17) // 2 MiB: several read chunks
	trees := map[string]map[string]string{
		"basic":   basicTree,
		"order":   orderTree,
		"unicode": unicodeTree,
		"large":   {"big.bin": large, "big.bin.sig": "s", "z/last": ""},
		"newline": {"lf\n": "\n", "crlf": "a\r\nb\r\n"},
	}
	for name, files := range trees {
		t.Run(name, func(t *testing.T) {
			root := newTree(t, files)
			if err := os.MkdirAll(filepath.Join(root, ".git"), 0o750); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			if err := os.WriteFile(filepath.Join(root, ".git", "config"), []byte("[core]\n"), 0o600); err != nil {
				t.Fatalf("write: %v", err)
			}
			want, err := ComputeSourceDigest(root)
			if err != nil {
				t.Fatalf("Go: %v", err)
			}
			got, err := runScript(t, root)
			if err != nil {
				t.Fatalf("script: %v", err)
			}
			if got != want {
				t.Fatalf("script digest %s, Go digest %s", got, want)
			}
		})
	}
}

func TestScriptRejectsWhatGoRejects(t *testing.T) {
	cases := map[string]func(t *testing.T, root string){
		"symlink": func(t *testing.T, root string) { mustSymlink(t, "a.txt", filepath.Join(root, "link")) },
		"named pipe": func(t *testing.T, root string) {
			if err := syscall.Mkfifo(filepath.Join(root, "pipe"), 0o600); err != nil {
				t.Skipf("mkfifo: %v", err)
			}
		},
		"nested .git": func(t *testing.T, root string) {
			writeTree(t, root, map[string]string{"sub/.git/HEAD": "x"}, false)
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			root := newTree(t, basicTree)
			mutate(t, root)
			if _, err := ComputeSourceDigest(root); err == nil {
				t.Fatal("Go accepted the tree")
			}
			if out, err := runScript(t, root); err == nil {
				t.Fatalf("script accepted the tree and printed %q", out)
			}
		})
	}
	if _, err := runScript(t, filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("script accepted a missing directory")
	}
	if _, err := runScript(t); err == nil {
		t.Fatal("script accepted no arguments")
	}
}

type tarEntry struct {
	name     string
	typeflag byte
	body     string
	link     string
}

func writeTarball(t *testing.T, entries []tarEntry) string {
	t.Helper()
	var raw bytes.Buffer
	gz := gzip.NewWriter(&raw)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		hdr := &tar.Header{Name: e.name, Typeflag: e.typeflag, Mode: 0o644, Size: int64(len(e.body)), Linkname: e.link, Format: tar.FormatPAX}
		if e.typeflag == tar.TypeDir {
			hdr.Mode, hdr.Size = 0o755, 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar header: %v", err)
		}
		if _, err := tw.Write([]byte(e.body)); err != nil {
			t.Fatalf("tar body: %v", err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	path := filepath.Join(t.TempDir(), "src.tar.gz")
	if err := os.WriteFile(path, raw.Bytes(), 0o600); err != nil {
		t.Fatalf("write tarball: %v", err)
	}
	return path
}

func TestScriptTarballMatchesDirectory(t *testing.T) {
	const top = "owner-repo-0123456/"
	var entries []tarEntry
	entries = append(entries, tarEntry{name: top, typeflag: tar.TypeDir})
	names := make([]string, 0, len(unicodeTree))
	for name := range unicodeTree {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		entries = append(entries, tarEntry{name: top + name, typeflag: tar.TypeReg, body: unicodeTree[name]})
	}
	// Root .git content is ignored exactly as for a directory.
	entries = append(entries, tarEntry{name: top + ".git/HEAD", typeflag: tar.TypeReg, body: "ref"})

	got, err := runScript(t, "--tarball", writeTarball(t, entries))
	if err != nil {
		t.Fatalf("script: %v", err)
	}
	if got != goldenUnicode {
		t.Fatalf("tarball digest %s, want %s", got, goldenUnicode)
	}
}

func TestScriptTarballRejectsUnsafeArchives(t *testing.T) {
	const top = "owner-repo-0123456/"
	cases := map[string][]tarEntry{
		"symlink": {
			{name: top, typeflag: tar.TypeDir},
			{name: top + "link", typeflag: tar.TypeSymlink, link: "/etc/passwd"},
		},
		"hardlink": {
			{name: top, typeflag: tar.TypeDir},
			{name: top + "a", typeflag: tar.TypeReg, body: "x"},
			{name: top + "b", typeflag: tar.TypeLink, link: top + "a"},
		},
		"nested .git": {
			{name: top, typeflag: tar.TypeDir},
			{name: top + "sub/.git/HEAD", typeflag: tar.TypeReg, body: "x"},
		},
		"path traversal": {
			{name: top, typeflag: tar.TypeDir},
			{name: top + "../evil", typeflag: tar.TypeReg, body: "x"},
		},
		"two top-level directories": {
			{name: top + "a", typeflag: tar.TypeReg, body: "x"},
			{name: "other/b", typeflag: tar.TypeReg, body: "y"},
		},
		"duplicate entry": {
			{name: top + "a", typeflag: tar.TypeReg, body: "x"},
			{name: top + "a", typeflag: tar.TypeReg, body: "y"},
		},
	}
	for name, entries := range cases {
		t.Run(name, func(t *testing.T) {
			if out, err := runScript(t, "--tarball", writeTarball(t, entries)); err == nil {
				t.Fatalf("script accepted the archive and printed %q", out)
			}
		})
	}
}

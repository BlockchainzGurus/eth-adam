package crypto

import (
	"archive/tar"
	"bytes"
	"crypto/sha1" // #nosec G505 -- Git blob ids in test fixtures
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// Blob ids verified with `git hash-object --stdin`.
func TestGitBlobSHA1MatchesGit(t *testing.T) {
	for content, want := range map[string]string{
		"hello\n":     "ce013625030ba8dba906f756967f9e9ca394464a",
		"":            "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391",
		"hello world": "95d09f2b10159347eece71399a7e2e907ea3df4f",
		"x\n":         "587be6b4c3f93f93c489c0111bba5596147a26cb",
	} {
		root := newTree(t, map[string]string{"f": content})
		files, err := collectSourceFiles(root, false)
		if err != nil || len(files) != 1 {
			t.Fatalf("collect: %v (%d files)", err, len(files))
		}
		got, err := gitBlobSHA1(files[0])
		if err != nil || got != want {
			t.Fatalf("content %q: got %s, %v; want %s", content, got, err, want)
		}
	}
}

func blobID(content string) string {
	h := sha1.New() // #nosec G401 -- Git blob id
	_, _ = io.WriteString(h, "blob "+strconv.Itoa(len(content))+"\x00"+content)
	return hex.EncodeToString(h.Sum(nil))
}

func blobEntry(path, content string) GitTreeEntry {
	return GitTreeEntry{Path: path, Mode: "100644", Type: "blob", SHA: blobID(content)}
}

func treeEntry(path string) GitTreeEntry {
	return GitTreeEntry{Path: path, Mode: "040000", Type: "tree", SHA: strings.Repeat("a", 40)}
}

// entriesFor describes files like GET .../git/trees/{sha}?recursive=1: blobs plus the directories between them.
func entriesFor(files map[string]string) []GitTreeEntry {
	var entries []GitTreeEntry
	dirs := map[string]bool{}
	for path, content := range files {
		entries = append(entries, blobEntry(path, content))
		for dir := parentPath(path); dir != "" && !dirs[dir]; dir = parentPath(dir) {
			dirs[dir] = true
			entries = append(entries, treeEntry(dir))
		}
	}
	return entries
}

func TestVerifyGitTreeAcceptsMatchingSnapshot(t *testing.T) {
	root := newTree(t, orderTree)
	if err := VerifyGitTree(root, entriesFor(orderTree)); err != nil {
		t.Fatalf("matching snapshot rejected: %v", err)
	}
	// 100755 is a valid file mode too.
	exec := blobEntry("run.sh", "#!/bin/sh\n")
	exec.Mode = "100755"
	root = newTree(t, map[string]string{"run.sh": "#!/bin/sh\n"})
	if err := VerifyGitTree(root, []GitTreeEntry{exec}); err != nil {
		t.Fatalf("executable blob rejected: %v", err)
	}
}

func TestVerifyGitTreeRejectsSnapshotMismatches(t *testing.T) {
	files := map[string]string{"a.txt": "hello", "sub/b": "x\n", "sub/deep/c": "c"}
	tests := map[string]struct {
		mutate  func(t *testing.T, root string)
		entries []GitTreeEntry
	}{
		"missing file (export-ignore)": {
			mutate:  func(t *testing.T, root string) { mustRemove(t, filepath.Join(root, "sub", "b")) },
			entries: entriesFor(files),
		},
		"altered file (export-subst)": {
			mutate:  func(t *testing.T, root string) { mustWrite(t, filepath.Join(root, "a.txt"), "hellO") },
			entries: entriesFor(files),
		},
		"same size different content": {
			mutate:  func(t *testing.T, root string) { mustWrite(t, filepath.Join(root, "sub", "deep", "c"), "d") },
			entries: entriesFor(files),
		},
		"extra file": {
			mutate:  func(t *testing.T, root string) { mustWrite(t, filepath.Join(root, "extra.py"), "import os") },
			entries: entriesFor(files),
		},
		"extra file in a new directory": {
			mutate: func(t *testing.T, root string) {
				mustWrite(t, filepath.Join(root, "hidden", "x.py"), "import os")
			},
			entries: entriesFor(files),
		},
		"extra .git directory": {
			mutate:  func(t *testing.T, root string) { mustWrite(t, filepath.Join(root, ".git", "config"), "[core]") },
			entries: entriesFor(files),
		},
		"symlink replacing a file": {
			mutate: func(t *testing.T, root string) {
				mustRemove(t, filepath.Join(root, "a.txt"))
				mustSymlink(t, "sub/b", filepath.Join(root, "a.txt"))
			},
			entries: entriesFor(files),
		},
		"extra symlink": {
			mutate:  func(t *testing.T, root string) { mustSymlink(t, "a.txt", filepath.Join(root, "link")) },
			entries: entriesFor(files),
		},
		"symlinked directory": {
			mutate: func(t *testing.T, root string) {
				mustRemoveAll(t, filepath.Join(root, "sub"))
				mustSymlink(t, t.TempDir(), filepath.Join(root, "sub"))
			},
			entries: entriesFor(files),
		},
		"named pipe": {
			mutate: func(t *testing.T, root string) {
				if err := syscall.Mkfifo(filepath.Join(root, "pipe"), 0o600); err != nil {
					t.Skipf("mkfifo: %v", err)
				}
			},
			entries: entriesFor(files),
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			root := newTree(t, files)
			tc.mutate(t, root)
			if err := VerifyGitTree(root, tc.entries); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestVerifyGitTreeRejectsInvalidEntries(t *testing.T) {
	good := blobEntry("a.txt", "hello")
	with := func(mutate func(e *GitTreeEntry)) []GitTreeEntry {
		e := good
		mutate(&e)
		return []GitTreeEntry{e}
	}
	tests := map[string][]GitTreeEntry{
		"no entries":               nil,
		"duplicate path":           {good, good},
		"duplicate blob and tree":  {good, treeEntry("a.txt")},
		"absolute path":            with(func(e *GitTreeEntry) { e.Path = "/etc/passwd" }),
		"parent traversal":         with(func(e *GitTreeEntry) { e.Path = "../a.txt" }),
		"embedded traversal":       with(func(e *GitTreeEntry) { e.Path = "sub/../a.txt" }),
		"dot component":            with(func(e *GitTreeEntry) { e.Path = "./a.txt" }),
		"empty component":          with(func(e *GitTreeEntry) { e.Path = "sub//a.txt" }),
		"trailing slash":           with(func(e *GitTreeEntry) { e.Path = "a.txt/" }),
		"empty path":               with(func(e *GitTreeEntry) { e.Path = "" }),
		"NUL byte":                 with(func(e *GitTreeEntry) { e.Path = "a\x00.txt" }),
		".git component":           with(func(e *GitTreeEntry) { e.Path = ".git/config" }),
		"nested .GIT component":    with(func(e *GitTreeEntry) { e.Path = "sub/.GIT/config" }),
		"symlink mode":             with(func(e *GitTreeEntry) { e.Mode = "120000" }),
		"submodule":                with(func(e *GitTreeEntry) { e.Mode, e.Type = "160000", "commit" }),
		"submodule type only":      with(func(e *GitTreeEntry) { e.Type = "commit" }),
		"deprecated group mode":    with(func(e *GitTreeEntry) { e.Mode = "100664" }),
		"unknown mode":             with(func(e *GitTreeEntry) { e.Mode = "100000" }),
		"blob with tree mode":      with(func(e *GitTreeEntry) { e.Mode = "040000" }),
		"tree with file mode":      {{Path: "d", Mode: "100644", Type: "tree", SHA: good.SHA}},
		"short blob id":            with(func(e *GitTreeEntry) { e.SHA = "abc" }),
		"uppercase blob id":        with(func(e *GitTreeEntry) { e.SHA = strings.ToUpper(e.SHA) }),
		"non hex blob id":          with(func(e *GitTreeEntry) { e.SHA = strings.Repeat("z", 40) }),
		"file used as a directory": {good, blobEntry("a.txt/inner", "x")},
	}
	for name, entries := range tests {
		t.Run(name, func(t *testing.T) {
			root := newTree(t, map[string]string{"a.txt": "hello"})
			if err := VerifyGitTree(root, entries); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestVerifyGitTreeDirectoryEntries(t *testing.T) {
	files := map[string]string{"sub/b": "x\n"}
	root := newTree(t, files)

	t.Run("tree entries from ?recursive=1 are accepted", func(t *testing.T) {
		if err := VerifyGitTree(root, []GitTreeEntry{treeEntry("sub"), blobEntry("sub/b", "x\n")}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})
	t.Run("a tree entry is not a file", func(t *testing.T) {
		// "sub" is declared as a directory, so it must not count as the missing blob "sub".
		if err := VerifyGitTree(root, []GitTreeEntry{treeEntry("sub")}); err == nil {
			t.Fatal("extra file sub/b must be reported")
		}
	})
	t.Run("a tree declared but only a file on disk is an extra file", func(t *testing.T) {
		flat := newTree(t, map[string]string{"sub": "not a dir"})
		if err := VerifyGitTree(flat, []GitTreeEntry{treeEntry("sub")}); err == nil {
			t.Fatal("file on disk where the tree has a directory must be rejected")
		}
	})
}

// --- Against a real Git repository, including git archive (the tarball GitHub serves) ---

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	// #nosec G204 -- fixed binary, arguments are test fixtures
	cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, stderr.String())
	}
	return string(out)
}

// lsTree parses `git ls-tree -r -t` ("<mode> <type> <sha>\t<path>"), the same shape as GitHub's response.
func lsTree(t *testing.T, repo string) []GitTreeEntry {
	t.Helper()
	var entries []GitTreeEntry
	for _, line := range strings.Split(strings.TrimSuffix(git(t, repo, "ls-tree", "-r", "-t", "-z", "HEAD"), "\x00"), "\x00") {
		meta, path, ok := strings.Cut(line, "\t")
		fields := strings.Fields(meta)
		if !ok || len(fields) != 3 {
			t.Fatalf("unexpected ls-tree line %q", line)
		}
		entries = append(entries, GitTreeEntry{Path: path, Mode: fields[0], Type: fields[1], SHA: fields[2]})
	}
	return entries
}

func extractTar(t *testing.T, archive []byte, dest string) {
	t.Helper()
	tr := tar.NewReader(bytes.NewReader(archive))
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return
		}
		if err != nil {
			t.Fatalf("tar: %v", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue // pax_global_header and directories
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatalf("tar body: %v", err)
		}
		mustWrite(t, filepath.Join(dest, filepath.FromSlash(hdr.Name)), string(body))
	}
}

func TestVerifyGitTreeAgainstRealGitRepository(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skipf("git not available: %v", err)
	}
	repo := t.TempDir()
	git(t, repo, "init", "-q", "-b", "main")
	writeTree(t, repo, map[string]string{
		"app.py":              "print('hi')\n",
		"lib/util.py":         "def f(): pass\n",
		"tests/test_app.py":   "assert True\n",
		"VERSION":             "$Format:%H$\n",
		"caf\u00e9/\u00e9.py": "x = 1\n",
		".gitattributes":      "tests/ export-ignore\nVERSION export-subst\n",
	}, false)
	if err := os.Chmod(filepath.Join(repo, "app.py"), 0o755); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	git(t, repo, "add", "-A")
	git(t, repo, "commit", "-q", "-m", "init")
	entries := lsTree(t, repo)

	t.Run("work tree checkout matches", func(t *testing.T) {
		dest := t.TempDir()
		git(t, repo, "--work-tree="+dest, "checkout", "-f", "HEAD", "--", ".")
		_ = os.RemoveAll(filepath.Join(dest, ".git"))
		if err := VerifyGitTree(dest, entries); err != nil {
			t.Fatalf("full checkout rejected: %v", err)
		}
	})

	t.Run("git archive tarball is rejected", func(t *testing.T) {
		archive := git(t, repo, "archive", "--format=tar", "HEAD")
		dest := t.TempDir()
		extractTar(t, []byte(archive), dest)
		if _, err := os.Stat(filepath.Join(dest, "tests", "test_app.py")); err == nil {
			t.Fatal("fixture error: export-ignore file present in the archive")
		}
		err := VerifyGitTree(dest, entries)
		if err == nil {
			t.Fatal("tarball with export-ignore/export-subst must not verify")
		}
		t.Logf("rejected as expected: %v", err)
	})

	t.Run("export-subst alone is detected", func(t *testing.T) {
		dest := t.TempDir()
		git(t, repo, "--work-tree="+dest, "checkout", "-f", "HEAD", "--", ".")
		_ = os.RemoveAll(filepath.Join(dest, ".git"))
		head := strings.TrimSpace(git(t, repo, "rev-parse", "HEAD"))
		mustWrite(t, filepath.Join(dest, "VERSION"), head+"\n")
		if err := VerifyGitTree(dest, entries); err == nil {
			t.Fatal("substituted file must not verify")
		}
	})
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
}

func mustRemove(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove: %v", err)
	}
}

func mustRemoveAll(t *testing.T, path string) {
	t.Helper()
	if err := os.RemoveAll(path); err != nil {
		t.Fatalf("remove: %v", err)
	}
}

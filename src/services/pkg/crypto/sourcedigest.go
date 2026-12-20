package crypto

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
)

const gitDirName = ".git"

// sourceFile is a regular file found while walking a source tree.
type sourceFile struct {
	rel  string // path relative to the root, slash-separated, no leading "./"
	abs  string // path on disk
	info fs.FileInfo
}

// ComputeSourceDigest returns the lowercase hex SHA-256 sourceDigest of the source tree rooted at root
// (AC-INT-CODE-02). The digest is computed over this canonical stream, with files ordered by their
// slash-separated relative path compared byte by byte (not by locale):
//
//	relPath + "\x00" + decimalSize + "\x00" + fileBytes + "\n"
//
// Only the directory entry ".git" at the root is ignored (Git metadata of a clone). Everything that is not a
// regular file or a directory is rejected, fail-closed: symlinks, devices, sockets, named pipes, and any
// ".git" below the root (submodule or embedded repository), so that no code can hide where it is not hashed.
// Directories carry no information: empty directories do not contribute to the digest.
// scripts/compute-source-digest.sh implements the same algorithm and must produce identical output.
func ComputeSourceDigest(root string) (string, error) {
	files, err := collectSourceFiles(root, true)
	if err != nil {
		return "", err
	}

	h := sha256.New()
	for _, f := range files {
		if err := hashSourceFile(h, f); err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// hashSourceFile appends the canonical record of f to h.
func hashSourceFile(h hash.Hash, f sourceFile) error {
	size := f.info.Size()
	if _, err := io.WriteString(h, f.rel+"\x00"+strconv.FormatInt(size, 10)+"\x00"); err != nil {
		return err
	}
	if err := copyExactly(h, f, size); err != nil {
		return err
	}
	_, err := io.WriteString(h, "\n")
	return err
}

// copyExactly streams the content of f into dst, failing if the file is not the regular file that was listed
// or if its size changed since it was listed.
func copyExactly(dst io.Writer, f sourceFile, size int64) error {
	// #nosec G304 -- f.abs comes from walking the operator-provided root; the handle is re-checked below
	file, err := os.Open(f.abs)
	if err != nil {
		return fmt.Errorf("open %q: %w", f.rel, err)
	}
	defer func() { _ = file.Close() }()

	// The path may have been swapped for a symlink or another file after the walk.
	opened, err := file.Stat()
	if err != nil {
		return fmt.Errorf("stat %q: %w", f.rel, err)
	}
	if !opened.Mode().IsRegular() || !os.SameFile(f.info, opened) {
		return fmt.Errorf("%q changed while it was being read", f.rel)
	}
	if n, err := io.CopyN(dst, file, size); err != nil {
		return fmt.Errorf("read %q: copied %d of %d bytes: %w", f.rel, n, size, err)
	}
	var extra [1]byte
	if n, _ := file.Read(extra[:]); n != 0 {
		return fmt.Errorf("%q grew while it was being read", f.rel)
	}
	return nil
}

// collectSourceFiles walks root and returns its regular files sorted by relative path (bytewise).
// With skipRootGit the root-level ".git" entry (file or directory) is ignored.
func collectSourceFiles(root string, skipRootGit bool) ([]sourceFile, error) {
	rootInfo, err := os.Lstat(root)
	if err != nil {
		return nil, fmt.Errorf("stat root: %w", err)
	}
	if !rootInfo.IsDir() {
		return nil, errors.New("root must be a real directory (symlinks are rejected)")
	}

	var files []sourceFile
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == root {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)

		if skipRootGit && d.Name() == gitDirName {
			if rel != gitDirName {
				return fmt.Errorf("%q: nested .git (submodule or embedded repository) is not allowed", rel)
			}
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		switch mode := d.Type(); {
		case mode&fs.ModeSymlink != 0:
			return fmt.Errorf("%q: symlinks are not allowed", rel)
		case d.IsDir():
			return nil
		case mode.IsRegular():
			info, err := d.Info()
			if err != nil {
				return err
			}
			files = append(files, sourceFile{rel: rel, abs: path, info: info})
			return nil
		default:
			return fmt.Errorf("%q: non-regular file (%s) is not allowed", rel, mode)
		}
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(files, func(i, j int) bool { return files[i].rel < files[j].rel })
	return files, nil
}

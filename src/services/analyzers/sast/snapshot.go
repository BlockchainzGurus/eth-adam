package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"eth-adam/services/pkg/crypto"
)

// errBadSnapshot marks a snapshot that the request must not have asked to analyse (answered with 400).
var errBadSnapshot = errors.New("snapshot rejected")

const (
	semgrepIgnoreFile = ".semgrepignore"
	banditConfigFile  = ".bandit"
)

// limits bounds the working copy: /tmp is a RAM-backed tmpfs.
type limits struct {
	maxBytes int64
	maxFiles int
}

var defaultLimits = limits{maxBytes: 100 << 20, maxFiles: 20000}

// copier copies a snapshot while enforcing the limits and collecting the scanner control files.
type copier struct {
	src, dst string
	left     limits
	control  []string
}

// prepareSnapshot copies src into dst, checks that the copy (the bytes actually analysed) has the
// expected sourceDigest (AC-INT-CODE-02) and then neutralises the scanner control files of the repository.
func prepareSnapshot(src, dst, wantDigest string, lim limits) error {
	info, err := os.Lstat(src)
	if err != nil {
		return fmt.Errorf("stat snapshot: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: not a directory", errBadSnapshot)
	}
	c := &copier{src: src, dst: dst, left: lim}
	if err := filepath.WalkDir(src, c.visit); err != nil {
		return err
	}
	digest, err := crypto.ComputeSourceDigest(dst)
	if err != nil {
		return fmt.Errorf("%w: %v", errBadSnapshot, err)
	}
	if digest != wantDigest {
		return fmt.Errorf("%w: sourceDigest mismatch", errBadSnapshot)
	}
	return neutraliseControlFiles(dst, c.control)
}

func (c *copier) visit(path string, d fs.DirEntry, walkErr error) error {
	if walkErr != nil {
		return walkErr
	}
	rel, err := filepath.Rel(c.src, path)
	if err != nil {
		return err
	}
	// The root .git is not part of the sourceDigest and is not analysed.
	if rel == ".git" {
		if d.IsDir() {
			return filepath.SkipDir
		}
		return nil
	}
	target := filepath.Join(c.dst, rel)
	isControl := d.Name() == semgrepIgnoreFile || d.Name() == banditConfigFile
	switch {
	case d.IsDir() && isControl:
		// Removing such a directory would hide the code inside it.
		return fmt.Errorf("%w: %q is a directory", errBadSnapshot, rel)
	case d.IsDir():
		return os.MkdirAll(target, 0o700)
	case !d.Type().IsRegular():
		return fmt.Errorf("%w: %q is not a regular file", errBadSnapshot, rel)
	}
	if isControl {
		c.control = append(c.control, target)
	}
	return c.copyFile(path, target)
}

func (c *copier) copyFile(src, dst string) error {
	if c.left.maxFiles--; c.left.maxFiles < 0 {
		return fmt.Errorf("%w: too many files", errBadSnapshot)
	}
	// #nosec G304 -- src comes from walking the validated snapshot directory; O_NOFOLLOW rejects symlinks
	in, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("open source file: %w", err)
	}
	defer func() { _ = in.Close() }()
	// #nosec G304 -- dst is below the private work directory
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create copy: %w", err)
	}
	n, err := io.Copy(out, io.LimitReader(in, c.left.maxBytes+1))
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("copy source file: %w", err)
	}
	if c.left.maxBytes -= n; c.left.maxBytes < 0 {
		return fmt.Errorf("%w: too large", errBadSnapshot)
	}
	return nil
}

// neutraliseControlFiles removes every .semgrepignore and .bandit of the repository, at any depth,
// and writes an empty root .semgrepignore: without one Semgrep applies its default exclusions
// (tests, vendor, node_modules, build, *.min.js, ...).
func neutraliseControlFiles(root string, control []string) error {
	for _, path := range control {
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("remove control file: %w", err)
		}
	}
	return os.WriteFile(filepath.Join(root, semgrepIgnoreFile), nil, 0o600)
}

package main

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"eth-adam/services/pkg/crypto"
)

var errBadSnapshot = errors.New("snapshot rejected")

// limits bounds a snapshot. The values are the ones of verifier and sast-analyzer.
type limits struct {
	maxBytes   int64
	maxFiles   int
	maxDepth   int
	maxPathLen int
}

var defaultLimits = limits{maxBytes: 500 << 20, maxFiles: 100000, maxDepth: 64, maxPathLen: 1024}

// maxStream bounds the tar stream: contents plus headers (long names included) and padding.
func (l limits) maxStream() int64 { return l.maxBytes + int64(l.maxFiles)*4096 + 1<<20 }

// receiveSnapshot extracts the tar r into the new directory dir and verifies the sourceDigest of the result.
func receiveSnapshot(r io.Reader, dir, wantDigest string, lim limits) error {
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if err := extractTar(tar.NewReader(r), root, lim); err != nil {
		return err
	}
	digest, err := crypto.ComputeSourceDigest(dir)
	if err != nil {
		return fmt.Errorf("%w: %v", errBadSnapshot, err)
	}
	if digest != wantDigest {
		return fmt.Errorf("%w: sourceDigest mismatch", errBadSnapshot)
	}
	return nil
}

// extractTar accepts only regular files: dast-analyzer sends no directory entries. os.Root refuses to leave dir.
func extractTar(tr *tar.Reader, root *os.Root, lim limits) error {
	left := lim.maxBytes
	for files := 0; ; files++ {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%w: %v", errBadSnapshot, err)
		}
		if files >= lim.maxFiles || hdr.Size > left {
			return fmt.Errorf("%w: too large", errBadSnapshot)
		}
		left -= hdr.Size
		if err := checkEntry(hdr, lim); err != nil {
			return err
		}
		if err := writeEntry(tr, root, hdr); err != nil {
			return fmt.Errorf("%w: %v", errBadSnapshot, err)
		}
	}
}

func checkEntry(hdr *tar.Header, lim limits) error {
	name := hdr.Name
	switch {
	case hdr.Typeflag != tar.TypeReg:
		return fmt.Errorf("%w: %q is not a regular file", errBadSnapshot, name)
	case !filepath.IsLocal(name) || path.Clean(name) != name || strings.ContainsRune(name, 0):
		return fmt.Errorf("%w: unsafe path %q", errBadSnapshot, name)
	case len(name) > lim.maxPathLen || strings.Count(name, "/") > lim.maxDepth:
		return fmt.Errorf("%w: path too long", errBadSnapshot)
	}
	return nil
}

func writeEntry(tr *tar.Reader, root *os.Root, hdr *tar.Header) error {
	if dir := path.Dir(hdr.Name); dir != "." {
		if err := root.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	out, err := root.OpenFile(hdr.Name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = io.CopyN(out, tr, hdr.Size)
	return errors.Join(err, out.Close())
}

package main

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"syscall"
)

var (
	// errTooLarge marks a repository beyond the limits (AC-EXT-CERT-04, archive bombs included).
	errTooLarge = errors.New("repository too large")
	// errUnsafeArchive marks an archive that git archive would not have produced for an accepted Git tree.
	errUnsafeArchive = errors.New("unsafe archive")
)

// limits bounds a snapshot. The default values are the ones of sast-analyzer and sbom-gen: a larger snapshot
// would be refused there anyway.
type limits struct {
	maxBytes      int64 // sum of the file sizes
	maxFiles      int
	maxCompressed int64
	maxDepth      int
	maxPathLen    int
}

var defaultLimits = limits{maxBytes: 500 << 20, maxFiles: 100000, maxCompressed: 500 << 20, maxDepth: 64, maxPathLen: 1024}

// maxStream bounds the decompressed tar stream: contents plus headers and padding of every entry.
func (l limits) maxStream() int64 { return l.maxBytes + int64(l.maxEntries())*2048 + 1<<20 }

// maxEntries bounds files and directories together.
func (l limits) maxEntries() int { return 2*l.maxFiles + 16 }

// capReader fails with errTooLarge once more than left bytes have been read.
type capReader struct {
	r    io.Reader
	left int64
}

func (c *capReader) Read(p []byte) (int, error) {
	if c.left < 0 {
		return 0, errTooLarge
	}
	if int64(len(p)) > c.left+1 {
		p = p[:c.left+1]
	}
	n, err := c.r.Read(p)
	if c.left -= int64(n); c.left < 0 {
		return 0, errTooLarge
	}
	return n, err
}

// extractor writes the entries of one archive below dst. os.Root refuses any path that would leave it.
type extractor struct {
	dst     *os.Root
	lim     limits
	top     string // the single root directory of the archive, stripped from every path
	entries int
	files   int
	left    int64
}

// extractTarGz extracts a GitHub tarball into the existing empty directory dir. Only regular files and
// directories are accepted: links, devices, absolute paths and ".." fail. Modes are normalised to 0644 and 0755
// because the analyzers read the snapshot with another UID and nothing in it must be executable.
func extractTarGz(r io.Reader, dir string, lim limits) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	gz, err := gzip.NewReader(&capReader{r: r, left: lim.maxCompressed})
	if err != nil {
		return fmt.Errorf("gzip: %w", err)
	}
	x := &extractor{dst: root, lim: lim, left: lim.maxBytes}
	tr := tar.NewReader(&capReader{r: gz, left: lim.maxStream()})
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("tar: %w", err)
		}
		if err := x.entry(hdr, tr); err != nil {
			return err
		}
	}
	return x.dst.Chmod(".", 0o755)
}

func (x *extractor) entry(hdr *tar.Header, content io.Reader) error {
	if hdr.Typeflag == tar.TypeXGlobalHeader { // git archive stores the commit id here
		return nil
	}
	if x.entries++; x.entries > x.lim.maxEntries() {
		return fmt.Errorf("%w: too many entries", errTooLarge)
	}
	isDir := hdr.Typeflag == tar.TypeDir
	if !isDir && hdr.Typeflag != tar.TypeReg {
		return fmt.Errorf("%w: %q has type %q", errUnsafeArchive, hdr.Name, hdr.Typeflag)
	}
	rel, err := x.relPath(hdr.Name, isDir)
	if err != nil {
		return err
	}
	switch {
	case rel == "":
		return nil
	case isDir:
		return x.mkdir(rel)
	default:
		return x.writeFile(rel, hdr.Size, content)
	}
}

// relPath validates an entry name and strips the root directory; "" is the root directory itself.
func (x *extractor) relPath(name string, isDir bool) (string, error) {
	clean := name
	if isDir {
		clean = strings.TrimSuffix(name, "/")
	}
	if clean == "." || !fs.ValidPath(clean) || strings.ContainsRune(clean, 0) {
		return "", fmt.Errorf("%w: invalid path %q", errUnsafeArchive, name)
	}
	top, rel, _ := strings.Cut(clean, "/")
	if x.top == "" {
		x.top = top
	}
	if top != x.top || (rel == "" && !isDir) {
		return "", fmt.Errorf("%w: %q is outside the root directory", errUnsafeArchive, name)
	}
	if len(rel) > x.lim.maxPathLen || strings.Count(rel, "/") >= x.lim.maxDepth {
		return "", fmt.Errorf("%w: path too long or too deep", errTooLarge)
	}
	return rel, nil
}

// createError blames the archive (duplicate entry, missing parent) unless the disk is the problem.
func createError(err error) error {
	if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) || errors.Is(err, fs.ErrPermission) {
		return err
	}
	return fmt.Errorf("%w: %w", errUnsafeArchive, err)
}

// mkdir does not create parents: git archive lists every directory before its content.
func (x *extractor) mkdir(rel string) error {
	if err := x.dst.Mkdir(rel, 0o755); err != nil {
		return createError(err)
	}
	return x.dst.Chmod(rel, 0o755) // independent of the umask
}

func (x *extractor) writeFile(rel string, size int64, content io.Reader) error {
	if x.files++; x.files > x.lim.maxFiles {
		return fmt.Errorf("%w: too many files", errTooLarge)
	}
	if x.left -= size; size < 0 || x.left < 0 {
		return fmt.Errorf("%w: too many bytes", errTooLarge)
	}
	f, err := x.dst.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return createError(err)
	}
	_, err = io.CopyN(f, content, size)
	if err == nil {
		err = f.Chmod(0o644)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("write %q: %w", rel, err)
	}
	return nil
}

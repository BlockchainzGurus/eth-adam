package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"eth-adam/services/pkg/crypto"
	"eth-adam/services/pkg/schema"
)

const (
	// Smaller files (empty __init__.py, re-exports) are identical across unrelated projects.
	minVendoredBytes = 512
	maxVendoredBytes = 4 << 20
	maxMatches       = 1000
)

var vendoredExtensions = []string{".py", ".js", ".mjs", ".cjs"}

// vendoredIndex maps the SHA-256 of a file of a well known library to "ecosystem:name@versions". It is
// generated when the image is built (build-vendored-index.sh), because the service has no network.
type vendoredIndex map[string]string

func loadVendoredIndex(path string) (vendoredIndex, string, error) {
	// #nosec G304 G703 -- operator variable VENDORED_INDEX
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, "", fmt.Errorf("read vendored index: %w", err)
	}
	index := vendoredIndex{}
	lines := bufio.NewScanner(bytes.NewReader(raw))
	for lines.Scan() {
		digest, library, ok := strings.Cut(lines.Text(), "\t")
		if !ok || len(digest) != 64 {
			return nil, "", fmt.Errorf("vendored index: malformed line %q", lines.Text())
		}
		index[digest] = library
	}
	if len(index) == 0 {
		return nil, "", fmt.Errorf("vendored index %s is empty", path)
	}
	return index, crypto.SHA256Hex(raw), lines.Err()
}

// scan reports the files of the snapshot that are exact copies (up to CRLF line endings) of indexed files.
func (v vendoredIndex) scan(root string) ([]schema.VendoredMatch, error) {
	var matches []schema.VendoredMatch
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() || len(matches) >= maxMatches ||
			!slices.Contains(vendoredExtensions, strings.ToLower(filepath.Ext(path))) {
			return walkErr
		}
		info, err := d.Info()
		if err != nil || info.Size() < minVendoredBytes || info.Size() > maxVendoredBytes {
			return err
		}
		// #nosec G304 G122 -- path is below the private copy, which holds only regular files
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		digest := crypto.SHA256Hex(data)
		library, ok := v[digest]
		if !ok {
			library, ok = v[crypto.SHA256Hex(bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n")))]
		}
		if ok {
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			matches = append(matches, schema.VendoredMatch{FilePath: filepath.ToSlash(rel), MatchedLibrary: library, FileSHA256: digest})
		}
		return nil
	})
	return matches, err
}

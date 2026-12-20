package crypto

import (
	"crypto/sha1" // #nosec G505 -- SHA-1 is the Git object identifier, not a security primitive chosen by us
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"sort"
	"strconv"
	"strings"
)

// Git tree entry modes and types accepted by VerifyGitTree.
const (
	gitModeFile       = "100644"
	gitModeExecutable = "100755"
	gitModeTree       = "040000"
	gitTypeBlob       = "blob"
	gitTypeTree       = "tree"
)

// GitTreeEntry is one element of the "tree" array returned by
// GET /repos/{owner}/{repo}/git/trees/{commitSha}?recursive=1 on the GitHub API.
type GitTreeEntry struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
	Type string `json:"type"`
	SHA  string `json:"sha"`
}

// VerifyGitTree checks that the directory root contains exactly the files of the Git tree, byte for byte.
// The tarball served by GitHub omits files marked export-ignore and rewrites those marked export-subst, so
// it cannot be trusted as the content of the commit on its own. The check fails on:
//   - invalid tree paths (empty, absolute, containing "..", ".", empty or ".git" components, NUL bytes),
//     duplicate paths, or a path used both as file and as directory;
//   - entry modes other than 100644 and 100755 for files: symlinks (120000) and submodules (160000) included;
//   - files in the tree missing on disk (e.g. export-ignore) and files on disk missing in the tree;
//   - symlinks and non-regular files on disk, and any ".git" entry on disk;
//   - blobs whose Git object id ("blob " + size + NUL + content, SHA-1) differs from the declared one.
//
// Directory entries (type "tree", mode 040000), which "?recursive=1" returns next to the blobs, are accepted
// and checked for path validity and uniqueness, but carry no content: only files are compared with the disk.
// Callers must reject a response with "truncated": true before calling this function.
func VerifyGitTree(root string, entries []GitTreeEntry) error {
	want, err := indexGitTree(entries)
	if err != nil {
		return err
	}

	disk, err := collectSourceFiles(root, false)
	if err != nil {
		return err
	}
	onDisk := make(map[string]sourceFile, len(disk))
	for _, f := range disk {
		onDisk[f.rel] = f
	}

	paths := make([]string, 0, len(want))
	for p := range want {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		if _, ok := onDisk[p]; !ok {
			return fmt.Errorf("file %q is in the Git tree but missing from the snapshot", p)
		}
	}
	for _, f := range disk {
		if _, ok := want[f.rel]; !ok {
			return fmt.Errorf("file %q is in the snapshot but not in the Git tree", f.rel)
		}
	}

	for _, p := range paths {
		got, err := gitBlobSHA1(onDisk[p])
		if err != nil {
			return err
		}
		if got != want[p].SHA {
			return fmt.Errorf("file %q differs from the Git tree (blob %s, expected %s)", p, got, want[p].SHA)
		}
	}
	return nil
}

// indexGitTree validates the entries and returns the blobs by path.
func indexGitTree(entries []GitTreeEntry) (map[string]GitTreeEntry, error) {
	if len(entries) == 0 {
		return nil, errors.New("empty Git tree")
	}
	seen := make(map[string]bool, len(entries))
	blobs := make(map[string]GitTreeEntry, len(entries))
	for _, e := range entries {
		if err := validateGitTreePath(e.Path); err != nil {
			return nil, fmt.Errorf("invalid Git tree path %q: %w", e.Path, err)
		}
		if seen[e.Path] {
			return nil, fmt.Errorf("duplicate Git tree path %q", e.Path)
		}
		seen[e.Path] = true

		isBlob, err := checkGitTreeEntry(e)
		if err != nil {
			return nil, err
		}
		if isBlob {
			blobs[e.Path] = e
		}
	}

	// A path cannot be both a file and the parent directory of another entry.
	for p := range seen {
		for dir := parentPath(p); dir != ""; dir = parentPath(dir) {
			if _, isBlob := blobs[dir]; isBlob {
				return nil, fmt.Errorf("%q is used both as file and as directory", dir)
			}
		}
	}
	return blobs, nil
}

// checkGitTreeEntry accepts regular and executable blobs (isBlob) and directories; everything else fails.
func checkGitTreeEntry(e GitTreeEntry) (isBlob bool, err error) {
	switch {
	case e.Mode == gitModeTree && e.Type == gitTypeTree:
		return false, nil
	case (e.Mode == gitModeFile || e.Mode == gitModeExecutable) && e.Type == gitTypeBlob:
		if !isGitSHA1(e.SHA) {
			return false, fmt.Errorf("invalid blob id %q for %q", e.SHA, e.Path)
		}
		return true, nil
	case e.Mode == "120000":
		return false, fmt.Errorf("%q is a symlink in the Git tree", e.Path)
	case e.Mode == "160000" || e.Type == "commit":
		return false, fmt.Errorf("%q is a submodule in the Git tree", e.Path)
	default:
		return false, fmt.Errorf("%q has unsupported mode %q (type %q)", e.Path, e.Mode, e.Type)
	}
}

func parentPath(p string) string {
	i := strings.LastIndexByte(p, '/')
	if i < 0 {
		return ""
	}
	return p[:i]
}

func validateGitTreePath(p string) error {
	if p == "" || p == "." || !fs.ValidPath(p) {
		return errors.New("not a clean relative slash-separated path")
	}
	if strings.ContainsRune(p, 0) {
		return errors.New("NUL byte")
	}
	for _, part := range strings.Split(p, "/") {
		if strings.EqualFold(part, gitDirName) {
			return errors.New(".git component")
		}
	}
	return nil
}

func isGitSHA1(s string) bool {
	if len(s) != 2*sha1.Size {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// gitBlobSHA1 returns the Git blob id of f: SHA-1 over "blob <size>\x00" followed by the content.
func gitBlobSHA1(f sourceFile) (string, error) {
	size := f.info.Size()
	h := sha1.New() // #nosec G401 -- Git blob id, see the import
	if _, err := io.WriteString(h, "blob "+strconv.FormatInt(size, 10)+"\x00"); err != nil {
		return "", err
	}
	if err := copyExactly(h, f, size); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

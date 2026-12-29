// Package validate provides input sanitization against null-byte and control-character payloads
// and canonical GitHub URL / cryptographic digest validation (MC-CLU-CODE-01, AC-EXT-LOGIN-02).
package validate

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"unicode"
)

var (
	githubSegmentRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	commitSHARe     = regexp.MustCompile(`^[0-9a-f]{40}$`)
	sha256HexRe     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// SafeString rejects null bytes and disallowed ASCII control characters.
func SafeString(s string) error {
	for _, r := range s {
		if r == '\x00' {
			return errors.New("null byte not allowed")
		}
		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7f {
			return errors.New("disallowed control character in input")
		}
	}
	return nil
}

// CleanText replaces control and bidirectional control characters with spaces and keeps at most limit runes.
func CleanText(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > limit {
		return string(r[:limit])
	}
	return s
}

func validateSafeValue(v any) error {
	switch typed := v.(type) {
	case string:
		return SafeString(typed)
	case map[string]any:
		return SafeFieldMap(typed)
	case []any:
		for _, item := range typed {
			if err := validateSafeValue(item); err != nil {
				return err
			}
		}
	case []string:
		for _, item := range typed {
			if err := SafeString(item); err != nil {
				return err
			}
		}
	}
	return nil
}

// SafeFieldMap recursively validates map keys and nested string, map, or slice values
// to reject null bytes and disallowed control characters.
func SafeFieldMap(m map[string]any) error {
	for k, v := range m {
		if err := SafeString(k); err != nil {
			return fmt.Errorf("unsafe field name %q: %w", k, err)
		}
		if err := validateSafeValue(v); err != nil {
			return err
		}
	}
	return nil
}

// CanonicalizeGitHubRepoURL restricts input strictly to https://github.com/<owner>/<repo>
// without userinfo, query parameters, fragments, or local/non-HTTPS schemes (SSRF protection).
func CanonicalizeGitHubRepoURL(raw string) (canonical, owner, repo string, err error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", "", "", fmt.Errorf("invalid URL: %w", err)
	}
	if u.Scheme != "https" || strings.ToLower(u.Host) != "github.com" {
		return "", "", "", errors.New("only https://github.com repositories are permitted")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", "", "", errors.New("credentials, query strings and fragments are not permitted in repo URL")
	}

	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) != 2 {
		return "", "", "", errors.New("URL path must match /<owner>/<repo>")
	}
	owner = parts[0]
	repo = strings.TrimSuffix(parts[1], ".git")
	if !githubSegmentRe.MatchString(owner) || !githubSegmentRe.MatchString(repo) || repo == ".." || owner == ".." {
		return "", "", "", errors.New("invalid GitHub owner or repository name")
	}
	canonical = fmt.Sprintf("https://github.com/%s/%s", owner, repo)
	return canonical, owner, repo, nil
}

// CommitSHA verifies a strict lowercase 40-character hex Git commit SHA.
func CommitSHA(sha string) error {
	if !commitSHARe.MatchString(sha) {
		return errors.New("commit SHA must be a 40-character lowercase hex string")
	}
	return nil
}

// SHA256Hex verifies a strict lowercase 64-character hex SHA-256 digest.
func SHA256Hex(digest string) error {
	if !sha256HexRe.MatchString(digest) {
		return errors.New("SHA-256 digest must be a 64-character lowercase hex string")
	}
	return nil
}

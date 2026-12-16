// Package mongoutil provides input sanitization against NoSQL injection (CWE-943)
// and canonical GitHub URL / commit SHA validation (MC-CLU-CODE-01).
package mongoutil

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

var (
	githubSegmentRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	commitSHARe     = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// ValidateNoSQLSafeString rejects null bytes and MongoDB operator prefixes ($).
func ValidateNoSQLSafeString(s string) error {
	if strings.ContainsRune(s, '\x00') {
		return errors.New("null byte not allowed")
	}
	trimmed := strings.TrimSpace(s)
	if strings.HasPrefix(trimmed, "$") {
		return errors.New("mongo operator prefix '$' not allowed")
	}
	return nil
}

// ValidateSafeFieldMap rejects map keys containing '$' or '.' to block operator injection.
func ValidateSafeFieldMap(m map[string]any) error {
	for k, v := range m {
		if strings.HasPrefix(k, "$") || strings.Contains(k, ".") {
			return fmt.Errorf("unsafe field name %q", k)
		}
		switch typed := v.(type) {
		case string:
			if err := ValidateNoSQLSafeString(typed); err != nil {
				return err
			}
		case map[string]any:
			if err := ValidateSafeFieldMap(typed); err != nil {
				return err
			}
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

// ValidateCommitSHA verifies a strict lowercase 40-character hex Git commit SHA.
func ValidateCommitSHA(sha string) error {
	if !commitSHARe.MatchString(strings.ToLower(strings.TrimSpace(sha))) {
		return errors.New("commit SHA must be a 40-character hex string")
	}
	return nil
}

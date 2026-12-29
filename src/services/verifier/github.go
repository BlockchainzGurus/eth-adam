package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"eth-adam/services/pkg/crypto"
	"eth-adam/services/pkg/validate"
)

const (
	githubAPI      = "https://api.github.com"
	githubTarballs = "https://codeload.github.com"

	// maxAPIBytes bounds a JSON response: a tree of 20,000 files takes about 8 MiB.
	maxAPIBytes = 64 << 20

	defaultRetryAfter = time.Minute
	maxRetryAfter     = time.Hour

	modeSymlink   = "120000"
	modeSubmodule = "160000"
)

var (
	// errNotAccessible covers a missing, private, renamed or empty repository, an unknown commit, a bad token.
	errNotAccessible = errors.New("repository or commit not accessible")
	errNotOnDefault  = errors.New("commit not reachable from the default branch")
	errLinks         = errors.New("repository with symlinks or submodules")
	errGitHub        = errors.New("GitHub request failed")
)

// rateLimitError is returned when GitHub refuses a request because of its rate limits.
type rateLimitError struct{ retryAfter time.Duration }

func (e *rateLimitError) Error() string {
	return fmt.Sprintf("GitHub rate limit reached, retry after %s", e.retryAfter)
}

// githubClient talks to GitHub only. The hosts are constants in production: they never come from the user or
// from the environment (SSRF). Redirects are never followed automatically.
type githubClient struct {
	apiBase     string
	tarballBase string
	http        *http.Client
	now         func() time.Time
}

func newGitHubClient() *githubClient {
	return &githubClient{
		apiBase:     githubAPI,
		tarballBase: githubTarballs,
		now:         time.Now,
		http: &http.Client{
			CheckRedirect: noRedirect,
			Transport: &http.Transport{
				Proxy:                 nil,
				TLSHandshakeTimeout:   10 * time.Second,
				ResponseHeaderTimeout: 30 * time.Second,
				IdleConnTimeout:       90 * time.Second,
				ForceAttemptHTTP2:     true,
				DisableCompression:    true, // the tarball must arrive as it is
			},
		},
	}
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// repoInfo is the official identity of a repository.
type repoInfo struct {
	canonicalURL, owner, name string
	defaultBranch             string
	private                   bool // true also when GitHub does not say it
}

type commitInfo struct {
	sha         string
	message     string // untrusted text, see cleanMessage
	committedAt time.Time
}

// treeEntry adds the blob size to the entry checked by crypto.VerifyGitTree.
type treeEntry struct {
	crypto.GitTreeEntry
	Size int64 `json:"size"`
}

// do sends one GET. The caller closes the body.
func (g *githubClient) do(ctx context.Context, rawURL string, token secret) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid request URL", errGitHub)
	}
	if len(token.value) > 0 {
		req.Header.Set("Authorization", "Bearer "+string(token.value))
	}
	resp, err := g.http.Do(req)
	if err != nil {
		// url.Error prints the URL, and the one of a private tarball carries a temporary token.
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return nil, fmt.Errorf("%w: %w", errGitHub, err)
	}
	return resp, nil
}

// api sends an API request and returns the response only when its status is want.
func (g *githubClient) api(ctx context.Context, path string, token secret, want int) (*http.Response, error) {
	resp, err := g.do(ctx, g.apiBase+path, token)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == want {
		return resp, nil
	}
	_ = resp.Body.Close()
	return nil, g.statusError(resp)
}

func (g *githubClient) statusError(resp *http.Response) error {
	switch code := resp.StatusCode; {
	case g.rateLimited(resp):
		return &rateLimitError{retryAfter: g.retryAfter(resp.Header)}
	case code == http.StatusUnauthorized, code == http.StatusForbidden, code == http.StatusNotFound,
		code == http.StatusConflict, code == http.StatusUnprocessableEntity, code == http.StatusUnavailableForLegalReasons,
		code >= 300 && code < 400: // renamed or moved repository
		return fmt.Errorf("%w: GitHub status %d", errNotAccessible, code)
	default:
		return fmt.Errorf("%w: status %d", errGitHub, code)
	}
}

// rateLimited recognises 429, and 403 only with the headers GitHub sends for primary and secondary limits.
func (g *githubClient) rateLimited(resp *http.Response) bool {
	if resp.StatusCode == http.StatusTooManyRequests {
		return true
	}
	return resp.StatusCode == http.StatusForbidden &&
		(resp.Header.Get("Retry-After") != "" || resp.Header.Get("X-Ratelimit-Remaining") == "0")
}

// retryAfter reads the wait suggested by GitHub, between one second and maxRetryAfter.
func (g *githubClient) retryAfter(h http.Header) time.Duration {
	wait := defaultRetryAfter
	if s, err := strconv.ParseInt(h.Get("Retry-After"), 10, 32); err == nil {
		wait = time.Duration(s) * time.Second
	} else if reset, err := strconv.ParseInt(h.Get("X-Ratelimit-Reset"), 10, 64); err == nil {
		wait = time.Unix(reset, 0).Sub(g.now())
	}
	return min(max(wait, time.Second), maxRetryAfter)
}

func (g *githubClient) getJSON(ctx context.Context, path string, token secret, out any) error {
	resp, err := g.api(ctx, path, token, http.StatusOK)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if err := json.NewDecoder(&capReader{r: resp.Body, left: maxAPIBytes}).Decode(out); err != nil {
		return fmt.Errorf("%w: response: %w", errGitHub, err)
	}
	return nil
}

func repoPath(owner, repo string) string {
	return "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo)
}

// repository returns the default branch and the official spelling of the repository name.
func (g *githubClient) repository(ctx context.Context, owner, repo string, token secret) (repoInfo, error) {
	var body struct {
		FullName      string `json:"full_name"`
		DefaultBranch string `json:"default_branch"`
		Private       *bool  `json:"private"`
	}
	if err := g.getJSON(ctx, repoPath(owner, repo), token, &body); err != nil {
		return repoInfo{}, err
	}
	canonical, ghOwner, ghRepo, err := validate.CanonicalizeGitHubRepoURL("https://github.com/" + body.FullName)
	if err != nil || !strings.EqualFold(ghOwner, owner) || !strings.EqualFold(ghRepo, repo) || body.DefaultBranch == "" {
		return repoInfo{}, fmt.Errorf("%w: unexpected repository identity", errGitHub)
	}
	return repoInfo{canonicalURL: canonical, owner: ghOwner, name: ghRepo, defaultBranch: body.DefaultBranch,
		private: body.Private == nil || *body.Private}, nil
}

// commit resolves sha, or the head of the default branch when sha is empty.
func (g *githubClient) commit(ctx context.Context, repo repoInfo, sha string, token secret) (commitInfo, error) {
	ref := sha
	if ref == "" {
		ref = repo.defaultBranch
	}
	var body []struct {
		SHA    string `json:"sha"`
		Commit struct {
			Message   string `json:"message"`
			Committer struct {
				Date time.Time `json:"date"`
			} `json:"committer"`
		} `json:"commit"`
	}
	path := repoPath(repo.owner, repo.name) + "/commits?per_page=1&sha=" + url.QueryEscape(ref)
	if err := g.getJSON(ctx, path, token, &body); err != nil {
		return commitInfo{}, err
	}
	if len(body) == 0 {
		return commitInfo{}, fmt.Errorf("%w: no commit", errNotAccessible)
	}
	c := body[0]
	if validate.CommitSHA(c.SHA) != nil || (sha != "" && c.SHA != sha) {
		return commitInfo{}, fmt.Errorf("%w: unexpected commit id", errGitHub)
	}
	return commitInfo{sha: c.SHA, message: cleanMessage(c.Commit.Message), committedAt: c.Commit.Committer.Date.UTC()}, nil
}

// checkOnDefaultBranch fails unless sha is an ancestor of the default branch, or its head. GitHub also serves,
// under the URL of a repository, the commits that exist only in its forks.
func (g *githubClient) checkOnDefaultBranch(ctx context.Context, repo repoInfo, sha string, token secret) error {
	path := repoPath(repo.owner, repo.name) + "/compare/" + url.PathEscape(repo.defaultBranch) + "..." + sha
	resp, err := g.api(ctx, path, token, http.StatusOK)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	status, err := topLevelString(&capReader{r: resp.Body, left: maxAPIBytes}, "status")
	if err != nil {
		return fmt.Errorf("%w: compare: %w", errGitHub, err)
	}
	if status != "identical" && status != "behind" {
		return fmt.Errorf("%w: compare status %q", errNotOnDefault, status)
	}
	return nil
}

// topLevelString returns a string member of a JSON object and stops there: the members that follow "status" in
// a compare response can be very large.
func topLevelString(r io.Reader, key string) (string, error) {
	dec := json.NewDecoder(r)
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return "", errors.New("not a JSON object")
	}
	for dec.More() {
		name, err := dec.Token()
		if err != nil {
			return "", err
		}
		if name == key {
			var value string
			err := dec.Decode(&value)
			return value, err
		}
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return "", err
		}
	}
	return "", fmt.Errorf("member %q not found", key)
}

// tree returns the complete Git tree of the commit. It fails, before anything is downloaded, on symlinks and
// submodules, on a truncated listing and beyond the limits.
func (g *githubClient) tree(ctx context.Context, owner, repo, sha string, lim limits, token secret) ([]treeEntry, error) {
	var body struct {
		SHA       string      `json:"sha"`
		Tree      []treeEntry `json:"tree"`
		Truncated *bool       `json:"truncated"`
	}
	if err := g.getJSON(ctx, repoPath(owner, repo)+"/git/trees/"+sha+"?recursive=1", token, &body); err != nil {
		return nil, err
	}
	if body.SHA != sha || body.Truncated == nil {
		return nil, fmt.Errorf("%w: unexpected tree response", errGitHub)
	}
	if *body.Truncated {
		return nil, fmt.Errorf("%w: truncated Git tree", errTooLarge)
	}
	files, size := 0, int64(0)
	for _, e := range body.Tree {
		switch {
		case e.Mode == modeSymlink || e.Mode == modeSubmodule || e.Type == "commit":
			return nil, fmt.Errorf("%w: %q (mode %s)", errLinks, e.Path, e.Mode)
		case e.Type == "blob":
			files++
			size += max(e.Size, 0)
		}
		if files > lim.maxFiles || size > lim.maxBytes {
			return nil, fmt.Errorf("%w: Git tree beyond the limits", errTooLarge)
		}
	}
	return body.Tree, nil
}

// tarball opens the tar.gz of the commit. The single redirect is followed by hand, only to the tarball host and
// without the PAT: for private repositories GitHub puts a temporary token in that URL.
func (g *githubClient) tarball(ctx context.Context, owner, repo, sha string, token secret) (io.ReadCloser, error) {
	resp, err := g.api(ctx, repoPath(owner, repo)+"/tarball/"+sha, token, http.StatusFound)
	if err != nil {
		return nil, err
	}
	_ = resp.Body.Close()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || loc.User != nil || loc.Scheme+"://"+loc.Host != g.tarballBase {
		return nil, fmt.Errorf("%w: tarball redirect to an unexpected host", errGitHub)
	}
	resp, err = g.do(ctx, loc.String(), secret{})
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, g.statusError(resp)
	}
	return resp.Body, nil
}

const maxMessageRunes = 2000

// cleanMessage removes control characters (PostgreSQL refuses NUL) and bidirectional controls, which could show
// a different text in the confirmation screen (MC-CLU-CODE-01), and bounds the length. The result is still
// untrusted text: whoever displays it must escape it.
func cleanMessage(s string) string {
	s = strings.ToValidUTF8(strings.ReplaceAll(s, "\r\n", "\n"), "")
	s = strings.Map(func(r rune) rune {
		if (r < 0x20 && r != '\t' && r != '\n') || (r >= 0x7f && r <= 0x9f) || unicode.Is(unicode.Bidi_Control, r) {
			return -1
		}
		return r
	}, s)
	if runes := []rune(s); len(runes) > maxMessageRunes {
		s = string(runes[:maxMessageRunes])
	}
	return s
}

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

func status(code int, headers ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		for i := 0; i < len(headers); i += 2 {
			w.Header().Set(headers[i], headers[i+1])
		}
		w.WriteHeader(code)
	}
}

func resolveBody(sha string) string {
	return fmt.Sprintf(`{"userId":%q,"repoUrl":"https://github.com/OWNER/repo","commitSha":%q,"githubToken":%q}`, testUser, sha, testToken)
}

func TestResolveGitHubFailures(t *testing.T) {
	inFiveMinutes := strconv.FormatInt(time.Now().Add(5*time.Minute).Unix(), 10)
	cases := map[string]struct {
		uri        string
		h          http.HandlerFunc
		compare    string
		status     int
		code       string
		retryAfter func(int) bool
	}{
		"private or missing": {uri: "/repos/OWNER/repo", h: status(404), status: 422, code: codeNotAccessible},
		"bad token":          {uri: "/repos/OWNER/repo", h: status(401), status: 422, code: codeNotAccessible},
		"plain 403":          {uri: "/repos/OWNER/repo", h: status(403, "X-RateLimit-Remaining", "12"), status: 422, code: codeNotAccessible},
		"renamed":            {uri: "/repos/OWNER/repo", h: status(301, "Location", "https://evil.example/"), status: 422, code: codeNotAccessible},
		"unknown commit":     {uri: "/commits?", h: status(404), status: 422, code: codeNotAccessible},
		"empty repo":         {uri: "/commits?", h: status(409), status: 422, code: codeNotAccessible},
		"server error":       {uri: "/commits?", h: status(500), status: 502, code: "UPSTREAM_ERROR"},
		"not json":           {uri: "/commits?", h: status(200), status: 502, code: "UPSTREAM_ERROR"},
		"fork commit":        {compare: "diverged", status: 422, code: codeNotOnDefault},
		"ahead commit":       {compare: "ahead", status: 422, code: codeNotOnDefault},
		"429 retry-after": {uri: "/repos/OWNER/repo", h: status(429, "Retry-After", "42"), status: 503, code: "SERVICE_UNAVAILABLE",
			retryAfter: func(s int) bool { return s == 42 }},
		"429 bare": {uri: "/commits?", h: status(429), status: 503, code: "SERVICE_UNAVAILABLE",
			retryAfter: func(s int) bool { return s == 60 }},
		"403 retry-after": {uri: "/compare/", h: status(403, "Retry-After", "7"), status: 503, code: "SERVICE_UNAVAILABLE",
			retryAfter: func(s int) bool { return s == 7 }},
		"403 exhausted": {uri: "/repos/OWNER/repo", h: status(403, "X-RateLimit-Remaining", "0", "X-RateLimit-Reset", inFiveMinutes),
			status: 503, code: "SERVICE_UNAVAILABLE", retryAfter: func(s int) bool { return s > 280 && s <= 300 }},
		"retry-after huge": {uri: "/repos/OWNER/repo", h: status(429, "Retry-After", "999999999"), status: 503, code: "SERVICE_UNAVAILABLE",
			retryAfter: func(s int) bool { return s == 3600 }},
		"retry-after negative": {uri: "/repos/OWNER/repo", h: status(429, "Retry-After", "-5"), status: 503, code: "SERVICE_UNAVAILABLE",
			retryAfter: func(s int) bool { return s == 1 }},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, sampleFiles)
			if tc.h != nil {
				e.gh.override[tc.uri] = tc.h
			}
			if tc.compare != "" {
				e.gh.compare = tc.compare
			}
			rec := e.post("/v1/jobs/resolve", resolveBody(testSHA))
			assertError(t, rec.Code, rec.Body.String(), tc.status, tc.code)
			retry := rec.Header().Get("Retry-After")
			if tc.retryAfter == nil && retry != "" {
				t.Errorf("unexpected Retry-After %q", retry)
			}
			if s, _ := strconv.Atoi(retry); tc.retryAfter != nil && !tc.retryAfter(s) {
				t.Errorf("Retry-After %q", retry)
			}
			if len(e.oracle.all()) != 0 {
				t.Error("a job was created")
			}
			assertNoToken(t, e, rec.Body.String())
		})
	}
}

func assertError(t *testing.T, status int, body string, wantStatus int, wantCode string) {
	t.Helper()
	var got struct{ Code string }
	_ = json.Unmarshal([]byte(body), &got)
	if status != wantStatus || got.Code != wantCode {
		t.Errorf("got %d %s, want %d %s", status, body, wantStatus, wantCode)
	}
}

// assertNoToken checks that the PAT reached only the GitHub API and nothing else.
func assertNoToken(t *testing.T, e *env, response string) {
	t.Helper()
	leaks := map[string]string{"log": e.logs.String(), "response": response}
	for i, r := range append(e.oracle.all(), e.gh.tarballReqs.all()...) {
		leaks[fmt.Sprintf("request %d", i)] = fmt.Sprintf("%+v", r)
	}
	for where, text := range leaks {
		if strings.Contains(text, "SUPERSECRET") {
			t.Errorf("PAT found in %s: %s", where, text)
		}
	}
	if strings.Contains(e.logs.String(), "TEMPORARYTOKEN") {
		t.Error("temporary tarball token found in the log")
	}
}

func TestTarballRedirectHosts(t *testing.T) {
	e := newEnv(t, sampleFiles)
	for _, loc := range []string{"", "http://169.254.169.254/latest", "https://codeload.github.com.evil.example/x",
		strings.Replace(e.gh.tarballs.URL, "http://", "http://user@", 1) + "/x", "/relative"} {
		e.gh.redirect = loc
		if _, err := e.v.github.tarball(context.Background(), "Owner", "Repo", testSHA, secret{}); !errors.Is(err, errGitHub) {
			t.Errorf("%q: %v", loc, err)
		}
	}
	if len(e.gh.tarballReqs.all()) != 0 {
		t.Error("a refused redirect was followed")
	}
}

func TestTransportErrorHidesURL(t *testing.T) {
	e := newEnv(t, sampleFiles)
	e.gh.tarballs.Close()
	_, err := e.v.github.tarball(context.Background(), "Owner", "Repo", testSHA, secret{})
	if err == nil || strings.Contains(err.Error(), "TEMPORARYTOKEN") {
		t.Errorf("got %v", err)
	}
}

func TestSecretNeverPrints(t *testing.T) {
	var s secret
	if err := json.Unmarshal([]byte(`"`+testToken+`"`), &s); err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(s)
	if text := fmt.Sprintf("%v %+v %#v %s", s, s, s, out); strings.Contains(text, "SUPER") {
		t.Error(text)
	}
	alias := s.value
	s.wipe()
	if strings.Trim(string(alias), "\x00") != "" || s.value != nil {
		t.Error("token not wiped")
	}
}

func TestCleanMessage(t *testing.T) {
	if got := cleanMessage("a\x00b\r\nc\u202ed\u2066e\x1b[31m\xff"); got != "ab\ncde[31m" {
		t.Errorf("%q", got)
	}
	if got := cleanMessage(strings.Repeat("è", 3000)); len([]rune(got)) != maxMessageRunes {
		t.Error("not truncated")
	}
}

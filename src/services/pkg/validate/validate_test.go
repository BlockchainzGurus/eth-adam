package validate

import (
	"strings"
	"testing"
)

func TestSafeString(t *testing.T) {
	if err := SafeString("alice_01\tline1\nline2\r"); err != nil {
		t.Fatalf("unexpected error on safe string: %v", err)
	}
	for _, bad := range []string{"abc\x00def", "bad\x01ctrl", "del\x7fchar"} {
		if err := SafeString(bad); err == nil {
			t.Fatalf("expected rejection for %q", bad)
		}
	}
}

func TestSafeFieldMap(t *testing.T) {
	okPayload := map[string]any{
		"username": "alice",
		"roles":    []any{"DEVELOPER", map[string]any{"scope": "read"}},
		"tags":     []string{"go", "sec"},
	}
	if err := SafeFieldMap(okPayload); err != nil {
		t.Fatalf("unexpected error on safe payload: %v", err)
	}

	badPayloads := []map[string]any{
		{"bad\x00key": "val"},
		{"username": "alice\x00"},
		{"nested": map[string]any{"inner": "ctrl\x07char"}},
		{"items": []any{"ok", "bad\x1b"}},
		{"tags": []string{"ok", "bad\x7f"}},
	}
	for _, payload := range badPayloads {
		if err := SafeFieldMap(payload); err == nil {
			t.Fatalf("expected rejection on unsafe payload: %#v", payload)
		}
	}
}

func TestCanonicalizeGitHubRepoURL(t *testing.T) {
	canon, owner, repo, err := CanonicalizeGitHubRepoURL("https://github.com/univpm/sample-app.git")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if canon != "https://github.com/univpm/sample-app" || owner != "univpm" || repo != "sample-app" {
		t.Fatalf("unexpected result: %s %s %s", canon, owner, repo)
	}

	bad := []string{
		"file:///etc/passwd",
		"http://github.com/a/b",
		"https://token@github.com/a/b",
		"https://127.0.0.1/a/b",
		"https://github.com/a/b/tree/main",
	}
	for _, raw := range bad {
		if _, _, _, err := CanonicalizeGitHubRepoURL(raw); err == nil {
			t.Fatalf("expected URL %q to be rejected", raw)
		}
	}
}

func TestCommitSHA(t *testing.T) {
	valid := strings.Repeat("a", 40)
	if err := CommitSHA(valid); err != nil {
		t.Fatalf("unexpected error on valid commit SHA: %v", err)
	}
	for _, bad := range []string{
		"",
		strings.Repeat("A", 40),
		strings.Repeat("a", 39),
		strings.Repeat("a", 41),
		strings.Repeat("g", 40),
		" " + valid,
	} {
		if err := CommitSHA(bad); err == nil {
			t.Fatalf("expected commit SHA %q to be rejected", bad)
		}
	}
}

func TestSHA256Hex(t *testing.T) {
	valid := strings.Repeat("0f", 32)
	if err := SHA256Hex(valid); err != nil {
		t.Fatalf("unexpected error on valid SHA-256 hex: %v", err)
	}
	for _, bad := range []string{
		"",
		strings.Repeat("0F", 32),
		strings.Repeat("0", 63),
		strings.Repeat("0", 65),
		strings.Repeat("z", 64),
	} {
		if err := SHA256Hex(bad); err == nil {
			t.Fatalf("expected SHA-256 hex %q to be rejected", bad)
		}
	}
}

func TestCleanText(t *testing.T) {
	for in, want := range map[string]string{
		"a\x00b\tc\nd\x1be\x7ff\u0085g":           "a b c d e f g",
		"a\u061cb\u200ec\u200fd":                  "a b c d",
		"a\u202ab\u202ec\u2066d\u2069e":           "a b c d e",
		"  perché € 𝄞  ":                          "  perché € 𝄞  ",
		"zero\u200bwidth joiner\u200d and \ufffd": "zero\u200bwidth joiner\u200d and \ufffd",
	} {
		if got := CleanText(in, 100); got != want {
			t.Errorf("CleanText(%q) = %q, want %q", in, got, want)
		}
	}
	if got := CleanText(strings.Repeat("è", 10), 4); got != "èèèè" {
		t.Errorf("limit in runes: %q", got)
	}
	if got := CleanText("èè", 2); got != "èè" {
		t.Errorf("text at the limit: %q", got)
	}
}

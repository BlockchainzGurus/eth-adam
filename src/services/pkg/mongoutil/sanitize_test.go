package mongoutil

import "testing"

func TestValidateSafeFieldMap(t *testing.T) {
	if err := ValidateSafeFieldMap(map[string]any{"username": "alice"}); err != nil {
		t.Fatalf("unexpected error on safe input: %v", err)
	}
	if err := ValidateSafeFieldMap(map[string]any{"$ne": ""}); err == nil {
		t.Fatal("expected rejection of $ne operator")
	}
	if err := ValidateSafeFieldMap(map[string]any{"nested": map[string]any{"$gt": 0}}); err == nil {
		t.Fatal("expected rejection of nested $gt operator")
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

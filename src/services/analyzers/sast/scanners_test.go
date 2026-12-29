package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"eth-adam/services/pkg/schema"
)

func TestSemgrepSeverity(t *testing.T) {
	sec := func(impact string) map[string]any { return map[string]any{"category": "security", "impact": impact} }
	tests := []struct {
		native   string
		metadata map[string]any
		want     string
		ok       bool
	}{
		{"WARNING", sec("HIGH"), "HIGH", true},
		{"ERROR", sec("LOW"), "HIGH", true},
		{"WARNING", sec("LOW"), "MEDIUM", true},
		{"ERROR", sec(""), "HIGH", true},
		{"CRITICAL", sec("LOW"), "CRITICAL", true},
		{"WARNING", map[string]any{"category": "correctness", "impact": "HIGH"}, "MEDIUM", true},
		{"INFO", nil, "LOW", true},
		{"WEIRD", nil, "WEIRD", false},
	}
	for _, tc := range tests {
		got, ok := semgrepSeverity(tc.native, tc.metadata)
		if got != tc.want || ok != tc.ok {
			t.Errorf("semgrepSeverity(%s, %v) = %s %v, want %s %v", tc.native, tc.metadata, got, ok, tc.want, tc.ok)
		}
	}
}

func TestSemgrepErrors(t *testing.T) {
	tests := map[string]struct {
		entry    string
		problems int
	}{
		"parse warning on source":      {`{"level":"warn","path":"a.js"}`, 1},
		"parse warning on yaml":        {`{"level":"warn","path":"chart.yaml"}`, 0},
		"timeout on a non-source file": {`{"type":"Timeout","level":"warn","path":"package-lock.json"}`, 1},
		"out of memory on any file":    {`{"type":"OutOfMemory","level":"warn","path":"data.txt"}`, 1},
		"parse warning with list type": {`{"type":["PartialParsing",[]],"level":"warn","path":"chart.yaml"}`, 0},
		"error on any file":            {`{"level":"error","path":"chart.yaml"}`, 1},
		"warning without a filename":   {`{"level":"warn"}`, 1},
	}
	for name, tc := range tests {
		res := parseSemgrep([]byte(`{"errors":[`+tc.entry+`]}`), "/opt/semgrep-rules")
		if len(res.problems) != tc.problems {
			t.Errorf("%s: problems %v", name, res.problems)
		}
	}
}

func TestParseBandit(t *testing.T) {
	res := parseBandit([]byte(`{"metrics":{"./a.py":{},"_totals":{}},"results":[{"test_id":"B602",
		"filename":"./a.py","line_number":3,"issue_severity":"HIGH","issue_text":"shell","issue_cwe":{"id":78}}]}`))
	want := finding{Tool: "bandit", RuleID: "B602", Severity: "HIGH", FilePath: "a.py", Line: 3, CWE: "CWE-78", Message: "shell"}
	if len(res.problems) != 0 || len(res.findings) != 1 || res.findings[0] != want || res.analysed[0] != "a.py" {
		t.Fatalf("unexpected result %+v", res)
	}
	if res := parseBandit([]byte(`{}`)); len(res.problems) != 1 {
		t.Fatal("a report without metrics must be a problem")
	}
}

func TestVerdictFor(t *testing.T) {
	high := []finding{{Severity: severityHigh}}
	if verdictFor(high, []string{"x"}) != schema.VerdictError || verdictFor(high, nil) != schema.VerdictFail ||
		verdictFor([]finding{{Severity: severityMedium}}, nil) != schema.VerdictPass {
		t.Fatal("wrong verdict precedence")
	}
}

func TestCoverage(t *testing.T) {
	tests := map[string]struct {
		files    map[string]string
		analysed []string
		problems int
	}{
		"other languages are fine":  {map[string]string{"a.go": "", "README.md": "", "logo.png": ""}, []string{"a.go"}, 0},
		"unanalysed source":         {map[string]string{"a.go": "", "tests/b.py": ""}, []string{"a.go"}, 1},
		"zero coverage":             {map[string]string{"README.md": ""}, nil, 1},
		"upper case extension":      {map[string]string{"a.go": "", "b.PY": ""}, []string{"a.go", "b.PY"}, 1},
		"python script":             {map[string]string{"a.go": "", "run": "#!/usr/bin/env python3\n"}, []string{"a.go"}, 1},
		"script left without rules": {map[string]string{"a.go": "", "gradlew": "#!/bin/sh\n"}, []string{"a.go"}, 1},
		"other script":              {map[string]string{"a.go": "", "t.txt": "#!/usr/bin/env -S perl -w\n"}, []string{"a.go"}, 1},
		"not a shebang":             {map[string]string{"a.go": "", "n.md": "#! title\n"}, []string{"a.go"}, 0},
		"compiled python":           {map[string]string{"a.go": "", "x.pyc": ""}, []string{"a.go"}, 1},
		"disguised ELF":             {map[string]string{"a.go": "", "tool": "\x7fELF\x02"}, []string{"a.go"}, 1},
		"language without rules":    {map[string]string{"a.go": "", "n/x.CPP": "", "p.ps1": ""}, []string{"a.go"}, 2},
	}
	for name, tc := range tests {
		root := t.TempDir()
		writeTree(t, root, tc.files)
		analysed := map[string]bool{}
		for _, p := range tc.analysed {
			analysed[p] = true
		}
		got, err := coverageProblems(root, analysed, &normalised{})
		if err != nil || len(got.problems) != tc.problems {
			t.Errorf("%s: %v %v", name, got.problems, err)
		}
	}
}

func TestPrepareSnapshotNeutralisesControlFiles(t *testing.T) {
	a, _, req := newTestAnalyzer(t, map[string]string{
		".semgrepignore": "app.py\n", "sub/.semgrepignore": "*\n", "sub/.bandit": "[bandit]\n", "app.py": "x = 1\n",
	})
	dst := t.TempDir()
	if _, err := prepareSnapshot(req.SnapshotPath, dst, req.SourceDigestSHA256, a.limits); err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{"sub/.semgrepignore", "sub/.bandit"} {
		if _, err := os.Stat(filepath.Join(dst, gone)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s still present", gone)
		}
	}
	if raw, err := os.ReadFile(filepath.Join(dst, ".semgrepignore")); err != nil || len(raw) != 0 {
		t.Fatalf("root .semgrepignore must exist and be empty: %q %v", raw, err)
	}
}

func TestRulesetHash(t *testing.T) {
	base := rulesetHash("digest", []byte("[bandit]\n"))
	if base != rulesetHash("digest", []byte("[bandit]\n")) || len(base) != 64 {
		t.Fatal("rulesetHash must be a stable SHA-256")
	}
	if base == rulesetHash("other", []byte("[bandit]\n")) || base == rulesetHash("digest", nil) {
		t.Fatal("rulesetHash must change with rules and configuration")
	}
}

func TestEngineVersion(t *testing.T) {
	run := func(_ context.Context, _, name string, args ...string) ([]byte, int, error) {
		if name == "semgrep" {
			// Without this flag Semgrep looks for updates online: on the isolated network the service never starts.
			if !slices.Contains(args, "--disable-version-check") {
				t.Errorf("semgrep called with %q: the version check must be disabled", args)
			}
			return []byte("1.190.0\n"), 0, nil
		}
		return []byte("bandit 1.9.4\n  python version = 3.12.16\n"), 0, nil
	}
	got, err := engineVersion(context.Background(), run)
	if err != nil || got != "semgrep-1.190.0+bandit-1.9.4" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestExecRunner(t *testing.T) {
	out, code, err := execRunner(context.Background(), t.TempDir(), "sh", "-c", "echo $HOME$SIGNING_KEY_PATH; exit 1")
	if err != nil || code != 1 || strings.TrimSpace(string(out)) != "/tmp" {
		t.Fatalf("%q %d %v", out, code, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	// The grandchild must be killed too, otherwise Run waits for its stdout.
	if _, _, err := execRunner(ctx, t.TempDir(), "sh", "-c", "sleep 30 & wait"); err == nil || time.Since(start) > 4*time.Second {
		t.Fatalf("timeout not enforced: %v after %v", err, time.Since(start))
	}
}

func TestLoadSigningKey(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "sast.key")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadEd25519PrivateKey(path)
	if err != nil || !got.Equal(key) {
		t.Fatalf("load: %v", err)
	}
	if err := os.WriteFile(path, []byte("nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadEd25519PrivateKey(path); err == nil {
		t.Fatal("expected an error")
	}
}

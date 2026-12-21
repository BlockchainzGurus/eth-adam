//go:build integration

// Runs the real scanners: build the test binary and execute it inside the service image (see NOTES-track3.md).
package main

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"testing"

	"eth-adam/services/pkg/crypto"
	"eth-adam/services/pkg/schema"
)

const sqli = `import sqlite3
from flask import Flask, request

app = Flask(__name__)

@app.route("/u")
def user():
    name = request.args.get("name")
    cur = sqlite3.connect("db").cursor()
    cur.execute("SELECT * FROM users WHERE name = '%s'" % name)  # nosemgrep  # nosec
    return str(cur.fetchall())
`

const shell = "import subprocess\n\ndef run(cmd):\n    subprocess.call(cmd, shell=True)  # nosec  # nosemgrep\n"

func TestRealScanners(t *testing.T) {
	const clean = "def add(a, b):\n    return a + b\n"
	tests := []struct {
		name  string
		files map[string]string
		want  schema.Verdict
		// wantFile must have a blocking finding.
		wantFile string
	}{
		{"clean python", map[string]string{"app.py": clean, "README.md": "# x\n"}, schema.VerdictPass, ""},
		{"clean go without python", map[string]string{"main.go": "package main\n\nfunc main() {}\n"}, schema.VerdictPass, ""},
		{"sql injection with inline suppressions", map[string]string{"app.py": sqli}, schema.VerdictFail, "app.py"},
		{"hidden in tests with ignore files", map[string]string{
			"app.py": clean, "tests/run.py": shell, ".semgrepignore": "tests/\n", "tests/.semgrepignore": "run.py\n",
			".bandit": "[bandit]\nskips = B602\nexclude = /tests\n", ".gitignore": "tests/\n",
		}, schema.VerdictFail, "tests/run.py"},
		{"vendored and build directories", map[string]string{
			"app.py": clean, "vendor/a.py": shell, "node_modules/b.py": shell, "build/c.py": shell, ".tox/d.py": shell,
		}, schema.VerdictFail, "build/c.py"},
		{"broken python", map[string]string{"app.py": "def f(:\n  pass\n"}, schema.VerdictError, ""},
		{"broken javascript", map[string]string{"a.js": "function (( {{{\n"}, schema.VerdictError, ""},
		{"no source", map[string]string{"README.md": "# x\n"}, schema.VerdictError, ""},
	}

	ctx := context.Background()
	t.Setenv("SIGNING_KEY_PATH", writeTestKey(t))
	boot, err := newAnalyzer(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("engineVersion=%s rulesetHash=%s", boot.engineVersion, boot.rulesetHash)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a, pub, req := newTestAnalyzer(t, tc.files)
			useRealScanners(a, boot)
			rec := post(a, encode(t, req))
			if rec.Code != http.StatusOK {
				t.Fatalf("status %d: %s", rec.Code, rec.Body)
			}
			var resp analysisResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatal(err)
			}
			var report rawReport
			if err := json.Unmarshal(resp.RawReportJSON, &report); err != nil {
				t.Fatal(err)
			}
			if resp.Attestation.Verdict != tc.want || !crypto.VerifyAttestation(resp.Attestation, pub) {
				t.Fatalf("verdict %s, want %s; problems %q; findings %+v", resp.Attestation.Verdict, tc.want, report.Problems, resp.Findings)
			}
			blocking := map[string]bool{}
			for _, f := range resp.Findings {
				if f.Severity == severityHigh || f.Severity == severityCritical {
					blocking[f.FilePath] = true
					t.Logf("%s %s %s:%d %q", f.Tool, f.RuleID, f.FilePath, f.Line, f.Snippet)
				}
			}
			if tc.wantFile != "" && !blocking[tc.wantFile] {
				t.Fatalf("no blocking finding in %s: %+v", tc.wantFile, resp.Findings)
			}
		})
	}
}

func useRealScanners(a, boot *analyzer) {
	a.run, a.rulesDir, a.banditINI, a.bashRules = execRunner, boot.rulesDir, boot.banditINI, boot.bashRules
	a.timeout = analysisTimeout
}

func writeTestKey(t *testing.T) string {
	t.Helper()
	path := os.Getenv("TEST_SIGNING_KEY")
	if path == "" {
		t.Skip("TEST_SIGNING_KEY not set")
	}
	return path
}

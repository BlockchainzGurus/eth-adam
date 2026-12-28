package main

import (
	"encoding/json"
	"net/http"
	"testing"

	"eth-adam/services/pkg/crypto"
)

func TestReportListsEveryFileWithItsOriginalDigest(t *testing.T) {
	notebook := `{"nbformat":4,"metadata":{},"cells":[{"cell_type":"code","source":"x = 1"}]}`
	files := map[string]string{
		"app.py": "x = 1\n", "pkg/UP.PY": "y = 2\n", "tool": "#!/usr/bin/env python3\nz = 3\n", "a.pth": "import os\n",
		"n.ipynb": notebook, "README.md": "# doc\n", "conf.json": "{}", ".semgrepignore": "app.py\n", "sub/.bandit": "[bandit]\n",
	}
	sources := map[string]bool{"app.py": true, "pkg/UP.PY": true, "tool": true, "a.pth": true, "n.ipynb": true}
	a, pub, req := newTestAnalyzer(t, files)
	a.run = fakeRunner(cleanSemgrep, cleanBandit)
	rec := post(a, encode(t, req))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var resp analysisResponse
	var report rawReport
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(resp.RawReportJSON, &report); err != nil {
		t.Fatal(err)
	}
	if !crypto.VerifyAttestation(resp.Attestation, pub) || resp.Attestation.ReportHashSHA256 != crypto.SHA256Hex(resp.RawReportJSON) {
		t.Fatal("the list is not covered by the signature")
	}
	if len(report.Files) != len(files) {
		t.Fatalf("%d files listed, want %d: %+v", len(report.Files), len(files), report.Files)
	}
	for i, f := range report.Files {
		if f.SHA256 != crypto.SHA256Hex([]byte(files[f.Path])) || f.Source != sources[f.Path] {
			t.Errorf("wrong entry %+v", f)
		}
		if i > 0 && report.Files[i-1].Path >= f.Path {
			t.Errorf("files not sorted at %q", f.Path)
		}
	}
}

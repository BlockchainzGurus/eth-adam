//go:build integration

// Cases found by the security review: code that used to get a PASS without being analysed, and queueing.
package main

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"eth-adam/services/pkg/schema"
)

const okPython = "def add(a, b):\n    return a + b\n"

const vulnerableNotebook = `{"nbformat": 4, "nbformat_minor": 5,
 "metadata": {"language_info": {"name": "python"}},
 "cells": [
  {"cell_type": "markdown", "metadata": {}, "source": ["# demo\n"]},
  {"cell_type": "code", "metadata": {}, "outputs": [], "execution_count": 1,
   "source": ["import subprocess\n", "import sys\n", "subprocess.call(sys.argv[1], shell=True)\n"]}
 ]}`

// wrapper is a gradlew-like POSIX script that the Semgrep bash parser can read.
const wrapper = "#!/bin/sh\n\nAPP_HOME=$( cd -P \"${0%/*}\" && pwd ) || exit\nexec java -jar \"$APP_HOME/gradle/wrapper.jar\" \"$@\"\n"

const vulnerableScript = "#!/usr/bin/env python3\nimport subprocess\nimport sys\n\nsubprocess.call(sys.argv[1], shell=True)\n"

// realBoot computes versions and rules once for the cases below.
func realBoot(t *testing.T) *analyzer {
	t.Helper()
	t.Setenv("SIGNING_KEY_PATH", writeTestKey(t))
	boot, err := newAnalyzer(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return boot
}

func TestReviewCases(t *testing.T) {
	boot := realBoot(t)
	if !boot.bashRules {
		t.Fatal("the image must ship bash rules")
	}
	tests := []struct {
		name    string
		files   map[string]string
		want    schema.Verdict
		problem string
	}{
		{"vulnerable python script without extension", map[string]string{"app.py": okPython, "bin/deploy": vulnerableScript}, schema.VerdictFail, ""},
		{"vulnerable upper case extension", map[string]string{"app.py": okPython, "TOOL.PY": vulnerableScript}, schema.VerdictFail, ""},
		{"node script without extension", map[string]string{"app.py": okPython, "cli": "#!/usr/bin/env node\nconsole.log('ok');\n"}, schema.VerdictPass, ""},
		{"unknown shebang", map[string]string{"app.py": okPython, "tool": "#!/usr/bin/perl\nprint 1;\n"}, schema.VerdictError, "script outside the rules coverage: tool"},
		{"utf-7 source", map[string]string{"app.py": "# coding: utf-7\n# note+AAo-import os\n"}, schema.VerdictError, "declared source encoding utf-7: app.py"},
		{"cython", map[string]string{"app.py": okPython, "x.pyx": "def f(x):\n    return x\n"}, schema.VerdictError, "file type not admitted: x.pyx"},
		{"unknown extension", map[string]string{"app.py": okPython, "lib/blob.zz9": "data\n"}, schema.VerdictError, "file type not admitted: lib/blob.zz9"},
		{"vulnerable pth", map[string]string{"app.py": okPython, "hook.pth": "import subprocess, sys; subprocess.call(sys.argv[1], shell=True)\n"}, schema.VerdictFail, ""},
		{"vulnerable script after a BOM", map[string]string{"app.py": okPython, "tool": "\ufeff" + vulnerableScript}, schema.VerdictFail, ""},
		{"only admitted files", map[string]string{
			"app.py": "# -*- coding: utf-8 -*-\n" + okPython, "README.md": "# demo\n", "LICENSE": "MIT\n",
			"Dockerfile":       "FROM python:3.12-slim\nCOPY app.py /app.py\nUSER 10001\nCMD [\"python\", \"/app.py\"]\n",
			"requirements.txt": "Flask==3.1.2\n", "poetry.lock": "[[package]]\nname = \"flask\"\n",
			"package-lock.json": "{\"lockfileVersion\": 3}\n", "config.yaml": "debug: false\n", "data.csv": "a,b\n",
			"static/logo.png": "\x89PNG\r\n", ".gitignore": "*.pyc\n", "templates/index.html": "<p>{{ name }}</p>\n",
		}, schema.VerdictPass, ""},
		{"compiled python", map[string]string{"app.py": okPython, "backdoor.pyc": "\x6f\x0d\x0d\x0a\x00"}, schema.VerdictError, "executable binary: backdoor.pyc"},
		{"uncovered c++", map[string]string{"app.py": okPython, "native/x.cpp": "int main(){return 0;}\n"}, schema.VerdictError, "file type not admitted: native/x.cpp"},
		{"gradlew wrapper", map[string]string{"app.py": okPython, "gradlew": wrapper}, schema.VerdictPass, ""},
		// Known parser limit: the real gradlew of Gradle uses "for arg do", which Semgrep cannot parse.
		{"gradlew with for-do", map[string]string{"app.py": okPython, "gradlew": "#!/bin/sh\nfor arg do\n    echo \"$arg\"\ndone\n"}, schema.VerdictError, "gradlew.sh"},
		{"vulnerable notebook", map[string]string{"analysis.ipynb": vulnerableNotebook}, schema.VerdictFail, ""},
		{"notebook with shell magic", map[string]string{"n.ipynb": `{"nbformat":4,"cells":[{"cell_type":"code","source":"!pip install x\n"}]}`}, schema.VerdictError, "n.ipynb.cell-1.py"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a, _, req := newTestAnalyzer(t, tc.files)
			useRealScanners(a, boot)
			rec := post(a, encode(t, req))
			var resp analysisResponse
			var report rawReport
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatalf("%d %s: %v", rec.Code, rec.Body, err)
			}
			if err := json.Unmarshal(resp.RawReportJSON, &report); err != nil {
				t.Fatal(err)
			}
			if resp.Attestation.Verdict != tc.want {
				t.Fatalf("verdict %s, want %s; problems %q; findings %+v", resp.Attestation.Verdict, tc.want, report.Problems, resp.Findings)
			}
			if !slices.Equal(report.Findings, resp.Findings) {
				t.Fatal("the signed report must carry the same findings")
			}
			if tc.problem != "" && !slices.ContainsFunc(report.Problems, func(p string) bool { return strings.Contains(p, tc.problem) }) {
				t.Fatalf("problem %q missing in %q", tc.problem, report.Problems)
			}
			if tc.want == schema.VerdictPass && len(report.RejectedFiles) != 0 {
				t.Fatalf("rejected files %q", report.RejectedFiles)
			}
			if _, file, ok := strings.Cut(tc.problem, ": "); ok && !slices.Contains(report.RejectedFiles, file) {
				t.Fatalf("%q missing in rejectedFiles %q", file, report.RejectedFiles)
			}
			if tc.want != schema.VerdictFail {
				return
			}
			// The finding must point to the file of the repository, not to the generated source.
			want := map[string]struct {
				path string
				line int
			}{
				"vulnerable python script without extension": {"bin/deploy", 5},
				"vulnerable upper case extension":            {"TOOL.PY", 5},
				"vulnerable notebook":                        {"analysis.ipynb", 3},
				"vulnerable pth":                             {"hook.pth", 1},
				"vulnerable script after a BOM":              {"tool", 5},
			}[tc.name]
			if !slices.ContainsFunc(resp.Findings, func(f finding) bool {
				return f.FilePath == want.path && f.Line == want.line && f.Severity == severityHigh && f.Snippet != ""
			}) {
				t.Fatalf("no blocking finding on %s:%d: %+v", want.path, want.line, resp.Findings)
			}
		})
	}
}

// TestRealQueue holds the slot as another analysis would.
func TestRealQueue(t *testing.T) {
	boot := realBoot(t)
	a, _, req := newTestAnalyzer(t, map[string]string{"app.py": okPython})
	useRealScanners(a, boot)

	t.Run("no time left after the queue", func(t *testing.T) {
		a.timeout, a.minAnalysis = 8*time.Second, 5*time.Second
		a.slot <- struct{}{}
		defer func() { <-a.slot }()
		if rec := post(a, encode(t, req)); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("got %d %s, want 503", rec.Code, rec.Body)
		}
	})
	t.Run("scanners cut short after queueing", func(t *testing.T) {
		// The real scanners need more than the 14 seconds left after 6 seconds of queue.
		a.timeout, a.minAnalysis, a.tolerance = 20*time.Second, 5*time.Second, 2*time.Second
		a.slot <- struct{}{}
		go func() {
			time.Sleep(6 * time.Second)
			<-a.slot
		}()
		if rec := post(a, encode(t, req)); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("got %d %s, want 503", rec.Code, rec.Body)
		}
	})
}

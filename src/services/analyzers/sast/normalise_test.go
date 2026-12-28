package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"eth-adam/services/pkg/schema"
)

func TestNormaliseSources(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"gradlew": "#!/usr/bin/env sh\necho ok\n", "gradlew.sh": "echo other\n", "tool": "#!/usr/bin/perl\n",
		"n.ipynb": `{"nbformat":4,"cells":[{"cell_type":"markdown","source":"# t"},
			{"cell_type":"code","source":["import os\n","os.system(x)\n"],"Source":"pass"},{"cell_type":"code","source":""}]}`,
		"r.ipynb":   `{"nbformat":4,"metadata":{"kernelspec":{"language":"R"}},"cells":[]}`,
		"bad.ipynb": `{"nbformat":3}`,
	})
	n, err := normaliseSources(root, true)
	if err != nil {
		t.Fatal(err)
	}
	cell, err := os.ReadFile(filepath.Join(root, "n.ipynb.cell-2.py"))
	if err != nil || string(cell) != cellHeader+"import os\nos.system(x)\n\n" {
		t.Fatalf("the code Jupyter runs must be extracted: %q %v", cell, err)
	}
	if len(n.problems) != 2 || !n.extracted["n.ipynb"] || n.extracted["r.ipynb"] || len(n.origins) != 2 ||
		n.origins["gradlew_.sh"].path != "gradlew" {
		t.Fatalf("unexpected result %+v", n)
	}
	got := finalise(root, []finding{{FilePath: "n.ipynb.cell-2.py", Line: 3, Message: "m"}}, n.origins)[0]
	if got.FilePath != "n.ipynb" || got.Line != 2 || got.Message != "cell 2: m" || got.Snippet != "os.system(x)" {
		t.Fatalf("unexpected finding %+v", got)
	}
}

func TestRenameToCorrectExtension(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"a.py": "keep = 1\n", "a.PY": "one = 1\n", "a.Py": "two = 2\n", "lib/B.JS": "x()\n", "old.C": "int x;\n",
		"run": "#!/usr/bin/env python3.12\n", "cli": "#!/usr/local/bin/node\n", "zsh": "#!/bin/zsh\n", "data": "no shebang\n",
		"long" + strings.Repeat("x", 250): "#!/usr/bin/python\n",
	})
	n, err := normaliseSources(root, true)
	if err != nil {
		t.Fatal(err)
	}
	var originals []string
	for generated, from := range n.origins {
		originals = append(originals, from.path)
		if _, err := os.Stat(filepath.Join(root, generated)); err != nil {
			t.Error(err)
		}
	}
	slices.Sort(originals)
	if !slices.Equal(originals, []string{"a.PY", "a.Py", "cli", "lib/B.JS", "run"}) || len(n.problems) != 1 ||
		n.origins["run.py"].path != "run" || n.origins["cli.js"].path != "cli" {
		t.Fatalf("unexpected result %+v", n)
	}
	// Three sources named like a.py survive: none may overwrite another.
	contents := ""
	for _, name := range []string{"a.py", "a_.py", "a__.py"} {
		raw, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		contents += string(raw)
	}
	for _, want := range []string{"keep", "one", "two"} {
		if !strings.Contains(contents, want) {
			t.Errorf("source %q lost: %q", want, contents)
		}
	}
}

func TestEncodingDeclarations(t *testing.T) {
	rejected := map[string]string{
		"utf-7":            "# coding: utf-7\nx = 1\n",
		"second line":      "#!/usr/bin/python\n# -*- coding: rot13 -*-\n",
		"after a BOM":      bom + "# coding=latin-1\n",
		"old mac newlines": "#\r# coding: utf-7\rx = 1\r",
		"beyond 256 bytes": "#" + strings.Repeat(" ", 1000) + "coding: utf-7\n",
		"longer than read": "#" + strings.Repeat(" ", headerBytes),
		"utf-16":           "\xff\xfex\x00",
		"ruby magic":       "# encoding: shift_jis\n",
	}
	for name, head := range rejected {
		if encodingReason(head[:min(len(head), headerBytes)]) == "" {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, head := range map[string]string{
		"utf-8": "# -*- coding: UTF_8 -*-\n", "ascii": "# coding: us-ascii\n", "none": "x = 1\n",
		"too late":   "x = 1\n# coding: utf-7\n",
		"third line": "#\n#\n# coding: utf-7\n",
		"cell":       cellHeader + "# coding: utf-7\n",
	} {
		if reason := encodingReason(head); reason != "" {
			t.Errorf("%s: %s", name, reason)
		}
	}
}

func TestAdmittedFiles(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"app.py": "", "README.md": "", "LICENSE": "", "Dockerfile": "", "poetry.lock": "", "a/.gitignore": "", "logo.PNG": "",
		"x.pyx": "", "Makefile": "", "Rakefile": "", "Dockerfile.pyx": "", "data.unknown": "", "noext": "",
		"run.txt": "#!/bin/sh\n", "img.png": "\x7fELF", "bom": bom + "#!/usr/bin/python3\n",
	})
	got, err := coverageProblems(root, map[string]bool{"app.py": true}, &normalised{})
	want := []string{"Dockerfile.pyx", "Makefile", "Rakefile", "bom", "data.unknown", "img.png", "noext", "run.txt", "x.pyx"}
	if err != nil || !slices.Equal(got.rejected, want) {
		t.Fatalf("rejected %v, want %v (%v)", got.rejected, want, err)
	}
}

func TestPthAndBOMScriptsArePython(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"hook.pth": "import os\n", "tool": bom + "#!/usr/bin/env python3\n"})
	n, err := normaliseSources(root, true)
	if err != nil || n.origins["hook.py"].path != "hook.pth" || n.origins["tool.py"].path != "tool" {
		t.Fatalf("%+v %v", n, err)
	}
}

func TestScriptsWithoutBashRulesAreNotRenamed(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"run": "#!/bin/sh\n"})
	if n, err := normaliseSources(root, false); err != nil || len(n.origins) != 0 {
		t.Fatalf("%+v %v", n, err)
	}
}

func TestReportHashCoversCanonicalFindings(t *testing.T) {
	got, err := canonicalJSON(rawReport{
		Semgrep: json.RawMessage(`{"z": 1.50, "a": [2]}`), Findings: []finding{{Tool: "bandit", Line: 1}}, Problems: []string{},
		RejectedFiles: []string{}, Files: []analysedFile{},
	})
	want := `{"bandit":null,"files":[],"findings":[{"filePath":"","line":1,"message":"","ruleId":"","severity":"","tool":"bandit"}],` +
		`"problems":[],"rejectedFiles":[],"semgrep":{"a":[2],"z":1.50}}`
	if err != nil || !bytes.Equal(got, []byte(want)) {
		t.Fatalf("%s %v", got, err)
	}
}

// slowRunner blocks until the deadline of the request, like a scanner that needs more time than is left.
func slowRunner(ctx context.Context, _, _ string, _ ...string) ([]byte, int, error) {
	<-ctx.Done()
	return nil, -1, ctx.Err()
}

func TestQueuedRequestNeverSignsATimeout(t *testing.T) {
	a, _, req := newTestAnalyzer(t, map[string]string{"app.py": "x = 1\n"})
	a.run, a.timeout, a.tolerance = slowRunner, 300*time.Millisecond, 20*time.Millisecond
	a.slot <- struct{}{}
	go func() {
		time.Sleep(100 * time.Millisecond)
		<-a.slot
	}()
	if rec := post(a, encode(t, req)); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("queued and timed out: got %d %s, want 503", rec.Code, rec.Body)
	}
	// Without queueing the same timeout is a genuine, signed ERROR.
	rec := post(a, encode(t, req))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"verdict":"`+string(schema.VerdictError)+`"`) {
		t.Fatalf("got %d %s, want a signed ERROR", rec.Code, rec.Body)
	}
}

func TestNoAnalysisWithoutEnoughTimeLeft(t *testing.T) {
	a, _, req := newTestAnalyzer(t, map[string]string{"app.py": "x = 1\n"})
	a.timeout, a.minAnalysis = time.Minute, time.Minute-50*time.Millisecond
	a.slot <- struct{}{}
	start := time.Now()
	if rec := post(a, encode(t, req)); rec.Code != http.StatusServiceUnavailable || time.Since(start) > 10*time.Second {
		t.Fatalf("got %d after %v", rec.Code, time.Since(start))
	}
}

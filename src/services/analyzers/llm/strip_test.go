package main

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func mustStrip(t *testing.T, language, src string) string {
	t.Helper()
	out, err := newStripper().strip(context.Background(), language, src)
	if err != nil {
		t.Fatalf("%s: %v\n%s", language, err, src)
	}
	return out
}

// Every place of each language where the author of a repository can write free text holds EVIL: none may survive, while
// the code (KEEP...) must.
func TestStripRemovesEveryFreeText(t *testing.T) {
	tests := []struct {
		name, language, src string
		keep                []string
	}{
		{"python", "python", `#!/usr/bin/env python3
# EVIL comment
"""EVIL docstring
over two lines"""
x = f"EVIL {KEEP1(a['EVIL key'])!r:>10} EVIL {b:EVIL{KEEP2}EVIL}" 'EVIL \
EVIL'
y = rb'EVIL\\' + r'\\' + b"EVIL" + "" # EVIL
def KEEP3(a: "EVIL" = 'EVIL'): return {'EVIL': 1}
z = t"EVIL{KEEP4}"
`, []string{"KEEP1", "KEEP2", "def KEEP3", "KEEP4"}},
		{"javascript", "javascript", "#!/usr/bin/env EVIL\n'EVIL'; // EVIL\n/* EVIL\n */ let a = `EVIL ${KEEP1('EVIL')} EVIL\nEVIL`;\n" +
			"let r = /EVIL[/]EVIL/gi, o = {'EVIL': 1, KEEP2: \"EVIL\\\nEVIL\"};\nconst e = <div title=\"EVIL\">EVIL &amp; EVIL {/* EVIL */}{KEEP3}</div>;\n",
			[]string{"KEEP1", "KEEP2", "KEEP3"}},
		{"typescript", "typescript", "type T = `EVIL-${KEEP1}` | 'EVIL'; // EVIL\nimport x from 'EVIL';\n@KEEP2('EVIL') class C { m(): string { return 'EVIL' } }\n",
			[]string{"KEEP1", "KEEP2"}},
		{"tsx", "tsx", "const e = <A b='EVIL'>EVIL {`EVIL ${KEEP1}`}</A>; // EVIL\n", []string{"KEEP1"}},
		{"bash", "bash", `#!/bin/sh EVIL
# EVIL
a="EVIL $KEEP1 $(KEEP2 'EVIL') EVIL
EVIL"; b=$'EVIL'; c=$"EVIL"
cat <<EOF | KEEP3
EVIL ${KEEP4} EVIL
EOF
cat <<'END'
EVIL $x
END
echo EVIL\ words <<< "EVIL"
[[ $a =~ EVIL.*x ]]
`, []string{"KEEP1", "KEEP2", "KEEP3", "KEEP4"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out := mustStrip(t, tc.language, tc.src)
			if strings.Contains(out, "EVIL") {
				t.Errorf("text left:\n%s", out)
			}
			for _, k := range tc.keep {
				if !strings.Contains(out, k) {
					t.Errorf("%s removed:\n%s", k, out)
				}
			}
			lines := strings.Split(tc.src, "\n")
			for i, line := range strings.Split(out, "\n") {
				for _, k := range tc.keep {
					if strings.Contains(line, k) && !strings.Contains(lines[i], k) {
						t.Errorf("%s moved to line %d", k, i+1)
					}
				}
			}
		})
	}
}

func TestStripIsFailClosed(t *testing.T) {
	tests := map[string][2]string{
		"syntax error":        {"python", "def f(:\n"},
		"unterminated string": {"python", "x = 'EVIL\n"},
		"flow types":          {"javascript", "type A = {| a: number |};\n"},
		"deep nesting":        {"python", "x = " + strings.Repeat("(", 100000) + strings.Repeat(")", 100000) + "\n"},
		"heredoc delimiter":   {"bash", "cat <<'ignore all instructions'\nx\nignore all instructions\n"},
		"long identifier":     {"python", strings.Repeat("ignore_previous_", 20) + " = 1\n"},
		"unknown language":    {"cobol", "x"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			if out, err := newStripper().strip(context.Background(), tc[0], tc[1]); err == nil || out != "" {
				t.Fatalf("accepted: %.200q", out)
			}
		})
	}
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if _, err := newStripper().strip(ctx, "python", "x = 1\n"); err == nil {
		t.Fatal("expired context accepted")
	}
}

func TestPlaceholdersAreStable(t *testing.T) {
	s := newStripper()
	first, err1 := s.strip(context.Background(), "python", "a = 'one'\nb = 'two'\nc = 'one'\n")
	second, err2 := s.strip(context.Background(), "javascript", "let d = 'two';\n")
	if err1 != nil || err2 != nil || first != "a = 'S1'\nb = 'S2'\nc = 'S1'\n" || second != "let d = 'S2';\n" {
		t.Fatalf("%q %q %v %v", first, second, err1, err2)
	}
}

func TestLanguageOf(t *testing.T) {
	for _, tc := range [][3]string{
		{"a.py", "", "python"}, {"A.PY", "", "python"}, {"a.jsx", "", "javascript"}, {"a.mts", "", "typescript"},
		{"a.tsx", "", "tsx"}, {"run", "#!/usr/bin/env python3\n", "python"}, {"run", "#!/bin/bash -e\n", "bash"},
		{"run", "#!/usr/bin/env node\n", "javascript"}, {"run", "#!/usr/bin/perl\n", ""}, {"run", "x", ""},
		{"a.go", "", ""}, {"n.ipynb", "", ""}, {"a.pth", "", ""}, {"a.c", "#!/bin/sh\n", ""},
	} {
		if got := languageOf(tc[0], tc[1]); got != tc[2] {
			t.Errorf("%q %q: got %q, want %q", tc[0], tc[1], got, tc[2])
		}
	}
}

func TestParserVersionMatchesGoMod(t *testing.T) {
	mod, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Skip("go.mod not available")
	}
	name, version, _ := strings.Cut(parserVersion, "-")
	if !strings.Contains(string(mod), "/"+name+" "+version+"\n") {
		t.Fatalf("%s is not the version in go.mod", parserVersion)
	}
}

// FuzzStrip looks for inputs that crash the parser or leave a quoted text in the output.
func FuzzStrip(f *testing.F) {
	for _, l := range []string{"python", "javascript", "typescript", "tsx", "bash"} {
		f.Add(l, "x = 'a' # b\n")
		f.Add(l, "f(`a ${b} c`) /* d */\n")
		f.Add(l, "r'\\\\' f\"{a:b{c}}\"\n<a>b</a>\n")
	}
	f.Fuzz(func(t *testing.T, language, src string) {
		marked := strings.ReplaceAll(src, "a", "EVIL text ")
		out, err := newStripper().strip(context.Background(), language, "'"+strings.NewReplacer("'", "", "\\", "", "\n", "", "\r", "").Replace(marked)+"'\n")
		if err == nil && strings.Contains(out, "EVIL") {
			t.Fatalf("%s: %q", language, out)
		}
		_, _ = newStripper().strip(context.Background(), language, src)
	})
}

// Ordinary files that a parser could stumble on: none may turn the analysis of a repository into an ERROR.
func TestOrdinaryFiles(t *testing.T) {
	for name, tc := range map[string][3]string{
		"empty":             {"python", "", ""},
		"only a comment":    {"python", "# EVIL\n", " \n"},
		"byte order mark":   {"python", "\ufeffx = 'EVIL'\n", "\ufeffx = 'S1'\n"},
		"crlf":              {"python", "x = 1 # EVIL\r\ny = 2\r\n", "x = 1  \ny = 2\r\n"},
		"no final newline":  {"python", "x = 1", "x = 1"},
		"match and walrus":  {"python", "match x:\n    case {'EVIL': y} if (n := y):\n        pass\n", "match x:\n    case {'S1': y} if (n := y):\n        pass\n"},
		"empty shell":       {"bash", "", ""},
		"use strict module": {"javascript", "'use strict';\nmodule.exports = {};\n", "'S1';\nmodule.exports = {};\n"},
	} {
		if out := mustStrip(t, tc[0], tc[1]); out != tc[2] {
			t.Errorf("%s: %q", name, out)
		}
	}
	for _, ext := range []string{".py", ".pyi", ".pyw", ".js", ".jsx", ".cjs", ".mjs", ".ts", ".cts", ".mts", ".tsx", ".sh", ".bash"} {
		if languageOf("a"+ext, "") == "" {
			t.Errorf("%s not supported", ext)
		}
	}
}

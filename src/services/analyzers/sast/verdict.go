package main

import (
	"bufio"
	"cmp"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"eth-adam/services/pkg/schema"
)

type finding = schema.SASTFinding

const (
	severityCritical = "CRITICAL"
	severityHigh     = "HIGH"
	severityMedium   = "MEDIUM"
	severityLow      = "LOW"

	maxMessageRunes = 500
	maxSnippetRunes = 200
)

// verdictFor is fail-closed: an incomplete analysis is ERROR even when it already has blocking findings.
func verdictFor(findings []finding, problems []string) schema.Verdict {
	if len(problems) > 0 {
		return schema.VerdictError
	}
	for _, f := range findings {
		if f.Severity == severityHigh || f.Severity == severityCritical {
			return schema.VerdictFail
		}
	}
	return schema.VerdictPass
}

// finalise reads the snippets from the analysed copy (the Semgrep community edition does not return
// the matched lines), reports findings on generated sources against the repository file, bounds the
// texts and orders the findings deterministically.
func finalise(root string, findings []finding, origins map[string]origin) []finding {
	out := append([]finding{}, findings...)
	for i := range out {
		out[i].Line = max(out[i].Line, 1)
		out[i].Snippet = snippet(root, out[i].FilePath, out[i].Line)
		if from, ok := origins[out[i].FilePath]; ok {
			from.apply(&out[i])
		}
		out[i].Message = truncate(out[i].Message, maxMessageRunes)
	}
	slices.SortFunc(out, func(a, b finding) int {
		return cmp.Or(
			strings.Compare(a.FilePath, b.FilePath),
			cmp.Compare(a.Line, b.Line),
			strings.Compare(a.Tool, b.Tool),
			strings.Compare(a.RuleID, b.RuleID),
		)
	})
	return out
}

func snippet(root, rel string, line int) string {
	if !filepath.IsLocal(rel) {
		return ""
	}
	// #nosec G304 -- rel is checked to be local to the private work directory
	f, err := os.Open(filepath.Join(root, rel))
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(nil, 1<<20)
	for n := 1; scanner.Scan(); n++ {
		if n == line {
			return truncate(strings.TrimSpace(scanner.Text()), maxSnippetRunes)
		}
	}
	return ""
}

func truncate(s string, limit int) string {
	if r := []rune(s); len(r) > limit {
		return string(r[:limit])
	}
	return s
}

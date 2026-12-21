package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// semgrepArgs are fixed (AC-INT-CERT-02): inline "nosemgrep" comments and .gitignore files are not honoured.
func semgrepArgs(rulesDir string) []string {
	return []string{
		"scan", "--config", rulesDir, "--json", "--disable-nosem", "--no-git-ignore", "--metrics=off",
		"--disable-version-check", "--max-target-bytes", "0", "--timeout", "20", ".",
	}
}

type semgrepReport struct {
	Results []struct {
		CheckID string `json:"check_id"`
		Path    string `json:"path"`
		Start   struct {
			Line int `json:"line"`
		} `json:"start"`
		Extra struct {
			Severity string         `json:"severity"`
			Message  string         `json:"message"`
			Metadata map[string]any `json:"metadata"`
		} `json:"extra"`
	} `json:"results"`
	Errors []struct {
		// Type is a string or, for some errors, a list starting with the name.
		Type    json.RawMessage `json:"type"`
		Level   string          `json:"level"`
		Path    string          `json:"path"`
		Message string          `json:"message"`
	} `json:"errors"`
	Paths struct {
		Scanned []string `json:"scanned"`
	} `json:"paths"`
}

func runSemgrep(ctx context.Context, run commandRunner, dir, rulesDir string) scanResult {
	out, code, err := run(ctx, dir, "semgrep", semgrepArgs(rulesDir)...)
	if err != nil {
		return scanResult{problems: []string{err.Error()}}
	}
	res := parseSemgrep(out, rulesDir)
	if code != 0 {
		res.problems = append(res.problems, fmt.Sprintf("semgrep exit code %d", code))
	}
	return res
}

func parseSemgrep(out []byte, rulesDir string) scanResult {
	var report semgrepReport
	if err := json.Unmarshal(out, &report); err != nil {
		return scanResult{problems: []string{"semgrep: unreadable report"}}
	}
	res := scanResult{raw: out, analysed: report.Paths.Scanned}
	// Semgrep prefixes the rule ids with the dotted path of the rules directory.
	prefix := strings.ReplaceAll(strings.Trim(rulesDir, "/"), "/", ".") + "."
	for _, r := range report.Results {
		severity, ok := semgrepSeverity(r.Extra.Severity, r.Extra.Metadata)
		if !ok {
			res.problems = append(res.problems, "semgrep: unknown severity "+r.Extra.Severity)
		}
		res.findings = append(res.findings, finding{
			Tool:     "semgrep",
			RuleID:   strings.TrimPrefix(r.CheckID, prefix),
			Severity: severity,
			FilePath: r.Path,
			Line:     r.Start.Line,
			CWE:      semgrepCWE(r.Extra.Metadata["cwe"]),
			Message:  r.Extra.Message,
		})
	}
	// Parse warnings on non-source files (e.g. a templated YAML) do not reduce the coverage of the code.
	// Errors, messages that cannot be attributed to a file and exhausted resources on any file (the
	// secrets rules read non-source files too) fail closed.
	for _, e := range report.Errors {
		kind := string(e.Type)
		exhausted := strings.Contains(kind, "Timeout") || strings.Contains(kind, "OutOfMemory")
		if exhausted || e.Level == "error" || e.Path == "" || isCovered(e.Path) {
			res.problems = append(res.problems, fmt.Sprintf("semgrep: %s %s", e.Path, truncate(e.Message, maxMessageRunes)))
		}
	}
	return res
}

// severityRank orders the normalised severities; unknown values rank zero.
var severityRank = map[string]int{severityLow: 1, severityMedium: 2, severityHigh: 3, severityCritical: 4}

// semgrepSeverity applies the severity policy (part of policyVersion, hence of rulesetHash). The native
// severity is normalised (CRITICAL/HIGH/MEDIUM/LOW kept, ERROR/WARNING/INFO to HIGH/MEDIUM/LOW); for rules
// with metadata.category=security the severity is the highest of that and metadata.impact, because many
// exploitable findings are WARNING natively and many ERROR rules declare a lower impact.
func semgrepSeverity(native string, metadata map[string]any) (string, bool) {
	severity, ok := map[string]string{
		"ERROR": severityHigh, "WARNING": severityMedium, "INFO": severityLow,
		severityCritical: severityCritical, severityHigh: severityHigh,
		severityMedium: severityMedium, severityLow: severityLow,
	}[native]
	if !ok {
		return native, false
	}
	if category, _ := metadata["category"].(string); category == "security" {
		impact, _ := metadata["impact"].(string)
		if impact = strings.ToUpper(impact); severityRank[impact] > severityRank[severity] {
			severity = impact
		}
	}
	return severity, true
}

// semgrepCWE extracts "CWE-<n>" from the registry metadata, a string or a list of "CWE-<n>: name".
func semgrepCWE(v any) string {
	if list, ok := v.([]any); ok && len(list) > 0 {
		v = list[0]
	}
	s, _ := v.(string)
	id, _, _ := strings.Cut(s, ":")
	return strings.TrimSpace(id)
}

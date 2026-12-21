package main

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
)

// banditArgs are fixed (AC-INT-CERT-02): "# nosec" is ignored, --ini replaces any .bandit of the
// repository and -x "" removes the default exclusions (.git, __pycache__, .tox, *.egg, ...).
func banditArgs(ini string) []string {
	return []string{"-r", "--ignore-nosec", "-f", "json", "--ini", ini, "-x", "", "."}
}

type banditReport struct {
	Errors []struct {
		Filename string `json:"filename"`
		Reason   string `json:"reason"`
	} `json:"errors"`
	Metrics map[string]any `json:"metrics"`
	Results []struct {
		TestID   string `json:"test_id"`
		Filename string `json:"filename"`
		Line     int    `json:"line_number"`
		Severity string `json:"issue_severity"`
		Text     string `json:"issue_text"`
		CWE      struct {
			ID int `json:"id"`
		} `json:"issue_cwe"`
	} `json:"results"`
}

func runBandit(ctx context.Context, run commandRunner, dir, ini string) scanResult {
	out, code, err := run(ctx, dir, "bandit", banditArgs(ini)...)
	if err != nil {
		return scanResult{problems: []string{err.Error()}}
	}
	res := parseBandit(out)
	// Exit code 1 means "findings reported".
	if code != 0 && code != 1 {
		res.problems = append(res.problems, fmt.Sprintf("bandit exit code %d", code))
	}
	return res
}

func parseBandit(out []byte) scanResult {
	var report banditReport
	if err := json.Unmarshal(out, &report); err != nil || report.Metrics == nil {
		return scanResult{problems: []string{"bandit: unreadable report"}}
	}
	res := scanResult{raw: out}
	for name := range report.Metrics {
		if name != "_totals" {
			res.analysed = append(res.analysed, path.Clean(name))
		}
	}
	for _, r := range report.Results {
		switch r.Severity {
		case severityHigh, severityMedium, severityLow:
		default:
			res.problems = append(res.problems, "bandit: unknown severity "+r.Severity)
		}
		cwe := ""
		if r.CWE.ID > 0 {
			cwe = fmt.Sprintf("CWE-%d", r.CWE.ID)
		}
		res.findings = append(res.findings, finding{
			Tool:     "bandit",
			RuleID:   r.TestID,
			Severity: r.Severity,
			FilePath: path.Clean(r.Filename),
			Line:     r.Line,
			CWE:      cwe,
			Message:  r.Text,
		})
	}
	for _, e := range report.Errors {
		res.problems = append(res.problems, fmt.Sprintf("bandit: %s: %s", path.Clean(e.Filename), e.Reason))
	}
	return res
}

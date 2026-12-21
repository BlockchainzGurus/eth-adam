package main

import "eth-adam/services/pkg/schema"

// blocking reports whether a CVE severity fails the SBOM. It is fail-closed: only LOW and MEDIUM do not
// block, so UNKNOWN (and anything unexpected) counts as HIGH.
func blocking(severity string) bool { return severity != "LOW" && severity != "MEDIUM" }

// maxCVEFindings keeps the response small; the verdict is computed on the complete list.
const maxCVEFindings = 1000

// severityRank orders the findings from the most to the least serious; unexpected values count as serious.
func severityRank(severity string) int {
	switch severity {
	case "CRITICAL":
		return 0
	case "HIGH":
		return 1
	case "MEDIUM":
		return 3
	case "LOW":
		return 4
	}
	return 2
}

// verdictFor is ERROR when the analysis is incomplete, else FAIL on unpinned dependencies or blocking CVEs.
// Vendored code is only reported (AC-INT-SBOM-01).
func verdictFor(unpinned []schema.UnpinnedDependency, cves []schema.CVEFinding, problems []string) schema.Verdict {
	if len(problems) > 0 {
		return schema.VerdictError
	}
	if len(unpinned) > 0 {
		return schema.VerdictFail
	}
	for _, c := range cves {
		if blocking(c.Severity) {
			return schema.VerdictFail
		}
	}
	return schema.VerdictPass
}

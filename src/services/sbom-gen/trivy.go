package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"eth-adam/services/pkg/schema"
)

// trivyArgs scans the SBOM offline with the database of the image and no suppression file of the repository.
func trivyArgs(config, ignore, cache, sbom string) []string {
	return []string{"sbom", "--config", config, "--ignorefile", ignore, "--cache-dir", cache, "--cache-backend", "memory",
		"--skip-db-update", "--skip-java-db-update", "--skip-vex-repo-update", "--skip-version-check",
		"--offline-scan", "--disable-telemetry", "--scanners", "vuln", "--list-all-pkgs", "--format", "json", "--quiet", sbom}
}

type trivyReport struct {
	SchemaVersion int
	Results       []struct {
		Packages []struct {
			Identifier struct{ PURL string }
		}
		Vulnerabilities []struct {
			VulnerabilityID  string
			PkgName          string
			InstalledVersion string
			FixedVersion     string
			Severity         string
			Title            string
		}
	}
}

// scanCVEs scans exactly the published bytes. A component Trivy did not recognise is an error: its
// vulnerabilities were not looked for.
func (s *service) scanCVEs(ctx context.Context, dir string, doc bom, raw []byte) ([]schema.CVEFinding, error) {
	path := filepath.Join(dir, "sbom.cdx.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return nil, fmt.Errorf("trivy: write sbom: %w", err)
	}
	out, code, err := s.run(ctx, dir, "trivy", trivyArgs(s.trivyConfig, s.trivyIgnore, s.trivyCache, path)...)
	if err != nil {
		return nil, fmt.Errorf("trivy: %w", err)
	}
	if code != 0 {
		return nil, fmt.Errorf("trivy: exit code %d", code)
	}
	var report trivyReport
	if err := json.Unmarshal(out, &report); err != nil || report.SchemaVersion == 0 {
		return nil, errors.New("trivy: output is not a JSON report")
	}
	return findingsOf(report), unrecognised(doc, report)
}

func findingsOf(report trivyReport) []schema.CVEFinding {
	var cves []schema.CVEFinding
	for _, r := range report.Results {
		for _, v := range r.Vulnerabilities {
			cves = append(cves, schema.CVEFinding{VulnerabilityID: v.VulnerabilityID, PackageName: v.PkgName,
				InstalledVersion: v.InstalledVersion, FixedVersion: v.FixedVersion, Severity: v.Severity, Title: v.Title})
		}
	}
	slices.SortFunc(cves, func(a, b schema.CVEFinding) int {
		return cmp.Or(cmp.Compare(severityRank(a.Severity), severityRank(b.Severity)), cmp.Compare(a.PackageName, b.PackageName),
			cmp.Compare(a.InstalledVersion, b.InstalledVersion), cmp.Compare(a.VulnerabilityID, b.VulnerabilityID))
	})
	return slices.Compact(cves)
}

func unrecognised(doc bom, report trivyReport) error {
	seen := make(map[string]bool)
	for _, r := range report.Results {
		for _, p := range r.Packages {
			seen[purlKey(p.Identifier.PURL)] = true
		}
	}
	for _, c := range doc.Components {
		if c.PURL != "" && !seen[purlKey(c.PURL)] {
			return fmt.Errorf("trivy: component %q was not scanned", c.PURL)
		}
	}
	return nil
}

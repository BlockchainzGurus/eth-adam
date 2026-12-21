package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"eth-adam/services/pkg/schema"
)

func TestScanCVEsWithRecordedOutput(t *testing.T) {
	s := newTestService(t, newFake(t, "vulnerable").run)
	found := decodeSyft(t, "syft-vulnerable")
	doc, raw, err := buildBOM(found, preflightResult{}, nil, request())
	if err != nil {
		t.Fatal(err)
	}
	cves, err := s.scanCVEs(context.Background(), t.TempDir(), doc, raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(cves) != 9 {
		t.Fatalf("%d CVEs: %+v", len(cves), cves)
	}
	for i := 1; i < len(cves); i++ {
		if severityRank(cves[i-1].Severity) > severityRank(cves[i].Severity) {
			t.Fatal("findings are not ordered from the most serious")
		}
	}
	if !strings.HasPrefix(cves[0].VulnerabilityID, "CVE-") {
		t.Errorf("%+v", cves[0])
	}
}

func TestScanCVEsRunsTrivyOfflineOnTheSBOMItPublishes(t *testing.T) {
	fake := newFake(t, "clean")
	s := newTestService(t, fake.run)
	doc, raw, _ := buildBOM(decodeSyft(t, "syft-clean"), preflightResult{}, nil, request())
	if _, err := s.scanCVEs(context.Background(), t.TempDir(), doc, raw); err != nil {
		t.Fatal(err)
	}
	args := strings.Join(fake.calls[0][2:], " ")
	for _, want := range []string{"--offline-scan", "--skip-db-update", "--ignorefile /opt/sbom/trivyignore", "--config /opt/sbom/trivy.yaml", "--cache-backend memory", "--list-all-pkgs"} {
		if !strings.Contains(args, want) {
			t.Errorf("missing %q in %q", want, args)
		}
	}
}

func TestScanCVEsFailures(t *testing.T) {
	doc, raw, _ := buildBOM(decodeSyft(t, "syft-clean"), preflightResult{}, nil, request())
	tests := map[string]toolResult{
		"runner error": {err: errors.New("boom")},
		"exit code":    {out: []byte(`{}`), code: 2},
		"not json":     {out: []byte("nope")},
		"empty report": {out: []byte(`{}`)},
	}
	for name, result := range tests {
		t.Run(name, func(t *testing.T) {
			f := &fakeRunner{results: map[string]toolResult{"trivy": result}}
			s := newTestService(t, f.run)
			if _, err := s.scanCVEs(context.Background(), t.TempDir(), doc, raw); err == nil {
				t.Error("expected an error")
			}
		})
	}
}

// A component that Trivy did not list was not checked: the verdict cannot be PASS.
func TestScanCVEsComponentNotRecognised(t *testing.T) {
	f := &fakeRunner{results: map[string]toolResult{"trivy": {out: []byte(`{"SchemaVersion":2,"Results":[]}`)}}}
	s := newTestService(t, f.run)
	doc, raw, _ := buildBOM(decodeSyft(t, "syft-clean"), preflightResult{}, nil, request())
	if _, err := s.scanCVEs(context.Background(), t.TempDir(), doc, raw); err == nil || !strings.Contains(err.Error(), "not scanned") {
		t.Fatalf("got %v", err)
	}
}

func TestFindingsAreDeduplicated(t *testing.T) {
	var report trivyReport
	raw := `{"SchemaVersion":2,"Results":[{"Vulnerabilities":[
	{"VulnerabilityID":"CVE-1","PkgName":"p","InstalledVersion":"1","Severity":"HIGH"},
	{"VulnerabilityID":"CVE-1","PkgName":"p","InstalledVersion":"1","Severity":"HIGH"}]}]}`
	if err := json.Unmarshal([]byte(raw), &report); err != nil {
		t.Fatal(err)
	}
	if got := findingsOf(report); len(got) != 1 {
		t.Errorf("%+v", got)
	}
}

func TestVerdictFor(t *testing.T) {
	unpinned := []schema.UnpinnedDependency{{ManifestPath: "r.txt", Package: "a"}}
	cve := func(sev string) []schema.CVEFinding {
		return []schema.CVEFinding{{VulnerabilityID: "CVE-1", Severity: sev}}
	}
	tests := []struct {
		name     string
		unpinned []schema.UnpinnedDependency
		cves     []schema.CVEFinding
		problems []string
		want     schema.Verdict
	}{
		{"clean", nil, nil, nil, schema.VerdictPass},
		{"low and medium do not block", nil, append(cve("LOW"), cve("MEDIUM")...), nil, schema.VerdictPass},
		{"high", nil, cve("HIGH"), nil, schema.VerdictFail},
		{"critical", nil, cve("CRITICAL"), nil, schema.VerdictFail},
		{"unknown counts as high", nil, cve("UNKNOWN"), nil, schema.VerdictFail},
		{"empty severity counts as high", nil, cve(""), nil, schema.VerdictFail},
		{"unpinned", unpinned, nil, nil, schema.VerdictFail},
		{"problem", nil, nil, []string{"x"}, schema.VerdictError},
		{"error wins over fail", unpinned, cve("HIGH"), []string{"x"}, schema.VerdictError},
	}
	for _, tt := range tests {
		if got := verdictFor(tt.unpinned, tt.cves, tt.problems); got != tt.want {
			t.Errorf("%s: %s, want %s", tt.name, got, tt.want)
		}
	}
}

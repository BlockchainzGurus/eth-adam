package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"eth-adam/services/pkg/crypto"
	"eth-adam/services/pkg/schema"
)

func generateFixture(t *testing.T, fixture string, tweak func(*service, *fakeRunner)) (generateResponse, *service, error) {
	t.Helper()
	fake := newFake(t, fixture)
	s := newTestService(t, fake.run)
	if tweak != nil {
		tweak(s, fake)
	}
	req := snapshot(t, s, fixtureFiles(t, fixture))
	resp, err := s.generate(context.Background(), req)
	return resp, s, err
}

func TestGenerateVerdicts(t *testing.T) {
	tests := []struct {
		fixture string
		tweak   func(*service, *fakeRunner)
		want    schema.Verdict
	}{
		{"clean", nil, schema.VerdictPass},
		{"vulnerable", nil, schema.VerdictFail},
		{"unpinned", nil, schema.VerdictFail},
		{"clean", func(_ *service, f *fakeRunner) { f.results["syft"] = toolResult{err: errors.New("boom")} }, schema.VerdictError},
		{"clean", func(_ *service, f *fakeRunner) { f.results["syft"] = toolResult{out: []byte("{}"), code: 1} }, schema.VerdictError},
		{"clean", func(_ *service, f *fakeRunner) { f.results["syft"] = toolResult{out: []byte("not json")} }, schema.VerdictError},
		{"clean", func(_ *service, f *fakeRunner) { f.results["trivy"] = toolResult{err: errors.New("boom")} }, schema.VerdictError},
		{"clean", func(s *service, _ *fakeRunner) { s.dbUpdatedAt = testNow.Add(-8 * 24 * time.Hour) }, schema.VerdictError},
		{"clean", func(s *service, _ *fakeRunner) {
			s.dbMaxAge = 24 * time.Hour
			s.dbUpdatedAt = testNow.Add(-23 * time.Hour)
		}, schema.VerdictPass},
	}
	for i, tt := range tests {
		resp, _, err := generateFixture(t, tt.fixture, tt.tweak)
		if err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		if resp.SBOM.SBOMVerdict != tt.want || resp.Attestation.Verdict != tt.want {
			t.Errorf("case %d (%s): verdict %s, want %s", i, tt.fixture, resp.SBOM.SBOMVerdict, tt.want)
		}
	}
}

func TestGenerateResponseFields(t *testing.T) {
	resp, s, err := generateFixture(t, "vulnerable", nil)
	if err != nil {
		t.Fatal(err)
	}
	doc := resp.SBOM
	if doc.SBOMHashSHA256 != crypto.SHA256Hex(doc.RawJSON) {
		t.Error("sbomHashSha256 is not the SHA-256 of rawJson")
	}
	if doc.FormatCycloneDX != "1.6" || doc.CommitSHA != testCommit || doc.EngineVersion != s.engineVersion || doc.RulesetHash != s.rulesetHash {
		t.Errorf("%+v", doc)
	}
	att := resp.Attestation
	if !crypto.VerifyAttestation(att, testKey.Public().(ed25519.PublicKey)) {
		t.Error("the attestation is not signed by the key of sbom-gen")
	}
	if att.Kind != schema.AnalyzerSBOM || att.JobID != "job-12345678" || att.CommitSHA != testCommit || att.SourceDigest == "" ||
		att.Verdict != doc.SBOMVerdict || att.ReportHashSHA256 != doc.SBOMHashSHA256 || att.EngineVersion != doc.EngineVersion ||
		att.RulesetHash != doc.RulesetHash || !att.IssuedAt.Equal(testNow) {
		t.Errorf("attestation %+v", att)
	}
	if len(doc.CVEFindings) != 9 || doc.VendoredCodeDetected {
		t.Errorf("cves %d, vendored %v", len(doc.CVEFindings), doc.VendoredCodeDetected)
	}
	again, _, _ := generateFixture(t, "vulnerable", nil)
	if again.SBOM.SBOMHashSHA256 != doc.SBOMHashSHA256 {
		t.Error("the SBOM is not deterministic")
	}
}

func TestGenerateRunsSyftOnTheVerifiedCopyOutsideIt(t *testing.T) {
	fake := newFake(t, "clean")
	s := newTestService(t, fake.run)
	req := snapshot(t, s, fixtureFiles(t, "clean"))
	if _, err := s.generate(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	syft := fake.calls[0]
	if syft[0] != "syft" || strings.HasPrefix(syft[1], req.SnapshotPath) {
		t.Fatalf("%v", syft)
	}
	args := strings.Join(syft[2:], " ")
	if !strings.Contains(args, "--config /opt/sbom/syft.yaml") || !strings.Contains(args, "dir:"+s.workRoot) {
		t.Errorf("args %q", args)
	}
	if strings.Contains(args, req.SnapshotPath) {
		t.Errorf("Syft must scan the copy, not the shared snapshot: %q", args)
	}
	if left, _ := os.ReadDir(s.workRoot); len(left) != 0 {
		t.Errorf("working copy not removed: %v", left)
	}
}

func TestGenerateRefusesAWrongSnapshot(t *testing.T) {
	s := newTestService(t, newFake(t, "clean").run)
	req := snapshot(t, s, fixtureFiles(t, "clean"))
	req.SourceDigestSHA256 = strings.Repeat("0", 64)
	if _, err := s.generate(context.Background(), req); !errors.Is(err, errBadSnapshot) {
		t.Fatalf("got %v", err)
	}
	if left, _ := os.ReadDir(s.workRoot); len(left) != 0 {
		t.Errorf("working copy not removed: %v", left)
	}
}

func TestGenerateVendoredCodeDoesNotBlock(t *testing.T) {
	fake := newFake(t, "clean")
	s := newTestService(t, fake.run)
	files := fixtureFiles(t, "clean")
	files["copied/six.py"] = "# six\n" + strings.Repeat("x = 1\n", 200)
	s.vendored = vendoredIndex{crypto.SHA256Hex([]byte(files["copied/six.py"])): "pypi:six@1.16.0"}
	resp, err := s.generate(context.Background(), snapshot(t, s, files))
	if err != nil {
		t.Fatal(err)
	}
	if !resp.SBOM.VendoredCodeDetected || len(resp.VendoredMatches) != 1 || resp.SBOM.SBOMVerdict != schema.VerdictPass {
		t.Fatalf("%+v", resp)
	}
	if m := resp.VendoredMatches[0]; m.FilePath != "copied/six.py" || m.MatchedLibrary != "pypi:six@1.16.0" || len(m.FileSHA256) != 64 {
		t.Errorf("%+v", m)
	}
}

func TestGenerateUnknownSeverityFails(t *testing.T) {
	report := `{"SchemaVersion":2,"Results":[{"Packages":[{"Identifier":{"PURL":"pkg:pypi/six@1.16.0"}}],
	"Vulnerabilities":[{"VulnerabilityID":"CVE-9","PkgName":"six","InstalledVersion":"1.16.0","Severity":"UNKNOWN"}]}]}`
	resp, _, err := generateFixture(t, "clean", func(_ *service, f *fakeRunner) { f.results["trivy"] = toolResult{out: []byte(report)} })
	if err != nil || resp.SBOM.SBOMVerdict != schema.VerdictFail {
		t.Fatalf("%v %+v", err, resp.SBOM.SBOMVerdict)
	}
}

func TestLoadDBAndRulesetHash(t *testing.T) {
	cache, digest := t.TempDir(), filepath.Join(t.TempDir(), "trivy-db.sha256")
	writeFiles(t, cache, map[string]string{"db/metadata.json": `{"Version":2,"UpdatedAt":"2026-12-21T19:15:13.24Z"}`})
	if err := os.WriteFile(digest, []byte(strings.Repeat("a", 64)+"  trivy.db\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := newTestService(t, nil)
	s.trivyCache = cache
	got, err := s.loadDB(digest)
	if err != nil || got != strings.Repeat("a", 64) || s.dbUpdatedAt.Hour() != 19 {
		t.Fatalf("%q %v %v", got, err, s.dbUpdatedAt)
	}
	for name, content := range map[string]string{"short": "abc", "empty": ""} {
		if err := os.WriteFile(digest, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := s.loadDB(digest); err == nil {
			t.Errorf("%s digest accepted", name)
		}
	}
	writeFiles(t, cache, map[string]string{"db/metadata.json": `{"Version":2}`})
	if _, err := s.loadDB(digest); err == nil {
		t.Error("metadata without UpdatedAt accepted")
	}
}

func TestNewServiceReadsTheImageFiles(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		"cache/db/metadata.json": `{"Version":2,"UpdatedAt":"2026-12-21T19:15:13Z"}`,
		"db.sha256":              strings.Repeat("a", 64) + "  trivy.db\n", "syft.yaml": "x: 1\n",
		"index.tsv": strings.Repeat("b", 64) + "\tpypi:six@1.0\n",
	})
	env := map[string]string{"TRIVY_CACHE_DIR": filepath.Join(dir, "cache"), "TRIVY_DB_DIGEST_FILE": filepath.Join(dir, "db.sha256"),
		"SYFT_CONFIG_FILE": filepath.Join(dir, "syft.yaml"), "VENDORED_INDEX": filepath.Join(dir, "index.tsv"), "SIGNING_KEY_PATH": writeTestKey(t)}
	fake := newFake(t, "clean")
	s, err := newService(context.Background(), func(k string) string { return env[k] }, fake.run)
	if err != nil {
		t.Fatal(err)
	}
	if s.engineVersion != "syft-1.58.0+trivy-0.77.0+db-20261221" || len(s.rulesetHash) != 64 {
		t.Errorf("%q %q", s.engineVersion, s.rulesetHash)
	}
	// A new database or a new index must change the hash, so that oracle asks for a new verification.
	env["VENDORED_INDEX"] = filepath.Join(dir, "index2.tsv")
	writeFiles(t, dir, map[string]string{"index2.tsv": strings.Repeat("c", 64) + "\tpypi:six@1.0\n"})
	other, err := newService(context.Background(), func(k string) string { return env[k] }, fake.run)
	if err != nil || other.rulesetHash == s.rulesetHash {
		t.Errorf("index change not reflected: %v", err)
	}
	writeFiles(t, dir, map[string]string{"db.sha256": strings.Repeat("d", 64) + "  trivy.db\n"})
	env["VENDORED_INDEX"] = filepath.Join(dir, "index.tsv")
	if other, err = newService(context.Background(), func(k string) string { return env[k] }, fake.run); err != nil || other.rulesetHash == s.rulesetHash {
		t.Errorf("database change not reflected: %v", err)
	}
	env["TRIVY_DB_MAX_AGE"] = "soon"
	if _, err := newService(context.Background(), func(k string) string { return env[k] }, fake.run); err == nil {
		t.Error("invalid TRIVY_DB_MAX_AGE accepted")
	}
	delete(env, "TRIVY_DB_MAX_AGE")
	delete(env, "SIGNING_KEY_PATH")
	if _, err := newService(context.Background(), func(k string) string { return env[k] }, fake.run); err == nil {
		t.Error("started without a signing key")
	}
}

func TestEngineVersionLimit(t *testing.T) {
	f := &fakeRunner{results: map[string]toolResult{}}
	s := newTestService(t, f.run)
	got, err := s.engines(context.Background())
	if err != nil || len(got) > maxEngineVersionBytes {
		t.Fatalf("%q %v", got, err)
	}
	noVersion := func(context.Context, string, string, ...string) ([]byte, int, error) {
		return []byte("unknown"), 0, nil
	}
	s.run = noVersion
	if _, err := s.engines(context.Background()); err == nil {
		t.Error("expected an error without a version")
	}
}

func TestGenerateKeepsTheVerdictWhenTheCVEListIsCut(t *testing.T) {
	var list strings.Builder
	for i := 0; i < maxCVEFindings+200; i++ {
		fmt.Fprintf(&list, `{"VulnerabilityID":"CVE-2020-%05d","PkgName":"six","InstalledVersion":"1.16.0","Severity":"%s"},`, i,
			map[bool]string{true: "LOW", false: "CRITICAL"}[i < maxCVEFindings+100])
	}
	report := `{"SchemaVersion":2,"Results":[{"Packages":[{"Identifier":{"PURL":"pkg:pypi/six@1.16.0"}}],"Vulnerabilities":[` +
		strings.TrimSuffix(list.String(), ",") + `]}]}`
	resp, _, err := generateFixture(t, "clean", func(_ *service, f *fakeRunner) { f.results["trivy"] = toolResult{out: []byte(report)} })
	if err != nil {
		t.Fatal(err)
	}
	// Only 100 of the findings are CRITICAL: they must be kept even though most are LOW.
	if resp.SBOM.SBOMVerdict != schema.VerdictFail || len(resp.SBOM.CVEFindings) != maxCVEFindings || resp.SBOM.CVEFindings[0].Severity != "CRITICAL" {
		t.Fatalf("%s, %d findings, first %+v", resp.SBOM.SBOMVerdict, len(resp.SBOM.CVEFindings), resp.SBOM.CVEFindings[0])
	}
}

//go:build integration

// Integration tests with the real Syft, Trivy and database: run inside the image (see NOTES-track3.md).
package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"eth-adam/services/pkg/crypto"
	"eth-adam/services/pkg/schema"
)

// recording saves what the tools print, to refresh testdata/*.out.json.
func recording(dir, name string) commandRunner {
	return func(ctx context.Context, wd, tool string, args ...string) ([]byte, int, error) {
		out, code, err := execRunner(ctx, wd, tool, args...)
		if dir != "" && args[0] != "--version" {
			_ = os.WriteFile(filepath.Join(dir, tool+"-"+name+".out.json"), out, 0o644)
		}
		return out, code, err
	}
}

func analyse(t *testing.T, fixture string, extra map[string]string) generateResponse {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "job-12345678")
	if err := os.CopyFS(dir, os.DirFS(filepath.Join("/it/testdata", fixture))); err != nil {
		t.Fatal(err)
	}
	for name, content := range extra {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	digest, err := crypto.ComputeSourceDigest(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SIGNING_KEY_PATH", writeTestKey(t))
	s, err := newService(context.Background(), os.Getenv, recording(os.Getenv("RECORD_DIR"), fixture))
	if err != nil {
		t.Fatal(err)
	}
	s.snapshotRoot = root
	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()
	start := time.Now()
	resp, err := s.generate(ctx, snapshotRequest{JobID: "job-12345678", SnapshotPath: dir,
		CommitSHA: "0123456789012345678901234567890123456789", SourceDigestSHA256: digest})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s: %s in %s, engine %s, %d CVEs, unpinned %+v, vendored %+v", fixture, resp.SBOM.SBOMVerdict,
		time.Since(start).Round(time.Millisecond), resp.SBOM.EngineVersion, len(resp.SBOM.CVEFindings),
		resp.SBOM.UnpinnedDependencies, resp.VendoredMatches)
	if dir := os.Getenv("RECORD_DIR"); dir != "" {
		_ = os.WriteFile(filepath.Join(dir, "sbom-"+fixture+".cdx.json"), resp.SBOM.RawJSON, 0o644)
	}
	return resp
}

func TestRealTools(t *testing.T) {
	for fixture, want := range map[string]schema.Verdict{
		"clean": schema.VerdictPass, "vulnerable": schema.VerdictFail, "unpinned": schema.VerdictFail,
	} {
		t.Run(fixture, func(t *testing.T) {
			first := analyse(t, fixture, nil)
			if first.SBOM.SBOMVerdict != want {
				t.Fatalf("verdict %s, want %s: %s", first.SBOM.SBOMVerdict, want, first.SBOM.RawJSON)
			}
			if second := analyse(t, fixture, nil); second.SBOM.SBOMHashSHA256 != first.SBOM.SBOMHashSHA256 {
				t.Fatalf("sbom is not deterministic:\n%s\n%s", first.SBOM.RawJSON, second.SBOM.RawJSON)
			}
		})
	}
}

// Dependencies that Syft does not read must still reach Trivy, and repository settings must not hide them.
func TestRealHiding(t *testing.T) {
	resp := analyse(t, "clean", map[string]string{
		".syft.yaml":     "exclude:\n  - \"./**\"\n",
		"trivy.yaml":     "severity: [LOW]\n",
		".trivyignore":   "CVE-2020-14343\n",
		"pyproject.toml": "[project]\nname = \"demo\"\ndependencies = [\"pyyaml==5.3\"]\n",
	})
	found := false
	for _, c := range resp.SBOM.CVEFindings {
		found = found || c.VulnerabilityID == "CVE-2020-14343"
	}
	if resp.SBOM.SBOMVerdict != schema.VerdictFail || !found {
		t.Fatalf("verdict %s, CVE found %v", resp.SBOM.SBOMVerdict, found)
	}
}

// Every ecosystem the pre-flight accepts must be recognised by Trivy, or the verdict would be ERROR.
func TestRealEcosystems(t *testing.T) {
	resp := analyse(t, "clean", map[string]string{
		"go.mod":               "module x\n\ngo 1.22\n\nrequire golang.org/x/text v0.3.0\n",
		"package.json":         `{"dependencies":{"@babel/traverse":"7.0.0"}}`,
		"requirements-dev.txt": "Django==2.0\ngit+https://github.com/pallets/click@0123456789012345678901234567890123456789#egg=click\n",
	})
	if resp.SBOM.SBOMVerdict != schema.VerdictFail {
		t.Fatalf("verdict %s: %s", resp.SBOM.SBOMVerdict, resp.SBOM.RawJSON)
	}
}

func TestRealVendored(t *testing.T) {
	sample, err := os.ReadFile("/it/six.py")
	if err != nil {
		t.Skip("no /it/six.py")
	}
	resp := analyse(t, "clean", map[string]string{"copied.py": string(sample)})
	if !resp.SBOM.VendoredCodeDetected || resp.SBOM.SBOMVerdict != schema.VerdictPass {
		t.Fatalf("vendored %v, verdict %s", resp.SBOM.VendoredCodeDetected, resp.SBOM.SBOMVerdict)
	}
}

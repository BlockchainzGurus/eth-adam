package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"eth-adam/services/pkg/schema"
)

func decodeSyft(t *testing.T, name string) syftBOM {
	t.Helper()
	var b syftBOM
	if err := json.Unmarshal(readTool(t, name), &b); err != nil {
		t.Fatal(err)
	}
	return b
}

func request() snapshotRequest {
	return snapshotRequest{JobID: "job-12345678", CommitSHA: testCommit, SourceDigestSHA256: strings.Repeat("c", 64)}
}

func TestBuildBOMIsDeterministic(t *testing.T) {
	a := decodeSyft(t, "syft-vulnerable")
	b := decodeSyft(t, "syft-vulnerable")
	// What changes at every run: order, serial number and timestamp (not read), and the package-id of the refs.
	for i, j := 0, len(b.Components)-1; i < j; i, j = i+1, j-1 {
		b.Components[i], b.Components[j] = b.Components[j], b.Components[i]
	}
	for i := range b.Components {
		b.Components[i].Properties = append(b.Components[i].Properties, property{Name: "syft:package:foundBy", Value: "x"})
	}
	_, rawA, err := buildBOM(a, preflightResult{}, nil, request())
	if err != nil {
		t.Fatal(err)
	}
	_, rawB, err := buildBOM(b, preflightResult{}, nil, request())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rawA, rawB) {
		t.Fatalf("different bytes:\n%s\n%s", rawA, rawB)
	}
	for _, forbidden := range []string{"serialNumber", "timestamp", "/tmp", "package-id", "file"} {
		if strings.Contains(string(rawA), `"`+forbidden+`"`) || strings.Contains(string(rawA), "?"+forbidden) {
			t.Errorf("the SBOM contains %q: %s", forbidden, rawA)
		}
	}
}

func TestBuildBOMBindsCommitAndDigest(t *testing.T) {
	_, raw, err := buildBOM(syftBOM{}, preflightResult{}, nil, request())
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		SpecVersion string
		Metadata    struct {
			Component struct {
				Version string
				Hashes  []hashValue
			}
		}
		Components []component
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	c := doc.Metadata.Component
	if doc.SpecVersion != "1.6" || c.Version != testCommit || len(c.Hashes) != 1 || c.Hashes[0].Content != strings.Repeat("c", 64) {
		t.Errorf("%+v", doc)
	}
	if doc.Components == nil || !strings.Contains(string(raw), `"components":[]`) {
		t.Errorf("components must be an empty array: %s", raw)
	}
	other := request()
	other.CommitSHA = strings.Repeat("9", 40)
	if _, rawOther, _ := buildBOM(syftBOM{}, preflightResult{}, nil, other); bytes.Equal(raw, rawOther) {
		t.Error("two commits must give two SBOMs")
	}
}

func TestBuildBOMAddsWhatSyftDoesNotRead(t *testing.T) {
	found := decodeSyft(t, "syft-clean") // six 1.16.0
	pre := preflightResult{pins: []pin{
		{ecosystemPyPI, "Six", "1.16.0", "requirements.txt"}, // already found, other spelling
		{ecosystemPyPI, "Typing_Extensions", "4.0.0", "pyproject.toml"},
		{ecosystemNPM, "@babel/traverse", "7.0.0", "package.json"},
	}}
	doc, _, err := buildBOM(found, pre, nil, request())
	if err != nil {
		t.Fatal(err)
	}
	var purls []string
	for _, c := range doc.Components {
		purls = append(purls, c.PURL)
	}
	want := []string{"pkg:npm/%40babel/traverse@7.0.0", "pkg:pypi/six@1.16.0", "pkg:pypi/typing-extensions@4.0.0"}
	if strings.Join(purls, " ") != strings.Join(want, " ") {
		t.Errorf("purls %v, want %v", purls, want)
	}
}

func TestBuildBOMRecordsVendoredCode(t *testing.T) {
	matches := []schema.VendoredMatch{{FilePath: "vendor/six.py", MatchedLibrary: "pypi:six@1.16.0", FileSHA256: strings.Repeat("a", 64)}}
	_, raw, err := buildBOM(syftBOM{}, preflightResult{manifests: []string{"requirements.txt"}}, matches, request())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"eth-adam:vendored-code", "vendor/six.py pypi:six@1.16.0", "eth-adam:dependency-manifests", "requirements.txt"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("missing %q in %s", want, raw)
		}
	}
	_, none, _ := buildBOM(syftBOM{}, preflightResult{}, nil, request())
	if !strings.Contains(string(none), `"value":"none"`) {
		t.Errorf("no manifest must be written down: %s", none)
	}
}

func TestBuildBOMRefusesHugeDocuments(t *testing.T) {
	pins := make([]pin, 0, 60000)
	for i := 0; i < 60000; i++ {
		pins = append(pins, pin{ecosystemNPM, fmt.Sprintf("package-with-a-long-name-%d", i), "1.0.0", "package.json"})
	}
	if _, _, err := buildBOM(syftBOM{}, preflightResult{pins: pins}, nil, request()); err == nil {
		t.Error("expected the size limit to apply")
	}
}

func TestPurlKey(t *testing.T) {
	tests := map[string]string{
		"pkg:pypi/PyYAML@5.3":                          "pkg:pypi/pyyaml@5.3",
		"pkg:pypi/typing_extensions@4.0":               "pkg:pypi/typing-extensions@4.0",
		"pkg:npm/%40babel/traverse@7.0.0":              "pkg:npm/@babel/traverse@7.0.0",
		"pkg:npm/lodash@4.17.15?package-id=abc":        "pkg:npm/lodash@4.17.15",
		"pkg:golang/golang.org/x/text@v0.3.0#sub/path": "pkg:golang/golang.org/x/text@v0.3.0",
	}
	for in, want := range tests {
		if got := purlKey(in); got != want {
			t.Errorf("purlKey(%q) = %q, want %q", in, got, want)
		}
	}
}

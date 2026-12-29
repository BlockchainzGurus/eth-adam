//go:build e2e

package e2e

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"eth-adam/services/pkg/crypto"
	"eth-adam/services/pkg/schema"
)

const (
	bundleOwner        = "eth-adam"
	bundleRepo         = "demo-app"
	bundleCanonicalURL = "https://github.com/eth-adam/demo-app"
	bundleListenAddr   = ":8444"
	bundleRoutePattern = "GET /v1/oracle/jobs/{jobId}/verification-bundle"
)

// verificationBundle mirrors VerificationBundleResponse in testdata/zktls/bundle.json.
type verificationBundle struct {
	JobID              string                       `json:"jobId"`
	CanonicalRepoURL   string                       `json:"canonicalRepoUrl"`
	Owner              string                       `json:"owner"`
	Repo               string                       `json:"repo"`
	CommitSHA          string                       `json:"commitSha"`
	SourceDigestSHA256 string                       `json:"sourceDigestSha256"`
	CertHashSHA256     string                       `json:"certHashSha256"`
	SBOMHashSHA256     string                       `json:"sbomHashSha256"`
	SBOMVerdict        schema.Verdict               `json:"sbomVerdict"`
	OverallVerdict     schema.Verdict               `json:"overallVerdict"`
	Attestations       []schema.AnalyzerAttestation `json:"attestations"`
}

type analyzerSpec struct {
	kind          schema.AnalyzerKind
	engineVersion string
	keyFile       string
	offset        time.Duration
}

var e2eAnalyzers = []analyzerSpec{
	{
		kind:          schema.AnalyzerSAST,
		engineVersion: "semgrep-e2e+bandit-e2e",
		keyFile:       "sast.key",
		offset:        0,
	},
	{
		kind:          schema.AnalyzerDAST,
		engineVersion: "zap-e2e",
		keyFile:       "dast.key",
		offset:        time.Second,
	},
	{
		kind:          schema.AnalyzerLLM,
		engineVersion: "gemini-e2e",
		keyFile:       "llm.key",
		offset:        2 * time.Second,
	},
	{
		kind:          schema.AnalyzerSBOM,
		engineVersion: "syft-e2e+trivy-e2e",
		keyFile:       "sbom.key",
		offset:        time.Second,
	},
}

func newBundle(jobID string, issuedAt time.Time, keys map[schema.AnalyzerKind]ed25519.PrivateKey) (verificationBundle, error) {
	if jobID == "" {
		return verificationBundle{}, errors.New("jobID must not be empty")
	}

	baseTime := issuedAt.UTC()
	commitSHA := crypto.SHA256Hex([]byte(jobID + ":commit"))[:40]
	sourceDigest := crypto.SHA256Hex([]byte(jobID + ":source"))
	sbomHash := crypto.SHA256Hex([]byte(jobID + ":sbom"))
	certHash := crypto.SHA256Hex([]byte(jobID + ":cert"))

	attestations := make([]schema.AnalyzerAttestation, 0, len(e2eAnalyzers))
	for _, spec := range e2eAnalyzers {
		priv, ok := keys[spec.kind]
		if !ok {
			return verificationBundle{}, fmt.Errorf("missing ed25519 private key for %s", spec.kind)
		}
		if len(priv) != ed25519.PrivateKeySize {
			return verificationBundle{}, fmt.Errorf("invalid ed25519 private key length for %s: %d", spec.kind, len(priv))
		}

		ts := baseTime.Add(spec.offset).UTC()
		formatted := ts.Format(time.RFC3339Nano)
		if !strings.HasSuffix(formatted, "Z") || (len(formatted) != 20 && (len(formatted) < 22 || len(formatted) > 30)) {
			return verificationBundle{}, fmt.Errorf("invalid RFC3339 UTC timestamp for %s: %q", spec.kind, formatted)
		}

		reportHash := crypto.SHA256Hex([]byte(jobID + ":report:" + string(spec.kind)))
		if spec.kind == schema.AnalyzerSBOM {
			reportHash = sbomHash
		}
		unsigned := schema.AnalyzerAttestation{
			JobID:            jobID,
			Kind:             spec.kind,
			EngineVersion:    spec.engineVersion,
			RulesetHash:      crypto.SHA256Hex([]byte(jobID + ":ruleset:" + string(spec.kind))),
			CommitSHA:        commitSHA,
			SourceDigest:     sourceDigest,
			Verdict:          schema.VerdictPass,
			ReportHashSHA256: reportHash,
			IssuedAt:         ts,
		}
		signed, err := crypto.SignAttestation(unsigned, priv)
		if err != nil {
			return verificationBundle{}, fmt.Errorf("sign %s attestation: %w", spec.kind, err)
		}
		attestations = append(attestations, signed)
	}

	return verificationBundle{
		JobID:              jobID,
		CanonicalRepoURL:   bundleCanonicalURL,
		Owner:              bundleOwner,
		Repo:               bundleRepo,
		CommitSHA:          commitSHA,
		SourceDigestSHA256: sourceDigest,
		CertHashSHA256:     certHash,
		SBOMHashSHA256:     sbomHash,
		SBOMVerdict:        schema.VerdictPass,
		OverallVerdict:     schema.VerdictPass,
		Attestations:       attestations,
	}, nil
}

func loadEd25519PrivateKeys(dir string) (map[schema.AnalyzerKind]ed25519.PrivateKey, error) {
	keys := make(map[schema.AnalyzerKind]ed25519.PrivateKey, len(e2eAnalyzers))
	cleanDir := filepath.Clean(dir)
	for _, spec := range e2eAnalyzers {
		path := filepath.Join(cleanDir, spec.keyFile)
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", spec.keyFile, err)
		}
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, fmt.Errorf("decode PEM from %s: no PEM block found", spec.keyFile)
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PKCS#8 private key %s: %w", spec.keyFile, err)
		}
		priv, ok := parsed.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("key %s is %T, want ed25519.PrivateKey", spec.keyFile, parsed)
		}
		keys[spec.kind] = priv
	}
	return keys, nil
}

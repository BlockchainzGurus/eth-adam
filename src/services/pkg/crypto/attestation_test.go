package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"eth-adam/services/pkg/schema"
)

func TestSignAndVerifyAttestation(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	att := schema.AnalyzerAttestation{
		JobID:            "job-1234",
		Kind:             schema.AnalyzerSAST,
		CommitSHA:        "0123456789abcdef0123456789abcdef01234567",
		SourceDigest:     SHA256Hex([]byte("snapshot")),
		Verdict:          schema.VerdictPass,
		ReportHashSHA256: SHA256Hex([]byte("report")),
		IssuedAt:         time.Now().UTC(),
	}

	signed, err := SignAttestation(att, priv)
	if err != nil {
		t.Fatalf("sign attestation: %v", err)
	}
	if !VerifyAttestation(signed, pub) {
		t.Fatal("expected signature verification to succeed")
	}

	signed.Verdict = schema.VerdictFail
	if VerifyAttestation(signed, pub) {
		t.Fatal("expected tampered attestation to fail verification")
	}
}

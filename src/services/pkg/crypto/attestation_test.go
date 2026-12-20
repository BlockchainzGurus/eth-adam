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
		EngineVersion:    "semgrep-1.100.0",
		RulesetHash:      SHA256Hex([]byte("ruleset-v1")),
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

	tamperedVerdict := signed
	tamperedVerdict.Verdict = schema.VerdictFail
	if VerifyAttestation(tamperedVerdict, pub) {
		t.Fatal("expected tampered attestation verdict to fail verification")
	}

	tamperedEngine := signed
	tamperedEngine.EngineVersion = "semgrep-1.101.0"
	if VerifyAttestation(tamperedEngine, pub) {
		t.Fatal("expected tampered engineVersion to fail verification")
	}

	tamperedRuleset := signed
	tamperedRuleset.RulesetHash = SHA256Hex([]byte("ruleset-v2"))
	if VerifyAttestation(tamperedRuleset, pub) {
		t.Fatal("expected tampered rulesetHash to fail verification")
	}
}

func TestCommitSHAToBytes32Hex(t *testing.T) {
	sha := "0123456789abcdef0123456789abcdef01234567"
	got, err := CommitSHAToBytes32Hex(sha)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := "0x0000000000000000000000000123456789abcdef0123456789abcdef01234567"
	if got != want {
		t.Fatalf("got %s, want %s", got, want)
	}

	if _, err := CommitSHAToBytes32Hex("not-a-sha"); err == nil {
		t.Fatal("expected error for invalid commit SHA")
	}
}

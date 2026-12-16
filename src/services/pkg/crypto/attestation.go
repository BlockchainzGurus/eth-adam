// Package crypto provides canonical SHA-256 hashing and Ed25519 signing/verification
// for analyzer attestations (AC-EXT-CERT-02).
package crypto

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	"eth-adam/services/pkg/schema"
)

// SHA256Hex computes the lowercase hex SHA-256 digest of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func canonicalAttestationPayload(a schema.AnalyzerAttestation) []byte {
	// Fixed field order with length/newline separation avoids ambiguity across encodings.
	msg := fmt.Sprintf(
		"%s\n%s\n%s\n%s\n%s\n%s\n%s",
		a.JobID,
		a.Kind,
		a.CommitSHA,
		a.SourceDigest,
		a.Verdict,
		a.ReportHashSHA256,
		a.IssuedAt.UTC().Format(time.RFC3339Nano),
	)
	return []byte(msg)
}

// SignAttestation signs a copy of att with priv and populates Signature.
func SignAttestation(att schema.AnalyzerAttestation, priv ed25519.PrivateKey) (schema.AnalyzerAttestation, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return schema.AnalyzerAttestation{}, fmt.Errorf("invalid ed25519 private key length: %d", len(priv))
	}
	payload := canonicalAttestationPayload(att)
	att.Signature = ed25519.Sign(priv, payload)
	return att, nil
}

// VerifyAttestation verifies att.Signature against pub.
func VerifyAttestation(att schema.AnalyzerAttestation, pub ed25519.PublicKey) bool {
	if len(pub) != ed25519.PublicKeySize || len(att.Signature) != ed25519.SignatureSize {
		return false
	}
	payload := canonicalAttestationPayload(att)
	return ed25519.Verify(pub, payload, att.Signature)
}

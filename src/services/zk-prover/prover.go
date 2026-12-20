package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"

	"eth-adam/services/pkg/schema"
)

const (
	defaultNotaryURL = "https://zk-notary:8443"
	zeroEVMAddress   = "0x0000000000000000000000000000000000000000"
)

var evmAddressRe = regexp.MustCompile(`^0x[0-9a-fA-F]{40}$`)

// ProverError carries an HTTP status code and public error code emitted by a Prover strategy.
type ProverError struct {
	Status  int
	Code    string
	Message string
	Err     error
}

// Error formats the prover error for internal logging and debugging.
func (e *ProverError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("%s: %s: %v", e.Code, e.Message, e.Err)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// Unwrap exposes the underlying error cause, if any.
func (e *ProverError) Unwrap() error {
	return e.Err
}

// Prover abstracts the cryptographic proof generation backend behind POST /prove.
type Prover interface {
	Prove(ctx context.Context, req schema.ProofRequest) (schema.ProofResponse, error)
}

// MockProver computes a deterministic SHA-256 binding digest for offline local development.
type MockProver struct{}

// Prove builds a deterministic mock ProofResponse bound to all public request inputs.
func (MockProver) Prove(_ context.Context, req schema.ProofRequest) (schema.ProofResponse, error) {
	bindingRaw := fmt.Sprintf(
		"%s/%s:%s:%s:%s:%s",
		req.Owner,
		req.Repo,
		req.CommitSHA,
		req.SourceDigest,
		req.CertHash,
		req.SBOMHash,
	)
	sum := sha256.Sum256([]byte(bindingRaw))
	bindingDigest := hex.EncodeToString(sum[:])
	prefixed := "0x" + bindingDigest

	return schema.ProofResponse{
		Mode: "mock",
		Attestation: map[string]any{
			"mock":           true,
			"job_id":         req.JobID,
			"commit_sha":     req.CommitSHA,
			"source_digest":  req.SourceDigest,
			"binding_digest": bindingDigest,
		},
		ProofHex:        prefixed,
		PublicInputsHex: prefixed,
		DataHashHex:     prefixed,
		ValidLocally:    true,
	}, nil
}

// TLSNotaryProver validates MPC-TLS notary configuration and reserves Track 1 2PC proving.
type TLSNotaryProver struct {
	NotaryURL     string
	NotaryAddress string
}

// Prove validates notary configuration and fails closed with 501 until Track 1 MPC-TLS lands.
func (p TLSNotaryProver) Prove(_ context.Context, _ schema.ProofRequest) (schema.ProofResponse, error) {
	notaryURL := strings.TrimSpace(p.NotaryURL)
	notaryAddr := strings.TrimSpace(p.NotaryAddress)
	if notaryURL == "" || !isValidNonZeroEVMAddress(notaryAddr) {
		return schema.ProofResponse{}, &ProverError{
			Status:  http.StatusServiceUnavailable,
			Code:    "SERVICE_UNAVAILABLE",
			Message: "ZK_NOTARY_URL e ZK_NOTARY_ADDRESS validi sono obbligatori quando ZKTLS_MODE=tlsnotary.",
		}
	}

	return schema.ProofResponse{}, &ProverError{
		Status:  http.StatusNotImplemented,
		Code:    "NOT_IMPLEMENTED",
		Message: "Modalita' tlsnotary predisposta: handshake MPC-TLS 2PC verso notary-server:v0.1.0-alpha.12 da implementare in Track 1.",
	}
}

func isValidNonZeroEVMAddress(addr string) bool {
	return evmAddressRe.MatchString(addr) && strings.ToLower(addr) != zeroEVMAddress
}

func newProver(mode, notaryURL, notaryAddress string) (Prover, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "mock":
		return MockProver{}, nil
	case "tlsnotary":
		return TLSNotaryProver{
			NotaryURL:     notaryURL,
			NotaryAddress: notaryAddress,
		}, nil
	default:
		return nil, &ProverError{
			Status:  http.StatusInternalServerError,
			Code:    "INTERNAL_ERROR",
			Message: "Unsupported ZKTLS_MODE: expected 'mock' or 'tlsnotary'.",
		}
	}
}

func newProverFromEnv() (Prover, error) {
	mode := os.Getenv("ZKTLS_MODE")
	notaryURL, ok := os.LookupEnv("ZK_NOTARY_URL")
	if !ok {
		notaryURL = defaultNotaryURL
	}
	notaryAddr := os.Getenv("ZK_NOTARY_ADDRESS")
	return newProver(mode, notaryURL, notaryAddr)
}

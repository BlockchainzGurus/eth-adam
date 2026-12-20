package main

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strings"

	apierr "eth-adam/services/pkg/errors"
	"eth-adam/services/pkg/mtls"
	"eth-adam/services/pkg/schema"
	"eth-adam/services/pkg/validate"
)

const (
	serviceName       = "zk-prover"
	maxProofBodyBytes = 32 << 10
	authPlaceholder   = "CHANGE_ME_ZK_PROVER_AUTH_KEY"
)

var (
	jobIDRe         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	githubSegmentRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
)

func isTruthy(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func requireInternalToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		expectedKey := strings.TrimSpace(os.Getenv("ZK_PROVER_AUTH_KEY"))
		requireAuth := isTruthy(os.Getenv("REQUIRE_INTERNAL_AUTH"))

		if expectedKey == "" || expectedKey == authPlaceholder {
			if requireAuth {
				apierr.WritePublic(
					w,
					http.StatusServiceUnavailable,
					"SERVICE_UNAVAILABLE",
					"ZK_PROVER_AUTH_KEY non configurata in modalita' autenticata.",
					nil,
				)
				return
			}
			next.ServeHTTP(w, r)
			return
		}

		token := r.Header.Get("X-Internal-Token")
		if subtle.ConstantTimeCompare([]byte(token), []byte(expectedKey)) != 1 {
			apierr.WritePublic(w, http.StatusForbidden, "FORBIDDEN", "Chiamante non autorizzato su zk-prover.", nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func buildProveHandler(useMTLS bool, proverFn func() (Prover, error)) http.Handler {
	handler := requireInternalToken(newProveHandler(proverFn))
	if useMTLS {
		handler = mtls.RequireClientCN([]string{"oracle"}, handler)
	}
	return handler
}

func mapDecodeError(err error, defaultMsg string) *ProverError {
	var maxBytesErr *http.MaxBytesError
	if errors.As(err, &maxBytesErr) {
		return &ProverError{
			Status:  http.StatusRequestEntityTooLarge,
			Code:    "PAYLOAD_TOO_LARGE",
			Message: "Payload della richiesta supera il limite consentito di 32 KiB.",
			Err:     err,
		}
	}
	return &ProverError{
		Status:  http.StatusBadRequest,
		Code:    "BAD_REQUEST",
		Message: defaultMsg,
		Err:     err,
	}
}

func decodeProofRequest(w http.ResponseWriter, r *http.Request) (schema.ProofRequest, *ProverError) {
	var req schema.ProofRequest
	if r.Body == nil {
		return req, &ProverError{
			Status:  http.StatusBadRequest,
			Code:    "BAD_REQUEST",
			Message: "Corpo della richiesta mancante.",
		}
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxProofBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()

	if err := dec.Decode(&req); err != nil {
		return req, mapDecodeError(err, "Payload JSON non valido.")
	}

	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return req, mapDecodeError(err, "Payload JSON contiene dati aggiuntivi non validi.")
	}
	return req, nil
}

func validateSegment(field, value string, re *regexp.Regexp) error {
	if err := validate.SafeString(value); err != nil {
		return fmt.Errorf("%s: %w", field, err)
	}
	if strings.Contains(value, "..") || strings.ContainsAny(value, `/\`) {
		return fmt.Errorf("%s contains forbidden path characters", field)
	}
	if !re.MatchString(value) {
		return fmt.Errorf("%s has invalid format", field)
	}
	return nil
}

func validateProofRequest(req schema.ProofRequest) error {
	checks := []struct {
		field string
		err   error
	}{
		{"job_id", validateSegment("job_id", req.JobID, jobIDRe)},
		{"owner", validateSegment("owner", req.Owner, githubSegmentRe)},
		{"repo", validateSegment("repo", req.Repo, githubSegmentRe)},
		{"commit_sha", validate.CommitSHA(req.CommitSHA)},
		{"source_digest", validate.SHA256Hex(req.SourceDigest)},
		{"cert_hash", validate.SHA256Hex(req.CertHash)},
		{"sbom_hash", validate.SHA256Hex(req.SBOMHash)},
	}
	for _, c := range checks {
		if c.err != nil {
			return fmt.Errorf("%s: %w", c.field, c.err)
		}
	}
	return nil
}

func writeProverError(w http.ResponseWriter, err error) {
	var pErr *ProverError
	if errors.As(err, &pErr) {
		apierr.WritePublic(w, pErr.Status, pErr.Code, pErr.Message, pErr.Err)
		return
	}
	apierr.WritePublic(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Errore interno del servizio zk-prover.", err)
}

func newProveHandler(proverFn func() (Prover, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		req, decodeErr := decodeProofRequest(w, r)
		if decodeErr != nil {
			writeProverError(w, decodeErr)
			return
		}
		if err := validateProofRequest(req); err != nil {
			apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Campi della richiesta di prova non validi.", err)
			return
		}

		prover, err := proverFn()
		if err != nil {
			writeProverError(w, err)
			return
		}
		resp, err := prover.Prove(r.Context(), req)
		if err != nil {
			writeProverError(w, err)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(resp)
	}
}

func main() {
	addr := mtls.EnvOrDefault("SERVICE_ADDR", ":8443")
	useMTLS := os.Getenv("TLS_CERT_DIR") != ""

	mux := http.NewServeMux()
	mux.Handle("POST /prove", buildProveHandler(useMTLS, newProverFromEnv))

	if err := mtls.ServeService(serviceName, addr, useMTLS, mux); err != nil {
		log.Fatalf("zk-prover exited: %v", err)
	}
}

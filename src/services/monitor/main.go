package main

import (
	"crypto/ed25519"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"time"

	apierr "eth-adam/services/pkg/errors"
	"eth-adam/services/pkg/mtls"
	"eth-adam/services/pkg/schema"
)

func main() {
	addr := mtls.EnvOrDefault("SERVICE_ADDR", ":8443")
	useMTLS := os.Getenv("TLS_CERT_DIR") != ""

	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/monitor/enforce", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Job          schema.AnalysisJob           `json:"job"`
			Attestations []schema.AnalyzerAttestation `json:"attestations"`
			Proof        schema.ProofArtifact         `json:"proof"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512<<10)).Decode(&req); err != nil {
			apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Payload non valido.", err)
			return
		}

		// TODO: caricare le chiavi pubbliche Ed25519 da KEYS_DIR e inviare la tx registerCertificate su Besu se Safety OK.
		pubKeys := map[schema.AnalyzerKind]ed25519.PublicKey{}
		if err := EnforceSafety(req.Job, req.Attestations, req.Proof, pubKeys, time.Now().UTC()); err != nil {
			apierr.WritePublic(w, http.StatusPreconditionFailed, "SAFETY_VIOLATION", err.Error(), err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"decision": "ALLOW_ANCHOR"})
	})

	if err := mtls.ServeService("monitor", addr, useMTLS, mux); err != nil {
		log.Fatalf("monitor exited: %v", err)
	}
}

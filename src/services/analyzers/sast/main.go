package main

import (
	"log"
	"net/http"

	apierr "eth-adam/services/pkg/errors"
	"eth-adam/services/pkg/mtls"
)

func main() {
	addr := mtls.EnvOrDefault("SERVICE_ADDR", ":8443")
	useMTLS, err := mtls.RequireMTLSOrDevOverride()
	if err != nil {
		log.Fatalf("sast-analyzer: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/analyze/sast", func(w http.ResponseWriter, _ *http.Request) {
		// TODO: eseguire `semgrep --disable-nosem --json` e `bandit -r --ignore-nosec -f json` (AC-INT-CERT-02)
		// su snapshot RO e firmare AnalyzerAttestation con Ed25519 (AC-EXT-CERT-02).
		apierr.WritePublic(w, http.StatusNotImplemented, "NOT_IMPLEMENTED", "Analizzatore SAST in fase di completamento.", nil)
	})

	if err := mtls.ServeService("sast-analyzer", addr, useMTLS, mux); err != nil {
		log.Fatalf("sast-analyzer exited: %v", err)
	}
}

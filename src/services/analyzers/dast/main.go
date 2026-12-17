package main

import (
	"log"
	"net/http"
	"os"

	apierr "eth-adam/services/pkg/errors"
	"eth-adam/services/pkg/mtls"
)

func main() {
	addr := mtls.EnvOrDefault("SERVICE_ADDR", ":8443")
	useMTLS := os.Getenv("TLS_CERT_DIR") != ""

	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/analyze/dast", func(w http.ResponseWriter, _ *http.Request) {
		// TODO: perimetro v1: avviare webapp target Python tramite sidecar dast-target (DAST_TARGET_URL) su dast-sandbox-net,
		// eseguire OWASP ZAP baseline/API scan contro DAST_TARGET_APP_URL, fermare la sandbox (/v1/sandbox/stop)
		// e firmare AnalyzerAttestation con Ed25519 (se il repo non e' una webapp Python avviabile -> verdict ERROR o N/A documentato).
		apierr.WritePublic(w, http.StatusNotImplemented, "NOT_IMPLEMENTED", "Analizzatore DAST in fase di completamento.", nil)
	})

	if err := mtls.ServeService("dast-analyzer", addr, useMTLS, mux); err != nil {
		log.Fatalf("dast-analyzer exited: %v", err)
	}
}

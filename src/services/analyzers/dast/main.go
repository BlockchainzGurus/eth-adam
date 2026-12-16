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
		// TODO: perimetro v1: avviare webapp target Python (Flask/FastAPI/ecc.) in sandbox effimera su dast-sandbox-net,
		// eseguire OWASP ZAP baseline/API scan e firmare AnalyzerAttestation con Ed25519.
		apierr.WritePublic(w, http.StatusNotImplemented, "NOT_IMPLEMENTED", "Analizzatore DAST in fase di completamento.", nil)
	})

	if err := mtls.ServeService("dast-analyzer", addr, useMTLS, mux); err != nil {
		log.Fatalf("dast-analyzer exited: %v", err)
	}
}

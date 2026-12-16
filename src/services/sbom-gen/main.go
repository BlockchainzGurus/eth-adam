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
	mux.HandleFunc("POST /v1/sbom/generate", func(w http.ResponseWriter, _ *http.Request) {
		// TODO: eseguire Syft/Trivy su snapshot RO, generare CycloneDX JSON,
		// e lanciare vendored-code SHA-256 detector (AC-INT-SBOM-01).
		apierr.WritePublic(w, http.StatusNotImplemented, "NOT_IMPLEMENTED", "Generatore SBOM in fase di completamento.", nil)
	})

	if err := mtls.ServeService("sbom-gen", addr, useMTLS, mux); err != nil {
		log.Fatalf("sbom-gen exited: %v", err)
	}
}

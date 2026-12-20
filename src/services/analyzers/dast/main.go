package main

import (
	"context"
	"log"
	"net/http"

	apierr "eth-adam/services/pkg/errors"
	"eth-adam/services/pkg/mtls"
)

// serializeDAST garantisce che un solo job alla volta acceda al sidecar singolo dast-target (:8081/:8000),
// accodando in ordine FIFO eventuali job concorrenti entro la scadenza del contesto HTTP.
func serializeDAST(sem chan struct{}, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
			next(w, r)
		case <-r.Context().Done():
			err := r.Context().Err()
			if err == context.DeadlineExceeded {
				apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Timeout in coda per la sandbox DAST.", err)
				return
			}
			apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Richiesta DAST annullata prima dell'acquisizione sandbox.", err)
		}
	}
}

func guardVerifierCaller(useMTLS bool, next http.HandlerFunc) http.Handler {
	if useMTLS {
		return mtls.RequireClientCN([]string{"verifier"}, next)
	}
	return next
}

func main() {
	addr := mtls.EnvOrDefault("SERVICE_ADDR", ":8443")
	useMTLS, err := mtls.RequireMTLSOrDevOverride()
	if err != nil {
		log.Fatalf("dast-analyzer: %v", err)
	}
	// Semaforo a singolo slot: evita race condition sul container fisso dast-target.
	sandboxSem := make(chan struct{}, 1)

	dastHandler := serializeDAST(sandboxSem, func(w http.ResponseWriter, _ *http.Request) {
		// TODO: perimetro v1: avviare webapp target Python tramite sidecar dast-target (DAST_TARGET_URL) su dast-sandbox-net,
		// eseguire OWASP ZAP baseline/API scan contro DAST_TARGET_APP_URL, fermare sempre la sandbox in defer (/v1/sandbox/stop)
		// e firmare AnalyzerAttestation con Ed25519 (se il repo non e' una webapp Python avviabile -> verdict ERROR o N/A documentato).
		apierr.WritePublic(w, http.StatusNotImplemented, "NOT_IMPLEMENTED", "Analizzatore DAST in fase di completamento.", nil)
	})

	mux := http.NewServeMux()
	mux.Handle("POST /v1/analyze/dast", guardVerifierCaller(useMTLS, dastHandler))

	if err := mtls.ServeService("dast-analyzer", addr, useMTLS, mux); err != nil {
		log.Fatalf("dast-analyzer exited: %v", err)
	}
}

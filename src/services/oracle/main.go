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
	mux.HandleFunc("POST /v1/oracle/attest", func(w http.ResponseWriter, _ *http.Request) {
		// TODO:
		// 1) Verificare le firme Ed25519 delle 3 attestazioni (SAST+DAST+LLM) e coerenza sourceDigest/commitSHA (AC-EXT-CERT-02, AC-INT-CERT-01).
		// 2) Chiamare zk-prover (/prove) per generare la prova zkTLS (ZKTLS_MODE=mock|primus).
		// 3) Salvare sboms, certificates (con raw_json BYTEA e metadata JSONB) e aggiornamento jobs in certificate-db (PostgreSQL 19) in un'unica transazione ACID via pgx/v5.
		// 4) Sottomettere al Runtime Enforcement Monitor per la transazione su Hyperledger Besu.
		apierr.WritePublic(w, http.StatusNotImplemented, "NOT_IMPLEMENTED", "Off-Chain Oracle in fase di completamento.", nil)
	})

	if err := mtls.ServeService("oracle", addr, useMTLS, mux); err != nil {
		log.Fatalf("oracle exited: %v", err)
	}
}

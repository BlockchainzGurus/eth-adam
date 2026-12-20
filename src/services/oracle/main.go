package main

import (
	"log"
	"net/http"
	"os"

	apierr "eth-adam/services/pkg/errors"
	"eth-adam/services/pkg/mtls"
)

func guardCallers(useMTLS bool, allowedCNs []string, next http.HandlerFunc) http.Handler {
	if useMTLS {
		return mtls.RequireClientCN(allowedCNs, next)
	}
	return next
}

func notImplementedHandler(msg string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		apierr.WritePublic(w, http.StatusNotImplemented, "NOT_IMPLEMENTED", msg, nil)
	}
}

func main() {
	addr := mtls.EnvOrDefault("SERVICE_ADDR", ":8443")
	useMTLS := os.Getenv("TLS_CERT_DIR") != ""

	// TODO: avviare background watchdog/reaper su certificate-db via pgx/v5 per:
	// - scadenza AWAITING_CONFIRMATION -> REJECTED oltre CONFIRMATION_TTL;
	// - EnforceGuarantee -> REJECTED oltre MONITOR_ANALYSIS_TIMEOUT;
	// - CERTIFIED -> EXPIRED quando NOW() >= expires_at.

	mux := http.NewServeMux()

	// Lifecycle jobs (verifier crea/aggiorna; gateway/verifier leggono)
	mux.Handle("POST /v1/jobs", guardCallers(useMTLS, []string{"verifier"},
		notImplementedHandler("Creazione job su Certificate DB in fase di completamento.")))
	mux.Handle("PATCH /v1/jobs/{jobId}", guardCallers(useMTLS, []string{"verifier"},
		notImplementedHandler("Aggiornamento stato job in fase di completamento.")))
	mux.Handle("GET /v1/jobs", guardCallers(useMTLS, []string{"gateway"},
		notImplementedHandler("Lista paginata job in fase di completamento.")))
	mux.Handle("GET /v1/jobs/{jobId}", guardCallers(useMTLS, []string{"gateway", "verifier"},
		notImplementedHandler("Lettura dettaglio job in fase di completamento.")))

	// Sincronizzazione versioni analizzatori e bundle read-only per MPC-TLS (zk-prover)
	mux.Handle("POST /v1/oracle/analyzers/sync", guardCallers(useMTLS, []string{"verifier"},
		notImplementedHandler("Sincronizzazione versioni analizzatori e notifiche in fase di completamento.")))
	mux.Handle("GET /v1/oracle/jobs/{jobId}/verification-bundle", guardCallers(useMTLS, []string{"zk-prover"},
		notImplementedHandler("Lettura bundle di verifica per zk-prover in fase di completamento.")))

	// Attestazione finale e ancoraggio tramite zk-prover + monitor
	mux.Handle("POST /v1/oracle/attest", guardCallers(useMTLS, []string{"verifier"}, func(w http.ResponseWriter, _ *http.Request) {
		// TODO:
		// 1) Verificare le firme Ed25519 delle 3 attestazioni (SAST+DAST+LLM) e coerenza sourceDigest/commitSHA (AC-EXT-CERT-02, AC-INT-CERT-01).
		// 2) Costruire CertificateDocument canonico e chiamare zk-prover (/prove) per generare la prova zkTLS.
		// 3) Salvare analyzer_attestations, sboms (ON CONFLICT DO NOTHING), certificates (raw_json BYTEA + metadata JSONB)
		//    e aggiornamento jobs in certificate-db (PostgreSQL 19) in un'unica transazione ACID via pgx/v5.
		// 4) Sottomettere a monitor (/v1/monitor/enforce) per registerCertificate() su Hyperledger Besu e aggiornare tx_hash.
		apierr.WritePublic(w, http.StatusNotImplemented, "NOT_IMPLEMENTED", "Off-Chain Oracle in fase di completamento.", nil)
	}))

	// Lettura pubblica (per utenti autenticati DEVELOPER/REQUESTER) e revoca (solo DEVELOPER proprietario)
	mux.Handle("GET /v1/certificates", guardCallers(useMTLS, []string{"gateway"},
		notImplementedHandler("Ricerca certificati in fase di completamento.")))
	mux.Handle("GET /v1/certificates/lookup", guardCallers(useMTLS, []string{"gateway"},
		notImplementedHandler("Lookup fuori banda certificato per repoUrl e commitSha in fase di completamento.")))
	mux.Handle("GET /v1/certificates/{certHash}", guardCallers(useMTLS, []string{"gateway"},
		notImplementedHandler("Download CertificateDocument canonico in fase di completamento.")))
	mux.Handle("GET /v1/certificates/{certHash}/metadata", guardCallers(useMTLS, []string{"gateway"},
		notImplementedHandler("Lettura metadati CertificateSummary in fase di completamento.")))
	mux.Handle("GET /v1/certificates/{certHash}/sbom", guardCallers(useMTLS, []string{"gateway"},
		notImplementedHandler("Download SBOM CycloneDX canonica in fase di completamento.")))
	mux.Handle("POST /v1/certificates/{certHash}/revoke", guardCallers(useMTLS, []string{"gateway"},
		notImplementedHandler("Revoca certificato via monitor + DB in fase di completamento.")))

	// Notifiche in-app ri-verifica (solo DEVELOPER proprietario tramite gateway)
	mux.Handle("GET /v1/notifications", guardCallers(useMTLS, []string{"gateway"},
		notImplementedHandler("Lista notifiche in-app in fase di completamento.")))
	mux.Handle("POST /v1/notifications/{notificationId}/read", guardCallers(useMTLS, []string{"gateway"},
		notImplementedHandler("Conferma lettura notifica in-app in fase di completamento.")))

	if err := mtls.ServeService("oracle", addr, useMTLS, mux); err != nil {
		log.Fatalf("oracle exited: %v", err)
	}
}

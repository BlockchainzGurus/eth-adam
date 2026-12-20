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

// bundleRoute è l'unica rotta del listener TLS 1.2 dedicato a zk-prover (:8444). Non è registrata su :8443.
const bundleRoute = "GET /v1/oracle/jobs/{jobId}/verification-bundle"

// newBundleServer costruisce il listener mTLS TLS 1.2 (solo CN=zk-prover) che serve unicamente il bundle di
// verifica al motore MPC-TLS di zk-prover, che non parla TLS 1.3.
func newBundleServer(certDir string) (*http.Server, error) {
	addr := mtls.EnvOrDefault("ORACLE_BUNDLE_TLS12_ADDR", ":8444")
	return mtls.NewBundleServer(addr, certDir, "oracle", []string{"zk-prover"}, bundleRoute,
		notImplementedHandler("Lettura bundle di verifica per zk-prover in fase di completamento."))
}

func main() {
	addr := mtls.EnvOrDefault("SERVICE_ADDR", ":8443")
	useMTLS, err := mtls.RequireMTLSOrDevOverride()
	if err != nil {
		log.Fatalf("oracle: %v", err)
	}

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

	// Sincronizzazione versioni analizzatori. Il bundle di verifica per zk-prover NON è su :8443: vive solo
	// sul listener TLS 1.2 dedicato (newBundleServer).
	mux.Handle("POST /v1/oracle/analyzers/sync", guardCallers(useMTLS, []string{"verifier"},
		notImplementedHandler("Sincronizzazione versioni analizzatori e notifiche in fase di completamento.")))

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

	// Fail-closed in sviluppo: con ALLOW_INSECURE_DEV_HTTP=true e senza TLS_CERT_DIR il listener :8444 NON viene
	// avviato (e la rotta non esiste su :8443), così il bundle non viene mai servito in chiaro.
	var bundleSrv *http.Server
	if useMTLS {
		bundleSrv, err = newBundleServer(os.Getenv("TLS_CERT_DIR"))
		if err != nil {
			log.Fatalf("oracle: bundle listener: %v", err)
		}
	} else {
		log.Print("[oracle] bundle listener disabled: no mTLS, the verification bundle is never served in plaintext")
	}

	// Se uno dei due listener termina, ServeServiceWithBundle ritorna un errore e il processo esce.
	if err := mtls.ServeServiceWithBundle("oracle", addr, useMTLS, mux, bundleSrv); err != nil {
		log.Fatalf("oracle exited: %v", err)
	}
}

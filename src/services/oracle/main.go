package main

import (
	"context"
	"crypto/ed25519"
	"log"
	"net/http"
	"os"
	"time"

	"eth-adam/services/pkg/mtls"
	"eth-adam/services/pkg/schema"
)

type oracleServer struct {
	cfg     oracleConfig
	store   certStore
	pubKeys map[schema.AnalyzerKind]ed25519.PublicKey
	bundles *bundleCache
	prover  zkProverClient
	monitor monitorClient
	nowFn   func() time.Time
}

func (s *oracleServer) now() time.Time {
	if s.nowFn != nil {
		return s.nowFn().UTC()
	}
	return time.Now().UTC()
}

func guardCallers(useMTLS bool, allowedCNs []string, next http.HandlerFunc) http.Handler {
	if useMTLS {
		return mtls.RequireClientCN(allowedCNs, next)
	}
	return next
}

// bundleRoute è l'unica rotta del listener TLS 1.2 dedicato a zk-prover (:8444). Non è registrata su :8443.
const bundleRoute = "GET /v1/oracle/jobs/{jobId}/verification-bundle"

// newBundleServer costruisce il listener mTLS TLS 1.2 (solo CN=zk-prover) che serve unicamente il bundle di
// verifica al motore MPC-TLS di zk-prover, che non parla TLS 1.3.
func newBundleServer(addr, certDir string, handler http.Handler) (*http.Server, error) {
	return mtls.NewBundleServer(addr, certDir, "oracle", []string{"zk-prover"}, bundleRoute, handler)
}

func newOracleMux(useMTLS bool, srv *oracleServer) *http.ServeMux {
	mux := http.NewServeMux()

	// Lifecycle jobs (verifier crea/aggiorna; gateway/verifier leggono)
	mux.Handle("POST /v1/jobs", guardCallers(useMTLS, []string{"verifier"}, srv.handleCreateJob))
	mux.Handle("PATCH /v1/jobs/{jobId}", guardCallers(useMTLS, []string{"verifier"}, srv.handleUpdateJob))
	mux.Handle("GET /v1/jobs", guardCallers(useMTLS, []string{"gateway"}, srv.handleListJobs))
	mux.Handle("GET /v1/jobs/{jobId}", guardCallers(useMTLS, []string{"gateway", "verifier"}, srv.handleGetJob))

	// Sincronizzazione versioni analizzatori. Il bundle di verifica per zk-prover NON è su :8443:
	// vive solo sul listener TLS 1.2 dedicato (newBundleServer).
	mux.Handle("POST /v1/oracle/analyzers/sync", guardCallers(useMTLS, []string{"verifier"}, srv.handleSyncAnalyzers))

	// Attestazione finale e ancoraggio tramite zk-prover + monitor
	mux.Handle("POST /v1/oracle/attest", guardCallers(useMTLS, []string{"verifier"}, srv.handleAttest))

	// Lettura pubblica (per utenti autenticati DEVELOPER/REQUESTER) e revoca (solo DEVELOPER proprietario)
	mux.Handle("GET /v1/certificates", guardCallers(useMTLS, []string{"gateway"}, srv.handleListCertificates))
	mux.Handle("GET /v1/certificates/lookup", guardCallers(useMTLS, []string{"gateway"}, srv.handleLookupCertificate))
	mux.Handle("GET /v1/certificates/{certHash}", guardCallers(useMTLS, []string{"gateway"}, srv.handleDownloadCertificateRaw))
	mux.Handle("GET /v1/certificates/{certHash}/metadata", guardCallers(useMTLS, []string{"gateway"}, srv.handleGetCertificateMetadata))
	mux.Handle("GET /v1/certificates/{certHash}/sbom", guardCallers(useMTLS, []string{"gateway"}, srv.handleDownloadCertificateSBOM))
	mux.Handle("POST /v1/certificates/{certHash}/revoke", guardCallers(useMTLS, []string{"gateway"}, srv.handleRevokeCertificate))

	// Notifiche in-app ri-verifica (solo DEVELOPER proprietario tramite gateway)
	mux.Handle("GET /v1/notifications", guardCallers(useMTLS, []string{"gateway"}, srv.handleListNotifications))
	mux.Handle("POST /v1/notifications/{notificationId}/read", guardCallers(useMTLS, []string{"gateway"}, srv.handleMarkNotificationRead))

	return mux
}

func main() {
	useMTLS, err := mtls.RequireMTLSOrDevOverride()
	if err != nil {
		log.Fatalf("oracle: %v", err)
	}
	cfg, err := loadOracleConfig(useMTLS)
	if err != nil {
		log.Fatalf("oracle: invalid config: %v", err)
	}

	var pubKeys map[schema.AnalyzerKind]ed25519.PublicKey
	if useMTLS || cfg.KeysDir != "" {
		pubKeys, err = loadAnalyzerPublicKeys(cfg.KeysDir)
		if err != nil {
			log.Fatalf("oracle: load analyzer keys: %v", err)
		}
	}

	certDir := os.Getenv("TLS_CERT_DIR")
	proverHTTP, err := newInternalHTTPClient(useMTLS, certDir, defaultProverTimeout)
	if err != nil {
		log.Fatalf("oracle: init zk-prover client: %v", err)
	}
	monitorHTTP, err := newInternalHTTPClient(useMTLS, certDir, defaultMonitorTimeout)
	if err != nil {
		log.Fatalf("oracle: init monitor client: %v", err)
	}

	dbCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	store, err := newPGStore(dbCtx, cfg.DatabaseURL, cfg.DBMaxConns)
	cancel()
	if err != nil {
		log.Fatalf("oracle: connect certificate-db: %v", err)
	}

	srv := &oracleServer{
		cfg:     cfg,
		store:   store,
		pubKeys: pubKeys,
		bundles: newBundleCache(),
		prover:  newHTTPZKProverClient(cfg.ZKProverURL, proverHTTP),
		monitor: newHTTPMonitorClient(cfg.MonitorURL, monitorHTTP),
	}
	mux := newOracleMux(useMTLS, srv)

	backgroundCtx, cancelBackground := context.WithCancel(context.Background())
	watchdogDone := startWatchdog(backgroundCtx, store, defaultWatchdogInterval, cfg.AnalysisTimeout, nil)
	reconcilerDone := startReconciler(backgroundCtx, srv, defaultWatchdogInterval)
	closeStore := func() {
		cancelBackground()
		<-watchdogDone
		<-reconcilerDone
		store.Close()
	}

	// Fail-closed in sviluppo: con ALLOW_INSECURE_DEV_HTTP=true e senza TLS_CERT_DIR il listener :8444 NON viene
	// avviato (e la rotta non esiste su :8443), così il bundle non viene mai servito in chiaro.
	var bundleSrv *http.Server
	if useMTLS {
		bundleSrv, err = newBundleServer(cfg.BundleAddr, certDir, http.HandlerFunc(srv.handleGetVerificationBundle))
		if err != nil {
			closeStore()
			log.Fatalf("oracle: bundle listener: %v", err)
		}
	} else {
		log.Print("[oracle] bundle listener disabled: no mTLS, the verification bundle is never served in plaintext")
	}

	// Se uno dei due listener termina, ServeServiceWithBundle ritorna un errore e il processo esce.
	serveErr := mtls.ServeServiceWithBundle("oracle", cfg.ServiceAddr, useMTLS, mux, bundleSrv)
	closeStore()
	if serveErr != nil {
		log.Fatalf("oracle exited: %v", serveErr)
	}
}

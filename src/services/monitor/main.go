package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	apierr "eth-adam/services/pkg/errors"
	"eth-adam/services/pkg/mtls"
	"eth-adam/services/pkg/schema"
	"eth-adam/services/pkg/validate"
)

const (
	zeroEVMAddress         = "0x0000000000000000000000000000000000000000"
	defaultAnalysisTimeout = 900 * time.Second
	defaultBesuPrimaryURL  = "http://besu-node-1:8545"
)

type chainSubmitter interface {
	RegisterCertificate(
		ctx context.Context,
		req schema.MonitorEnforceRequest,
	) (string, error)
	RevokeCertificate(
		ctx context.Context,
		certHash, reason string,
	) (string, error)
	CertificateStatus(
		ctx context.Context,
		certHash string,
	) (schema.MonitorCertificateStatus, error)
}

type monitorServer struct {
	pubKeys         map[schema.AnalyzerKind]ed25519.PublicKey
	analysisTimeout time.Duration
	chain           chainSubmitter
	nowFn           func() time.Time
}

func resolveRegistryAddress() string {
	addr := strings.TrimSpace(os.Getenv("CERTIFICATE_REGISTRY_ADDRESS"))
	if addr != "" && addr != zeroEVMAddress {
		return addr
	}
	addrFile := strings.TrimSpace(os.Getenv("CERTIFICATE_REGISTRY_ADDRESS_FILE"))
	if addrFile == "" {
		return zeroEVMAddress
	}
	//nolint:gosec // G304,G703: operator-configured file path, never user input.
	raw, err := os.ReadFile(addrFile)
	if err != nil {
		return zeroEVMAddress
	}
	if fileAddr := strings.TrimSpace(string(raw)); fileAddr != "" {
		return fileAddr
	}
	return zeroEVMAddress
}

func resolveRPCURL(envName, fallbackDefault string, required bool) (string, error) {
	raw := strings.TrimSpace(os.Getenv(envName))
	if raw == "" {
		raw = fallbackDefault
	}
	if raw == "" {
		if required {
			return "", errors.New(envName + " must be set")
		}
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", errors.New(envName + " must be a valid http(s) URL")
	}
	return u.String(), nil
}

func resolveAnalysisTimeout() time.Duration {
	raw := strings.TrimSpace(os.Getenv("MONITOR_ANALYSIS_TIMEOUT"))
	if raw == "" {
		return defaultAnalysisTimeout
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return defaultAnalysisTimeout
	}
	return d
}

func guardOracleCaller(useMTLS bool, next http.HandlerFunc) http.Handler {
	if useMTLS {
		return mtls.RequireClientCN([]string{"oracle"}, next)
	}
	return next
}

// decodeStrict accepts exactly one JSON value with no unknown fields.
func decodeStrict(r io.Reader, v any) error {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("unexpected data after the JSON value")
	}
	return nil
}

func (s *monitorServer) now() time.Time {
	if s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now().UTC()
}

func (s *monitorServer) handleEnforce(w http.ResponseWriter, r *http.Request) {
	var req schema.MonitorEnforceRequest
	limited := http.MaxBytesReader(w, r.Body, 512<<10)
	if err := decodeStrict(limited, &req); err != nil {
		apierr.WritePublic(
			w, http.StatusBadRequest, "BAD_REQUEST",
			"Payload non valido.", err,
		)
		return
	}

	now := s.now()
	if err := EnforceSafety(req, s.pubKeys, now); err != nil {
		apierr.WritePublic(
			w, http.StatusPreconditionFailed, "SAFETY_VIOLATION",
			err.Error(), err,
		)
		return
	}
	if EnforceGuarantee(req.Job, now, s.analysisTimeout) == schema.StateRejected {
		apierr.WritePublic(
			w, http.StatusPreconditionFailed, "SAFETY_VIOLATION",
			"Timeout analisi superato: ancoraggio bloccato.", nil,
		)
		return
	}

	txHash, err := s.chain.RegisterCertificate(r.Context(), req)
	if err != nil {
		apierr.WritePublic(
			w, http.StatusBadGateway, "UPSTREAM_ERROR",
			"Impossibile registrare il certificato su blockchain.", err,
		)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"decision":       "ALLOW_ANCHOR",
		"certHashSha256": req.CertHashSHA256,
		"sbomHashSha256": req.SBOMHashSHA256,
		"txHash":         txHash,
	})
}

func (s *monitorServer) handleRevoke(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CertHash  string `json:"certHash"`
		Reason    string `json:"reason"`
		RevokedBy string `json:"revokedBy"`
	}
	limited := http.MaxBytesReader(w, r.Body, 32<<10)
	if err := decodeStrict(limited, &req); err != nil {
		apierr.WritePublic(
			w, http.StatusBadRequest, "BAD_REQUEST",
			"Payload non valido.", err,
		)
		return
	}
	if err := validate.SHA256Hex(req.CertHash); err != nil {
		apierr.WritePublic(
			w, http.StatusBadRequest, "BAD_REQUEST",
			"certHash non valido.", err,
		)
		return
	}
	reasonLen := utf8.RuneCountInString(req.Reason)
	if err := validate.SafeString(req.Reason); err != nil || reasonLen < 3 || reasonLen > 200 {
		apierr.WritePublic(
			w, http.StatusBadRequest, "UNSAFE_INPUT",
			"Motivo di revoca non valido.", err,
		)
		return
	}
	if err := validate.SafeString(req.RevokedBy); err != nil {
		apierr.WritePublic(
			w, http.StatusBadRequest, "UNSAFE_INPUT",
			"Identificativo revocatore non valido.", err,
		)
		return
	}

	txHash, err := s.chain.RevokeCertificate(r.Context(), req.CertHash, req.Reason)
	if err != nil {
		apierr.WritePublic(
			w, http.StatusBadGateway, "UPSTREAM_ERROR",
			"Impossibile revocare il certificato su blockchain.", err,
		)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"revoked": true,
		"txHash":  txHash,
	})
}

func (s *monitorServer) handleCertificateStatus(w http.ResponseWriter, r *http.Request) {
	certHash := r.PathValue("certHash")
	if err := validate.SHA256Hex(certHash); err != nil {
		apierr.WritePublic(
			w, http.StatusBadRequest, "BAD_REQUEST",
			"certHash non valido.", err,
		)
		return
	}

	status, err := s.chain.CertificateStatus(r.Context(), certHash)
	if err != nil {
		apierr.WritePublic(
			w, http.StatusBadGateway, "UPSTREAM_ERROR",
			"Impossibile leggere il certificato su blockchain.", err,
		)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(status)
}

func newMonitorMux(useMTLS bool, srv *monitorServer) *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle(
		"POST /v1/monitor/enforce",
		guardOracleCaller(useMTLS, srv.handleEnforce),
	)
	mux.Handle(
		"POST /v1/monitor/revoke",
		guardOracleCaller(useMTLS, srv.handleRevoke),
	)
	mux.Handle(
		"GET /v1/monitor/certificates/{certHash}",
		guardOracleCaller(useMTLS, srv.handleCertificateStatus),
	)
	return mux
}

func main() {
	addr := mtls.EnvOrDefault("SERVICE_ADDR", ":8443")
	useMTLS, err := mtls.RequireMTLSOrDevOverride()
	if err != nil {
		log.Fatalf("monitor: %v", err)
	}

	pubKeys, err := loadAnalyzerPublicKeys(os.Getenv("KEYS_DIR"))
	if err != nil {
		log.Fatalf("monitor: load analyzer keys: %v", err)
	}

	registryAddr := resolveRegistryAddress()
	if registryAddr == zeroEVMAddress {
		log.Fatal("monitor: CERTIFICATE_REGISTRY_ADDRESS is not configured")
	}
	log.Printf("[monitor] CertificateRegistry target address: %s", registryAddr)

	rpcPrimaryURL, err := resolveRPCURL("BESU_RPC_URL", defaultBesuPrimaryURL, true)
	if err != nil {
		log.Fatalf("monitor: invalid BESU_RPC_URL: %v", err)
	}
	rpcFallbackURL, err := resolveRPCURL("BESU_RPC_FALLBACK_URL", "", false)
	if err != nil {
		log.Fatalf("monitor: invalid BESU_RPC_FALLBACK_URL: %v", err)
	}
	if rpcFallbackURL != "" {
		log.Print("[monitor] Besu RPC fallback configured")
	}

	chainClient, err := newBesuChainClient(context.Background(), besuConfig{
		PrimaryURL:    rpcPrimaryURL,
		FallbackURL:   rpcFallbackURL,
		RegistryAddr:  registryAddr,
		OraclePrivKey: os.Getenv("ORACLE_SIGNER_PRIVATE_KEY"),
		RevokerKey:    os.Getenv("REVOKER_SIGNER_PRIVATE_KEY"),
	})
	if err != nil {
		log.Fatalf("monitor: init Besu client: %v", err)
	}

	srv := &monitorServer{
		pubKeys:         pubKeys,
		analysisTimeout: resolveAnalysisTimeout(),
		chain:           chainClient,
	}
	mux := newMonitorMux(useMTLS, srv)

	err = mtls.ServeService("monitor", addr, useMTLS, mux)
	chainClient.Close()
	if err != nil {
		log.Fatalf("monitor exited: %v", err)
	}
}

package main

import (
	"crypto/ed25519"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	apierr "eth-adam/services/pkg/errors"
	"eth-adam/services/pkg/mtls"
	"eth-adam/services/pkg/schema"
	"eth-adam/services/pkg/validate"
)

const zeroEVMAddress = "0x0000000000000000000000000000000000000000"

func resolveRegistryAddress() string {
	if addr := strings.TrimSpace(os.Getenv("CERTIFICATE_REGISTRY_ADDRESS")); addr != "" && addr != zeroEVMAddress {
		return addr
	}
	addrFile := strings.TrimSpace(os.Getenv("CERTIFICATE_REGISTRY_ADDRESS_FILE"))
	if addrFile == "" {
		return zeroEVMAddress
	}
	//nolint:gosec // G304: path is strictly configured by container operator environment, never user input.
	raw, err := os.ReadFile(addrFile)
	if err != nil {
		return zeroEVMAddress
	}
	if addr := strings.TrimSpace(string(raw)); addr != "" {
		return addr
	}
	return zeroEVMAddress
}

func guardOracleCaller(useMTLS bool, next http.HandlerFunc) http.Handler {
	if useMTLS {
		return mtls.RequireClientCN([]string{"oracle"}, next)
	}
	return next
}

func handleEnforce(w http.ResponseWriter, r *http.Request) {
	var req schema.MonitorEnforceRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512<<10)).Decode(&req); err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Payload non valido.", err)
		return
	}

	// TODO: caricare le chiavi pubbliche Ed25519 da KEYS_DIR e inviare la tx registerCertificate
	// (con req.CertHashSHA256, req.SBOMHashSHA256, commitHash, req.Job.SourceDigestSHA256)
	// su Besu tramite ORACLE_SIGNER_PRIVATE_KEY se Safety OK.
	pubKeys := map[schema.AnalyzerKind]ed25519.PublicKey{}
	if err := EnforceSafety(req, pubKeys, time.Now().UTC()); err != nil {
		apierr.WritePublic(w, http.StatusPreconditionFailed, "SAFETY_VIOLATION", err.Error(), err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"decision":       "ALLOW_ANCHOR",
		"certHashSha256": req.CertHashSHA256,
		"sbomHashSha256": req.SBOMHashSHA256,
	})
}

func handleRevoke(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CertHash  string `json:"certHash"`
		Reason    string `json:"reason"`
		RevokedBy string `json:"revokedBy"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&req); err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Payload non valido.", err)
		return
	}
	if err := validate.SHA256Hex(req.CertHash); err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "certHash non valido.", err)
		return
	}
	if err := validate.SafeString(req.Reason); err != nil || len(req.Reason) < 3 || len(req.Reason) > 200 {
		apierr.WritePublic(w, http.StatusBadRequest, "UNSAFE_INPUT", "Motivo di revoca non valido.", err)
		return
	}

	// TODO: inviare transazione revokeCertificate(certHash, reason) su CertificateRegistry.sol
	// usando REVOKER_SIGNER_PRIVATE_KEY (REVOKER_ROLE) e restituire { revoked: true, txHash: "0x..." }.
	apierr.WritePublic(w, http.StatusNotImplemented, "NOT_IMPLEMENTED", "Revoca on-chain nel Monitor in fase di completamento.", nil)
}

func main() {
	addr := mtls.EnvOrDefault("SERVICE_ADDR", ":8443")
	useMTLS := os.Getenv("TLS_CERT_DIR") != ""
	registryAddr := resolveRegistryAddress()
	log.Printf("[monitor] CertificateRegistry target address: %s", registryAddr)

	mux := http.NewServeMux()
	mux.Handle("POST /v1/monitor/enforce", guardOracleCaller(useMTLS, handleEnforce))
	mux.Handle("POST /v1/monitor/revoke", guardOracleCaller(useMTLS, handleRevoke))

	if err := mtls.ServeService("monitor", addr, useMTLS, mux); err != nil {
		log.Fatalf("monitor exited: %v", err)
	}
}

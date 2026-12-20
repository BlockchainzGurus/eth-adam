package main

import (
	"encoding/json"
	"log"
	"net/http"

	apierr "eth-adam/services/pkg/errors"
	"eth-adam/services/pkg/mtls"
	"eth-adam/services/pkg/validate"
)

func main() {
	addr := mtls.EnvOrDefault("SERVICE_ADDR", ":8443")
	useMTLS, err := mtls.RequireMTLSOrDevOverride()
	if err != nil {
		log.Fatalf("auth: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/auth/register", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&body); err != nil {
			apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Payload non valido.", err)
			return
		}
		if err := validate.SafeFieldMap(body); err != nil {
			apierr.WritePublic(w, http.StatusBadRequest, "UNSAFE_INPUT", "Input non consentito.", err)
			return
		}
		// TODO: verificare password contro HIBP (AC-EXT-LOGIN-01), hash Argon2id,
		// salvare su Identity DB (PostgreSQL 19) tramite query parametrizzate pgx/v5 (AC-EXT-LOGIN-02, CWE-89)
		// e scrivere auth_audit_log append-only (AC-INT-LOGIN-01).
		apierr.WritePublic(w, http.StatusNotImplemented, "NOT_IMPLEMENTED", "Endpoint di registrazione in fase di completamento.", nil)
	})

	if err := mtls.ServeService("auth", addr, useMTLS, mux); err != nil {
		log.Fatalf("auth exited: %v", err)
	}
}

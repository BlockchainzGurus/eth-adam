package main

import (
	"encoding/json"
	"log"
	"net/http"

	apierr "eth-adam/services/pkg/errors"
	"eth-adam/services/pkg/mongoutil"
	"eth-adam/services/pkg/mtls"
)

func main() {
	addr := mtls.EnvOrDefault("SERVICE_ADDR", ":8080")
	mux := http.NewServeMux()

	// Pre-analisi: valida/canonizza GitHub URL prima dell'inoltro al Verifier (MC-CLU-CODE-01)
	mux.HandleFunc("POST /api/v1/jobs/prepare", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			RepoURL string `json:"repoUrl"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
			apierr.WritePublic(w, http.StatusBadRequest, "INVALID_JSON", "Richiesta non valida.", err)
			return
		}
		canonical, owner, repo, err := mongoutil.CanonicalizeGitHubRepoURL(req.RepoURL)
		if err != nil {
			apierr.WritePublic(w, http.StatusBadRequest, "INVALID_REPO_URL", err.Error(), nil)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"canonicalRepoUrl": canonical,
			"owner":            owner,
			"repo":             repo,
			"status":           "READY_FOR_SHA_RESOLUTION",
		})
	})

	// Caddy termina HTTPS su edge-net; Gateway usa client mTLS verso i microservizi interni
	if err := mtls.ServeService("gateway", addr, false, mux); err != nil {
		log.Fatalf("gateway exited: %v", err)
	}
}

package main

import (
	"encoding/json"
	"log"
	"net/http"
	"time"

	apierr "eth-adam/services/pkg/errors"
	"eth-adam/services/pkg/mtls"
	"eth-adam/services/pkg/validate"
)

func main() {
	addr := mtls.EnvOrDefault("SERVICE_ADDR", ":8080")
	mux := http.NewServeMux()

	// Pre-analisi: valida/canonizza GitHub URL prima dell'inoltro al Verifier (MC-CLU-CODE-01).
	// TODO: applicare middleware di sessione (__Host-session -> auth /v1/auth/verify-session),
	// RBAC stretto (solo DEVELOPER su /api/v1/jobs* e /revoke; DEVELOPER|REQUESTER in sola lettura su /certificates),
	// protezione CSRF Fetch Metadata (Sec-Fetch-Site) sulle richieste mutanti e rate limiting (AC-EXT-CERT-04).
	mux.HandleFunc("POST /api/v1/jobs/prepare", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			RepoURL     string `json:"repoUrl"`
			CommitSHA   string `json:"commitSha,omitempty"`
			GitHubToken string `json:"githubToken,omitempty"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
			apierr.WritePublic(w, http.StatusBadRequest, "INVALID_JSON", "Richiesta non valida.", err)
			return
		}
		canonical, owner, repo, err := validate.CanonicalizeGitHubRepoURL(req.RepoURL)
		if err != nil {
			apierr.WritePublic(w, http.StatusBadRequest, "INVALID_REPO_URL", err.Error(), nil)
			return
		}
		if req.CommitSHA != "" {
			if err := validate.CommitSHA(req.CommitSHA); err != nil {
				apierr.WritePublic(w, http.StatusBadRequest, "INVALID_COMMIT_SHA", err.Error(), nil)
				return
			}
		}
		if err := validate.SafeString(req.GitHubToken); err != nil {
			apierr.WritePublic(w, http.StatusBadRequest, "UNSAFE_INPUT", "Token non valido.", nil)
			return
		}

		// Il PAT non viene mai loggato né persistito; azzerato dopo l'inoltro in mTLS a verifier.
		_ = req.GitHubToken
		now := time.Now().UTC()

		// TODO: inoltrare via mTLS a verifier POST /v1/jobs/resolve e restituire la risposta reale.
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jobId":                 "stub-job-0001",
			"canonicalRepoUrl":      canonical,
			"owner":                 owner,
			"repo":                  repo,
			"commitSha":             req.CommitSHA,
			"commitMessage":         "",
			"committedAt":           now.Format(time.RFC3339),
			"confirmationExpiresAt": now.Add(15 * time.Minute).Format(time.RFC3339),
			"state":                 "AWAITING_CONFIRMATION",
		})
	})

	// Caddy termina HTTPS su edge-net; Gateway usa client mTLS verso i microservizi interni.
	if err := mtls.ServeService("gateway", addr, false, mux); err != nil {
		log.Fatalf("gateway exited: %v", err)
	}
}

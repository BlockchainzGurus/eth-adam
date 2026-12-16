package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"

	apierr "eth-adam/services/pkg/errors"
	"eth-adam/services/pkg/mongoutil"
	"eth-adam/services/pkg/mtls"
)

func main() {
	addr := mtls.EnvOrDefault("SERVICE_ADDR", ":8443")
	useMTLS := os.Getenv("TLS_CERT_DIR") != ""

	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/jobs/resolve", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			RepoURL   string `json:"repoUrl"`
			CommitSHA string `json:"commitSha"`
			// Token PAT eventuale gestito solo in memoria e mai loggato o salvato su DB
			GitHubToken string `json:"githubToken,omitempty"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
			apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Payload non valido.", err)
			return
		}
		canonical, owner, repo, err := mongoutil.CanonicalizeGitHubRepoURL(req.RepoURL)
		if err != nil {
			apierr.WritePublic(w, http.StatusBadRequest, "INVALID_REPO", err.Error(), nil)
			return
		}
		if req.CommitSHA != "" {
			if err := mongoutil.ValidateCommitSHA(req.CommitSHA); err != nil {
				apierr.WritePublic(w, http.StatusBadRequest, "INVALID_COMMIT_SHA", err.Error(), nil)
				return
			}
		}
		// TODO: fetch GitHub commit metadata / clone pinnato (-c core.hooksPath=/dev/null -c core.symlinks=false),
		// rimozione .git & PAT, calcolo sourceDigestSHA256 e dispatch ibrido:
		// 1) SBOM + SAST (language-agnostic) + DAST v1 (webapp Python) in parallelo sullo snapshot RO;
		// 2) al termine della SAST, inoltra codice AST-stripped + SASTFindings all'LLM (con screening Shieldstral sull'intero payload).
		_ = req.GitHubToken
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"canonicalRepoUrl": canonical,
			"owner":            owner,
			"repo":             repo,
			"commitSha":        req.CommitSHA,
			"state":            "AWAITING_CONFIRMATION",
		})
	})

	if err := mtls.ServeService("verifier", addr, useMTLS, mux); err != nil {
		log.Fatalf("verifier exited: %v", err)
	}
}

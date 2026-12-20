package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strconv"

	apierr "eth-adam/services/pkg/errors"
	"eth-adam/services/pkg/mtls"
	"eth-adam/services/pkg/validate"
)

func parseMaxConcurrentJobs() int {
	raw := os.Getenv("MAX_CONCURRENT_JOBS")
	if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 16 {
		return n
	}
	return 2
}

func main() {
	addr := mtls.EnvOrDefault("SERVICE_ADDR", ":8443")
	useMTLS, err := mtls.RequireMTLSOrDevOverride()
	if err != nil {
		log.Fatalf("verifier: %v", err)
	}
	// Semaforo bounded per evitare esaurimento risorse (AC-EXT-CERT-04); il ramo DAST e' inoltre
	// serializzato a slot singolo in dast-analyzer + mutex in dast-target.
	jobWorkerSem := make(chan struct{}, parseMaxConcurrentJobs())
	_ = jobWorkerSem

	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/jobs/resolve", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			UserID    string `json:"userId"`
			RepoURL   string `json:"repoUrl"`
			CommitSHA string `json:"commitSha"`
			// Token PAT eventuale gestito solo in memoria e mai loggato o salvato su DB
			GitHubToken string `json:"githubToken,omitempty"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
			apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Payload non valido.", err)
			return
		}
		canonical, owner, repo, err := validate.CanonicalizeGitHubRepoURL(req.RepoURL)
		if err != nil {
			apierr.WritePublic(w, http.StatusBadRequest, "INVALID_REPO", err.Error(), nil)
			return
		}
		if req.CommitSHA != "" {
			if err := validate.CommitSHA(req.CommitSHA); err != nil {
				apierr.WritePublic(w, http.StatusBadRequest, "INVALID_COMMIT_SHA", err.Error(), nil)
				return
			}
		}
		// TODO: verificare client CN == "gateway" (mtls.RequireClientCN), risolvere metadati commit su GitHub,
		// creare il job su oracle (POST /v1/jobs) in stato AWAITING_CONFIRMATION (MC-CLU-CODE-01).
		// Su POST /v1/jobs/{jobId}/confirm, in Go puro (nessun binario git: l'immagine e' distroless):
		// 1) scaricare il tarball HTTPS del commit da GitHub (GET /repos/{owner}/{repo}/tarball/{commitSha}, stesse
		//    credenziali del PAT per i repo privati) ed estrarlo con archive/tar + compress/gzip in
		//    /work/shared-snapshots/<jobId>, con limiti anti zip-bomb (byte totali, numero file, profondita') e
		//    anti path-traversal; mai estrarre symlink, hardlink, device o path assoluti/con "..";
		// 2) scaricare l'albero Git (GET /repos/{owner}/{repo}/git/trees/{commitSha}?recursive=1): "truncated": true
		//    -> ERROR fail-closed. Il tarball omette i file export-ignore e riscrive quelli export-subst, quindi
		//    va confrontato con l'albero: crypto.VerifyGitTree(snapshotDir, entries) deve passare PRIMA che parta
		//    qualsiasi analizzatore (file mancanti, in piu', alterati, symlink e submodule -> ERROR);
		//    limite noto: i repo con conversioni di fine riga in .gitattributes possono essere rifiutati;
		// 3) calcolare sourceDigestSHA256 con crypto.ComputeSourceDigest(snapshotDir) (stesso algoritmo di
		//    scripts/compute-source-digest.sh, con cui il REQUESTER lo ricalcola da un clone fatto con
		//    `git -c core.autocrlf=false clone`);
		// 4) dispatch ibrido:
		//    a) SBOM + SAST (language-agnostic) + DAST v1 (webapp Python su dast-target) in parallelo su snapshot RO;
		//    b) al termine della SAST, inoltra CodeFiles AST-stripped + SASTFindings all'LLM (con screening Shieldstral sull'intero payload);
		//    c) inoltro finale a oracle (POST /v1/oracle/attest) e pulizia snapshot /work/shared-snapshots/<jobId>.
		_ = req.GitHubToken
		_ = req.UserID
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

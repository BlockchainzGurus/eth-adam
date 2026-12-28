package main

import (
	"net/http"
	"sync"

	apierr "eth-adam/services/pkg/errors"
	"eth-adam/services/pkg/schema"
)

// bundleAttestation mirrors AnalyzerAttestation in zk-common/src/lib.rs (deny_unknown_fields).
// IssuedAt is kept as the exact original JSON string (UTC ending in "Z") to preserve nanoseconds
// that PostgreSQL TIMESTAMPTZ would otherwise truncate to microseconds.
type bundleAttestation struct {
	JobID            string              `json:"jobId"`
	Kind             schema.AnalyzerKind `json:"kind"`
	EngineVersion    string              `json:"engineVersion"`
	RulesetHash      string              `json:"rulesetHash"`
	CommitSHA        string              `json:"commitSha"`
	SourceDigest     string              `json:"sourceDigest"`
	Verdict          schema.Verdict      `json:"verdict"`
	ReportHashSHA256 string              `json:"reportHashSha256"`
	IssuedAt         string              `json:"issuedAt"`
	Signature        []byte              `json:"signature"`
}

// verificationBundleResponse mirrors VerificationBundleResponse in openapi-internal.yaml and
// VerificationBundle in zk-common/src/lib.rs (exactly 11 camelCase fields, no extra fields).
type verificationBundleResponse struct {
	JobID              string              `json:"jobId"`
	CanonicalRepoURL   string              `json:"canonicalRepoUrl"`
	Owner              string              `json:"owner"`
	Repo               string              `json:"repo"`
	CommitSHA          string              `json:"commitSha"`
	SourceDigestSHA256 string              `json:"sourceDigestSha256"`
	CertHashSHA256     string              `json:"certHashSha256"`
	SBOMHashSHA256     string              `json:"sbomHashSha256"`
	SBOMVerdict        schema.Verdict      `json:"sbomVerdict"`
	OverallVerdict     schema.Verdict      `json:"overallVerdict"`
	Attestations       []bundleAttestation `json:"attestations"`
}

type bundleCache struct {
	mu    sync.RWMutex
	items map[string]verificationBundleResponse
}

func newBundleCache() *bundleCache {
	return &bundleCache{items: make(map[string]verificationBundleResponse)}
}

func (c *bundleCache) Put(jobID string, bundle verificationBundleResponse) {
	c.mu.Lock()
	c.items[jobID] = bundle
	c.mu.Unlock()
}

func (c *bundleCache) Get(jobID string) (verificationBundleResponse, bool) {
	c.mu.RLock()
	bundle, ok := c.items[jobID]
	c.mu.RUnlock()
	return bundle, ok
}

func (c *bundleCache) Delete(jobID string) {
	c.mu.Lock()
	delete(c.items, jobID)
	c.mu.Unlock()
}

// handleGetVerificationBundle serves the read-only verification bundle on the dedicated
// mTLS TLS 1.2 listener (:8444, CN=zk-prover). mtls.NewBundleServer wraps this handler with
// explicit Content-Length buffering (never Transfer-Encoding: chunked) capped at 30 KiB.
func (s *oracleServer) handleGetVerificationBundle(w http.ResponseWriter, r *http.Request) {
	jobID := r.PathValue("jobId")
	if err := validateJobID(jobID); err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "jobId non valido.", err)
		return
	}
	if s.bundles == nil {
		apierr.WritePublic(w, http.StatusNotFound, "NOT_FOUND", "Bundle di verifica non disponibile.", nil)
		return
	}
	bundle, ok := s.bundles.Get(jobID)
	if !ok {
		apierr.WritePublic(w, http.StatusNotFound, "NOT_FOUND", "Bundle di verifica non trovato.", nil)
		return
	}
	writeJSON(w, http.StatusOK, bundle)
}

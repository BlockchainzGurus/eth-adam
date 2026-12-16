// Package schema defines the shared domain types across eth-adam Go services.
package schema

import "time"

// UserRole enumerates the DLT-native roles supported by eth-adam.
type UserRole string

// Supported user roles.
const (
	RoleDeveloper UserRole = "DEVELOPER"
	RoleRequester UserRole = "REQUESTER"
)

// JobState mirrors the PRISM / Runtime Enforcement Monitor state machine.
type JobState string

// Analysis job lifecycle states.
const (
	StateSubmitted            JobState = "SUBMITTED"
	StateAwaitingConfirmation JobState = "AWAITING_CONFIRMATION"
	StateFetching             JobState = "FETCHING"
	StateAnalyzing            JobState = "ANALYZING"
	StateAggregating          JobState = "AGGREGATING"
	StateProving              JobState = "PROVING"
	StateMonitorCheck         JobState = "MONITOR_CHECK"
	StateCertified            JobState = "CERTIFIED"
	StateRejected             JobState = "REJECTED"
	StateExpired              JobState = "EXPIRED"
	StateRevoked              JobState = "REVOKED"
)

// AnalyzerKind identifies each independent verification engine.
type AnalyzerKind string

// Supported analyzer engines.
const (
	AnalyzerSAST AnalyzerKind = "SAST"
	AnalyzerDAST AnalyzerKind = "DAST"
	AnalyzerLLM  AnalyzerKind = "LLM"
)

// Verdict represents the fail-closed outcome of an analyzer or job.
type Verdict string

// Supported analysis verdicts.
const (
	VerdictPass  Verdict = "PASS"
	VerdictFail  Verdict = "FAIL"
	VerdictError Verdict = "ERROR"
)

// AnalysisJob tracks a pinned repository verification request through certification.
type AnalysisJob struct {
	JobID              string    `json:"jobId"`
	CanonicalRepoURL   string    `json:"canonicalRepoUrl"`
	Owner              string    `json:"owner"`
	Repo               string    `json:"repo"`
	CommitSHA          string    `json:"commitSha"`
	SourceDigestSHA256 string    `json:"sourceDigestSha256"`
	State              JobState  `json:"state"`
	CreatedAt          time.Time `json:"createdAt"`
	ExpiresAt          time.Time `json:"expiresAt"`
}

// AnalyzerAttestation holds a signed cryptographic claim emitted by a single analyzer.
type AnalyzerAttestation struct {
	JobID            string       `json:"jobId"`
	Kind             AnalyzerKind `json:"kind"`
	CommitSHA        string       `json:"commitSha"`
	SourceDigest     string       `json:"sourceDigest"`
	Verdict          Verdict      `json:"verdict"`
	ReportHashSHA256 string       `json:"reportHashSha256"`
	IssuedAt         time.Time    `json:"issuedAt"`
	Signature        []byte       `json:"signature"`
}

// SASTFinding rappresenta una singola evidenza deterministica prodotta da Semgrep o Bandit
// e passata come contesto untrusted al modulo LLM (dopo screening Shieldstral).
type SASTFinding struct {
	Tool     string `json:"tool"`
	RuleID   string `json:"ruleId"`
	Severity string `json:"severity"`
	FilePath string `json:"filePath"`
	Line     int    `json:"line"`
	CWE      string `json:"cwe,omitempty"`
	Message  string `json:"message"`
	Snippet  string `json:"snippet,omitempty"`
}

// LLMAnalysisRequest trasporta lo slice di codice AST-stripped e le evidenze SAST
// verso l'analizzatore LLM con guardrail Shieldstral sull'intero payload.
type LLMAnalysisRequest struct {
	JobID        string        `json:"jobId"`
	CodeSlice    string        `json:"codeSlice"`
	SASTVerdict  Verdict       `json:"sastVerdict,omitempty"`
	SASTFindings []SASTFinding `json:"sastFindings,omitempty"`
}

// SBOMDocument stores the CycloneDX SBOM digest, vendored-code flag, and canonical payload.
type SBOMDocument struct {
	SBOMHashSHA256       string `json:"sbomHashSha256"`
	FormatCycloneDX      string `json:"formatCycloneDx"`
	CommitSHA            string `json:"commitSha"`
	VendoredCodeDetected bool   `json:"vendoredCodeDetected"`
	RawJSON              []byte `json:"rawJson"`
}

// SecurityCertificate stores the content-addressed certification record anchored on Besu.
type SecurityCertificate struct {
	CertHashSHA256     string    `json:"certHashSha256"`
	SBOMHashSHA256     string    `json:"sbomHashSha256"`
	CommitSHA          string    `json:"commitSha"`
	SourceDigestSHA256 string    `json:"sourceDigestSha256"`
	OverallVerdict     Verdict   `json:"overallVerdict"`
	IssuedAt           time.Time `json:"issuedAt"`
	ExpiresAt          time.Time `json:"expiresAt"`
	Revoked            bool      `json:"revoked"`
	ZKProofPayload     []byte    `json:"zkProofPayload"`
}

// ProofRequest carries the public bindings passed to the isolated ZKProver service.
type ProofRequest struct {
	JobID     string `json:"jobId"`
	RepoURL   string `json:"repoUrl"`
	CommitSHA string `json:"commitSha"`
	CertHash  string `json:"certHash"`
	SBOMHash  string `json:"sbomHash"`
}

// ProofArtifact wraps the proof payload and public inputs verified on-chain.
type ProofArtifact struct {
	Mode         string `json:"mode"`
	ProofBytes   []byte `json:"proofBytes"`
	PublicInputs []byte `json:"publicInputs"`
	ValidLocally bool   `json:"validLocally"`
}

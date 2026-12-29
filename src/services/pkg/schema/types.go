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

// AuthAssuranceLevel enumerates NIST SP 800-63B assurance levels for authenticated sessions.
type AuthAssuranceLevel string

// Supported authentication assurance levels.
const (
	AAL1 AuthAssuranceLevel = "AAL1"
	AAL2 AuthAssuranceLevel = "AAL2"
)

// SessionInfo represents the verified session identity returned by auth to gateway.
type SessionInfo struct {
	UserID     string             `json:"userId"`
	Username   string             `json:"username"`
	Email      string             `json:"email"`
	Role       UserRole           `json:"role"`
	AAL        AuthAssuranceLevel `json:"aal"`
	HasPasskey bool               `json:"hasPasskey"`
	ExpiresAt  time.Time          `json:"expiresAt"`
}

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
	AnalyzerSBOM AnalyzerKind = "SBOM"
	AnalyzerSAST AnalyzerKind = "SAST"
	AnalyzerDAST AnalyzerKind = "DAST"
	AnalyzerLLM  AnalyzerKind = "LLM"
)

// AnalyzerVersionInfo tracks the active engine version and ruleset digest of an analyzer.
type AnalyzerVersionInfo struct {
	Kind          AnalyzerKind `json:"kind"`
	EngineVersion string       `json:"engineVersion"`
	RulesetHash   string       `json:"rulesetHash"`
	UpdatedAt     time.Time    `json:"updatedAt"`
}

// DeveloperNotification represents an in-app re-verification alert emitted on analyzer updates.
type DeveloperNotification struct {
	ID             string     `json:"id"`
	UserID         string     `json:"userId"`
	CertHashSHA256 string     `json:"certHashSha256"`
	Owner          string     `json:"owner"`
	Repo           string     `json:"repo"`
	CommitSHA      string     `json:"commitSha"`
	Reason         string     `json:"reason"`
	Read           bool       `json:"read"`
	CreatedAt      time.Time  `json:"createdAt"`
	ReadAt         *time.Time `json:"readAt,omitempty"`
}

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
	JobID                 string     `json:"jobId"`
	UserID                string     `json:"userId,omitempty"`
	CanonicalRepoURL      string     `json:"canonicalRepoUrl"`
	Owner                 string     `json:"owner"`
	Repo                  string     `json:"repo"`
	CommitSHA             string     `json:"commitSha"`
	CommitMessage         string     `json:"commitMessage,omitempty"`
	CommittedAt           *time.Time `json:"committedAt,omitempty"`
	SourceDigestSHA256    string     `json:"sourceDigestSha256,omitempty"`
	State                 JobState   `json:"state"`
	ConfirmationExpiresAt *time.Time `json:"confirmationExpiresAt,omitempty"`
	RejectionReason       string     `json:"rejectionReason,omitempty"`
	CreatedAt             time.Time  `json:"createdAt"`
	UpdatedAt             *time.Time `json:"updatedAt,omitempty"`
	ExpiresAt             time.Time  `json:"expiresAt"`
}

// AnalyzerAttestation holds a signed cryptographic claim emitted by a single analyzer.
type AnalyzerAttestation struct {
	JobID            string       `json:"jobId"`
	Kind             AnalyzerKind `json:"kind"`
	EngineVersion    string       `json:"engineVersion"`
	RulesetHash      string       `json:"rulesetHash"`
	CommitSHA        string       `json:"commitSha"`
	SourceDigest     string       `json:"sourceDigest"`
	Verdict          Verdict      `json:"verdict"`
	ReportHashSHA256 string       `json:"reportHashSha256"`
	IssuedAt         time.Time    `json:"issuedAt"`
	Signature        []byte       `json:"signature"`
}

// AnalyzerSummary is the sanitized non-secret digest summary included in CertificateDocument and JobDetail.
type AnalyzerSummary struct {
	Kind             AnalyzerKind `json:"kind"`
	EngineVersion    string       `json:"engineVersion"`
	RulesetHash      string       `json:"rulesetHash"`
	Verdict          Verdict      `json:"verdict"`
	ReportHashSHA256 string       `json:"reportHashSha256"`
	IssuedAt         time.Time    `json:"issuedAt"`
}

// SASTFinding represents a single deterministic finding produced by Semgrep or Bandit
// and passed as untrusted evidence to the Shieldstral-guarded LLM analyzer.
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

// VendoredMatch represents a source file matching a known third-party library hash (AC-INT-SBOM-01).
type VendoredMatch struct {
	FilePath       string `json:"filePath"`
	MatchedLibrary string `json:"matchedLibrary"`
	FileSHA256     string `json:"fileSha256"`
}

// UnpinnedDependency describes a manifest entry using an open version range without a lockfile (MC-CLU-SBOM-01).
type UnpinnedDependency struct {
	ManifestPath string `json:"manifestPath"`
	Package      string `json:"package"`
	Specifier    string `json:"specifier"`
}

// CVEFinding represents a known dependency vulnerability detected offline by Trivy against the SBOM.
type CVEFinding struct {
	VulnerabilityID  string `json:"vulnerabilityId"`
	PackageName      string `json:"packageName"`
	InstalledVersion string `json:"installedVersion"`
	FixedVersion     string `json:"fixedVersion,omitempty"`
	Severity         string `json:"severity"`
	Title            string `json:"title,omitempty"`
}

// CodeFile carries a source file as it is in the snapshot, byte for byte: llm-analyzer checks it against the SHA-256
// signed by sast-analyzer and removes comments and literals itself. Language is informative.
type CodeFile struct {
	Path     string `json:"path"`
	Language string `json:"language"`
	Content  string `json:"content"`
}

// RepoVisibility tells whether the code of a repository may leave the pipeline (AC-INT-CODE-01).
type RepoVisibility string

// Supported repository visibilities. There is no default: a missing value is refused.
const (
	RepoPublic  RepoVisibility = "public"
	RepoPrivate RepoVisibility = "private"
)

// LLMAnalysisRequest transports the sources and the signed SAST evidence to the Shieldstral-guarded LLM analyzer.
// SAST verdict and findings are read only from SASTRawReportJSON, whose digest is signed in SASTAttestation.
type LLMAnalysisRequest struct {
	JobID                string              `json:"jobId"`
	CommitSHA            string              `json:"commitSha"`
	SourceDigestSHA256   string              `json:"sourceDigestSha256"`
	RepoVisibility       RepoVisibility      `json:"repoVisibility"`
	VendoredCodeDetected bool                `json:"vendoredCodeDetected,omitempty"`
	CodeFiles            []CodeFile          `json:"codeFiles"`
	SASTAttestation      AnalyzerAttestation `json:"sastAttestation"`
	SASTRawReportJSON    []byte              `json:"sastRawReportJson"`
}

// SBOMDocument stores the CycloneDX SBOM digest, lockfile/CVE verdict, vendored-code flag, and canonical payload.
type SBOMDocument struct {
	SBOMHashSHA256       string               `json:"sbomHashSha256"`
	FormatCycloneDX      string               `json:"formatCycloneDx"`
	CommitSHA            string               `json:"commitSha"`
	SBOMVerdict          Verdict              `json:"sbomVerdict"`
	VendoredCodeDetected bool                 `json:"vendoredCodeDetected"`
	UnpinnedDependencies []UnpinnedDependency `json:"unpinnedDependencies,omitempty"`
	CVEFindings          []CVEFinding         `json:"cveFindings,omitempty"`
	EngineVersion        string               `json:"engineVersion,omitempty"`
	RulesetHash          string               `json:"rulesetHash,omitempty"`
	RawJSON              []byte               `json:"rawJson"`
}

// CertificateDocument is the immutable canonical JSON payload hashed to produce certHashSha256
// and stored verbatim in certificates.raw_json (no mutable or self-referential fields, no code snippets).
type CertificateDocument struct {
	SchemaVersion        string            `json:"schemaVersion"`
	JobID                string            `json:"jobId"`
	CanonicalRepoURL     string            `json:"canonicalRepoUrl"`
	Owner                string            `json:"owner"`
	Repo                 string            `json:"repo"`
	CommitSHA            string            `json:"commitSha"`
	SourceDigestSHA256   string            `json:"sourceDigestSha256"`
	SBOMHashSHA256       string            `json:"sbomHashSha256"`
	SBOMVerdict          Verdict           `json:"sbomVerdict"`
	VendoredCodeDetected bool              `json:"vendoredCodeDetected"`
	OverallVerdict       Verdict           `json:"overallVerdict"`
	Analyzers            []AnalyzerSummary `json:"analyzers"`
	IssuedAt             time.Time         `json:"issuedAt"`
	ExpiresAt            time.Time         `json:"expiresAt"`
}

// CertificateSummary exposes certificate metadata and mutable on-chain revocation/re-verification status.
type CertificateSummary struct {
	CertHashSHA256       string     `json:"certHashSha256"`
	SBOMHashSHA256       string     `json:"sbomHashSha256"`
	CanonicalRepoURL     string     `json:"canonicalRepoUrl"`
	Owner                string     `json:"owner"`
	Repo                 string     `json:"repo"`
	CommitSHA            string     `json:"commitSha"`
	SourceDigestSHA256   string     `json:"sourceDigestSha256"`
	VendoredCodeDetected bool       `json:"vendoredCodeDetected"`
	OverallVerdict       Verdict    `json:"overallVerdict"`
	IssuedAt             time.Time  `json:"issuedAt"`
	ExpiresAt            time.Time  `json:"expiresAt"`
	Revoked              bool       `json:"revoked"`
	RevokedAt            *time.Time `json:"revokedAt,omitempty"`
	RevocationReason     string     `json:"revocationReason,omitempty"`
	TxHash               string     `json:"txHash,omitempty"`
	RevocationTxHash     string     `json:"revocationTxHash,omitempty"`
	NeedsReverification  bool       `json:"needsReverification"`
	ReverificationReason string     `json:"reverificationReason,omitempty"`
}

// ProofRequest carries the public bindings passed to the isolated ZKProver service (snake_case wire format).
type ProofRequest struct {
	JobID        string `json:"job_id"`
	Owner        string `json:"owner"`
	Repo         string `json:"repo"`
	CommitSHA    string `json:"commit_sha"`
	SourceDigest string `json:"source_digest"`
	CertHash     string `json:"cert_hash"`
	SBOMHash     string `json:"sbom_hash"`
}

// ProofResponse is the wire payload returned by zk-prover POST /prove to oracle.
type ProofResponse struct {
	Mode            string         `json:"mode"`
	Attestation     map[string]any `json:"attestation"`
	ProofHex        string         `json:"proof_hex"`
	PublicInputsHex string         `json:"public_inputs_hex"`
	DataHashHex     string         `json:"data_hash_hex"`
	ValidLocally    bool           `json:"valid_locally"`
}

// ProofArtifact wraps the proof payload and public inputs verified on-chain.
type ProofArtifact struct {
	Mode         string `json:"mode"`
	ProofBytes   []byte `json:"proofBytes"`
	PublicInputs []byte `json:"publicInputs"`
	ValidLocally bool   `json:"validLocally"`
}

// AnchorStatus tells whether a certificate is on chain, as read by the monitor.
type AnchorStatus string

const (
	// AnchorRegistered means the certificate is on chain.
	AnchorRegistered AnchorStatus = "REGISTERED"
	// AnchorAbsent means the certificate is not on chain and cannot get there.
	AnchorAbsent AnchorStatus = "ABSENT"
	// AnchorPending means the outcome is not settled yet.
	AnchorPending AnchorStatus = "PENDING"
)

// MonitorCertificateStatus is the on-chain view of one certificate hash.
type MonitorCertificateStatus struct {
	Status           AnchorStatus `json:"status"`
	TxHash           string       `json:"txHash,omitempty"`
	Revoked          bool         `json:"revoked"`
	RevocationTxHash string       `json:"revocationTxHash,omitempty"`
	RevocationReason string       `json:"revocationReason,omitempty"`
}

// MonitorEnforceRequest carries the complete bundle validated by the Runtime Enforcement Monitor
// before anchoring certHash, sbomHash, commitHash, and sourceDigest on Hyperledger Besu.
type MonitorEnforceRequest struct {
	Job            AnalysisJob           `json:"job"`
	CertHashSHA256 string                `json:"certHashSha256"`
	SBOMHashSHA256 string                `json:"sbomHashSha256"`
	SBOMVerdict    Verdict               `json:"sbomVerdict"`
	CertRawJSON    []byte                `json:"certRawJson"`
	Attestations   []AnalyzerAttestation `json:"attestations"`
	Proof          ProofArtifact         `json:"proof"`
}

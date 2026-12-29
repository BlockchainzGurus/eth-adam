package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"eth-adam/services/pkg/crypto"
	"eth-adam/services/pkg/schema"
)

// policyVersion describes how results become an SBOM and a verdict. Change it together with the code: it is
// part of rulesetHash, so that oracle flags the existing certificates for re-verification.
const policyVersion = "sbom-policy/1: " +
	"every manifest dependency must be exact or locked; every third-party Python import must be declared; " +
	"unsupported ecosystems are ERROR; pinned dependencies Syft does not read are added to the SBOM; " +
	"ERROR on tool failure, stale database or component not recognised by Trivy; " +
	"FAIL on unpinned dependencies or CVE not LOW/MEDIUM (UNKNOWN counts as HIGH); vendored code never blocks; " +
	"Syft limited to the python, javascript lockfile and go.mod catalogers; packaged artifacts (.jar, .whl, ...) unsupported"

const (
	// maxEngineVersionBytes is MAX_FIELD_LEN of zk-prover.
	maxEngineVersionBytes = 64
	// maxSBOMBytes keeps the base64 SBOM below the 10 MiB body limit of oracle.
	maxSBOMBytes = 6 << 20
	// defaultDBMaxAge is how old the CVE database may be before every verdict becomes ERROR.
	defaultDBMaxAge = 7 * 24 * time.Hour
)

type service struct {
	key           ed25519.PrivateKey
	snapshotRoot  string
	workRoot      string
	syftConfig    string
	trivyConfig   string
	trivyIgnore   string
	trivyCache    string
	vendored      vendoredIndex
	limits        limits
	timeout       time.Duration
	minAnalysis   time.Duration
	tolerance     time.Duration
	run           commandRunner
	now           func() time.Time
	dbUpdatedAt   time.Time
	dbMaxAge      time.Duration
	engineVersion string
	rulesetHash   string
	// slot serialises the analyses: the working copy is held in memory.
	slot chan struct{}
}

func envOr(getenv func(string) string, key, fallback string) string {
	if v := getenv(key); v != "" {
		return v
	}
	return fallback
}

// newService loads the database metadata and the vendored index and computes engineVersion and
// rulesetHash; any failure is fatal.
func newService(ctx context.Context, getenv func(string) string, run commandRunner) (*service, error) {
	s := &service{
		snapshotRoot: envOr(getenv, "SNAPSHOT_ROOT", "/work/shared-snapshots"),
		workRoot:     os.TempDir(),
		syftConfig:   envOr(getenv, "SYFT_CONFIG_FILE", "/opt/sbom/syft.yaml"),
		trivyConfig:  envOr(getenv, "TRIVY_CONFIG_FILE", "/opt/sbom/trivy.yaml"),
		trivyIgnore:  envOr(getenv, "TRIVY_IGNORE_FILE", "/opt/sbom/trivyignore"),
		trivyCache:   envOr(getenv, "TRIVY_CACHE_DIR", "/var/cache/trivy"),
		limits:       defaultLimits,
		timeout:      requestTimeout,
		minAnalysis:  minAnalysisTime,
		tolerance:    queueTolerance,
		run:          run,
		now:          time.Now,
		dbMaxAge:     defaultDBMaxAge,
		slot:         make(chan struct{}, 1),
	}
	if raw := getenv("TRIVY_DB_MAX_AGE"); raw != "" {
		age, err := time.ParseDuration(raw)
		if err != nil || age <= 0 {
			return nil, fmt.Errorf("TRIVY_DB_MAX_AGE %q is not a positive duration (for example 168h)", raw)
		}
		s.dbMaxAge = age
	}
	var err error
	if s.key, err = crypto.LoadEd25519PrivateKey(getenv("SIGNING_KEY_PATH")); err != nil {
		return nil, err
	}
	dbDigest, err := s.loadDB(envOr(getenv, "TRIVY_DB_DIGEST_FILE", "/opt/sbom/trivy-db.sha256"))
	if err != nil {
		return nil, err
	}
	var indexHash string
	if s.vendored, indexHash, err = loadVendoredIndex(envOr(getenv, "VENDORED_INDEX", "/opt/sbom/vendored-index.tsv")); err != nil {
		return nil, err
	}
	if s.engineVersion, err = s.engines(ctx); err != nil {
		return nil, err
	}
	return s, s.computeRulesetHash(dbDigest, indexHash)
}

// loadDB reads the metadata of the Trivy database and the digest recorded when the image was built.
func (s *service) loadDB(digestFile string) (string, error) {
	// #nosec G304 -- operator variable TRIVY_CACHE_DIR
	raw, err := os.ReadFile(filepath.Join(s.trivyCache, "db", "metadata.json"))
	if err != nil {
		return "", fmt.Errorf("read trivy db metadata: %w", err)
	}
	var meta struct{ UpdatedAt time.Time }
	if err := json.Unmarshal(raw, &meta); err != nil || meta.UpdatedAt.IsZero() {
		return "", errors.New("trivy db metadata has no UpdatedAt")
	}
	s.dbUpdatedAt = meta.UpdatedAt.UTC()
	// #nosec G304 G703 -- operator variable TRIVY_DB_DIGEST_FILE
	digest, err := os.ReadFile(digestFile)
	if err != nil {
		return "", fmt.Errorf("read trivy db digest: %w", err)
	}
	fields := strings.Fields(string(digest))
	if len(fields) == 0 || len(fields[0]) != 64 {
		return "", errors.New("trivy db digest file does not start with a SHA-256")
	}
	return fields[0], nil
}

func (s *service) computeRulesetHash(dbDigest, indexHash string) error {
	// #nosec G304 G703 -- operator variable SYFT_CONFIG_FILE
	syftConfig, err := os.ReadFile(s.syftConfig)
	if err != nil {
		return fmt.Errorf("read syft config: %w", err)
	}
	s.rulesetHash = crypto.SHA256Hex([]byte(strings.Join([]string{
		"trivy-db", dbDigest, s.dbUpdatedAt.Format(time.RFC3339Nano),
		"vendored-index", indexHash,
		"syft-config", string(syftConfig),
		"syft-args", strings.Join(syftArgs("<config>", "<src>", "<commit>"), " "),
		"trivy-args", strings.Join(trivyArgs("<config>", "<ignore>", "<cache>", "<sbom>"), " "),
		"policy", policyVersion,
	}, "\x00")))
	return nil
}

func (s *service) staleDB() bool { return s.now().Sub(s.dbUpdatedAt) > s.dbMaxAge }

// generate runs the pipeline on a verified private copy of the snapshot, always removed afterwards.
func (s *service) generate(ctx context.Context, req snapshotRequest) (generateResponse, error) {
	var none generateResponse
	work, err := os.MkdirTemp(s.workRoot, "sbom-*")
	if err != nil {
		return none, err
	}
	defer func() {
		if err := os.RemoveAll(work); err != nil {
			log.Printf("[sbom-gen] job=%s cleanup: %v", req.JobID, err)
		}
	}()
	src, out := filepath.Join(work, "src"), filepath.Join(work, "out")
	for _, dir := range []string{src, out} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			return none, err
		}
	}
	if err := prepareSnapshot(req.SnapshotPath, src, req.SourceDigestSHA256, s.limits); err != nil {
		return none, err
	}
	// 1. pre-flight (MC-CLU-SBOM-01), 2. SBOM and vendored code (AC-INT-SBOM-01), 3. offline CVE scan.
	matches, err := s.vendored.scan(src)
	if err != nil {
		return none, err
	}
	pre, err := runPreflight(src, matches)
	if err != nil {
		return none, err
	}
	problems := append([]string{}, pre.problems...)
	found, err := s.runSyft(ctx, out, src, req.CommitSHA)
	if err != nil {
		problems = append(problems, err.Error())
	}
	doc, raw, err := buildBOM(found, pre, matches, req)
	if err != nil {
		return none, err
	}
	cves, err := s.scanCVEs(ctx, out, doc, raw)
	if err != nil {
		problems = append(problems, err.Error())
	}
	if s.staleDB() {
		problems = append(problems, "the CVE database is older than "+s.dbMaxAge.String())
	}
	if len(problems) > 0 {
		log.Printf("[sbom-gen] job=%s incomplete analysis: %d problems, first: %q", req.JobID, len(problems), problems[0])
	}
	verdict := verdictFor(pre.unpinned, cves, problems)
	if len(cves) > maxCVEFindings {
		log.Printf("[sbom-gen] job=%s %d CVE findings, the response keeps the %d most serious", req.JobID, len(cves), maxCVEFindings)
		cves = cves[:maxCVEFindings]
	}
	resp := generateResponse{
		SBOM: schema.SBOMDocument{
			SBOMHashSHA256:       crypto.SHA256Hex(raw),
			FormatCycloneDX:      specVersion,
			CommitSHA:            req.CommitSHA,
			SBOMVerdict:          verdict,
			VendoredCodeDetected: len(matches) > 0,
			UnpinnedDependencies: pre.unpinned,
			CVEFindings:          cves,
			EngineVersion:        s.engineVersion,
			RulesetHash:          s.rulesetHash,
			RawJSON:              raw,
		},
		VendoredMatches: matches,
	}
	resp.Attestation, err = s.attest(req, resp.SBOM)
	return resp, err
}

// attest signs the digest and the verdict of the SBOM: the contract only anchors an SBOM signed here.
func (s *service) attest(req snapshotRequest, doc schema.SBOMDocument) (schema.AnalyzerAttestation, error) {
	return crypto.SignAttestation(schema.AnalyzerAttestation{
		JobID:            req.JobID,
		Kind:             schema.AnalyzerSBOM,
		EngineVersion:    doc.EngineVersion,
		RulesetHash:      doc.RulesetHash,
		CommitSHA:        req.CommitSHA,
		SourceDigest:     req.SourceDigestSHA256,
		Verdict:          doc.SBOMVerdict,
		ReportHashSHA256: doc.SBOMHashSHA256,
		// UTC with whole seconds: serialised as RFC 3339 ending in "Z", as the Noir circuit requires.
		IssuedAt: s.now().UTC().Truncate(time.Second),
	}, s.key)
}

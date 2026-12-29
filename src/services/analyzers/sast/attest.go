package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"eth-adam/services/pkg/crypto"
	"eth-adam/services/pkg/schema"
)

// policyVersion describes how raw results become a verdict. Change it together with the code: it is
// part of rulesetHash, so that oracle flags the existing certificates for re-verification.
const policyVersion = "sast-policy/5: " +
	"severity=max(native, metadata.impact) for category=security, native ERROR>HIGH WARNING>MEDIUM INFO>LOW; " +
	"notebook cells, extensionless python/node/sh/bash scripts, .pth and upper-case extensions analysed; " +
	"only covered sources and admitted data files (fail-safe defaults), only UTF-8/ASCII declarations; ERROR on scanner failure, timeout on any file, unanalysed or " +
	"uncovered source, executable binary, parse error, zero coverage; FAIL on HIGH/CRITICAL; " +
	"repository scanner config neutralised; report=canonical JSON with findings and the SHA-256 of every file"

// maxEngineVersionBytes is MAX_FIELD_LEN of zk-prover.
const maxEngineVersionBytes = 64

var semverRe = regexp.MustCompile(`\d+\.\d+\.\d+`)

// engineVersion asks the installed scanners for their versions.
func engineVersion(ctx context.Context, run commandRunner) (string, error) {
	versions := make([]string, 0, 2)
	for _, tool := range []string{"semgrep", "bandit"} {
		args := []string{"--version"}
		if tool == "semgrep" {
			args = append(args, "--disable-version-check") // no Internet here: the check would block the startup
		}
		out, code, err := run(ctx, "/tmp", tool, args...)
		if err != nil || code != 0 {
			return "", fmt.Errorf("%s --version failed (exit %d): %w", tool, code, err)
		}
		v := semverRe.FindString(string(out))
		if v == "" {
			return "", errors.New(tool + " --version: no version found")
		}
		versions = append(versions, tool+"-"+v)
	}
	engine := strings.Join(versions, "+")
	if len(engine) > maxEngineVersionBytes {
		return "", fmt.Errorf("engineVersion %q exceeds %d bytes", engine, maxEngineVersionBytes)
	}
	return engine, nil
}

// rulesetHash binds the rules, the scanner arguments (with placeholders instead of paths),
// the Bandit configuration and the verdict policy.
func rulesetHash(rulesDigest string, banditINI []byte) string {
	parts := []string{
		"semgrep-rules", rulesDigest,
		"semgrep-args", strings.Join(semgrepArgs("<rules>"), " "),
		"bandit-args", strings.Join(banditArgs("<ini>"), " "),
		"bandit-ini", string(banditINI),
		"extensions", strings.Join(coveredExtensions, " "),
		"admitted-extensions", strings.Join(admittedExtensions, " "),
		"admitted-names", strings.Join(admittedNames, " "),
		"admitted-encodings", strings.Join(admittedEncodings, " "),
		"binaries", strings.Join(binaryExtensions, " "), strings.Join(binaryMagics, " "),
		"policy", policyVersion,
	}
	return crypto.SHA256Hex([]byte(strings.Join(parts, "\x00")))
}

// rawReport is the document whose SHA-256 is signed as reportHashSha256: it covers the raw scanner
// reports and the normalised findings, so that whoever receives the findings can verify them.
type rawReport struct {
	Semgrep  json.RawMessage `json:"semgrep"`
	Bandit   json.RawMessage `json:"bandit"`
	Findings []finding       `json:"findings"`
	Problems []string        `json:"problems"`
	// RejectedFiles are the repository files refused by the coverage and file type policy.
	RejectedFiles []string `json:"rejectedFiles"`
	// Files lists every file of the snapshot with its digest.
	Files []analysedFile `json:"files"`
}

// canonicalJSON encodes v with sorted object keys, no insignificant space and numbers kept as written.
func canonicalJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var generic any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&generic); err != nil {
		return nil, err
	}
	return json.Marshal(generic)
}

type analysisResponse struct {
	Attestation   schema.AnalyzerAttestation `json:"attestation"`
	Findings      []finding                  `json:"findings"`
	RawReportJSON []byte                     `json:"rawReportJson"`
}

// attest builds the report and signs the attestation over exactly its bytes (AC-EXT-CERT-02).
func (a *analyzer) attest(req snapshotRequest, report rawReport) (analysisResponse, error) {
	raw, err := canonicalJSON(report)
	if err != nil {
		return analysisResponse{}, fmt.Errorf("encode report: %w", err)
	}
	signed, err := crypto.SignAttestation(schema.AnalyzerAttestation{
		JobID:            req.JobID,
		Kind:             schema.AnalyzerSAST,
		EngineVersion:    a.engineVersion,
		RulesetHash:      a.rulesetHash,
		CommitSHA:        req.CommitSHA,
		SourceDigest:     req.SourceDigestSHA256,
		Verdict:          verdictFor(report.Findings, report.Problems),
		ReportHashSHA256: crypto.SHA256Hex(raw),
		// UTC with whole seconds: serialised as RFC 3339 ending in "Z", as the Noir circuit requires.
		IssuedAt: time.Now().UTC().Truncate(time.Second),
	}, a.key)
	if err != nil {
		return analysisResponse{}, err
	}
	return analysisResponse{Attestation: signed, Findings: report.Findings, RawReportJSON: raw}, nil
}

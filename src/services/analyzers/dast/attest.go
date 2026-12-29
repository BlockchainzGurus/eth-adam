package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"eth-adam/services/pkg/crypto"
	"eth-adam/services/pkg/schema"
)

// policyVersion describes how a scan becomes a verdict. Change it together with the code: it is part of
// rulesetHash, so that oracle flags the existing certificates for re-verification.
const policyVersion = "dast-policy/2: " +
	"one fresh sandbox per job; sourceDigest verified on both sides; every response bound to the job by a nonce; " +
	"entrypoint order explicit > .eth-adam.json > app.py main.py wsgi.py asgi.py; missing dependency is ERROR, other version is a warning; " +
	"local OpenAPI 3 document, routes, spider, passive rules, active rules; scan cut by time is ERROR; " +
	"ERROR on target not startable or ended, ZAP failure or logged error (except the network interfaces hidden by the confinement), no useful answer, over 10% unanswered requests; " +
	"FAIL on High risk with any confidence but False Positive, unknown risk is High; Medium, Low and Informational reported; " +
	"report=canonical JSON with alerts"

// rulesetHash binds the add-ons (rules included), the scan plan, the options of ZAP and the verdict policy.
func rulesetHash(pluginDir string) (string, error) {
	addons, err := crypto.ComputeSourceDigest(pluginDir)
	if err != nil {
		return "", fmt.Errorf("digest ZAP add-ons: %w", err)
	}
	plan, err := buildPlan(scanTask{app: &url.URL{Scheme: "http", Host: "<target>"}, routes: []string{"/<route>"}, openAPI: []byte("{}")}, "<home>")
	if err != nil {
		return "", err
	}
	parts := []string{
		"addons", addons, "plan", string(plan), "zap-args", strings.Join(zapArgs("<home>", "<relay>", "<key>"), " "),
		"policy", policyVersion,
	}
	return crypto.SHA256Hex([]byte(strings.Join(parts, "\x00"))), nil
}

// rawReport is the document whose SHA-256 is signed as reportHashSha256.
type rawReport struct {
	ZAP      json.RawMessage `json:"zap"` // null when ZAP did not complete
	Alerts   []alert         `json:"alerts"`
	Problems []string        `json:"problems"`
	// Target is null when the application did not start.
	Target      *targetInfo `json:"target"`
	Coverage    *coverage   `json:"coverage"`
	Confinement string      `json:"confinement"`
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
	Alerts        []alert                    `json:"alerts"`
	RawReportJSON []byte                     `json:"rawReportJson"`
}

// attest builds the report and signs the attestation over exactly its bytes (AC-EXT-CERT-02).
func (a *analyzer) attest(req analysisRequest, report rawReport) (analysisResponse, error) {
	report.Confinement = a.confinement
	report.Alerts = append([]alert{}, report.Alerts...)
	report.Problems = append([]string{}, report.Problems...)
	raw, err := canonicalJSON(report)
	if err != nil {
		return analysisResponse{}, fmt.Errorf("encode report: %w", err)
	}
	signed, err := crypto.SignAttestation(schema.AnalyzerAttestation{
		JobID:            req.JobID,
		Kind:             schema.AnalyzerDAST,
		EngineVersion:    a.engineVersion,
		RulesetHash:      a.rulesetHash,
		CommitSHA:        req.CommitSHA,
		SourceDigest:     req.SourceDigestSHA256,
		Verdict:          verdictFor(report.Alerts, report.Problems),
		ReportHashSHA256: crypto.SHA256Hex(raw),
		// UTC with whole seconds: serialised as RFC 3339 ending in "Z", as the Noir circuit requires.
		IssuedAt: time.Now().UTC().Truncate(time.Second),
	}, a.key)
	if err != nil {
		return analysisResponse{}, err
	}
	return analysisResponse{Attestation: signed, Alerts: report.Alerts, RawReportJSON: raw}, nil
}

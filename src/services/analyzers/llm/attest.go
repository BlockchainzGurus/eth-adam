package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"eth-adam/services/pkg/crypto"
	"eth-adam/services/pkg/schema"
)

// policyVersion describes how an answer becomes a verdict. Change it together with the code: it is part of
// rulesetHash, so that oracle flags the existing certificates for re-verification.
const policyVersion = "llm-policy/1: " +
	"code bound to the files signed by sast-analyzer; comments and literals stripped, paths aliased, SAST messages and snippets left out; " +
	"whole payload screened, injection=FAIL; ERROR on SAST ERROR, missing or unsupported source, strip failure, payload over the limit, " +
	"no allowed backend, guardrail or model failure, refusal, invalid answer; FAIL on SAST FAIL, model FAIL or HIGH/CRITICAL finding"

// Engine versions of the attestations signed without an answer of the model. They are never a PASS.
const (
	engineNone            = "none"
	engineGuardrailPrefix = "guardrail:"
)

// rulesetHash binds everything that decides a verdict, except the code.
func rulesetHash(guardrailModel string, threshold float64, b backends, localLimit int) string {
	parts := []string{
		"policy", policyVersion, "parser", parserVersion,
		"system", systemPrompt, "schema", answerSchema,
		"guardrail", guardrailModel, guardrailSystem, guardrailInstruct, guardrailQuery,
		"threshold", strconv.FormatFloat(threshold, 'g', -1, 64),
		"windows", strconv.Itoa(windowBytes), strconv.Itoa(windowOverlap),
		"limits", strconv.Itoa(maxPayloadBytes), strconv.Itoa(localLimit), strconv.Itoa(maxSourceBytes),
		"gemini-private", strconv.FormatBool(b.allowGeminiPrivate),
	}
	for _, m := range []modelBackend{b.gemini, b.local} {
		if m != nil {
			parts = append(parts, "backend", m.kind(), m.configuredModel())
		}
	}
	for _, name := range slices.Sorted(maps.Keys(languages)) {
		l := languages[name]
		parts = append(parts, "language", name)
		for _, kinds := range [][]string{l.comments, l.opaque, l.containers, l.code, l.delimiters} {
			parts = append(parts, strings.Join(kinds, " "))
		}
	}
	return crypto.SHA256Hex([]byte(strings.Join(parts, "\x00")))
}

type guardrailReport struct {
	Model     string  `json:"model"`
	Threshold float64 `json:"threshold"`
	// Score is null when the guardrail did not give an answer.
	Score *float64 `json:"score"`
}

// llmReport is the document whose SHA-256 is signed as reportHashSha256. It holds no source code.
type llmReport struct {
	Backend        string               `json:"backend"`
	RepoVisibility string               `json:"repoVisibility"`
	SASTVerdict    schema.Verdict       `json:"sastVerdict"`
	SASTReportHash string               `json:"sastReportHashSha256"`
	Guardrail      guardrailReport      `json:"guardrail"`
	PayloadSHA256  string               `json:"payloadSha256"`
	ModelVerdict   schema.Verdict       `json:"modelVerdict"`
	Findings       []modelFinding       `json:"findings"`
	SASTFindings   []schema.SASTFinding `json:"sastFindings"`
	SASTReview     []sastAssessment     `json:"sastReview"`
	Files          []reviewedFile       `json:"files"`
	NotReviewed    []string             `json:"notReviewed"`
	Problems       []string             `json:"problems"`
}

// outcome is the result of an analysis before the signature.
type outcome struct {
	verdict   schema.Verdict
	engine    string
	injection bool
	report    llmReport
}

type analysisResponse struct {
	Attestation       schema.AnalyzerAttestation `json:"attestation"`
	InjectionDetected bool                       `json:"injectionDetected"`
	GuardrailScore    float64                    `json:"guardrailScore"`
	Findings          []modelFinding             `json:"findings"`
	RawReportJSON     []byte                     `json:"rawReportJson"`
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

// orEmpty makes a nil list an empty JSON array.
func orEmpty[T any](s []T) []T { return append([]T{}, s...) }

// attest signs the attestation over exactly the bytes of the report (AC-EXT-CERT-02).
func (a *analyzer) attest(req *schema.LLMAnalysisRequest, o outcome) (analysisResponse, error) {
	r := o.report
	r.Findings, r.SASTFindings, r.SASTReview = orEmpty(r.Findings), orEmpty(r.SASTFindings), orEmpty(r.SASTReview)
	r.Files, r.NotReviewed, r.Problems = orEmpty(r.Files), orEmpty(r.NotReviewed), orEmpty(r.Problems)
	raw, err := canonicalJSON(r)
	if err != nil {
		return analysisResponse{}, fmt.Errorf("encode report: %w", err)
	}
	signed, err := crypto.SignAttestation(schema.AnalyzerAttestation{
		JobID:            req.JobID,
		Kind:             schema.AnalyzerLLM,
		EngineVersion:    o.engine,
		RulesetHash:      a.rulesetHash,
		CommitSHA:        req.CommitSHA,
		SourceDigest:     req.SourceDigestSHA256,
		Verdict:          o.verdict,
		ReportHashSHA256: crypto.SHA256Hex(raw),
		// UTC with whole seconds: serialised as RFC 3339 ending in "Z", as the Noir circuit requires.
		IssuedAt: a.now().UTC().Truncate(time.Second),
	}, a.key)
	if err != nil {
		return analysisResponse{}, err
	}
	score := 1.0 // the contract requires a number: without a screening it is the worst one
	if r.Guardrail.Score != nil {
		score = *r.Guardrail.Score
	}
	return analysisResponse{Attestation: signed, InjectionDetected: o.injection, GuardrailScore: score,
		Findings: r.Findings, RawReportJSON: raw}, nil
}

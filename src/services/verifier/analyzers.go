package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"time"
	"unicode/utf8"

	"eth-adam/services/pkg/crypto"
	"eth-adam/services/pkg/schema"
)

const (
	maxAnalyzerBytes = 64 << 20 // response: raw reports in base64
	maxLLMBytes      = 64 << 20 // body limit of llm-analyzer
	maxAttempts      = 4        // first call included
	defaultPause     = 5 * time.Second
	maxPause         = 30 * time.Second
	dastProfile      = "python-webapp"
)

var (
	errBadAttestation = errors.New("invalid result of an analyzer")
	errCodeTooLarge   = errors.New("sources beyond the limit of llm-analyzer")
	errUnavailable    = errors.New("service unavailable")
)

// analyzerService is one of the four services called by the pipeline.
type analyzerService struct {
	kind    schema.AnalyzerKind
	base    string
	path    string
	timeout time.Duration // one attempt: the write timeout of the service plus a margin
}

// missingError means that a service gave no usable result, so the job cannot be sent to oracle.
type missingError struct {
	kind schema.AnalyzerKind
	err  error
}

func (e *missingError) Error() string { return fmt.Sprintf("%s: %v", e.kind, e.err) }
func (e *missingError) Unwrap() error { return e.err }

// analyzerClient calls the analyzers over mTLS.
type analyzerClient struct {
	http                 *http.Client
	sbom, sast, dast, ai analyzerService
	pause                time.Duration // before the second attempt, then twice and three times as much
}

func newAnalyzerClient(client *http.Client, env func(key, fallback string) string) *analyzerClient {
	return &analyzerClient{
		http: client, pause: defaultPause,
		sbom: analyzerService{schema.AnalyzerSBOM, env("SBOM_URL", "https://sbom-gen:8443"), "/v1/sbom/generate", 155 * time.Second},
		sast: analyzerService{schema.AnalyzerSAST, env("SAST_URL", "https://sast-analyzer:8443"), "/v1/analyze/sast", 335 * time.Second},
		dast: analyzerService{schema.AnalyzerDAST, env("DAST_URL", "https://dast-analyzer:8443"), "/v1/analyze/dast", 335 * time.Second},
		ai:   analyzerService{schema.AnalyzerLLM, env("LLM_URL", "https://llm-analyzer:8443"), "/v1/analyze/llm", 380 * time.Second},
	}
}

// busyError is an answer 502 or 503, or a broken connection: the request can be repeated.
type busyError struct {
	after time.Duration // Retry-After, zero when absent
	err   error
}

func (e *busyError) Error() string { return e.err.Error() }
func (e *busyError) Unwrap() error { return e.err }

// retryAfter reads Retry-After in seconds; zero when it is absent or not a number.
func retryAfter(h http.Header) time.Duration {
	s, err := strconv.ParseInt(h.Get("Retry-After"), 10, 32)
	if err != nil || s < 0 {
		return 0
	}
	return time.Duration(s) * time.Second
}

// waitBefore sleeps before the next attempt, unless ctx ends first.
func waitBefore(ctx context.Context, attempt int, suggested, pause time.Duration) error {
	wait := pause * time.Duration(attempt)
	if suggested > 0 {
		wait = suggested
	}
	timer := time.NewTimer(min(wait, maxPause))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-timer.C:
		return nil
	}
}

// encodeJSON leaves <, > and & as they are, so that raw values are forwarded as received.
func encodeJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	err := enc.Encode(v)
	return buf.Bytes(), err
}

// post sends body and returns the answer 200, repeating the request a few times on 502, 503 and broken connections.
func (c *analyzerClient) post(ctx context.Context, svc analyzerService, jobID string, body []byte) ([]byte, error) {
	for attempt := 1; ; attempt++ {
		data, err := c.once(ctx, svc, body)
		if err == nil {
			return data, nil
		}
		if cause := context.Cause(ctx); cause != nil {
			return nil, cause
		}
		var busy *busyError
		if !errors.As(err, &busy) || attempt == maxAttempts {
			return nil, err
		}
		log.Printf("[verifier] job=%s %s attempt %d: %v", jobID, svc.kind, attempt, err)
		if err := waitBefore(ctx, attempt, busy.after, c.pause); err != nil {
			return nil, err
		}
	}
}

func (c *analyzerClient) once(parent context.Context, svc analyzerService, body []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parent, svc.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, svc.base+svc.path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if id, ok := ctx.Value(requestIDKey{}).(string); ok {
		req.Header.Set("X-Request-ID", id)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, &busyError{err: fmt.Errorf("%w: %w", errUnavailable, err)}
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusBadGateway, http.StatusServiceUnavailable:
		return nil, &busyError{after: retryAfter(resp.Header), err: fmt.Errorf("%w: status %d", errUnavailable, resp.StatusCode)}
	default:
		return nil, fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxAnalyzerBytes+1))
	if err != nil {
		return nil, &busyError{err: fmt.Errorf("%w: %w", errUnavailable, err)}
	}
	if len(data) > maxAnalyzerBytes {
		return nil, fmt.Errorf("%w: response too large", errBadAttestation)
	}
	return data, nil
}

// snapshotRequest is SnapshotTaskRequest and DASTAnalysisRequest of openapi-internal.yaml.
type snapshotRequest struct {
	JobID              string `json:"jobId"`
	SnapshotPath       string `json:"snapshotPath"`
	CommitSHA          string `json:"commitSha"`
	SourceDigestSHA256 string `json:"sourceDigestSha256"`
	TargetProfile      string `json:"targetProfile,omitempty"`
	DASTEntrypoint     string `json:"dastEntrypoint,omitempty"`
}

func (s snapshotJob) request() snapshotRequest {
	return snapshotRequest{JobID: s.job.JobID, SnapshotPath: s.snapshotPath, CommitSHA: s.job.CommitSHA,
		SourceDigestSHA256: s.job.SourceDigestSHA256}
}

// sbomResult keeps the document and its attestation as received: rawJson is hashed and certified.
type sbomResult struct {
	raw      json.RawMessage
	attRaw   json.RawMessage
	vendored json.RawMessage
	doc      schema.SBOMDocument
}

// signedResult keeps the attestation as received: the signature covers issuedAt and the prover compares its text.
type signedResult struct {
	raw       json.RawMessage
	report    json.RawMessage // rawReportJson, a base64 string
	reportDoc []byte          // the same, decoded
	att       schema.AnalyzerAttestation
	injection bool // only from llm-analyzer
}

func knownVerdict(v schema.Verdict) bool {
	return v == schema.VerdictPass || v == schema.VerdictFail || v == schema.VerdictError
}

func (c *analyzerClient) generateSBOM(ctx context.Context, s snapshotJob) (*sbomResult, error) {
	body, err := encodeJSON(s.request())
	if err != nil {
		return nil, err
	}
	data, err := c.post(ctx, c.sbom, s.job.JobID, body)
	if err != nil {
		return nil, err
	}
	var resp struct {
		SBOM            jsontext.Value `json:"sbom"`
		Attestation     jsontext.Value `json:"attestation"`
		VendoredMatches jsontext.Value `json:"vendoredMatches"`
	}
	out := &sbomResult{}
	// encoding/json/v2 refuses repeated members, which another decoder could read in a different way.
	if err := jsonv2.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("%w: response: %w", errBadAttestation, err)
	}
	if err := jsonv2.Unmarshal(resp.SBOM, &out.doc, jsonv2.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("%w: sbom: %w", errBadAttestation, err)
	}
	switch {
	case out.doc.CommitSHA != s.job.CommitSHA:
		return nil, fmt.Errorf("%w: SBOM of another commit", errBadAttestation)
	case len(out.doc.RawJSON) == 0, crypto.SHA256Hex(out.doc.RawJSON) != out.doc.SBOMHashSHA256:
		return nil, fmt.Errorf("%w: SBOM digest", errBadAttestation)
	case !knownVerdict(out.doc.SBOMVerdict):
		return nil, fmt.Errorf("%w: SBOM verdict", errBadAttestation)
	}
	att, err := decodeAttestation(resp.Attestation, c.sbom.kind, s)
	if err != nil {
		return nil, err
	}
	if att.ReportHashSHA256 != out.doc.SBOMHashSHA256 || att.Verdict != out.doc.SBOMVerdict {
		return nil, fmt.Errorf("%w: attestation of another SBOM", errBadAttestation)
	}
	out.raw, out.attRaw, out.vendored = json.RawMessage(resp.SBOM), json.RawMessage(resp.Attestation), json.RawMessage(resp.VendoredMatches)
	return out, nil
}

// decodeAttestation checks that the attestation is of this kind and bound to this job. The signature is verified by
// oracle, monitor and zk-prover, which hold the public keys.
func decodeAttestation(raw jsontext.Value, kind schema.AnalyzerKind, s snapshotJob) (schema.AnalyzerAttestation, error) {
	var att schema.AnalyzerAttestation
	if err := jsonv2.Unmarshal(raw, &att, jsonv2.RejectUnknownMembers(true)); err != nil {
		return att, fmt.Errorf("%w: attestation: %w", errBadAttestation, err)
	}
	switch {
	case att.Kind != kind:
		return att, fmt.Errorf("%w: kind %q", errBadAttestation, att.Kind)
	case att.JobID != s.job.JobID, att.CommitSHA != s.job.CommitSHA, att.SourceDigest != s.job.SourceDigestSHA256:
		return att, fmt.Errorf("%w: attestation of another job", errBadAttestation)
	case !knownVerdict(att.Verdict):
		return att, fmt.Errorf("%w: verdict", errBadAttestation)
	}
	return att, nil
}

// analyse calls a signing analyzer and checks its attestation. Nobody else receives the DAST and LLM reports: their digest
// is checked only here.
func (c *analyzerClient) analyse(ctx context.Context, svc analyzerService, s snapshotJob, body []byte) (*signedResult, error) {
	data, err := c.post(ctx, svc, s.job.JobID, body)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Attestation       jsontext.Value `json:"attestation"`
		RawReportJSON     jsontext.Value `json:"rawReportJson"`
		InjectionDetected bool           `json:"injectionDetected"`
	}
	if err := jsonv2.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("%w: response: %w", errBadAttestation, err)
	}
	out := &signedResult{raw: json.RawMessage(resp.Attestation), report: json.RawMessage(resp.RawReportJSON), injection: resp.InjectionDetected}
	if out.att, err = decodeAttestation(resp.Attestation, svc.kind, s); err != nil {
		return nil, err
	}
	if err := jsonv2.Unmarshal(resp.RawReportJSON, &out.reportDoc); err != nil {
		return nil, fmt.Errorf("%w: report: %w", errBadAttestation, err)
	}
	if len(out.reportDoc) == 0 || crypto.SHA256Hex(out.reportDoc) != out.att.ReportHashSHA256 {
		return nil, fmt.Errorf("%w: report digest", errBadAttestation)
	}
	return out, nil
}

func (c *analyzerClient) analyseSAST(ctx context.Context, s snapshotJob) (*signedResult, error) {
	body, err := encodeJSON(s.request())
	if err != nil {
		return nil, err
	}
	return c.analyse(ctx, c.sast, s, body)
}

func (c *analyzerClient) analyseDAST(ctx context.Context, s snapshotJob) (*signedResult, error) {
	req := s.request()
	req.TargetProfile, req.DASTEntrypoint = dastProfile, s.dastEntrypoint
	body, err := encodeJSON(req)
	if err != nil {
		return nil, err
	}
	return c.analyse(ctx, c.dast, s, body)
}

// llmRequest is schema.LLMAnalysisRequest with the SAST evidence as received.
type llmRequest struct {
	JobID                string                `json:"jobId"`
	CommitSHA            string                `json:"commitSha"`
	SourceDigestSHA256   string                `json:"sourceDigestSha256"`
	RepoVisibility       schema.RepoVisibility `json:"repoVisibility"`
	VendoredCodeDetected bool                  `json:"vendoredCodeDetected,omitempty"`
	CodeFiles            []schema.CodeFile     `json:"codeFiles"`
	SASTAttestation      json.RawMessage       `json:"sastAttestation"`
	SASTRawReportJSON    json.RawMessage       `json:"sastRawReportJson"`
}

func (c *analyzerClient) analyseLLM(ctx context.Context, s snapshotJob, sbom *sbomResult, sast *signedResult) (*signedResult, error) {
	files, err := codeFiles(s.snapshotPath, sast.reportDoc)
	if err != nil {
		return nil, err
	}
	body, err := encodeJSON(llmRequest{
		JobID: s.job.JobID, CommitSHA: s.job.CommitSHA, SourceDigestSHA256: s.job.SourceDigestSHA256,
		RepoVisibility: s.visibility, VendoredCodeDetected: sbom.doc.VendoredCodeDetected, CodeFiles: files,
		SASTAttestation: sast.raw, SASTRawReportJSON: sast.report,
	})
	if err != nil {
		return nil, err
	}
	if len(body) > maxLLMBytes {
		return nil, fmt.Errorf("%w: request of %d bytes", errCodeTooLarge, len(body))
	}
	return c.analyse(ctx, c.ai, s, body)
}

// codeFiles reads the files that the signed SAST report marks as sources, unchanged. A file that is not UTF-8 cannot be
// carried by JSON: it is left out, and llm-analyzer signs ERROR for the missing source.
func codeFiles(dir string, sastReport []byte) ([]schema.CodeFile, error) {
	var report struct {
		Files []struct {
			Path   string `json:"path"`
			Source bool   `json:"source"`
		} `json:"files"`
	}
	if err := json.Unmarshal(sastReport, &report); err != nil || report.Files == nil {
		return nil, fmt.Errorf("%w: SAST report without files", errBadAttestation)
	}
	root, err := os.OpenRoot(dir) // no path of the report can leave the snapshot
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	out, total := []schema.CodeFile{}, 0
	for _, f := range report.Files {
		if !f.Source {
			continue
		}
		data, err := root.ReadFile(filepath.FromSlash(f.Path))
		if err != nil {
			return nil, fmt.Errorf("read source %q: %w", f.Path, err)
		}
		if total += len(data); total > maxLLMBytes {
			return nil, fmt.Errorf("%w: more than %d bytes", errCodeTooLarge, maxLLMBytes)
		}
		if utf8.Valid(data) {
			out = append(out, schema.CodeFile{Path: f.Path, Language: language(f.Path), Content: string(data)})
		}
	}
	return out, nil
}

// language is informative: llm-analyzer finds the language by itself.
func language(name string) string {
	switch ext := path.Ext(name); ext {
	case ".py":
		return "python"
	case ".js", ".jsx", ".mjs", ".cjs":
		return "javascript"
	case ".ts", ".tsx":
		return "typescript"
	case ".sh", ".bash":
		return "bash"
	case "":
		return "unknown"
	default:
		return ext[1:]
	}
}

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"eth-adam/services/pkg/crypto"
	"eth-adam/services/pkg/schema"
)

const (
	testKey       = "SECRET-gemini-key-0123"
	secretLiteral = "TOPSECRET_LITERAL"
	appSource     = "import os\n# a comment\ndef run(cmd):\n    os.system(cmd + '" + secretLiteral + "')\n"
)

type fakeGuardrail struct {
	score   float64
	err     error
	calls   atomic.Int32
	payload string
}

func (g *fakeGuardrail) EvaluatePromptInjection(_ context.Context, payload string) (float64, error) {
	g.calls.Add(1)
	g.payload = payload
	return g.score, g.err
}

// fakeModel is an HTTP server that answers as Gemini and as an OpenAI compatible server.
type fakeModel struct {
	*httptest.Server
	calls  atomic.Int32
	prompt string
	header http.Header
	// reply receives the two nonces found in the prompt and writes the response.
	reply func(w http.ResponseWriter, start, end string)
}

var nonceRe = regexp.MustCompile(`PAYLOAD_(?:START|END) ([A-Z2-7]{26})`)

func newFakeModel(t *testing.T, reply func(w http.ResponseWriter, start, end string)) *fakeModel {
	t.Helper()
	m := &fakeModel{reply: reply}
	m.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.calls.Add(1)
		m.header = r.Header.Clone()
		body, _ := io.ReadAll(r.Body)
		m.prompt = string(body)
		found := nonceRe.FindAllStringSubmatch(m.prompt, -1)
		if len(found) != 2 {
			t.Errorf("%d nonces in the prompt", len(found))
			return
		}
		m.reply(w, found[0][1], found[1][1])
	}))
	t.Cleanup(m.Close)
	return m
}

func (m *fakeModel) gemini() *geminiBackend {
	return &geminiBackend{base: m.URL, model: "gemini-test", key: testKey, client: newHTTPClient(nil)}
}

func (m *fakeModel) local(t *testing.T) *localBackend {
	t.Helper()
	l, err := newLocalBackend(m.URL+"/v1", "local-test")
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func toJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// geminiText wraps the text of the model in a Gemini response.
func geminiText(text, finish, model string) string {
	raw, _ := json.Marshal(map[string]any{"modelVersion": model, "candidates": []any{map[string]any{
		"finishReason": finish, "content": map[string]any{"parts": []any{map[string]any{"text": text}}}}}})
	return string(raw)
}

func answerText(start, end, verdict, findings string) string {
	return `{"startNonce":"` + start + `","endNonce":"` + end + `","verdict":"` + verdict + `","findings":[` + findings + `],"sastReview":[]}`
}

// replyVerdict is a well-behaved Gemini that answers verdict.
func replyVerdict(verdict, findings string) func(http.ResponseWriter, string, string) {
	return func(w http.ResponseWriter, start, end string) {
		_, _ = io.WriteString(w, geminiText(answerText(start, end, verdict, findings), "STOP", "gemini-test-001"))
	}
}

type fixture struct {
	a         *analyzer
	guardrail *fakeGuardrail
	pub       ed25519.PublicKey
	sastKey   ed25519.PrivateKey
	req       schema.LLMAnalysisRequest
}

// newFixture returns an analyzer with the given backends and a valid request whose SAST verdict is sast.
func newFixture(t *testing.T, b backends, sast schema.Verdict) *fixture {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sastPub, sastKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	g := &fakeGuardrail{score: 0.02}
	f := &fixture{guardrail: g, pub: pub, sastKey: sastKey, a: &analyzer{
		key: key, sastKey: sastPub, guardrail: g, guardrailModel: "shield", threshold: 0.5, backends: b, localLimit: maxPayloadBytes,
		rulesetHash: strings.Repeat("a", 64), budget: defaultBudget, now: time.Now, slot: make(chan struct{}, 1),
	}}
	f.req = schema.LLMAnalysisRequest{
		JobID: "job_0123456789", CommitSHA: strings.Repeat("1", 40), SourceDigestSHA256: strings.Repeat("2", 64),
		RepoVisibility: schema.RepoPublic,
		CodeFiles:      []schema.CodeFile{{Path: "app.py", Language: "python", Content: appSource}},
	}
	f.sign(t, sast, []signedFile{
		{Path: "README.md", SHA256: strings.Repeat("3", 64)},
		{Path: "app.py", SHA256: crypto.SHA256Hex([]byte(appSource)), Source: true},
	})
	return f
}

// sign replaces the SAST evidence of the request.
func (f *fixture) sign(t *testing.T, verdict schema.Verdict, files []signedFile) {
	t.Helper()
	f.req.SASTRawReportJSON = []byte(toJSON(t, map[string]any{"semgrep": nil, "problems": []string{}, "files": files,
		"findings": []schema.SASTFinding{{Tool: "bandit", RuleID: "B605", Severity: "HIGH", FilePath: "app.py", Line: 4,
			CWE: "CWE-78", Message: "SAST_MESSAGE", Snippet: "os.system(cmd + '" + secretLiteral + "')"}}}))
	f.resign(t, func(att *schema.AnalyzerAttestation) { att.Verdict = verdict })
}

// resign signs the SAST attestation again after a change.
func (f *fixture) resign(t *testing.T, change func(*schema.AnalyzerAttestation)) {
	t.Helper()
	att := schema.AnalyzerAttestation{
		JobID: f.req.JobID, Kind: schema.AnalyzerSAST, EngineVersion: "semgrep", RulesetHash: strings.Repeat("4", 64),
		CommitSHA: f.req.CommitSHA, SourceDigest: f.req.SourceDigestSHA256, Verdict: schema.VerdictPass,
		ReportHashSHA256: crypto.SHA256Hex(f.req.SASTRawReportJSON), IssuedAt: time.Now().UTC().Truncate(time.Second),
	}
	change(&att)
	signed, err := crypto.SignAttestation(att, f.sastKey)
	if err != nil {
		t.Fatal(err)
	}
	f.req.SASTAttestation = signed
}

func (f *fixture) post(t *testing.T) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	f.a.routes(false).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/analyze/llm", strings.NewReader(toJSON(t, f.req))))
	return rec
}

// analyse posts the request and checks what holds for every signed answer.
func (f *fixture) analyse(t *testing.T, want schema.Verdict) (analysisResponse, llmReport) {
	t.Helper()
	rec := f.post(t)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var resp analysisResponse
	var report llmReport
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(resp.RawReportJSON, &report); err != nil {
		t.Fatal(err)
	}
	att := resp.Attestation
	switch {
	case att.Verdict != want:
		t.Fatalf("verdict %s, want %s: %v", att.Verdict, want, report.Problems)
	case !crypto.VerifyAttestation(att, f.pub), att.ReportHashSHA256 != crypto.SHA256Hex(resp.RawReportJSON):
		t.Fatal("invalid signature or report hash")
	case att.Kind != schema.AnalyzerLLM, att.JobID != f.req.JobID, att.CommitSHA != f.req.CommitSHA, att.SourceDigest != f.req.SourceDigestSHA256:
		t.Fatalf("attestation of another job: %+v", att)
	case att.EngineVersion == "", len(att.EngineVersion) > maxEngineVersionBytes, !strings.HasSuffix(att.IssuedAt.Format(time.RFC3339), "Z"):
		t.Fatalf("not usable by the Noir circuit: %+v", att)
	}
	for _, secret := range []string{testKey, secretLiteral, "SAST_MESSAGE"} {
		if strings.Contains(string(resp.RawReportJSON), secret) || strings.Contains(rec.Body.String(), secret) {
			t.Fatalf("%s in the report", secret)
		}
	}
	return resp, report
}

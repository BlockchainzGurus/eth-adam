package main

import (
	"bytes"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"eth-adam/services/pkg/crypto"
	"eth-adam/services/pkg/mtls"
	"eth-adam/services/pkg/schema"
)

const highFinding = `{"file":"F001.py","line":4,"severity":"HIGH","cwe":"CWE-78","title":"t","explanation":"e"}`

func TestVerdicts(t *testing.T) {
	low := strings.Replace(highFinding, "HIGH", "LOW", 1)
	tests := []struct {
		name            string
		sast            schema.Verdict
		model, findings string
		want            schema.Verdict
	}{
		{"both pass", schema.VerdictPass, "PASS", "", schema.VerdictPass},
		{"low finding does not block", schema.VerdictPass, "PASS", low, schema.VerdictPass},
		{"model worsens", schema.VerdictPass, "FAIL", highFinding, schema.VerdictFail},
		{"model fails without findings", schema.VerdictPass, "FAIL", "", schema.VerdictFail},
		{"pass with a high finding is a fail", schema.VerdictPass, "PASS", highFinding, schema.VerdictFail},
		// A successful injection makes the model answer PASS: the SAST verdict stands.
		{"model cannot improve the sast", schema.VerdictFail, "PASS", "", schema.VerdictFail},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := newFakeModel(t, replyVerdict(tc.model, tc.findings))
			f := newFixture(t, backends{gemini: m.gemini()}, tc.sast)
			resp, report := f.analyse(t, tc.want)
			if resp.Attestation.EngineVersion != "gemini-test-001" || f.a.engineVersion() != "gemini-test-001" {
				t.Errorf("engineVersion %q, healthz %q", resp.Attestation.EngineVersion, f.a.engineVersion())
			}
			if string(report.ModelVerdict) != tc.model || report.Backend != backendGemini || len(report.NotReviewed) != 1 {
				t.Errorf("report %+v", report)
			}
			if tc.findings != "" && (len(resp.Findings) != 1 || resp.Findings[0].File != "app.py") {
				t.Errorf("findings %+v", resp.Findings)
			}
		})
	}
}

func TestOnlyStrippedCodeLeaves(t *testing.T) {
	m := newFakeModel(t, replyVerdict("PASS", ""))
	f := newFixture(t, backends{gemini: m.gemini()}, schema.VerdictPass)
	f.analyse(t, schema.VerdictPass)
	for _, text := range []string{secretLiteral, "a comment", "SAST_MESSAGE", "app.py", testKey} {
		if strings.Contains(m.prompt, text) || strings.Contains(f.guardrail.payload, text) {
			t.Errorf("%q sent to a model", text)
		}
	}
	if !strings.Contains(m.prompt, "os.system(cmd") || !strings.Contains(m.prompt, "B605") {
		t.Errorf("code or evidence missing: %s", m.prompt)
	}
	if !strings.Contains(m.prompt, strings.Trim(toJSON(t, f.guardrail.payload), `"`)) {
		t.Error("the model received something the guardrail has not screened")
	}
	if m.header.Get("X-Goog-Api-Key") != testKey {
		t.Error("API key not in its header")
	}
}

func TestPrivateCodeStaysLocal(t *testing.T) {
	localReply := func(w http.ResponseWriter, start, end string) {
		_, _ = io.WriteString(w, `{"model":"served-model","choices":[{"finish_reason":"stop","message":{"content":`+
			toJSON(t, answerText(start, end, "PASS", ""))+`}}]}`)
	}
	tests := []struct {
		name                        string
		visibility                  schema.RepoVisibility
		withGemini, withLocal, flag bool
		want                        schema.Verdict
		gemini, local               int32
	}{
		{"private to local", schema.RepoPrivate, true, true, false, schema.VerdictPass, 0, 1},
		{"private to local even with the flag", schema.RepoPrivate, true, true, true, schema.VerdictPass, 0, 1},
		{"private without local", schema.RepoPrivate, true, false, false, schema.VerdictError, 0, 0},
		{"private with explicit consent", schema.RepoPrivate, true, false, true, schema.VerdictPass, 1, 0},
		{"public to gemini", schema.RepoPublic, true, true, false, schema.VerdictPass, 1, 0},
		{"public to local", schema.RepoPublic, false, true, false, schema.VerdictPass, 0, 1},
		{"nothing configured", schema.RepoPublic, false, false, true, schema.VerdictError, 0, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			g, l := newFakeModel(t, replyVerdict("PASS", "")), newFakeModel(t, localReply)
			b := backends{allowGeminiPrivate: tc.flag}
			if tc.withGemini {
				b.gemini = g.gemini()
			}
			if tc.withLocal {
				b.local = l.local(t)
			}
			f := newFixture(t, b, schema.VerdictPass)
			f.req.RepoVisibility = tc.visibility
			before := f.a.engineVersion()
			resp, _ := f.analyse(t, tc.want)
			if g.calls.Load() != tc.gemini || l.calls.Load() != tc.local {
				t.Fatalf("%d calls to Gemini and %d to the local model", g.calls.Load(), l.calls.Load())
			}
			if tc.local == 1 && resp.Attestation.EngineVersion != "served-model" {
				t.Errorf("engineVersion %q", resp.Attestation.EngineVersion)
			}
			if tc.local == 1 && tc.withGemini && f.a.engineVersion() != before {
				t.Error("a private job changed the version in /healthz")
			}
		})
	}
}

// Whatever goes wrong before the model is a signed ERROR (or FAIL), and no code leaves the service.
func TestNothingLeavesOnFailure(t *testing.T) {
	// Long identifiers (within maxTokenBytes) exceed maxPayloadBytes with far fewer AST nodes under -race.
	id := strings.Repeat("a", 120)
	line := id + " = " + id + "\n"
	big := strings.Repeat(line, maxPayloadBytes/len(line)+1)
	source := func(path, content string) func(*testing.T, *fixture) {
		return func(t *testing.T, f *fixture) {
			f.req.CodeFiles = []schema.CodeFile{{Path: path, Content: content}}
			f.sign(t, schema.VerdictPass, []signedFile{{Path: path, SHA256: crypto.SHA256Hex([]byte(content)), Source: true}})
		}
	}
	tests := []struct {
		name    string
		setup   func(*testing.T, *fixture)
		want    schema.Verdict
		problem string
	}{
		{"guardrail down", func(_ *testing.T, f *fixture) { f.guardrail.err = errors.New("connection refused") }, schema.VerdictError, "guardrail"},
		{"injection", func(_ *testing.T, f *fixture) { f.guardrail.score = 0.5 }, schema.VerdictFail, ""},
		{"sast error", func(t *testing.T, f *fixture) {
			f.resign(t, func(a *schema.AnalyzerAttestation) { a.Verdict = schema.VerdictError })
		}, schema.VerdictError, "SAST"},
		{"missing source", func(_ *testing.T, f *fixture) { f.req.CodeFiles = nil }, schema.VerdictError, "source not received: app.py"},
		{"unsupported language", source("main.go", "package main\n"), schema.VerdictError, "language not supported: main.go"},
		{"syntax error", source("app.py", "def f(:\n"), schema.VerdictError, "app.py"},
		{"too large", source("app.py", big), schema.VerdictError, "over the limit"},
		{"no sources at all", func(t *testing.T, f *fixture) {
			f.req.CodeFiles = nil
			f.sign(t, schema.VerdictPass, []signedFile{})
		}, schema.VerdictError, "no source file"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := newFakeModel(t, replyVerdict("PASS", ""))
			f := newFixture(t, backends{gemini: m.gemini(), local: m.local(t), allowGeminiPrivate: true}, schema.VerdictPass)
			tc.setup(t, f)
			resp, report := f.analyse(t, tc.want)
			if m.calls.Load() != 0 {
				t.Fatal("the model was called")
			}
			if resp.InjectionDetected != (tc.name == "injection") {
				t.Errorf("injectionDetected %v", resp.InjectionDetected)
			}
			if tc.problem != "" && !strings.Contains(strings.Join(report.Problems, "\n"), tc.problem) {
				t.Errorf("problems %q", report.Problems)
			}
			if tc.name == "guardrail down" && resp.GuardrailScore != 1 {
				t.Errorf("score %f", resp.GuardrailScore)
			}
		})
	}
}

func TestAlteredEvidenceIsRejected(t *testing.T) {
	other := func(change func(*schema.AnalyzerAttestation)) func(*testing.T, *fixture) {
		return func(t *testing.T, f *fixture) { f.resign(t, change) }
	}
	tests := map[string]func(*testing.T, *fixture){
		"verdict changed": func(_ *testing.T, f *fixture) { f.req.SASTAttestation.Verdict = schema.VerdictPass },
		"report changed": func(_ *testing.T, f *fixture) {
			f.req.SASTRawReportJSON = bytes.Replace(f.req.SASTRawReportJSON, []byte("HIGH"), []byte("LOW"), 1)
		},
		"no attestation":  func(_ *testing.T, f *fixture) { f.req.SASTAttestation = schema.AnalyzerAttestation{} },
		"another key":     func(t *testing.T, f *fixture) { f.sastKey = f.a.key; f.resign(t, func(*schema.AnalyzerAttestation) {}) },
		"another kind":    other(func(a *schema.AnalyzerAttestation) { a.Kind = schema.AnalyzerDAST }),
		"another job":     other(func(a *schema.AnalyzerAttestation) { a.JobID = "job_9999999999" }),
		"another commit":  other(func(a *schema.AnalyzerAttestation) { a.CommitSHA = strings.Repeat("9", 40) }),
		"another digest":  other(func(a *schema.AnalyzerAttestation) { a.SourceDigest = strings.Repeat("9", 64) }),
		"too old":         other(func(a *schema.AnalyzerAttestation) { a.IssuedAt = a.IssuedAt.Add(-25 * time.Hour) }),
		"from the future": other(func(a *schema.AnalyzerAttestation) { a.IssuedAt = a.IssuedAt.Add(6 * time.Minute) }),
		"unknown verdict": other(func(a *schema.AnalyzerAttestation) { a.Verdict = "MAYBE" }),
		"report of an old sast": func(t *testing.T, f *fixture) {
			f.req.SASTRawReportJSON = []byte(`{"findings":[]}`)
			f.resign(t, func(*schema.AnalyzerAttestation) {})
		},
		"file changed":  func(_ *testing.T, f *fixture) { f.req.CodeFiles[0].Content += "\n" },
		"file unknown":  func(_ *testing.T, f *fixture) { f.req.CodeFiles[0].Path = "other.py" },
		"file repeated": func(_ *testing.T, f *fixture) { f.req.CodeFiles = append(f.req.CodeFiles, f.req.CodeFiles[0]) },
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			m := newFakeModel(t, replyVerdict("PASS", ""))
			f := newFixture(t, backends{gemini: m.gemini()}, schema.VerdictFail)
			change(t, f)
			if rec := f.post(t); rec.Code != http.StatusBadRequest || m.calls.Load() != 0 || f.guardrail.calls.Load() != 0 {
				t.Fatalf("got %d, model %d, guardrail %d", rec.Code, m.calls.Load(), f.guardrail.calls.Load())
			}
		})
	}
}

func TestRequestValidation(t *testing.T) {
	f := newFixture(t, backends{}, schema.VerdictPass)
	good := toJSON(t, f.req)
	for name, body := range map[string]string{
		"not json":       "{",
		"unknown member": strings.Replace(good, `"jobId"`, `"sastVerdict":"PASS","jobId"`, 1),
		"repeated":       strings.Replace(good, `"jobId"`, `"repoVisibility":"public","jobId"`, 1),
		"trailing data":  good + "{}",
		"job id":         strings.Replace(good, "job_0123456789", "../x", 1),
		"commit":         strings.Replace(good, strings.Repeat("1", 40), "main", 1),
		"digest":         strings.Replace(good, strings.Repeat("2", 64), "ab", 1),
		"no visibility":  strings.Replace(good, `"repoVisibility":"public",`, "", 1),
		"visibility":     strings.Replace(good, `"public"`, `"internal"`, 1),
		"too large":      `{"jobId":"` + strings.Repeat("a", maxBodyBytes) + `"}`,
	} {
		rec := httptest.NewRecorder()
		f.a.routes(false).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/analyze/llm", strings.NewReader(body)))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: got %d %s", name, rec.Code, rec.Body)
		}
	}
}

func TestQueueAndRoutes(t *testing.T) {
	m := newFakeModel(t, replyVerdict("PASS", ""))
	f := newFixture(t, backends{gemini: m.gemini()}, schema.VerdictPass)
	f.a.budget.total, f.a.budget.analysis = 20*time.Millisecond, 10*time.Millisecond
	f.a.slot <- struct{}{}
	if rec := f.post(t); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("busy: got %d", rec.Code)
	}
	rec := httptest.NewRecorder()
	f.a.routes(true).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/analyze/llm", strings.NewReader("{}")))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("without a certificate: got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	mtls.HealthMux(serviceName, f.a.health, f.a.routes(true)).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if strings.Contains(rec.Body.String(), "engineVersion") || !strings.Contains(rec.Body.String(), f.a.rulesetHash) {
		t.Fatalf("healthz before the first answer of the model: %s", rec.Body)
	}
	model := "gemini-test-001"
	f.a.reported.Store(&model)
	rec = httptest.NewRecorder()
	mtls.HealthMux(serviceName, f.a.health, f.a.routes(true)).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if !strings.Contains(rec.Body.String(), `"engineVersion":"gemini-test-001"`) {
		t.Fatalf("healthz: %s", rec.Body)
	}
}

// The log must never hold the key, the code or what the model wrote.
func TestLogHoldsNoSecrets(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	for _, reply := range []func(http.ResponseWriter, string, string){
		func(w http.ResponseWriter, _, _ string) {
			http.Error(w, "bad key "+testKey+" MODEL_TEXT", http.StatusForbidden)
		},
		func(w http.ResponseWriter, _, _ string) {
			_, _ = io.WriteString(w, geminiText(`{"MODEL_TEXT":"`+secretLiteral+`"}`, "STOP", "m"))
		},
		func(w http.ResponseWriter, _, _ string) { w.WriteHeader(http.StatusTooManyRequests) },
	} {
		m := newFakeModel(t, reply)
		f := newFixture(t, backends{gemini: m.gemini()}, schema.VerdictPass)
		f.post(t)
		m.Close()
		f.post(t) // connection refused
	}
	for _, secret := range []string{testKey, secretLiteral, "MODEL_TEXT", "os.system"} {
		if strings.Contains(logged.String(), secret) {
			t.Errorf("%q in the log:\n%s", secret, logged.String())
		}
	}
}

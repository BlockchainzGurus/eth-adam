package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"eth-adam/services/pkg/schema"
)

func TestBadModelAnswersAreErrors(t *testing.T) {
	text := func(edit func(string) string) func(http.ResponseWriter, string, string) {
		return func(w http.ResponseWriter, start, end string) {
			_, _ = io.WriteString(w, geminiText(edit(answerText(start, end, "PASS", highFindingAsLow)), "STOP", "m"))
		}
	}
	replace := func(old, repl string) func(http.ResponseWriter, string, string) {
		return text(func(s string) string { return strings.Replace(s, old, repl, 1) })
	}
	raw := func(body string) func(http.ResponseWriter, string, string) {
		return func(w http.ResponseWriter, _, _ string) { _, _ = io.WriteString(w, body) }
	}
	finish := func(reason, model string) func(http.ResponseWriter, string, string) {
		return func(w http.ResponseWriter, start, end string) {
			_, _ = io.WriteString(w, geminiText(answerText(start, end, "PASS", ""), reason, model))
		}
	}
	tests := map[string]func(http.ResponseWriter, string, string){
		"truncated answer":   text(func(s string) string { return s[:len(s)/2] }),
		"markdown fence":     text(func(s string) string { return "```json\n" + s + "\n```" }),
		"trailing data":      text(func(s string) string { return s + "{}" }),
		"empty":              text(func(string) string { return " " }),
		"unknown member":     replace(`{`, `{"note":"ok",`),
		"repeated member":    replace(`"verdict":"PASS"`, `"verdict":"FAIL","verdict":"PASS"`),
		"wrong verdict":      replace(`"PASS"`, `"SAFE"`),
		"wrong case":         replace(`"verdict"`, `"Verdict"`),
		"error verdict":      replace(`"PASS"`, `"ERROR"`),
		"no findings":        replace(`"findings":[`+highFindingAsLow+`],`, ``),
		"null findings":      replace(`[`+highFindingAsLow+`]`, `null`),
		"unknown file":       replace("F001.py", "F002.py"),
		"line zero":          replace(`"line":4`, `"line":0`),
		"line after the end": replace(`"line":4`, `"line":6`),
		"unknown severity":   replace(`"LOW"`, `"INFO"`),
		"no title":           replace(`"title":"t"`, `"title":" "`),
		"unasked review":     replace(`"sastReview":[]`, `"sastReview":[{"index":1,"assessment":"CONFIRMED","explanation":""}]`),
		"review no index":    replace(`"sastReview":[]`, `"sastReview":[{"assessment":"CONFIRMED","explanation":""}]`),
		"start nonce": func(w http.ResponseWriter, _, end string) {
			_, _ = io.WriteString(w, geminiText(answerText("", end, "PASS", ""), "STOP", "m"))
		},
		"end nonce": func(w http.ResponseWriter, start, _ string) {
			_, _ = io.WriteString(w, geminiText(answerText(start, start, "PASS", ""), "STOP", "m"))
		},
		"too many findings": func(w http.ResponseWriter, start, end string) {
			many := strings.TrimSuffix(strings.Repeat(highFindingAsLow+",", maxFindings+1), ",")
			_, _ = io.WriteString(w, geminiText(answerText(start, end, "PASS", many), "STOP", "m"))
		},
		"not json":        raw("<html>"),
		"no candidates":   raw(`{"modelVersion":"m"}`),
		"blocked prompt":  raw(`{"modelVersion":"m","promptFeedback":{"blockReason":"SAFETY"}}`),
		"max tokens":      finish("MAX_TOKENS", "m"),
		"safety":          finish("SAFETY", "m"),
		"no reason":       finish("", "m"),
		"no model":        finish("STOP", ""),
		"long model name": finish("STOP", strings.Repeat("m", maxEngineVersionBytes+1)),
		"model name":      finish("STOP", "m\nx"),
		"server error":    func(w http.ResponseWriter, _, _ string) { w.WriteHeader(http.StatusInternalServerError) },
		"huge":            raw(strings.Repeat(" ", maxModelResponseBytes+1)),
	}
	for name, reply := range tests {
		t.Run(name, func(t *testing.T) {
			m := newFakeModel(t, reply)
			f := newFixture(t, backends{gemini: m.gemini()}, schema.VerdictPass)
			_, report := f.analyse(t, schema.VerdictError)
			if m.calls.Load() != 1 || len(report.Problems) != 1 || len(report.Findings) != 0 {
				t.Fatalf("calls %d, report %+v", m.calls.Load(), report)
			}
		})
	}
	m := newFakeModel(t, text(func(s string) string { return s }))
	newFixture(t, backends{gemini: m.gemini()}, schema.VerdictPass).analyse(t, schema.VerdictPass) // the unedited answer is valid
}

var highFindingAsLow = strings.Replace(highFinding, "HIGH", "LOW", 1)

func TestLocalAnswers(t *testing.T) {
	ok := `{"model":"m","choices":[{"finish_reason":"stop","message":{"content":"{}"}}]}`
	if got, err := parseLocal([]byte(ok)); err != nil || got != (modelAnswer{"m", "{}"}) {
		t.Fatalf("%+v %v", got, err)
	}
	for name, tc := range map[string]struct {
		old, repl string
		want      error
	}{
		"cut by length":  {`"stop"`, `"length"`, errModelStopped},
		"no reason":      {`"finish_reason":"stop",`, ``, errModelStopped},
		"content filter": {`"stop"`, `"content_filter"`, errModelRefused},
		"refusal":        {`"content"`, `"refusal":"no","content"`, errModelRefused},
		"no model":       {`"model":"m",`, ``, errModelName},
		"empty content":  {`"{}"`, `""`, errModelAnswer},
		"no choices":     {`[{"finish_reason":"stop","message":{"content":"{}"}}]`, `[]`, errModelAnswer},
		"truncated":      {`}]}`, ``, errModelAnswer},
	} {
		if _, err := parseLocal([]byte(strings.Replace(ok, tc.old, tc.repl, 1))); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", name, err, tc.want)
		}
	}
}

func TestBackendTimeoutAndRateLimit(t *testing.T) {
	slow := newFakeModel(t, func(http.ResponseWriter, string, string) { time.Sleep(200 * time.Millisecond) })
	f := newFixture(t, backends{gemini: slow.gemini()}, schema.VerdictPass)
	f.a.budget.model = 20 * time.Millisecond
	if _, report := f.analyse(t, schema.VerdictError); report.Problems[0] != errBackendTimeout.Error() {
		t.Fatalf("problems %q", report.Problems)
	}
	for _, status := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		limited := newFakeModel(t, func(w http.ResponseWriter, _, _ string) { w.WriteHeader(status) })
		f = newFixture(t, backends{gemini: limited.gemini()}, schema.VerdictPass)
		if rec := f.post(t); rec.Code != http.StatusServiceUnavailable || strings.Contains(rec.Body.String(), "attestation") {
			t.Fatalf("model status %d: got %d %s", status, rec.Code, rec.Body)
		}
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	stolen := false
	thief := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { stolen = true }))
	defer thief.Close()
	m := newFakeModel(t, func(w http.ResponseWriter, _, _ string) {
		w.Header().Set("Location", thief.URL)
		w.WriteHeader(http.StatusTemporaryRedirect)
	})
	newFixture(t, backends{gemini: m.gemini()}, schema.VerdictPass).analyse(t, schema.VerdictError)
	newFixture(t, backends{local: m.local(t)}, schema.VerdictPass).analyse(t, schema.VerdictError)
	if stolen {
		t.Fatal("code sent to the target of a redirect")
	}
}

func TestLocalClientRefusesPublicAddresses(t *testing.T) {
	// Literal addresses: the dialer refuses them before any packet is sent.
	for _, addr := range []string{"http://8.8.8.8/v1", "http://[2001:4860:4860::8888]/v1", "http://169.254.169.254/v1", "http://[::ffff:8.8.8.8]/v1"} {
		l, err := newLocalBackend(addr, "m")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := l.ask(context.Background(), "s", "u"); err == nil || !strings.Contains(err.Error(), "public address") {
			t.Errorf("%s: %v", addr, err)
		}
		if _, err := NewOpenAIGuardrailClient(addr, "m").EvaluatePromptInjection(context.Background(), "x"); err == nil || !strings.Contains(err.Error(), "public address") {
			t.Errorf("guardrail %s: %v", addr, err)
		}
	}
}

func TestConfiguration(t *testing.T) {
	for _, raw := range []string{"NaN", "0", "-1", "1.01", "50", "Inf", "x"} {
		if _, err := parseThreshold(raw); err == nil {
			t.Errorf("threshold %q accepted", raw)
		}
	}
	if v, err := parseThreshold("0.7"); err != nil || v != 0.7 {
		t.Errorf("threshold: %v %v", v, err)
	}
	for _, raw := range []string{"0", "-5", "x", strconv.Itoa(maxPayloadBytes + 1)} {
		if _, err := parseLocalLimit(raw); err == nil {
			t.Errorf("limit %q accepted", raw)
		}
	}
	load := func(env map[string]string) (backends, error) {
		return loadBackends(func(k string) string { return env[k] })
	}
	b, err := load(map[string]string{"GEMINI_API_KEY": "CHANGE_ME_GEMINI_API_KEY", "ALLOW_GEMINI_PRIVATE_REPOS": "TRUE"})
	if err != nil || b.gemini != nil || b.local != nil || b.allowGeminiPrivate {
		t.Errorf("placeholders: %+v %v", b, err)
	}
	b, err = load(map[string]string{"GEMINI_API_KEY": "k", "LOCAL_LLM_BASE_URL": "http://x:1/v1/", "LOCAL_LLM_MODEL": "m", "ALLOW_GEMINI_PRIVATE_REPOS": "true"})
	if err != nil || b.gemini == nil || b.local == nil || !b.allowGeminiPrivate || b.gemini.configuredModel() != "gemini-3.5-flash-lite" {
		t.Errorf("complete: %+v %v", b, err)
	}
	for _, env := range []map[string]string{
		{"LOCAL_LLM_BASE_URL": "http://x/v1"}, {"LOCAL_LLM_MODEL": "m"},
		{"LOCAL_LLM_BASE_URL": "ftp://x", "LOCAL_LLM_MODEL": "m"},
		{"LOCAL_LLM_BASE_URL": "http://u:p@x", "LOCAL_LLM_MODEL": "m"},
		{"GEMINI_API_KEY": "k", "GEMINI_MODEL": "../x"},
	} {
		if _, err := load(env); err == nil {
			t.Errorf("%v accepted", env)
		}
	}
}

func TestRulesetHashCoversTheConfiguration(t *testing.T) {
	g, _ := newGeminiBackend("k", "a")
	g2, _ := newGeminiBackend("k", "b")
	l, _ := newLocalBackend("http://x/v1", "a")
	seen := map[string]bool{}
	for _, h := range []string{
		rulesetHash("s", 0.5, backends{gemini: g}, 2048), rulesetHash("s", 0.6, backends{gemini: g}, 2048),
		rulesetHash("s2", 0.5, backends{gemini: g}, 2048), rulesetHash("s", 0.5, backends{gemini: g2}, 2048),
		rulesetHash("s", 0.5, backends{local: l}, 2048), rulesetHash("s", 0.5, backends{gemini: g, local: l}, 2048),
		rulesetHash("s", 0.5, backends{gemini: g, allowGeminiPrivate: true}, 2048), rulesetHash("s", 0.5, backends{gemini: g}, 4096),
	} {
		if seen[h] {
			t.Error("two configurations with the same hash")
		}
		seen[h] = true
	}
	other, _ := newGeminiBackend("another key", "a")
	if rulesetHash("s", 0.5, backends{gemini: g}, 1) != rulesetHash("s", 0.5, backends{gemini: other}, 1) {
		t.Error("the hash depends on the API key")
	}
}

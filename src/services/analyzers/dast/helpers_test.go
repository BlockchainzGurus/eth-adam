package main

import (
	"archive/tar"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"eth-adam/services/pkg/crypto"
)

const testJobID = "job_0123456789"

// fakeTarget plays dast-target: control API and relayed application.
type fakeTarget struct {
	mu       sync.Mutex
	boot     int
	status   string
	job      string
	nonce    string
	received map[string]string
	starts   int
	stops    int

	noReset     bool   // the container is never recreated
	failReason  string // start answers 422
	dropStart   bool   // start closes the connection
	refused     int    // connectErrors
	badNonce    bool
	app         http.HandlerFunc
	control     *httptest.Server
	application *httptest.Server
}

func newFakeTarget(t *testing.T) *fakeTarget {
	t.Helper()
	f := &fakeTarget{status: "idle", app: func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == openAPIPath {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, "ok")
	}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/sandbox/status", func(w http.ResponseWriter, _ *http.Request) { f.answer(w, nil) })
	mux.HandleFunc("PUT /v1/sandbox/{jobId}/snapshot", func(w http.ResponseWriter, r *http.Request) {
		files := map[string]string{}
		tr := tar.NewReader(r.Body)
		for {
			hdr, err := tr.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				http.Error(w, "{}", http.StatusBadRequest)
				return
			}
			body, _ := io.ReadAll(tr)
			files[hdr.Name] = string(body)
		}
		f.mu.Lock()
		f.received, f.job, f.status = files, r.PathValue("jobId"), "loaded"
		f.mu.Unlock()
		f.answer(w, nil)
	})
	mux.HandleFunc("POST /v1/sandbox/start", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Nonce string }
		_ = json.NewDecoder(r.Body).Decode(&req)
		f.mu.Lock()
		f.starts++
		f.nonce, f.status = req.Nonce, "running"
		reason, drop := f.failReason, f.dropStart
		f.mu.Unlock()
		switch {
		case drop:
			panic(http.ErrAbortHandler)
		case reason != "":
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(map[string]string{"code": "TARGET_NOT_STARTABLE", "reason": reason})
		default:
			f.answer(w, &targetInfo{Entrypoint: "app.py", Framework: "flask (wsgi)", Routes: []string{"/", "/items/1"},
				Warnings: []string{"flask: declared ==3.0.0, tested with 3.1.3"}, Runtime: []string{"python==3.12.0"}})
		}
	})
	mux.HandleFunc("POST /v1/sandbox/stop", func(w http.ResponseWriter, _ *http.Request) {
		f.answer(w, nil)
		f.mu.Lock()
		defer f.mu.Unlock()
		f.stops++
		if !f.noReset {
			f.boot, f.status, f.job, f.nonce = f.boot+1, "idle", "", ""
		}
	})
	f.control = httptest.NewServer(mux)
	f.application = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		nonce, app := f.nonce, f.app
		if f.badNonce {
			nonce = "of-another-job"
		}
		f.mu.Unlock()
		w.Header().Set(nonceHeader, nonce)
		app(w, r)
	}))
	t.Cleanup(f.control.Close)
	t.Cleanup(f.application.Close)
	return f
}

func (f *fakeTarget) answer(w http.ResponseWriter, info *targetInfo) {
	f.mu.Lock()
	defer f.mu.Unlock()
	_ = json.NewEncoder(w).Encode(sandboxStatus{Status: f.status, BootID: fmt.Sprintf("boot-%d", f.boot), JobID: f.job, ConnectErrors: f.refused, Target: info})
}

// fakeZAP is a commandRunner that behaves like a run of the automation plan: it crawls the requestor URLs through the
// proxy it was given and writes the report and the log.
type fakeZAP struct {
	report  string
	log     string
	output  string
	code    int
	hang    bool
	extra   []string // more URLs to request
	crawled []int
	args    []string
	env     []string
	plan    string
}

func emptyReport(alerts string) string {
	return `{"@programName":"ZAP","@version":"2.17.1","site":[{"@name":"http://dast-target:8000","alerts":[` + alerts + `]}]}`
}

func zapAlert(risk, confidence string) string {
	return `{"pluginid":"40018","alertRef":"40018","name":"SQL Injection","riskcode":"` + risk + `","confidence":"` + confidence +
		`","cweid":"89","instances":[{"uri":"http://dast-target:8000/u?n=%27","method":"GET","param":"n","attack":"'","evidence":"a\u0000\u202eb"}]}`
}

func (z *fakeZAP) run(ctx context.Context, dir string, env []string, _ string, args ...string) ([]byte, int, error) {
	z.args, z.env = args, env
	if z.hang {
		<-ctx.Done()
		return nil, -1, ctx.Err()
	}
	raw, err := os.ReadFile(filepath.Join(dir, "plan.yaml"))
	if err != nil {
		return nil, -1, err
	}
	z.plan = string(raw)
	var plan struct {
		Jobs []struct {
			Requests []struct{ URL string }
		}
	}
	if err := json.Unmarshal(raw, &plan); err != nil {
		return nil, -1, err
	}
	urls := z.extra
	for _, job := range plan.Jobs {
		for _, r := range job.Requests {
			urls = append(urls, r.URL)
		}
	}
	port := ""
	for _, a := range args {
		if value, ok := strings.CutPrefix(a, "network.connection.httpProxy.port="); ok {
			port = value
		}
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: "127.0.0.1:" + port})}}
	for _, u := range urls {
		resp, err := client.Get(u)
		if err != nil {
			return nil, -1, err
		}
		_ = resp.Body.Close()
		z.crawled = append(z.crawled, resp.StatusCode)
		if resp.Header.Get(nonceHeader) != "" {
			return nil, -1, errors.New("nonce visible to ZAP")
		}
	}
	if z.report != "" {
		if err := os.WriteFile(filepath.Join(dir, "report.json"), []byte(z.report), 0o600); err != nil {
			return nil, -1, err
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, "zap"), 0o700); err != nil {
		return nil, -1, err
	}
	if err := os.WriteFile(filepath.Join(dir, "zap", "zap.log"), []byte(z.log), 0o600); err != nil {
		return nil, -1, err
	}
	return []byte(z.output), z.code, nil
}

type fixture struct {
	*analyzer
	target *fakeTarget
	zap    *fakeZAP
	pub    ed25519.PublicKey
	req    analysisRequest
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	target := newFakeTarget(t)
	zap := &fakeZAP{report: emptyReport(""), output: planDone, log: "2026-12-28 09:36:46,979 [main ] INFO  X - ok\n"}
	control, _ := url.Parse(target.control.URL)
	app, _ := url.Parse(target.application.URL)
	client := newTargetClient(control)
	client.wait = time.Second
	a := &analyzer{
		snapshotRoot: t.TempDir(), limits: defaultLimits, timeout: 20 * time.Second, minAnalysis: 10 * time.Second,
		tolerance: queueTolerance, target: client, appURL: app, key: key, engineVersion: "zap-2.17.1",
		rulesetHash: strings.Repeat("a", 64), confinement: "landlock-abi7", slot: make(chan struct{}, 1),
		scanner: &zapScanner{run: zap.run, java: "java", jar: "zap.jar", workRoot: t.TempDir(), timeout: 5 * time.Second},
	}
	f := &fixture{analyzer: a, target: target, zap: zap, pub: pub}
	f.req = f.snapshot(t, testJobID, map[string]string{"app.py": "app = 1\n", "requirements.txt": "flask\n", "a/b.txt": ""})
	return f
}

func (f *fixture) snapshot(t *testing.T, job string, files map[string]string) analysisRequest {
	t.Helper()
	dir := filepath.Join(f.snapshotRoot, job)
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	digest, err := crypto.ComputeSourceDigest(dir)
	if err != nil {
		t.Fatal(err)
	}
	return analysisRequest{JobID: job, SnapshotPath: dir, CommitSHA: strings.Repeat("1", 40), SourceDigestSHA256: digest, TargetProfile: targetProfile}
}

func (f *fixture) post(t *testing.T, req any) *httptest.ResponseRecorder {
	t.Helper()
	body, ok := req.(string)
	if !ok {
		raw, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		body = string(raw)
	}
	rec := httptest.NewRecorder()
	f.routes(false).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/analyze/dast", strings.NewReader(body)))
	return rec
}

// signed posts the request of the fixture and returns the verified response and its report.
func (f *fixture) signed(t *testing.T) (analysisResponse, rawReport) {
	t.Helper()
	rec := f.post(t, f.req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var resp analysisResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !crypto.VerifyAttestation(resp.Attestation, f.pub) {
		t.Fatal("signature not valid")
	}
	if crypto.SHA256Hex(resp.RawReportJSON) != resp.Attestation.ReportHashSHA256 {
		t.Fatal("reportHashSha256 does not cover rawReportJson")
	}
	var report rawReport
	if err := json.Unmarshal(resp.RawReportJSON, &report); err != nil {
		t.Fatal(err)
	}
	return resp, report
}

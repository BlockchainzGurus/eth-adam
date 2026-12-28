package main

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"eth-adam/services/pkg/crypto"
)

const (
	testJob   = "job_0123456789"
	testNonce = "nonce-0123456789abcdef"
)

// TestMain lets the test binary play the two Python helpers: "<binary> fake-deps ..." and "<binary> fake-app-<mode> ...".
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "fake-deps" {
		fmt.Print(os.Args[2])
		os.Exit(0)
	}
	if len(os.Args) > 1 && strings.HasPrefix(os.Args[1], "fake-app-") {
		fakeApp(strings.TrimPrefix(os.Args[1], "fake-app-"), os.Args[5])
	}
	os.Exit(m.Run())
}

func fakeApp(mode, addr string) {
	pipe := os.NewFile(3, "report")
	switch mode {
	case "dies":
		os.Exit(3)
	case "import-error":
		_, _ = fmt.Fprintln(pipe, `{"error":"modulo non presente nella sandbox: numpy"}`)
		os.Exit(1)
	case "hangs":
		time.Sleep(time.Minute)
	}
	_, _ = fmt.Fprintln(pipe, `{"framework":"flask (wsgi)","routes":["/","/a?x=1","//evil","/ok/1","/new\nline"]}`)
	_ = pipe.Close()
	_ = http.ListenAndServe(addr, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/die" {
			os.Exit(0)
		}
		w.Header().Set(nonceHeader, "forged")
		if mode == "broken" {
			w.WriteHeader(http.StatusInternalServerError)
		}
		_, _ = fmt.Fprintf(w, "host=%s env=%d", r.Host, len(os.Environ()))
	}))
	os.Exit(0)
}

type tarFile struct {
	name string
	typ  byte
	body string
}

func makeTar(t *testing.T, files ...tarFile) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, f := range files {
		typ := f.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		hdr := &tar.Header{Name: f.name, Typeflag: typ, Mode: 0o600, Size: int64(len(f.body))}
		if typ != tar.TypeReg {
			hdr.Linkname = "/etc/passwd"
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, f.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func digestOf(t *testing.T, files ...tarFile) string {
	t.Helper()
	dir := t.TempDir()
	for _, f := range files {
		path := filepath.Join(dir, f.name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(f.body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	digest, err := crypto.ComputeSourceDigest(dir)
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

type fixture struct {
	*sandbox
	mux   http.Handler
	exits chan int
}

func newFixture(t *testing.T, mode string) *fixture {
	t.Helper()
	s, err := newSandbox(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	probe := httptest.NewServer(nil) // reserves a free port for the application
	s.appAddr = probe.Listener.Addr().String()
	probe.Close()
	f := &fixture{sandbox: s, mux: s.routes(), exits: make(chan int, 4)}
	s.exit = func(code int) { f.exits <- code }
	s.minUp, s.startMax = 0, 3*time.Second
	s.python = pythonCommands{
		checkDeps: []string{os.Args[0], "fake-deps", `{"warnings":["flask: declared ==3.0.0, tested with 3.1.3"],"runtime":["python==3.12.0"]}`},
		launch:    []string{os.Args[0], "fake-app-" + mode},
	}
	t.Cleanup(s.killProcesses)
	return f
}

func (f *fixture) do(method, url string, body []byte) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	f.mux.ServeHTTP(rec, httptest.NewRequest(method, url, bytes.NewReader(body)))
	return rec
}

func (f *fixture) put(job, digest string, body []byte) *httptest.ResponseRecorder {
	return f.do(http.MethodPut, "/v1/sandbox/"+job+"/snapshot?sourceDigestSha256="+digest, body)
}

func startBody(job, digest, entry string) []byte {
	raw, _ := json.Marshal(startRequest{JobID: job, SourceDigestSHA256: digest, Nonce: testNonce, Entrypoint: entry})
	return raw
}

var appFiles = []tarFile{{name: "app.py", body: "x = 1\n"}, {name: "requirements.txt", body: "flask==3.0.0\n"}, {name: "pkg/web.py", body: "y = 1\n"}}

func (f *fixture) load(t *testing.T) string {
	t.Helper()
	digest := digestOf(t, appFiles...)
	if rec := f.put(testJob, digest, makeTar(t, appFiles...)); rec.Code != http.StatusOK {
		t.Fatalf("snapshot: %d %s", rec.Code, rec.Body)
	}
	return digest
}

func TestJobLifecycle(t *testing.T) {
	f := newFixture(t, "ok")
	digest := f.load(t)
	rec := f.do(http.MethodPost, "/v1/sandbox/start", startBody(testJob, digest, ""))
	var resp statusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("start: %d %s (%v)", rec.Code, rec.Body, err)
	}
	if resp.Status != statusRunning || resp.Target.Entrypoint != "app.py" || len(resp.Target.Warnings) != 1 {
		t.Fatalf("unexpected start response %+v %+v", resp, resp.Target)
	}
	if got := strings.Join(resp.Target.Routes, " "); got != "/ /ok/1" {
		t.Fatalf("routes not filtered: %q", got)
	}

	relay := f.relay()
	out := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://dast-target:8000/", nil)
	relay.ServeHTTP(out, req)
	if got := out.Header().Values(nonceHeader); len(got) != 1 || got[0] != testNonce {
		t.Fatalf("nonce header %q, want the one of the job only", got)
	}
	if !strings.Contains(out.Body.String(), "host=dast-target:8000 env=4") {
		t.Fatalf("host or environment not as expected: %s", out.Body)
	}

	// The application ends on its own: visible in the status, and the relay counts the refused connections.
	relay.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://dast-target:8000/die", nil))
	<-f.app.done
	out = httptest.NewRecorder()
	relay.ServeHTTP(out, req)
	if out.Code != http.StatusBadGateway || out.Header().Get(nonceHeader) != testNonce {
		t.Fatalf("relay to a dead application: %d %v", out.Code, out.Header())
	}
	if status, _, refused := f.currentStatus(); status != statusExited || refused == 0 {
		t.Fatalf("status %s, connect errors %d", status, refused)
	}

	if rec := f.do(http.MethodPost, "/v1/sandbox/stop", []byte(`{"jobId":"job_other_000"}`)); rec.Code != http.StatusConflict {
		t.Fatalf("stop from another job: %d", rec.Code)
	}
	if rec := f.do(http.MethodPost, "/v1/sandbox/stop", []byte(`{"jobId":"`+testJob+`"}`)); rec.Code != http.StatusOK {
		t.Fatalf("stop: %d %s", rec.Code, rec.Body)
	}
	if code := <-f.exits; code != 0 {
		t.Fatalf("exit code %d", code)
	}
	// The same container never takes another job.
	if rec := f.put("job_other_000", digest, makeTar(t, appFiles...)); rec.Code != http.StatusConflict {
		t.Fatalf("snapshot after stop: %d", rec.Code)
	}
}

func TestStopKillsTheApplication(t *testing.T) {
	f := newFixture(t, "ok")
	digest := f.load(t)
	if rec := f.do(http.MethodPost, "/v1/sandbox/start", startBody(testJob, digest, "")); rec.Code != http.StatusOK {
		t.Fatal(rec.Body)
	}
	f.do(http.MethodPost, "/v1/sandbox/stop", []byte(`{"jobId":"`+testJob+`"}`))
	select {
	case <-f.app.done:
	case <-time.After(5 * time.Second):
		t.Fatal("application still running after stop")
	}
}

func TestMinimumUptime(t *testing.T) {
	f := newFixture(t, "ok")
	f.load(t)
	f.minUp = 700 * time.Millisecond
	f.drain()
	select {
	case <-f.exits:
		t.Fatal("exited before the minimum uptime")
	case <-time.After(300 * time.Millisecond):
	}
	<-f.exits
}

func TestNotStartable(t *testing.T) {
	tests := []struct{ name, mode, deps, entry, want string }{
		{"process dies", "dies", "", "", "terminata durante l'avvio"},
		{"import error", "import-error", "", "", "numpy"},
		{"never reports", "hangs", "", "", "tempo previsto"},
		{"always 500", "broken", "", "", "risponde 500"},
		{"missing dependency", "ok", `{"missing":["django"]}`, "", "django"},
		{"unreadable manifest", "ok", `{"invalid":["git+ssh://x"]}`, "", "non supportate"},
		{"bad entrypoint", "ok", "", "../app.py", "Entrypoint non valido"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, tc.mode)
			f.startMax = 1500 * time.Millisecond
			if tc.deps != "" {
				f.python.checkDeps[2] = tc.deps
			}
			digest := f.load(t)
			rec := f.do(http.MethodPost, "/v1/sandbox/start", startBody(testJob, digest, tc.entry))
			var failure startFailure
			if err := json.Unmarshal(rec.Body.Bytes(), &failure); err != nil {
				t.Fatal(err)
			}
			if rec.Code != http.StatusUnprocessableEntity || failure.Code != "TARGET_NOT_STARTABLE" || !strings.Contains(failure.Reason, tc.want) {
				t.Fatalf("got %d %+v, want reason with %q", rec.Code, failure, tc.want)
			}
			if f.currentNonce() != "" {
				t.Fatal("relay open for an application that did not start")
			}
		})
	}
}

func TestSnapshotRejected(t *testing.T) {
	ok := tarFile{name: "app.py", body: "x"}
	small := limits{maxBytes: 10, maxFiles: 2, maxDepth: 3, maxPathLen: 40}
	tests := []struct {
		name  string
		files []tarFile
	}{
		{"parent path", []tarFile{{name: "../evil.py", body: "x"}}},
		{"absolute path", []tarFile{{name: "/tmp/evil.py", body: "x"}}},
		{"unclean path", []tarFile{{name: "a/../b.py", body: "x"}}},
		{"symlink", []tarFile{{name: "link", typ: tar.TypeSymlink}}},
		{"hard link", []tarFile{{name: "link", typ: tar.TypeLink}}},
		{"duplicate", []tarFile{ok, ok}},
		{"too many files", []tarFile{{name: "a"}, {name: "b"}, {name: "c"}}},
		{"too many bytes", []tarFile{{name: "a", body: strings.Repeat("x", 11)}}},
		{"too deep", []tarFile{{name: "a/b/c/d/e", body: "x"}}},
		{"path too long", []tarFile{{name: strings.Repeat("a", 41), body: "x"}}},
		{"nested git", []tarFile{{name: "a/.git/x", body: "x"}}},
		{"digest mismatch", []tarFile{{name: "other.py", body: "x"}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, "ok")
			f.limits = small
			digest := digestOf(t, ok)
			if rec := f.put(testJob, digest, makeTar(t, tc.files...)); rec.Code != http.StatusBadRequest {
				t.Fatalf("got %d, want 400", rec.Code)
			}
			if rec := f.do(http.MethodPost, "/v1/sandbox/start", startBody(testJob, digest, "")); rec.Code != http.StatusConflict {
				t.Fatalf("start after a rejected snapshot: %d", rec.Code)
			}
		})
	}
}

func TestControlRequests(t *testing.T) {
	f := newFixture(t, "ok")
	digest := digestOf(t, appFiles...)
	if rec := f.put("short", digest, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad jobId: %d", rec.Code)
	}
	if rec := f.put(testJob, "zz", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad digest: %d", rec.Code)
	}
	f.load(t)
	if rec := f.put("job_other_000", digest, nil); rec.Code != http.StatusConflict {
		t.Fatalf("second job: %d", rec.Code)
	}
	other := strings.Repeat("0", 64)
	for name, tc := range map[string]struct {
		body string
		want int
	}{
		"unknown field": {`{"jobId":"` + testJob + `","snapshotPath":"/work"}`, http.StatusBadRequest},
		"trailing data": {`{"jobId":"` + testJob + `"} {}`, http.StatusBadRequest},
		"no nonce":      {`{"jobId":"` + testJob + `","sourceDigestSha256":"` + digest + `"}`, http.StatusBadRequest},
		"other digest":  {string(startBody(testJob, other, "")), http.StatusConflict},
		"other job":     {string(startBody("job_other_000", digest, "")), http.StatusConflict},
	} {
		if rec := f.do(http.MethodPost, "/v1/sandbox/start", []byte(tc.body)); rec.Code != tc.want {
			t.Errorf("%s: %d, want %d", name, rec.Code, tc.want)
		}
	}
	rec := httptest.NewRecorder()
	f.relay().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get(nonceHeader) != "" {
		t.Fatalf("relay before start: %d %v", rec.Code, rec.Header())
	}
}

func TestDiscover(t *testing.T) {
	const req = "requirements.txt"
	tests := []struct {
		name     string
		files    map[string]string
		explicit string
		want     string // "" means not startable
	}{
		{"default order", map[string]string{req: "", "wsgi.py": "", "main.py": ""}, "", "main.py"},
		{"config wins over names", map[string]string{"pyproject.toml": "", "app.py": "", "s/web.py": "", configFile: `{"entrypoint":"s/web.py:api"}`}, "", "s/web.py:api"},
		{"explicit wins over config", map[string]string{req: "", "app.py": "", "b.py": "", configFile: `{"entrypoint":"app.py"}`}, "b.py", "b.py"},
		{"no manifest", map[string]string{"app.py": ""}, "", ""},
		{"nothing to run", map[string]string{req: "", "lib.py": ""}, "", ""},
		{"invalid explicit does not fall back", map[string]string{req: "", "app.py": ""}, "missing.py", ""},
		{"invalid config does not fall back", map[string]string{req: "", "app.py": "", configFile: `{"command":"rm"}`}, "", ""},
		{"directory named like a module", map[string]string{req: "", "app.py/x": ""}, "app.py", ""},
		{"shell characters in object", map[string]string{req: "", "app.py": ""}, "app.py:app;id", ""},
		{"absolute", map[string]string{req: "", "app.py": ""}, "/etc/x.py", ""},
		{"newline", map[string]string{req: "", "app.py": ""}, "app.py\n", ""},
		{"not python", map[string]string{req: "", "run.sh": ""}, "run.sh", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for name, body := range tc.files {
				path := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := discover(root, tc.explicit)
			if tc.want == "" {
				if err == nil {
					t.Fatalf("accepted %q", got)
				}
				return
			}
			if err != nil || got.String() != tc.want {
				t.Fatalf("got %q (%v), want %q", got, err, tc.want)
			}
		})
	}
}

func TestClean(t *testing.T) {
	if got := clean("a\nb\u202ec\x1b[0m"); got != "a b c [0m" {
		t.Fatalf("got %q", got)
	}
	if got := clean(strings.Repeat("è", 500)); len([]rune(got)) != maxReasonRunes {
		t.Fatalf("not truncated: %d", len([]rune(got)))
	}
}

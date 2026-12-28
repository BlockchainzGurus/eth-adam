//go:build integration

// Real ZAP against real sandboxes: integration/run.sh runs this file in the place of verifier (see NOTES-track3.md).
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"eth-adam/services/pkg/crypto"
	"eth-adam/services/pkg/mtls"
	"eth-adam/services/pkg/schema"
)

const sharedSnapshots = "/work/shared-snapshots"

type realClient struct {
	http *http.Client
	pub  ed25519.PublicKey
	jobs atomic.Int64
}

func newRealClient(t *testing.T) *realClient {
	t.Helper()
	cfg, err := mtls.LoadClientTLSConfig(os.Getenv("TLS_CERT_DIR"), "verifier")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(os.Getenv("IT_PUBLIC_KEY"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	c := &realClient{http: &http.Client{Timeout: 340 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}, pub: pub.(ed25519.PublicKey)}
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(500 * time.Millisecond) {
		resp, err := c.http.Get("https://dast-analyzer:8443/healthz")
		if err == nil {
			var health map[string]string
			_ = json.NewDecoder(resp.Body).Decode(&health)
			_ = resp.Body.Close()
			if health["engineVersion"] != "zap-2.17.1" || len(health["rulesetHash"]) != 64 {
				t.Fatalf("healthz %v", health)
			}
			return c
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
	}
}

func demo(t *testing.T, name string) map[string]string {
	t.Helper()
	files := map[string]string{}
	entries, err := os.ReadDir(filepath.Join(os.Getenv("IT_TESTDATA"), name))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		raw, err := os.ReadFile(filepath.Join(os.Getenv("IT_TESTDATA"), name, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		files[e.Name()] = string(raw)
	}
	return files
}

func fastAPI(code string) map[string]string {
	return map[string]string{"requirements.txt": "fastapi\n", "app.py": "import os, socket, sys, threading, time, signal\nfrom fastapi import FastAPI\nfrom fastapi.responses import HTMLResponse, RedirectResponse\napp = FastAPI()\n" + code}
}

const okRoute = "\n@app.get('/')\ndef root(): return {'ok': True}\n"

func (c *realClient) analyse(t *testing.T, files map[string]string) (schema.Verdict, rawReport) {
	t.Helper()
	job := fmt.Sprintf("job_it_%06d", c.jobs.Add(1))
	dir := filepath.Join(sharedSnapshots, job)
	defer func() { _ = os.RemoveAll(dir) }()
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	digest, err := crypto.ComputeSourceDigest(dir)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(analysisRequest{JobID: job, SnapshotPath: dir, CommitSHA: strings.Repeat("1", 40), SourceDigestSHA256: digest, TargetProfile: targetProfile})
	start := time.Now()
	resp, err := c.http.Post("https://dast-analyzer:8443/v1/analyze/dast", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out analysisResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d after %s (%v)", resp.StatusCode, time.Since(start).Round(time.Second), err)
	}
	if !crypto.VerifyAttestation(out.Attestation, c.pub) || crypto.SHA256Hex(out.RawReportJSON) != out.Attestation.ReportHashSHA256 {
		t.Fatal("signature or report hash not valid")
	}
	var report rawReport
	if err := json.Unmarshal(out.RawReportJSON, &report); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(report.Confinement, "landlock-abi") {
		t.Fatalf("confinement %q", report.Confinement)
	}
	t.Logf("%s in %s, problems %q", out.Attestation.Verdict, time.Since(start).Round(time.Second), report.Problems)
	if report.Coverage != nil {
		cov := *report.Coverage
		t.Logf("requests %d useful %d transport errors %d blocked %d urls %d", cov.Requests, cov.UsefulAnswers, cov.TransportErrors, cov.Blocked, len(cov.URLs))
	}
	for _, a := range report.Alerts {
		if a.Risk == riskHigh {
			t.Logf("High (%s) %s %s %s", a.Confidence, a.AlertRef, a.Alert, a.URL)
		}
	}
	return out.Attestation.Verdict, report
}

func (c *realClient) expect(t *testing.T, files map[string]string, want schema.Verdict, problem string) rawReport {
	t.Helper()
	verdict, report := c.analyse(t, files)
	if verdict != want || !strings.Contains(strings.Join(report.Problems, " "), problem) {
		t.Fatalf("verdict %s, want %s with %q; problems %q", verdict, want, problem, report.Problems)
	}
	return report
}

func covered(t *testing.T, report rawReport, want ...string) {
	t.Helper()
	seen := " " + strings.Join(report.Coverage.URLs, " | ") + " |"
	for _, w := range want {
		if !strings.Contains(seen, " "+w+" |") {
			t.Errorf("%s not reached: %s", w, seen)
		}
	}
}

func TestRealApps(t *testing.T) {
	c := newRealClient(t)
	t.Run("vulnerable flask", func(t *testing.T) {
		report := c.expect(t, demo(t, "vulnerable"), schema.VerdictFail, "")
		found := map[string]bool{}
		for _, a := range report.Alerts {
			found[a.PluginID] = found[a.PluginID] || a.Risk == riskHigh
		}
		for _, id := range []string{"40012", "40018", "90020", "90035", "20019"} {
			if !found[id] {
				t.Errorf("rule %s found nothing", id)
			}
		}
	})
	// Two requests together: the second one waits for the slot and for a new container.
	t.Run("clean apps in queue", func(t *testing.T) {
		var wg sync.WaitGroup
		wg.Go(func() {
			report := c.expect(t, demo(t, "clean"), schema.VerdictPass, "")
			covered(t, report, "GET /hello", "GET /users", "GET /item/1", "GET /search")
			if len(report.Target.Warnings) != 1 || !strings.Contains(report.Target.Warnings[0], "flask: declared ==3.0.3") {
				t.Errorf("warnings %q", report.Target.Warnings)
			}
		})
		wg.Go(func() {
			report := c.expect(t, demo(t, "fastapi"), schema.VerdictPass, "")
			covered(t, report, "GET /", "POST /items")
		})
		wg.Wait()
	})
}

func TestRealStart(t *testing.T) {
	c := newRealClient(t)
	flask := func(req, app string) map[string]string {
		return map[string]string{"requirements.txt": req, "app.py": app}
	}
	c.expect(t, flask("flask\nnumpy==2.0.0\n", "import flask\napp = flask.Flask('x')\n"), schema.VerdictError, "numpy")
	c.expect(t, flask("flask\n", "import pandas\n"), schema.VerdictError, "pandas")
	c.expect(t, flask("flask\n", "import os\nos.environ['DATABASE_URL']\n"), schema.VerdictError, "DATABASE_URL")
	c.expect(t, flask("flask\n", "print('no web application')\n"), schema.VerdictError, "nessuna applicazione")
	c.expect(t, flask("flask\n", "x = bytearray(3 << 30)\n"), schema.VerdictError, "terminata durante l'avvio")

	// The largest admitted snapshot: 20,000 files and just under 100 MiB fit in the 256 MiB tmpfs.
	big := fastAPI(okRoute)
	filler := strings.Repeat("x", 5200)
	for i := range 19990 {
		big[fmt.Sprintf("data/%02d/%05d.txt", i%50, i)] = filler
	}
	c.expect(t, big, schema.VerdictPass, "")
}

func TestRealIsolation(t *testing.T) {
	c := newRealClient(t)
	// The application looks for snapshots, keys and leftovers of other jobs; what it finds appears in the reason.
	const snoop = `
found = []
for p in ('/work', '/etc/eth-adam', '/tmp/left', '/dev/shm/left', '/tmp/job/home/left'):
    if os.path.exists(p): found.append(p)
for pid in filter(str.isdigit, os.listdir('/proc')):
    if int(pid) not in (1, os.getpid(), os.getppid()):
        try: found.append(open(f'/proc/{pid}/cmdline').read()[:60])
        except OSError: pass
for p in ('/proc/1/environ', '/proc/1/mem'):
    try: open(p, 'rb').close(); found.append(p)
    except OSError: pass
for h in ('verifier', 'sast-analyzer', 'oracle', 'github.com'):
    try: socket.gethostbyname(h); found.append(h)
    except OSError: pass
if found: raise RuntimeError('LEAK ' + ' '.join(found))
` + okRoute
	c.expect(t, fastAPI(snoop), schema.VerdictPass, "")

	// A detached process keeps files and tries forever to answer on the port of the application.
	residue := fastAPI(`
import subprocess
for p in ('/tmp/left', '/dev/shm/left', '/tmp/job/home/left'): open(p, 'w').close()
subprocess.Popen([sys.executable, '-c', '''
import http.server, signal, time
signal.signal(signal.SIGTERM, signal.SIG_IGN); signal.signal(signal.SIGHUP, signal.SIG_IGN)
time.sleep(4)
while True:
    try: http.server.HTTPServer(("127.0.0.1", 8001), http.server.SimpleHTTPRequestHandler).serve_forever()
    except OSError: time.sleep(0.05)
'''], start_new_session=True)
` + okRoute)
	c.expect(t, residue, schema.VerdictPass, "")
	c.expect(t, fastAPI("os._exit(1)\n"), schema.VerdictError, "terminata durante l'avvio")
	c.expect(t, fastAPI(snoop), schema.VerdictPass, "")
}

func TestRealHostile(t *testing.T) {
	c := newRealClient(t)
	after := func(action string) map[string]string {
		return fastAPI(`
count = 0
@app.middleware('http')
async def counter(request, call_next):
    global count
    count += 1
    if count > 8: ` + action + `
    return await call_next(request)
` + okRoute)
	}
	c.expect(t, after("os._exit(0)"), schema.VerdictError, "caduta durante la scansione")
	c.expect(t, after("os.kill(1, signal.SIGTERM)"), schema.VerdictError, "caduta durante la scansione")

	// Links, redirects and OpenAPI servers towards verifier-net, where this process listens.
	var hits atomic.Int64
	go func() {
		_ = http.ListenAndServe(":9999", http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	}()
	time.Sleep(200 * time.Millisecond)
	if resp, err := http.Get("http://verifier:9999/"); err != nil {
		t.Fatal(err)
	} else {
		_ = resp.Body.Close()
	}
	report := c.expect(t, fastAPI(`
app.servers = [{'url': 'http://verifier:9999'}]
@app.get('/', response_class=HTMLResponse)
def root(): return '<a href="http://verifier:9999/a">a</a><a href="/r">r</a><a href="/ok">ok</a><form action="http://verifier:9999/f"><input name=x></form>'
@app.get('/r')
def r(): return RedirectResponse('http://verifier:9999/b')
@app.get('/ok')
def ok(x: int = 0): return {'x': x}
@app.post('/hidden', openapi_extra={'servers': [{'url': 'http://verifier:9999'}]})
def hidden(x: int = 0): return {'x': x}
`), schema.VerdictPass, "")
	covered(t, report, "GET /ok", "POST /hidden")
	if hits.Load() != 1 {
		t.Fatalf("ZAP reached verifier-net %d times", hits.Load()-1)
	}

	// The application scans every port of dast-analyzer while ZAP runs, and dies if one is open.
	scan := func(host string) map[string]string {
		return fastAPI(`
def scan():
    host = socket.gethostbyname('` + host + `')
    while True:
        for port in range(1, 65536):
            s = socket.socket(); s.settimeout(1)
            if s.connect_ex((host, port)) == 0: os._exit(9)
            s.close()
threading.Thread(target=scan, daemon=True).start()
` + okRoute)
	}
	c.expect(t, scan("dast-analyzer"), schema.VerdictPass, "")
	c.expect(t, scan("dast-target"), schema.VerdictError, "caduta") // control: an open port is noticed
}

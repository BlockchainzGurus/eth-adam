package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"eth-adam/services/pkg/schema"
)

const (
	testSHA   = "672971d66a2ef9f85151e53283113f33d642dabd"
	testUser  = "11111111-2222-4333-8444-555555555555"
	otherUser = "99999999-2222-4333-8444-555555555555"
	testJob   = "job-00000001"
	testToken = "github_pat_SUPERSECRET123"
)

// entry is one element of a test tarball.
type entry struct {
	name string
	typ  byte
	body string
	link string
}

func makeTarGz(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Typeflag: e.typ, Mode: 0o777, Linkname: e.link}
		if e.typ == tar.TypeReg {
			h.Size = int64(len(e.body))
		}
		if e.typ == tar.TypeXGlobalHeader {
			h = &tar.Header{Typeflag: e.typ, Name: "pax_global_header", PAXRecords: map[string]string{"comment": testSHA}}
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, e.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func blobSHA(content string) string {
	sum := sha1.Sum([]byte(fmt.Sprintf("blob %d\x00%s", len(content), content)))
	return hex.EncodeToString(sum[:])
}

// repoArchive builds the tarball that GitHub would serve for files.
func repoArchive(t *testing.T, files map[string]string) []byte {
	entries := []entry{{typ: tar.TypeXGlobalHeader}, {name: "o-r-6729/", typ: tar.TypeDir}}
	dirs := map[string]bool{}
	for _, name := range sortedKeys(files) {
		for _, d := range parents(name) {
			if !dirs[d] {
				dirs[d] = true
				entries = append(entries, entry{name: "o-r-6729/" + d + "/", typ: tar.TypeDir})
			}
		}
		entries = append(entries, entry{name: "o-r-6729/" + name, typ: tar.TypeReg, body: files[name]})
	}
	return makeTarGz(t, entries...)
}

func parents(name string) []string {
	var out []string
	for d := path.Dir(name); d != "."; d = path.Dir(d) {
		out = append([]string{d}, out...)
	}
	return out
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func repoTree(files map[string]string) []map[string]any {
	var out []map[string]any
	for _, name := range sortedKeys(files) {
		out = append(out, map[string]any{"path": name, "mode": "100644", "type": "blob", "sha": blobSHA(files[name]), "size": len(files[name])})
	}
	return out
}

// request is one request received by a fake server.
type request struct{ method, uri, auth, requestID, body string }

type recorder struct {
	mu   sync.Mutex
	reqs []request
}

func (r *recorder) add(req *http.Request) string {
	body, _ := io.ReadAll(req.Body)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reqs = append(r.reqs, request{req.Method, req.URL.RequestURI(), req.Header.Get("Authorization"), req.Header.Get("X-Request-ID"), string(body)})
	return string(body)
}

func (r *recorder) all() []request {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.reqs)
}

// fakeGitHub serves one repository, Owner/Repo. Responses can be replaced by path suffix.
type fakeGitHub struct {
	recorder
	api, tarballs *httptest.Server
	compare       string
	tree          []map[string]any
	truncated     bool
	archive       []byte
	redirect      string
	override      map[string]http.HandlerFunc // keyed by a substring of the URI
	tarballReqs   recorder
}

func newFakeGitHub(t *testing.T, files map[string]string) *fakeGitHub {
	g := &fakeGitHub{compare: "behind", tree: repoTree(files), archive: repoArchive(t, files), override: map[string]http.HandlerFunc{}}
	g.tarballs = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.tarballReqs.add(r)
		_, _ = w.Write(g.archive)
	}))
	g.api = httptest.NewServer(http.HandlerFunc(g.serve))
	g.redirect = g.tarballs.URL + "/Owner/Repo/legacy.tar.gz/" + testSHA + "?token=TEMPORARYTOKEN"
	t.Cleanup(func() { g.api.Close(); g.tarballs.Close() })
	return g
}

func (g *fakeGitHub) serve(w http.ResponseWriter, r *http.Request) {
	g.add(r)
	for part, h := range g.override {
		if strings.Contains(r.URL.RequestURI(), part) {
			h(w, r)
			return
		}
	}
	p := strings.ToLower(r.URL.Path)
	switch {
	case p == "/repos/owner/repo":
		writeJSON(w, 200, map[string]any{"full_name": "Owner/Repo", "default_branch": "release/main"})
	case p == "/repos/owner/repo/commits":
		writeJSON(w, 200, []any{map[string]any{"sha": testSHA, "commit": map[string]any{
			"message": "Fix \u202ebug\x00\n\n<img src=x>", "committer": map[string]any{"date": "2026-12-20T10:00:00Z"}}}})
	case strings.HasPrefix(p, "/repos/owner/repo/compare/"):
		_, _ = fmt.Fprintf(w, `{"url":"x","base_commit":{"status":"nested"},"status":%q,"commits":[]}`, g.compare)
	case strings.HasPrefix(p, "/repos/owner/repo/git/trees/"):
		writeJSON(w, 200, map[string]any{"sha": testSHA, "tree": g.tree, "truncated": g.truncated})
	case strings.HasPrefix(p, "/repos/owner/repo/tarball/"):
		w.Header().Set("Location", g.redirect)
		w.WriteHeader(302)
	default:
		w.WriteHeader(404)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// fakeOracle keeps one job in memory and applies the ownership check of the contract.
type fakeOracle struct {
	recorder
	srv      *httptest.Server
	mu       sync.Mutex
	job      schema.AnalysisJob
	fail     map[string]int // status forced for "METHOD" or "PATCH <state>"
	failures int            // how many times fail applies; 0 means always
	states   []schema.JobState
	attests  []int             // status of the next calls to attest; when empty, the verdicts decide
	attested []json.RawMessage // bodies received by attest
	details  map[string]any
	synced   []map[string]string
}

func newFakeOracle(t *testing.T) *fakeOracle {
	expires := time.Now().Add(10 * time.Minute)
	o := &fakeOracle{fail: map[string]int{}, details: map[string]any{}, job: schema.AnalysisJob{
		JobID: testJob, UserID: testUser, CanonicalRepoURL: "https://github.com/Owner/Repo", Owner: "Owner", Repo: "Repo",
		CommitSHA: testSHA, State: schema.StateAwaitingConfirmation, ConfirmationExpiresAt: &expires, CreatedAt: time.Now().UTC(),
	}}
	o.srv = httptest.NewServer(http.HandlerFunc(o.serve))
	t.Cleanup(o.srv.Close)
	return o
}

func (o *fakeOracle) serve(w http.ResponseWriter, r *http.Request) {
	body := o.add(r)
	o.mu.Lock()
	defer o.mu.Unlock()
	var patch schema.AnalysisJob
	_ = json.Unmarshal([]byte(body), &patch)
	for _, key := range []string{r.Method, r.Method + " " + string(patch.State)} {
		if code := o.fail[key]; code != 0 {
			if o.failures--; o.failures == 0 {
				delete(o.fail, key)
			}
			w.WriteHeader(code)
			return
		}
	}
	switch {
	case r.URL.Path == "/v1/oracle/attest":
		o.attest(w, body)
	case r.URL.Path == "/v1/oracle/analyzers/sync":
		var req struct{ Analyzers []map[string]string }
		_ = json.Unmarshal([]byte(body), &req)
		o.synced = req.Analyzers
		writeJSON(w, 200, map[string]int{"updated": len(req.Analyzers), "notificationsCreated": 0})
	case r.Method == http.MethodPost && r.URL.Path == "/v1/jobs":
		patch.State = schema.StateAwaitingConfirmation
		writeJSON(w, 201, patch)
	case r.URL.Path != "/v1/jobs/"+o.job.JobID:
		w.WriteHeader(404)
	case r.Method == http.MethodGet && r.URL.Query().Get("userId") != testUser:
		w.WriteHeader(403)
	case r.Method == http.MethodGet:
		detail := o.job
		detail.UserID = "" // JobDetail does not carry it
		writeJSON(w, 200, detail)
	case r.Method == http.MethodPatch && slices.Contains([]schema.JobState{schema.StateRejected, schema.StateCertified,
		schema.StateProving, schema.StateMonitorCheck}, o.job.State):
		w.WriteHeader(409) // as canTransitionJobState of oracle
	case r.Method == http.MethodPatch:
		var detail struct{ Details map[string]any }
		_ = json.Unmarshal([]byte(body), &detail)
		maps.Copy(o.details, detail.Details)
		o.job.State = patch.State
		o.states = append(o.states, patch.State)
		if patch.SourceDigestSHA256 != "" {
			o.job.SourceDigestSHA256 = patch.SourceDigestSHA256
		}
		o.job.RejectionReason = patch.RejectionReason
		writeJSON(w, 200, o.job)
	}
}

// attest answers like oracle: REJECTED unless every verdict is PASS.
func (o *fakeOracle) attest(w http.ResponseWriter, body string) {
	o.attested = append(o.attested, json.RawMessage(body))
	if len(o.attests) > 0 {
		code := o.attests[0]
		o.attests = o.attests[1:]
		if code == http.StatusBadGateway {
			o.job.State = schema.StateProving
		}
		w.WriteHeader(code)
		return
	}
	var req struct {
		SBOM         schema.SBOMDocument
		Attestations []schema.AnalyzerAttestation
	}
	_ = json.Unmarshal([]byte(body), &req)
	o.job.State = schema.StateCertified
	if req.SBOM.SBOMVerdict != schema.VerdictPass {
		o.job.State, o.job.RejectionReason = schema.StateRejected, "SBOM"
	}
	for _, a := range req.Attestations {
		if a.Verdict != schema.VerdictPass && o.job.State == schema.StateCertified {
			o.job.State, o.job.RejectionReason = schema.StateRejected, string(a.Kind)
		}
	}
	writeJSON(w, 200, map[string]any{"jobId": o.job.JobID, "state": o.job.State, "rejectionReason": o.job.RejectionReason})
}

func (o *fakeOracle) snapshot() (schema.AnalysisJob, []schema.JobState) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.job, slices.Clone(o.states)
}

type env struct {
	v      *verifier
	gh     *fakeGitHub
	oracle *fakeOracle
	an     *fakeAnalyzers
	h      http.Handler
	logs   *syncBuffer
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

var sampleFiles = map[string]string{"app.py": "print('ok')\n", "pkg/sub/mod.py": "x = 1\n", "README.md": "# demo\n"}

func newEnv(t *testing.T, files map[string]string) *env {
	t.Helper()
	logs := &syncBuffer{}
	log.SetOutput(logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	gh, or := newFakeGitHub(t, files), newFakeOracle(t)
	client := newGitHubClient()
	client.apiBase, client.tarballBase = gh.api.URL, gh.tarballs.URL
	httpClient, err := internalHTTPClient(false)
	if err != nil {
		t.Fatal(err)
	}
	an := newFakeAnalyzers(t)
	analyzers := newAnalyzerClient(httpClient, func(string, string) string { return an.srv.URL })
	analyzers.pause = time.Millisecond
	v := newVerifier(client, &oracleClient{base: or.srv.URL, http: httpClient}, analyzers, t.TempDir(), 2, 15*time.Minute, 5*time.Minute)
	v.retryDelay = time.Millisecond
	t.Cleanup(func() { v.shutdown(5 * time.Second) })
	return &env{v: v, gh: gh, oracle: or, an: an, h: v.routes(false), logs: logs}
}

func (e *env) post(path, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("X-Request-ID", otherUser)
	e.h.ServeHTTP(rec, req)
	return rec
}

func confirmBody() string {
	return fmt.Sprintf(`{"userId":%q,"confirmedCommitSha":%q,"githubToken":%q,"dastEntrypoint":"app.py"}`, testUser, testSHA, testToken)
}

// confirmAndWait confirms the job and waits for the background work.
func (e *env) confirmAndWait(t *testing.T) schema.AnalysisJob {
	t.Helper()
	if rec := e.post("/v1/jobs/"+testJob+"/confirm", confirmBody()); rec.Code != http.StatusAccepted {
		t.Fatalf("confirm: %d %s", rec.Code, rec.Body)
	}
	e.v.wg.Wait()
	job, _ := e.oracle.snapshot()
	return job
}

func (e *env) assertClean(t *testing.T) {
	t.Helper()
	left, err := os.ReadDir(e.v.snapshotRoot)
	if err != nil || len(left) != 0 {
		t.Errorf("snapshot not removed: %v %v", left, err)
	}
	if len(e.v.slots) != 0 || len(e.v.active) != 0 {
		t.Error("slot not released")
	}
}

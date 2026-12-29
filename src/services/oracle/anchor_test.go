package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"eth-adam/services/pkg/crypto"
	"eth-adam/services/pkg/schema"
)

var (
	testTxHash    = "0x" + strings.Repeat("ab", 32)
	testRevTxHash = "0x" + strings.Repeat("99", 32)
	errTestLost   = errors.New("monitor returned HTTP 502")
)

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type anchorEnv struct {
	t       *testing.T
	ks      testKeySet
	clock   *testClock
	prover  *fakeProver
	monitor *fakeMonitor
	store   *memoryStore
	srv     *oracleServer
	mux     *http.ServeMux
}

func newAnchorEnv(t *testing.T) *anchorEnv {
	t.Helper()
	e := &anchorEnv{
		t:       t,
		ks:      newTestKeySet(t),
		clock:   &testClock{t: time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)},
		prover:  &fakeProver{},
		monitor: &fakeMonitor{},
	}
	e.srv, e.mux, e.store = newAttestTestEnv(t, e.ks, e.prover, e.monitor, e.clock.now)
	return e
}

func (e *anchorEnv) prepare(jobID string) {
	e.t.Helper()
	var unused time.Time
	prepareJobForAttest(e.t, e.mux, jobID, e.clock.now(), &unused)
}

func (e *anchorEnv) attestBody(jobID string, sast schema.Verdict) []byte {
	e.t.Helper()
	ts := e.clock.now().Format(time.RFC3339Nano)
	raw, err := json.Marshal(makeTestAttestPayload(jobID, e.ks, makeTestSBOM(schema.VerdictPass), []rawAnalyzerAttestation{
		makeSignedRawAtt(e.t, e.ks, jobID, schema.AnalyzerSAST, sast, "semgrep-1.100", ts),
		makeSignedRawAtt(e.t, e.ks, jobID, schema.AnalyzerDAST, schema.VerdictPass, "zap-2.16.0", ts),
		makeSignedRawAtt(e.t, e.ks, jobID, schema.AnalyzerLLM, schema.VerdictPass, "gemini-3.5-flash-lite", ts),
		makeSBOMAtt(e.t, e.ks, jobID, makeTestSBOM(schema.VerdictPass), ts),
	}))
	if err != nil {
		e.t.Fatalf("encode attest request: %v", err)
	}
	return raw
}

func (e *anchorEnv) attest(jobID string, sast schema.Verdict) *httptest.ResponseRecorder {
	e.t.Helper()
	return doJSON(e.t, e.mux, http.MethodPost, "/v1/oracle/attest", string(e.attestBody(jobID, sast)))
}

func (e *anchorEnv) job(jobID string) schema.AnalysisJob {
	e.t.Helper()
	meta, err := e.store.GetJobForAttest(context.Background(), jobID)
	if err != nil {
		e.t.Fatalf("read job %s: %v", jobID, err)
	}
	return meta.Job
}

func (e *anchorEnv) wantJob(jobID string, state schema.JobState, reason string) {
	e.t.Helper()
	if job := e.job(jobID); job.State != state || job.RejectionReason != reason {
		e.t.Fatalf("job %s = %s (%q), want %s (%q)", jobID, job.State, job.RejectionReason, state, reason)
	}
}

func (e *anchorEnv) certHash(jobID string) string {
	e.t.Helper()
	e.store.mu.Lock()
	defer e.store.mu.Unlock()
	for hash, row := range e.store.certs {
		if row.JobID == jobID {
			return hash
		}
	}
	e.t.Fatalf("no certificate row for %s", jobID)
	return ""
}

// leaveInMonitorCheck runs an attestation whose outcome nobody could read.
func (e *anchorEnv) leaveInMonitorCheck(jobID string) {
	e.t.Helper()
	fn, statusFn := e.monitor.fn, e.monitor.statusFn
	defer func() { e.monitor.fn, e.monitor.statusFn = fn, statusFn }()
	e.monitor.fn = func(context.Context, schema.MonitorEnforceRequest) (string, error) { return "", errTestLost }
	e.monitor.statusFn = statusIs("", errTestLost)
	e.prepare(jobID)
	if rec := e.attest(jobID, schema.VerdictPass); rec.Code != http.StatusBadGateway {
		e.t.Fatalf("attest %s: %d %s", jobID, rec.Code, rec.Body.String())
	}
	e.wantJob(jobID, schema.StateMonitorCheck, "")
}

func statusIs(status schema.AnchorStatus, err error) func(context.Context, string) (schema.MonitorCertificateStatus, error) {
	return func(context.Context, string) (schema.MonitorCertificateStatus, error) {
		out := schema.MonitorCertificateStatus{Status: status}
		if status == schema.AnchorRegistered {
			out.TxHash = testTxHash
		}
		return out, err
	}
}

func decodeAttest(t *testing.T, rec *httptest.ResponseRecorder) oracleAttestResponse {
	t.Helper()
	var resp oracleAttestResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	return resp
}

// wantLimit checks that a phase has its own limit, whatever was spent before it.
func wantLimit(t *testing.T, ctx context.Context, phase string, limit time.Duration) { //nolint:revive // t first, as in every helper.
	t.Helper()
	deadline, ok := ctx.Deadline()
	if left := time.Until(deadline); !ok || left > limit || left < limit-3*time.Second {
		t.Errorf("%s: limit = %s (set: %v), want %s", phase, left, ok, limit)
	}
}

type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func captureLog(t *testing.T) *logBuffer {
	t.Helper()
	buf := &logBuffer{}
	previous := log.Writer()
	log.SetOutput(buf)
	t.Cleanup(func() { log.SetOutput(previous) })
	return buf
}

// goneWriter is the answer to a caller that closed the connection.
type goneWriter struct{ header http.Header }

func (w goneWriter) Header() http.Header       { return w.header }
func (w goneWriter) WriteHeader(int)           {}
func (w goneWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

func TestAttestSurvivesCallerDisconnect(t *testing.T) {
	for _, phase := range []string{"TransitionJobInternal", "prove", "SaveAttestationArtifacts", "enforce", "status", "FinalizeCertification"} {
		t.Run(phase, func(t *testing.T) {
			e := newAnchorEnv(t)
			e.prepare("job_gone_001")
			ctx, disconnect := context.WithCancel(context.Background())
			defer disconnect()
			reached := func(name string) {
				if name == phase {
					disconnect()
				}
			}
			e.store.writeHook = func(ctx context.Context, op string) error {
				reached(op)
				wantLimit(t, ctx, op, 5*time.Second)
				return nil
			}
			e.prover.fn = func(ctx context.Context, _ schema.ProofRequest) (schema.ProofArtifact, error) {
				reached("prove")
				wantLimit(t, ctx, "prove", 80*time.Second)
				return schema.ProofArtifact{Mode: "noir", ProofBytes: []byte{1}, PublicInputs: []byte{2}, ValidLocally: true}, ctx.Err()
			}
			e.monitor.fn = func(ctx context.Context, _ schema.MonitorEnforceRequest) (string, error) {
				reached("enforce")
				wantLimit(t, ctx, "enforce", 65*time.Second)
				if phase == "status" {
					return "", errTestLost
				}
				return testTxHash, ctx.Err()
			}
			e.monitor.statusFn = func(ctx context.Context, _ string) (schema.MonitorCertificateStatus, error) {
				reached("status")
				wantLimit(t, ctx, "status", 10*time.Second)
				return schema.MonitorCertificateStatus{Status: schema.AnchorRegistered, TxHash: testTxHash}, ctx.Err()
			}

			req := httptest.NewRequest(http.MethodPost, "/v1/oracle/attest", bytes.NewReader(e.attestBody("job_gone_001", schema.VerdictPass)))
			e.mux.ServeHTTP(goneWriter{make(http.Header)}, req.WithContext(ctx))

			if ctx.Err() == nil {
				t.Fatalf("phase %s never reached", phase)
			}
			e.wantJob("job_gone_001", schema.StateCertified, "")
			meta, err := e.store.GetCertificateMetadata(context.Background(), e.certHash("job_gone_001"))
			if err != nil || meta.TxHash != testTxHash {
				t.Fatalf("certificate = %+v, %v", meta, err)
			}
		})
	}
}

func TestAttestProverFailureRejectsJob(t *testing.T) {
	e := newAnchorEnv(t)
	e.prepare("job_proof_01")
	logs := captureLog(t)
	e.prover.fn = func(context.Context, schema.ProofRequest) (schema.ProofArtifact, error) {
		return schema.ProofArtifact{}, errors.New("zk-prover returned HTTP 500")
	}

	rec := e.attest("job_proof_01", schema.VerdictPass)

	want := oracleAttestResponse{JobID: "job_proof_01", State: "REJECTED", RejectionReason: "Prova ZK non completata: riprovare più tardi."}
	if resp := decodeAttest(t, rec); rec.Code != http.StatusOK || resp != want {
		t.Fatalf("got %d %+v, want 200 %+v", rec.Code, resp, want)
	}
	e.wantJob("job_proof_01", schema.StateRejected, want.RejectionReason)
	if e.monitor.calls != 0 || len(e.store.certs) != 0 {
		t.Fatalf("monitor calls = %d, certificates = %d", e.monitor.calls, len(e.store.certs))
	}
	if out := logs.String(); !strings.Contains(out, "job_proof_01") || !strings.Contains(out, "zk-prover returned HTTP 500") {
		t.Fatalf("the failure left no trace: %q", out)
	}
}

func TestAttestProverBusyReturnsToAggregating(t *testing.T) {
	busyEnv := func(t *testing.T) *anchorEnv {
		e := newAnchorEnv(t)
		e.prepare("job_busy_001")
		e.prover.fn = func(context.Context, schema.ProofRequest) (schema.ProofArtifact, error) {
			return schema.ProofArtifact{}, errProverBusy
		}
		if rec := e.attest("job_busy_001", schema.VerdictPass); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("got %d %s, want 503", rec.Code, rec.Body.String())
		}
		e.wantJob("job_busy_001", schema.StateAggregating, "")
		return e
	}

	t.Run("then rejected by the verifier", func(t *testing.T) {
		e := busyEnv(t)
		rec := doJSON(t, e.mux, http.MethodPatch, "/v1/jobs/job_busy_001", map[string]any{"state": "REJECTED", "rejectionReason": "annullato"})
		if rec.Code != http.StatusOK {
			t.Fatalf("patch REJECTED: %d %s", rec.Code, rec.Body.String())
		}
		e.wantJob("job_busy_001", schema.StateRejected, "annullato")
	})
	t.Run("then attested again", func(t *testing.T) {
		e := busyEnv(t)
		e.prover.fn = nil
		if rec := e.attest("job_busy_001", schema.VerdictPass); rec.Code != http.StatusOK {
			t.Fatalf("second attest: %d %s", rec.Code, rec.Body.String())
		}
		e.wantJob("job_busy_001", schema.StateCertified, "")
	})
	t.Run("closed by the watchdog meanwhile", func(t *testing.T) {
		e := newAnchorEnv(t)
		e.prepare("job_busy_002")
		e.prover.fn = func(ctx context.Context, _ schema.ProofRequest) (schema.ProofArtifact, error) {
			if _, err := runWatchdogSweep(ctx, e.store, e.clock.now().Add(time.Hour), 5*time.Minute); err != nil {
				t.Errorf("sweep: %v", err)
			}
			return schema.ProofArtifact{}, errProverBusy
		}
		if rec := e.attest("job_busy_002", schema.VerdictPass); rec.Code != http.StatusConflict {
			t.Fatalf("got %d %s, want 409", rec.Code, rec.Body.String())
		}
		e.wantJob("job_busy_002", schema.StateRejected, reasonProofFailed)
	})
}

// A 503 invites the verifier to try again, so the job must not stay locked in PROVING.
func TestAttestArtifactsNotSavedReturnsToAggregating(t *testing.T) {
	e := newAnchorEnv(t)
	e.prepare("job_save_001")
	e.store.writeHook = func(_ context.Context, op string) error {
		if op == "SaveAttestationArtifacts" {
			return errors.New("connection reset")
		}
		return nil
	}
	if rec := e.attest("job_save_001", schema.VerdictPass); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("got %d %s, want 503", rec.Code, rec.Body.String())
	}
	e.wantJob("job_save_001", schema.StateAggregating, "")
	if e.monitor.calls != 0 {
		t.Fatal("anchored without a stored certificate")
	}
}

func TestAttestLostMonitorAnswer(t *testing.T) {
	const absentReason = "Ancoraggio su blockchain non completato: riprovare più tardi."
	cases := []struct {
		name   string
		status schema.AnchorStatus
		err    error
		code   int
		state  schema.JobState
		reason string
	}{
		{"registered", schema.AnchorRegistered, nil, http.StatusOK, schema.StateCertified, ""},
		{"absent", schema.AnchorAbsent, nil, http.StatusOK, schema.StateRejected, absentReason},
		{"pending", schema.AnchorPending, nil, http.StatusBadGateway, schema.StateMonitorCheck, ""},
		{"status error", "", errors.New("monitor status returned HTTP 502"), http.StatusBadGateway, schema.StateMonitorCheck, ""},
		{"unknown status", "MAYBE", nil, http.StatusBadGateway, schema.StateMonitorCheck, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newAnchorEnv(t)
			e.prepare("job_lost_001")
			logs := captureLog(t)
			var sent, read string
			e.monitor.fn = func(_ context.Context, req schema.MonitorEnforceRequest) (string, error) {
				sent = req.CertHashSHA256
				return "", errTestLost
			}
			e.monitor.statusFn = func(ctx context.Context, certHash string) (schema.MonitorCertificateStatus, error) {
				read = certHash
				return statusIs(tc.status, tc.err)(ctx, certHash)
			}

			rec := e.attest("job_lost_001", schema.VerdictPass)

			if rec.Code != tc.code {
				t.Fatalf("got %d %s, want %d", rec.Code, rec.Body.String(), tc.code)
			}
			e.wantJob("job_lost_001", tc.state, tc.reason)
			if read != sent || sent == "" {
				t.Fatalf("read the status of %q, sent %q", read, sent)
			}
			if tc.code == http.StatusOK {
				want := oracleAttestResponse{JobID: "job_lost_001", State: string(tc.state), RejectionReason: tc.reason}
				if tc.state == schema.StateCertified {
					want.CertHashSHA256, want.TxHash = sent, testTxHash
					want.SBOMHashSHA256 = makeTestSBOM(schema.VerdictPass).SBOMHashSHA256
				}
				if resp := decodeAttest(t, rec); resp != want {
					t.Fatalf("got %+v, want %+v", resp, want)
				}
			}
			if out := logs.String(); !strings.Contains(out, "job_lost_001") || !strings.Contains(out, errTestLost.Error()) {
				t.Fatalf("the lost answer left no trace: %q", out)
			}
		})
	}
}

func TestAttestFinalizeFailureIsReconciled(t *testing.T) {
	e := newAnchorEnv(t)
	e.prepare("job_final_01")
	logs := captureLog(t)
	e.store.writeHook = func(_ context.Context, op string) error {
		if op == "FinalizeCertification" {
			return errors.New("connection reset")
		}
		return nil
	}
	if rec := e.attest("job_final_01", schema.VerdictPass); rec.Code != http.StatusBadGateway {
		t.Fatalf("got %d %s, want 502", rec.Code, rec.Body.String())
	}
	e.wantJob("job_final_01", schema.StateMonitorCheck, "")
	if !strings.Contains(logs.String(), "job_final_01") {
		t.Fatalf("the failure left no trace: %q", logs.String())
	}

	e.store.writeHook = nil
	e.monitor.statusFn = statusIs(schema.AnchorRegistered, nil)
	reconciler := &anchorReconciler{srv: e.srv}
	e.clock.add(89 * time.Second)
	reconciler.pass(t.Context())
	if n := e.monitor.statusCalls.Load(); n != 0 {
		t.Fatalf("reconciled after 89 s, while the handler may still be working (%d reads)", n)
	}
	e.clock.add(time.Second)
	reconciler.pass(t.Context())
	e.wantJob("job_final_01", schema.StateCertified, "")
	if e.monitor.calls != 1 {
		t.Fatalf("submitted %d times", e.monitor.calls)
	}
}

func TestReconcilerAfterRestart(t *testing.T) {
	restarted := func(e *anchorEnv, monitor *fakeMonitor) *anchorReconciler {
		return &anchorReconciler{srv: &oracleServer{cfg: e.srv.cfg, store: e.store, monitor: monitor, nowFn: e.clock.now}}
	}
	for status, want := range map[schema.AnchorStatus]struct {
		state  schema.JobState
		reason string
	}{
		schema.AnchorRegistered: {schema.StateCertified, ""},
		schema.AnchorAbsent:     {schema.StateRejected, reasonAnchorNotCompleted},
		schema.AnchorPending:    {schema.StateMonitorCheck, ""},
	} {
		t.Run(string(status), func(t *testing.T) {
			e := newAnchorEnv(t)
			e.leaveInMonitorCheck("job_boot_001")
			logs := captureLog(t)
			e.clock.add(2 * time.Minute)
			restarted(e, &fakeMonitor{statusFn: statusIs(status, nil)}).pass(t.Context())
			e.wantJob("job_boot_001", want.state, want.reason)
			changed := want.state != schema.StateMonitorCheck
			if logged := strings.Contains(logs.String(), "job=job_boot_001 state="+string(want.state)); logged != changed {
				t.Fatalf("state change logged = %v, want %v: %q", logged, changed, logs.String())
			}
		})
	}
	t.Run("no certificate row", func(t *testing.T) {
		e := newAnchorEnv(t)
		e.prepare("job_boot_002")
		if err := e.store.TransitionJobInternal(t.Context(), "job_boot_002", []schema.JobState{schema.StateAggregating}, schema.StateMonitorCheck, ""); err != nil {
			t.Fatalf("transition: %v", err)
		}
		e.clock.add(2 * time.Minute)
		monitor := &fakeMonitor{}
		restarted(e, monitor).pass(t.Context())
		e.wantJob("job_boot_002", schema.StateRejected, reasonAnchorNotCompleted)
		if monitor.statusCalls.Load() != 0 {
			t.Fatal("asked the chain about a certificate that does not exist")
		}
	})
}

func TestReconcilerWaitsWhileChainIsDown(t *testing.T) {
	e := newAnchorEnv(t)
	e.leaveInMonitorCheck("job_down_001")
	e.leaveInMonitorCheck("job_down_002")
	logs := captureLog(t)
	reconciler := &anchorReconciler{srv: e.srv}
	outage := func(rounds int) {
		e.monitor.statusFn = statusIs("", errors.New("connection refused"))
		for range rounds {
			e.clock.add(24 * time.Hour)
			reconciler.pass(t.Context())
		}
	}

	outage(5)
	e.wantJob("job_down_001", schema.StateMonitorCheck, "")
	e.wantJob("job_down_002", schema.StateMonitorCheck, "")
	if n := strings.Count(logs.String(), "connection refused"); n != 1 {
		t.Fatalf("outage logged %d times: %q", n, logs.String())
	}

	e.monitor.statusFn = statusIs(schema.AnchorPending, nil)
	reconciler.pass(t.Context())
	outage(2)
	if n := strings.Count(logs.String(), "connection refused"); n != 2 {
		t.Fatalf("second outage: logged %d times in all: %q", n, logs.String())
	}

	e.monitor.statusFn = statusIs(schema.AnchorRegistered, nil)
	reconciler.pass(t.Context())
	e.wantJob("job_down_001", schema.StateCertified, "")
	e.wantJob("job_down_002", schema.StateCertified, "")
}

func TestReconcilerContinuesAfterOneFailure(t *testing.T) {
	failures := map[string]func(e *anchorEnv, broken string){
		"status": func(e *anchorEnv, broken string) {
			e.monitor.statusFn = func(ctx context.Context, certHash string) (schema.MonitorCertificateStatus, error) {
				if certHash == broken {
					return schema.MonitorCertificateStatus{}, errors.New("registration log not found")
				}
				return statusIs(schema.AnchorRegistered, nil)(ctx, certHash)
			}
		},
		"database": func(e *anchorEnv, _ string) {
			e.monitor.statusFn = statusIs(schema.AnchorRegistered, nil)
			first := true
			e.store.writeHook = func(context.Context, string) error {
				if first {
					first = false
					return errors.New("connection reset")
				}
				return nil
			}
		},
	}
	for name, setup := range failures {
		t.Run(name, func(t *testing.T) {
			e := newAnchorEnv(t)
			e.leaveInMonitorCheck("job_one_0001")
			e.clock.add(time.Second)
			e.leaveInMonitorCheck("job_one_0002")
			setup(e, e.certHash("job_one_0001"))
			logs := captureLog(t)
			e.clock.add(2 * time.Minute)
			(&anchorReconciler{srv: e.srv}).pass(t.Context())
			e.wantJob("job_one_0001", schema.StateMonitorCheck, "")
			e.wantJob("job_one_0002", schema.StateCertified, "")
			if !strings.Contains(logs.String(), "job_one_0001") {
				t.Fatalf("the failure left no trace: %q", logs.String())
			}
		})
	}
}

func TestReconcilerLifecycle(t *testing.T) {
	e := newAnchorEnv(t)
	e.leaveInMonitorCheck("job_stop_001")
	logs := captureLog(t)
	e.clock.add(2 * time.Minute)
	reading := make(chan struct{})
	e.monitor.statusFn = func(ctx context.Context, _ string) (schema.MonitorCertificateStatus, error) {
		close(reading)
		<-ctx.Done()
		return schema.MonitorCertificateStatus{}, ctx.Err()
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := startReconciler(ctx, e.srv, time.Millisecond)

	wantClosed(t, reading, "the reconciler never read the chain")
	cancel()
	wantClosed(t, done, "the reconciler did not stop")
	e.wantJob("job_stop_001", schema.StateMonitorCheck, "")
	if out := logs.String(); out != "" {
		t.Fatalf("a shutdown is not an outage: %q", out)
	}
}

func wantClosed(t *testing.T, ch <-chan struct{}, msg string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal(msg)
	}
}

func TestWatchdogDuringAnchoring(t *testing.T) {
	sweepLate := func(t *testing.T, e *anchorEnv) {
		t.Helper()
		if _, err := runWatchdogSweep(context.Background(), e.store, e.clock.now().Add(time.Hour), 5*time.Minute); err != nil {
			t.Errorf("sweep: %v", err)
		}
	}
	t.Run("past the deadline while enforcing", func(t *testing.T) {
		e := newAnchorEnv(t)
		e.prepare("job_dog_0001")
		e.monitor.fn = func(context.Context, schema.MonitorEnforceRequest) (string, error) {
			sweepLate(t, e)
			return testTxHash, nil
		}
		if rec := e.attest("job_dog_0001", schema.VerdictPass); rec.Code != http.StatusOK {
			t.Fatalf("got %d %s", rec.Code, rec.Body.String())
		}
		e.wantJob("job_dog_0001", schema.StateCertified, "")
	})
	t.Run("rejected while proving", func(t *testing.T) {
		for name, proofErr := range map[string]error{"proof ready": nil, "proof failed": errors.New("out of memory")} {
			t.Run(name, func(t *testing.T) {
				e := newAnchorEnv(t)
				e.prepare("job_dog_0002")
				e.prover.fn = func(context.Context, schema.ProofRequest) (schema.ProofArtifact, error) {
					sweepLate(t, e)
					return schema.ProofArtifact{Mode: "noir", ProofBytes: []byte{1}, PublicInputs: []byte{2}, ValidLocally: true}, proofErr
				}
				e.attest("job_dog_0002", schema.VerdictPass)
				e.wantJob("job_dog_0002", schema.StateRejected, reasonProofFailed)
				if e.monitor.calls != 0 || len(e.store.certs) != 0 {
					t.Fatalf("monitor calls = %d, certificates = %d", e.monitor.calls, len(e.store.certs))
				}
			})
		}
	})
	t.Run("rejected while enforcing", func(t *testing.T) {
		e := newAnchorEnv(t)
		e.prepare("job_dog_0003")
		logs := captureLog(t)
		e.monitor.fn = func(ctx context.Context, _ schema.MonitorEnforceRequest) (string, error) {
			err := e.store.TransitionJobInternal(ctx, "job_dog_0003", []schema.JobState{schema.StateMonitorCheck}, schema.StateRejected, "altro motivo")
			return testTxHash, err
		}
		rec := e.attest("job_dog_0003", schema.VerdictPass)
		if resp := decodeAttest(t, rec); rec.Code != http.StatusOK || resp.State != "REJECTED" || resp.RejectionReason != "altro motivo" || resp.TxHash != "" {
			t.Fatalf("got %d %+v", rec.Code, resp)
		}
		e.wantJob("job_dog_0003", schema.StateRejected, "altro motivo")
		if len(e.store.certRecords) != 0 {
			t.Fatal("certificate of a rejected job became readable")
		}
		// The chain now holds a certificate that the database refuses: the log is the only place that says so.
		if out := logs.String(); !strings.Contains(out, "job_dog_0003") || !strings.Contains(out, testTxHash) {
			t.Fatalf("the mismatch left no trace: %q", out)
		}
	})
}

// The handler and the reconciler may settle the same job: the second one reports what the first one decided.
func TestAnchorSettledByAnother(t *testing.T) {
	type outcome struct {
		txHash string
		err    error
	}
	lost := outcome{err: errTestLost}
	cases := []struct {
		name      string
		certified bool
		enforce   outcome
		status    schema.AnchorStatus
	}{
		{"certified, answer received", true, outcome{txHash: testTxHash}, ""},
		{"certified, safety violation", true, outcome{err: &monitorSafetyError{reason: "expired"}}, ""},
		{"certified, registered", true, lost, schema.AnchorRegistered},
		{"certified, absent", true, lost, schema.AnchorAbsent},
		{"rejected, absent", false, lost, schema.AnchorAbsent},
		{"rejected, registered", false, lost, schema.AnchorRegistered},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newAnchorEnv(t)
			e.prepare("job_twice_01")
			e.monitor.statusFn = statusIs(tc.status, nil)
			e.monitor.fn = func(ctx context.Context, req schema.MonitorEnforceRequest) (string, error) {
				var err error
				if tc.certified {
					err = e.store.FinalizeCertification(ctx, finalizeCertParams{JobID: req.Job.JobID, CertHash: req.CertHashSHA256, TxHash: testTxHash, Now: e.clock.now()})
				} else {
					err = e.store.TransitionJobInternal(ctx, req.Job.JobID, []schema.JobState{schema.StateMonitorCheck}, schema.StateRejected, "già chiuso")
				}
				if err != nil {
					t.Errorf("settle first: %v", err)
				}
				return tc.enforce.txHash, tc.enforce.err
			}
			rec := e.attest("job_twice_01", schema.VerdictPass)
			want := oracleAttestResponse{JobID: "job_twice_01", State: "REJECTED", RejectionReason: "già chiuso"}
			if tc.certified {
				want = oracleAttestResponse{
					JobID: "job_twice_01", State: "CERTIFIED", TxHash: testTxHash,
					CertHashSHA256: e.certHash("job_twice_01"), SBOMHashSHA256: makeTestSBOM(schema.VerdictPass).SBOMHashSHA256,
				}
			}
			if resp := decodeAttest(t, rec); rec.Code != http.StatusOK || resp != want {
				t.Fatalf("got %d %+v, want 200 %+v", rec.Code, resp, want)
			}
			e.wantJob("job_twice_01", schema.JobState(want.State), want.RejectionReason)
		})
	}
}

func TestHandlerAndReconcilerTogether(t *testing.T) {
	e := newAnchorEnv(t)
	e.prepare("job_race_001")
	e.monitor.fn = func(context.Context, schema.MonitorEnforceRequest) (string, error) {
		e.clock.add(2 * time.Minute)
		return "", errTestLost
	}
	var both sync.WaitGroup
	both.Add(2)
	handlerReads := make(chan struct{})
	var once sync.Once
	e.monitor.statusFn = func(ctx context.Context, certHash string) (schema.MonitorCertificateStatus, error) {
		once.Do(func() { close(handlerReads) })
		both.Done()
		both.Wait()
		return statusIs(schema.AnchorRegistered, nil)(ctx, certHash)
	}
	answer := make(chan *httptest.ResponseRecorder, 1)
	body := string(e.attestBody("job_race_001", schema.VerdictPass))
	go func() { answer <- doJSON(t, e.mux, http.MethodPost, "/v1/oracle/attest", body) }()
	wantClosed(t, handlerReads, "the handler never read the chain")
	(&anchorReconciler{srv: e.srv}).pass(t.Context())

	rec := <-answer
	if resp := decodeAttest(t, rec); rec.Code != http.StatusOK || resp.State != "CERTIFIED" || resp.TxHash != testTxHash {
		t.Fatalf("got %d %+v", rec.Code, resp)
	}
	e.wantJob("job_race_001", schema.StateCertified, "")
}

func TestAttestWhileAnotherRuns(t *testing.T) {
	for _, state := range []schema.JobState{schema.StateProving, schema.StateMonitorCheck} {
		for _, verdict := range []schema.Verdict{schema.VerdictPass, schema.VerdictFail} {
			t.Run(string(state)+"/"+string(verdict), func(t *testing.T) {
				e := newAnchorEnv(t)
				e.prepare("job_busy_100")
				reached, resume := make(chan struct{}), make(chan struct{})
				var paused atomic.Bool
				pause := func(in schema.JobState) {
					if in == state && paused.CompareAndSwap(false, true) {
						close(reached)
						<-resume
					}
				}
				e.prover.fn = func(context.Context, schema.ProofRequest) (schema.ProofArtifact, error) {
					pause(schema.StateProving)
					return schema.ProofArtifact{Mode: "noir", ProofBytes: []byte{1}, PublicInputs: []byte{2}, ValidLocally: true}, nil
				}
				e.monitor.fn = func(context.Context, schema.MonitorEnforceRequest) (string, error) {
					pause(schema.StateMonitorCheck)
					return testTxHash, nil
				}
				answer := make(chan *httptest.ResponseRecorder, 1)
				body := string(e.attestBody("job_busy_100", schema.VerdictPass))
				go func() { answer <- doJSON(t, e.mux, http.MethodPost, "/v1/oracle/attest", body) }()
				wantClosed(t, reached, "the first attestation never got there")
				e.clock.add(time.Second)
				before := e.job("job_busy_100")
				bundle, hadBundle := e.srv.bundles.Get("job_busy_100")

				rec := e.attest("job_busy_100", verdict)

				if rec.Code != http.StatusConflict {
					t.Errorf("got %d %s, want 409", rec.Code, rec.Body.String())
				}
				if after := e.job("job_busy_100"); before.State != state || !reflect.DeepEqual(after, before) {
					t.Errorf("job changed from %+v to %+v", before, after)
				}
				// zk-prover may still be reading the bundle of the first attestation.
				if after, ok := e.srv.bundles.Get("job_busy_100"); ok != hadBundle || !reflect.DeepEqual(after, bundle) {
					t.Errorf("bundle changed (present: %v, before: %v)", ok, hadBundle)
				}
				close(resume)
				if rec := <-answer; rec.Code != http.StatusOK || decodeAttest(t, rec).State != "CERTIFIED" {
					t.Fatalf("first attestation: %d %s", rec.Code, rec.Body.String())
				}
				e.wantJob("job_busy_100", schema.StateCertified, "")
			})
		}
	}
}

func TestPatchDuringMonitorCheck(t *testing.T) {
	e := newAnchorEnv(t)
	e.leaveInMonitorCheck("job_patch_01")
	before := e.job("job_patch_01")
	e.clock.add(time.Minute)
	for name, body := range map[string]map[string]any{
		"no state":      {"details": map[string]any{"injectionDetected": true}},
		"reason only":   {"rejectionReason": "annullato"},
		"source digest": {"sourceDigestSha256": strings.Repeat("b", 64)},
		"rejected":      {"state": "REJECTED"},
		"same state":    {"state": "MONITOR_CHECK"},
	} {
		if rec := doJSON(t, e.mux, http.MethodPatch, "/v1/jobs/job_patch_01", body); rec.Code != http.StatusConflict {
			t.Errorf("%s: got %d %s, want 409", name, rec.Code, rec.Body.String())
		}
	}
	if after := e.job("job_patch_01"); !reflect.DeepEqual(after, before) {
		t.Fatalf("job changed from %+v to %+v", before, after)
	}
}

func TestAttestSourceDigestMismatch(t *testing.T) {
	e := newAnchorEnv(t)
	e.prepare("job_digest_1")
	if rec := doJSON(t, e.mux, http.MethodPatch, "/v1/jobs/job_digest_1", map[string]any{"sourceDigestSha256": strings.Repeat("b", 64)}); rec.Code != http.StatusOK {
		t.Fatalf("patch digest: %d", rec.Code)
	}
	for _, verdict := range []schema.Verdict{schema.VerdictPass, schema.VerdictFail} {
		if rec := e.attest("job_digest_1", verdict); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: got %d %s, want 400", verdict, rec.Code, rec.Body.String())
		}
	}
	e.wantJob("job_digest_1", schema.StateAggregating, "")
}

func TestFinalizeFlagsMissedSync(t *testing.T) {
	e := newAnchorEnv(t)
	syncSAST := func(ruleset string) {
		body := map[string]any{"analyzers": []schema.AnalyzerVersionInfo{
			{Kind: schema.AnalyzerSAST, EngineVersion: "semgrep-1.100", RulesetHash: crypto.SHA256Hex([]byte(ruleset))},
		}}
		if rec := doJSON(t, e.mux, http.MethodPost, "/v1/oracle/analyzers/sync", body); rec.Code != http.StatusOK {
			t.Errorf("sync: %d %s", rec.Code, rec.Body.String())
		}
	}
	syncSAST("ruleset-SAST")
	e.prepare("job_missed_1")
	e.monitor.fn = func(context.Context, schema.MonitorEnforceRequest) (string, error) {
		e.clock.add(time.Second)
		syncSAST("ruleset-SAST-v2")
		return testTxHash, nil
	}
	if rec := e.attest("job_missed_1", schema.VerdictPass); rec.Code != http.StatusOK {
		t.Fatalf("attest: %d %s", rec.Code, rec.Body.String())
	}
	meta, err := e.store.GetCertificateMetadata(t.Context(), e.certHash("job_missed_1"))
	if err != nil || !meta.NeedsReverification {
		t.Fatalf("certificate = %+v, %v, want needsReverification", meta, err)
	}
	items, err := e.store.ListNotifications(t.Context(), testUserA, false, 10)
	if err != nil || len(items) != 1 || !items[0].CreatedAt.Equal(e.clock.now()) {
		t.Fatalf("notifications = %+v, %v, want one created now", items, err)
	}
}

func (e *anchorEnv) certify(jobID string) string {
	e.t.Helper()
	e.prepare(jobID)
	if rec := e.attest(jobID, schema.VerdictPass); rec.Code != http.StatusOK {
		e.t.Fatalf("certify %s: %d %s", jobID, rec.Code, rec.Body.String())
	}
	return e.certHash(jobID)
}

func (e *anchorEnv) revoke(certHash string) *httptest.ResponseRecorder {
	e.t.Helper()
	return doJSON(e.t, e.mux, http.MethodPost, "/v1/certificates/"+certHash+"/revoke", map[string]string{"userId": testUserA, "reason": "motivo della richiesta"})
}

func revokedStatus(revoked bool) func(context.Context, string) (schema.MonitorCertificateStatus, error) {
	return func(context.Context, string) (schema.MonitorCertificateStatus, error) {
		out := schema.MonitorCertificateStatus{Status: schema.AnchorRegistered, TxHash: testTxHash, Revoked: revoked}
		if revoked {
			out.RevocationTxHash, out.RevocationReason = testRevTxHash, "motivo sulla blockchain"
		}
		return out, nil
	}
}

func TestRevokeSurvivesCallerDisconnect(t *testing.T) {
	for _, phase := range []string{"revoke", "status", "MarkCertificateRevoked"} {
		t.Run(phase, func(t *testing.T) {
			e := newAnchorEnv(t)
			certHash := e.certify("job_rgone_01")
			ctx, disconnect := context.WithCancel(context.Background())
			defer disconnect()
			reached := func(name string) {
				if name == phase {
					disconnect()
				}
			}
			e.monitor.revokeFn = func(ctx context.Context, _, _, _ string) (string, error) {
				reached("revoke")
				wantLimit(t, ctx, "revoke", 65*time.Second)
				if phase == "status" {
					return "", errTestLost
				}
				return testRevTxHash, ctx.Err()
			}
			e.monitor.statusFn = func(ctx context.Context, certHash string) (schema.MonitorCertificateStatus, error) {
				reached("status")
				wantLimit(t, ctx, "status", 10*time.Second)
				if err := ctx.Err(); err != nil {
					return schema.MonitorCertificateStatus{}, err
				}
				return revokedStatus(true)(ctx, certHash)
			}
			e.store.writeHook = func(ctx context.Context, op string) error {
				reached(op)
				wantLimit(t, ctx, op, 5*time.Second)
				return nil
			}
			req := httptest.NewRequest(http.MethodPost, "/v1/certificates/"+certHash+"/revoke",
				strings.NewReader(`{"userId":"`+testUserA+`","reason":"motivo della richiesta"}`))
			e.mux.ServeHTTP(goneWriter{make(http.Header)}, req.WithContext(ctx))

			if ctx.Err() == nil {
				t.Fatalf("phase %s never reached", phase)
			}
			meta, err := e.store.GetCertificateMetadata(context.Background(), certHash)
			if err != nil || !meta.Revoked || meta.RevocationTxHash != testRevTxHash {
				t.Fatalf("certificate = %+v, %v", meta, err)
			}
			e.wantJob("job_rgone_01", schema.StateRevoked, "")
		})
	}
}

func TestRevokeAlreadyRevokedOnChain(t *testing.T) {
	e := newAnchorEnv(t)
	certHash := e.certify("job_rdone_01")
	e.monitor.revokeFn = func(context.Context, string, string, string) (string, error) { return "", errTestLost }
	e.monitor.statusFn = revokedStatus(true)

	rec := e.revoke(certHash)

	var resp revokeCertResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	if rec.Code != http.StatusOK || !resp.Revoked || resp.RevocationTxHash != testRevTxHash || resp.RevocationReason != "motivo sulla blockchain" {
		t.Fatalf("got %d %+v", rec.Code, resp)
	}
	e.wantJob("job_rdone_01", schema.StateRevoked, "")
}

func TestRevokeUnknownOutcome(t *testing.T) {
	for name, statusFn := range map[string]func(context.Context, string) (schema.MonitorCertificateStatus, error){
		"not revoked":  revokedStatus(false),
		"status error": statusIs("", errTestLost),
		"absent":       statusIs(schema.AnchorAbsent, nil),
		"pending":      statusIs(schema.AnchorPending, nil),
	} {
		t.Run(name, func(t *testing.T) {
			e := newAnchorEnv(t)
			certHash := e.certify("job_runkn_01")
			logs := captureLog(t)
			e.monitor.revokeFn = func(context.Context, string, string, string) (string, error) {
				return "", errors.New("receipt timeout")
			}
			e.monitor.statusFn = statusFn
			if rec := e.revoke(certHash); rec.Code != http.StatusBadGateway {
				t.Fatalf("got %d %s, want 502", rec.Code, rec.Body.String())
			}
			if meta, err := e.store.GetCertificateMetadata(t.Context(), certHash); err != nil || meta.Revoked {
				t.Fatalf("certificate = %+v, %v", meta, err)
			}
			e.wantJob("job_runkn_01", schema.StateCertified, "")
			if e.monitor.statusCalls.Load() != 1 {
				t.Fatalf("status reads = %d", e.monitor.statusCalls.Load())
			}
			if out := logs.String(); !strings.Contains(out, "job_runkn_01") || !strings.Contains(out, "receipt timeout") {
				t.Fatalf("the failure left no trace: %q", out)
			}
		})
	}
}

// Two revocations at once: the second finds the certificate revoked on chain and in the database.
func TestRevokeRecordedByAnother(t *testing.T) {
	e := newAnchorEnv(t)
	certHash := e.certify("job_rtwice_1")
	e.monitor.revokeFn = func(ctx context.Context, certHash, reason, userID string) (string, error) {
		if _, err := e.store.MarkCertificateRevoked(ctx, markRevokedParams{
			CertHash: certHash, JobID: "job_rtwice_1", UserID: userID, Reason: reason, RevocationTxHash: testRevTxHash, Now: e.clock.now(),
		}); err != nil {
			t.Errorf("revoke first: %v", err)
		}
		return "", errTestLost
	}
	e.monitor.statusFn = revokedStatus(true)
	rec := e.revoke(certHash)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "Certificato già revocato.") {
		t.Fatalf("got %d %s, want 409", rec.Code, rec.Body.String())
	}
}

func TestHTTPMonitorClientStatus(t *testing.T) {
	certHash := strings.Repeat("a", 64)
	registered := schema.MonitorCertificateStatus{Status: schema.AnchorRegistered, TxHash: testTxHash}
	revoked := schema.MonitorCertificateStatus{
		Status: schema.AnchorRegistered, TxHash: testTxHash, Revoked: true, RevocationTxHash: testRevTxHash, RevocationReason: "CVE",
	}
	cases := []struct {
		name string
		code int
		body string
		want *schema.MonitorCertificateStatus
	}{
		{"registered", 200, `{"status":"REGISTERED","txHash":"` + testTxHash + `","revoked":false}`, &registered},
		{"revoked", 200, `{"status":"REGISTERED","txHash":"` + testTxHash + `","revoked":true,"revocationTxHash":"` + testRevTxHash + `","revocationReason":"CVE"}`, &revoked},
		{"absent", 200, `{"status":"ABSENT","revoked":false}`, &schema.MonitorCertificateStatus{Status: schema.AnchorAbsent}},
		{"pending", 200, `{"status":"PENDING","revoked":false}`, &schema.MonitorCertificateStatus{Status: schema.AnchorPending}},
		{"revoked without a certificate", 200, `{"status":"PENDING","revoked":true}`, &schema.MonitorCertificateStatus{Status: schema.AnchorPending}},
		{"unknown status", 200, `{"status":"LOST"}`, nil},
		{"empty object", 200, `{}`, nil},
		{"registered without hash", 200, `{"status":"REGISTERED"}`, nil},
		{"registered with a bad hash", 200, `{"status":"REGISTERED","txHash":"0xabc"}`, nil},
		{"revoked without hash", 200, `{"status":"REGISTERED","txHash":"` + testTxHash + `","revoked":true}`, nil},
		{"not JSON", 200, `<html>`, nil},
		{"truncated", 200, `{"status":"ABSENT"`, nil},
		{"404", 404, `{"status":"ABSENT"}`, nil},
		{"502", 502, `{"error":"down","code":"UPSTREAM_ERROR"}`, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/v1/monitor/certificates/"+certHash {
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
				}
				w.WriteHeader(tc.code)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			got, err := newHTTPMonitorClient(srv.URL, srv.Client()).CertificateStatus(t.Context(), certHash)
			if tc.want == nil {
				if err == nil {
					t.Fatalf("expected error, got %+v", got)
				}
				return
			}
			if err != nil || got != *tc.want {
				t.Fatalf("got %+v, %v, want %+v", got, err, *tc.want)
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type closeHook struct {
	io.Reader
	onClose func()
}

func (c closeHook) Close() error {
	c.onClose()
	return nil
}

// Out of time before zk-prover accepted the work: no proof was tried, so the job can go back.
func TestHTTPZKProverClientOutOfTimeIsBusy(t *testing.T) {
	t.Run("queued", func(t *testing.T) {
		client := newHTTPZKProverClient("http://zk-prover", &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			t.Error("request sent without the slot")
			return nil, errors.New("unexpected")
		})})
		client.sem <- struct{}{}
		ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
		defer cancel()
		if _, err := client.Prove(ctx, schema.ProofRequest{}); !errors.Is(err, errProverBusy) {
			t.Fatalf("got %v, want errProverBusy", err)
		}
	})
	t.Run("waiting to retry after a 503", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		client := newHTTPZKProverClient("http://zk-prover", &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: closeHook{strings.NewReader(""), cancel}}, nil
		})})
		client.retryDelay = time.Hour
		if _, err := client.Prove(ctx, schema.ProofRequest{}); !errors.Is(err, errProverBusy) {
			t.Fatalf("got %v, want errProverBusy", err)
		}
	})
}

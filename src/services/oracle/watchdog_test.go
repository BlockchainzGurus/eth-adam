package main

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"eth-adam/services/pkg/schema"
)

func TestWatchdogSweepTransitions(t *testing.T) {
	base := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	now := base
	ks := newTestKeySet(t)
	prover, monitor := &fakeProver{}, &fakeMonitor{}
	_, mux, store := newAttestTestEnv(t, ks, prover, monitor, func() time.Time { return now })

	// 1) AWAITING_CONFIRMATION expiring at base + 15m
	if rec := doJSON(t, mux, http.MethodPost, "/v1/jobs", makeCreatePayload("job_wd_confirm", testUserA, base.Add(15*time.Minute))); rec.Code != http.StatusCreated {
		t.Fatalf("create confirm job: %d", rec.Code)
	}

	// 2) Job created at base, confirmed at base+6m, stuck in ANALYZING
	now = base
	if rec := doJSON(t, mux, http.MethodPost, "/v1/jobs", makeCreatePayload("job_wd_analyze", testUserA, base.Add(15*time.Minute))); rec.Code != http.StatusCreated {
		t.Fatalf("create analyze job: %d", rec.Code)
	}
	now = base.Add(6 * time.Minute)
	if rec := doJSON(t, mux, http.MethodPatch, "/v1/jobs/job_wd_analyze", map[string]any{"state": "FETCHING"}); rec.Code != http.StatusOK {
		t.Fatalf("confirm analyze job: %d", rec.Code)
	}
	if rec := doJSON(t, mux, http.MethodPatch, "/v1/jobs/job_wd_analyze", map[string]any{"state": "ANALYZING"}); rec.Code != http.StatusOK {
		t.Fatalf("move to ANALYZING: %d", rec.Code)
	}

	// 3) CERTIFIED job expiring at ~90d
	certResp, _ := issueCertifiedJob(t, mux, ks, "job_wd_cert01", base, &now)
	// 4) REVOKED job (must stay REVOKED even after expiresAt passes)
	revResp, _ := issueCertifiedJob(t, mux, ks, "job_wd_rev001", base, &now)
	if rec := doJSON(t, mux, http.MethodPost, "/v1/certificates/"+revResp.CertHashSHA256+"/revoke", map[string]string{
		"userId": testUserA,
		"reason": "security revocation",
	}); rec.Code != http.StatusOK {
		t.Fatalf("revoke job: %d", rec.Code)
	}

	// 5) Job in MONITOR_CHECK: l'esito sta sulla blockchain, il watchdog non lo tocca mai.
	now = base
	if rec := doJSON(t, mux, http.MethodPost, "/v1/jobs", makeCreatePayload("job_wd_anchor", testUserA, base.Add(15*time.Minute))); rec.Code != http.StatusCreated {
		t.Fatalf("create anchoring job: %d", rec.Code)
	}
	if err := store.TransitionJobInternal(context.Background(), "job_wd_anchor",
		[]schema.JobState{schema.StateAwaitingConfirmation}, schema.StateMonitorCheck, ""); err != nil {
		t.Fatalf("move to MONITOR_CHECK: %v", err)
	}

	// Sweep at base+10m: confirm job not yet expired (15m), analyze job only 4m past confirmedAt (<= 5m).
	res1, err := runWatchdogSweep(context.Background(), store, base.Add(10*time.Minute), 5*time.Minute)
	if err != nil {
		t.Fatalf("sweep 1: %v", err)
	}
	if res1.ExpiredConfirmations != 0 || res1.TimedOutAnalyses != 0 || res1.ExpiredCertificates != 0 {
		t.Fatalf("sweep 1 must change nothing, got %+v", res1)
	}

	// Sweep at base+11m01s: analyze job is 5m01s past confirmedAt -> REJECTED.
	res2, err := runWatchdogSweep(context.Background(), store, base.Add(11*time.Minute+time.Second), 5*time.Minute)
	if err != nil {
		t.Fatalf("sweep 2: %v", err)
	}
	if res2.TimedOutAnalyses != 1 || res2.ExpiredConfirmations != 0 || res2.ExpiredCertificates != 0 {
		t.Fatalf("sweep 2 expected TimedOutAnalyses=1, got %+v", res2)
	}
	dAnalyze, _ := store.GetJobDetail(context.Background(), "job_wd_analyze", testUserA)
	if dAnalyze.State != schema.StateRejected || dAnalyze.RejectionReason != reasonAnalysisTimeoutExceeded {
		t.Fatalf("unexpected analyzed job after timeout: %+v", dAnalyze)
	}

	// Sweep at base+15m: confirmation TTL expired -> REJECTED.
	res3, err := runWatchdogSweep(context.Background(), store, base.Add(15*time.Minute), 5*time.Minute)
	if err != nil {
		t.Fatalf("sweep 3: %v", err)
	}
	if res3.ExpiredConfirmations != 1 {
		t.Fatalf("sweep 3 expected ExpiredConfirmations=1, got %+v", res3)
	}
	dConfirm, _ := store.GetJobDetail(context.Background(), "job_wd_confirm", testUserA)
	if dConfirm.State != schema.StateRejected || dConfirm.RejectionReason != reasonConfirmationTTLExpired {
		t.Fatalf("unexpected confirm job after TTL: %+v", dConfirm)
	}

	// Sweep at base+89d: certified job must still be CERTIFIED.
	res4, err := runWatchdogSweep(context.Background(), store, base.Add(89*24*time.Hour), 5*time.Minute)
	if err != nil || res4.ExpiredCertificates != 0 {
		t.Fatalf("sweep 4 at 89d must not expire certificate: res=%+v err=%v", res4, err)
	}

	// Sweep at base+91d: certified job -> EXPIRED; revoked job stays REVOKED.
	res5, err := runWatchdogSweep(context.Background(), store, base.Add(91*24*time.Hour), 5*time.Minute)
	if err != nil || res5.ExpiredCertificates != 1 {
		t.Fatalf("sweep 5 expected ExpiredCertificates=1, got res=%+v err=%v", res5, err)
	}
	dCert, _ := store.GetJobDetail(context.Background(), "job_wd_cert01", testUserA)
	if dCert.State != schema.StateExpired {
		t.Fatalf("expected EXPIRED for cert job %s, got %s", certResp.CertHashSHA256, dCert.State)
	}
	dRev, _ := store.GetJobDetail(context.Background(), "job_wd_rev001", testUserA)
	if dRev.State != schema.StateRevoked {
		t.Fatalf("REVOKED job must remain absorbing (BSCC), got %s", dRev.State)
	}

	dAnchor, _ := store.GetJobDetail(context.Background(), "job_wd_anchor", testUserA)
	if dAnchor.State != schema.StateMonitorCheck {
		t.Fatalf("MONITOR_CHECK job must be left to reconciliation, got %s", dAnchor.State)
	}

	// Idempotent re-sweep at same time -> 0, 0, 0.
	res6, err := runWatchdogSweep(context.Background(), store, base.Add(91*24*time.Hour), 5*time.Minute)
	if err != nil || res6 != (watchdogSweepResult{}) {
		t.Fatalf("expected idempotent empty sweep, got res=%+v err=%v", res6, err)
	}
}

type signalingStore struct {
	*memoryStore
	sweeps atomic.Int32
	hit    chan struct{}
}

func (s *signalingStore) SweepExpiredJobs(ctx context.Context, now time.Time, analysisTimeout time.Duration) (watchdogSweepResult, error) {
	if s.sweeps.Add(1) == 1 {
		close(s.hit)
	}
	return s.memoryStore.SweepExpiredJobs(ctx, now, analysisTimeout)
}

func TestStartWatchdogLifecycleAndShutdown(t *testing.T) {
	sig := &signalingStore{
		memoryStore: newMemoryStore(),
		hit:         make(chan struct{}),
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := startWatchdog(ctx, sig, 15*time.Millisecond, 5*time.Minute, time.Now)

	select {
	case <-sig.hit:
	case <-time.After(time.Second):
		cancel()
		t.Fatal("watchdog did not execute a sweep within 1s")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("watchdog did not shut down within 1s after cancel")
	}
}

func TestWatchdogClosesOrphanedProofs(t *testing.T) {
	ctx := t.Context()
	base := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	store := newMemoryStore()
	store.nowFn = func() time.Time { return base }
	mux := newTestOracleServer(store, store.nowFn)
	move := func(id string, state schema.JobState) {
		t.Helper()
		if rec := doJSON(t, mux, http.MethodPost, "/v1/jobs", makeCreatePayload(id, testUserA, base.Add(15*time.Minute))); rec.Code != http.StatusCreated {
			t.Fatalf("create %s: %d", id, rec.Code)
		}
		if err := store.TransitionJobInternal(ctx, id, []schema.JobState{schema.StateAwaitingConfirmation}, state, ""); err != nil {
			t.Fatalf("move %s: %v", id, err)
		}
	}
	move("job_orph_proof", schema.StateProving)
	move("job_orph_anchor", schema.StateMonitorCheck)
	move("job_orph_fetch", schema.StateFetching)

	sweep := func(after time.Duration, id string, want schema.JobState, reason string) {
		t.Helper()
		if _, err := runWatchdogSweep(ctx, store, base.Add(after), 15*time.Minute); err != nil {
			t.Fatalf("sweep: %v", err)
		}
		job, err := store.GetJobDetail(ctx, id, testUserA)
		if err != nil || job.State != want || job.RejectionReason != reason {
			t.Fatalf("%s after %s: state=%s reason=%q err=%v, want %s %q", id, after, job.State, job.RejectionReason, err, want, reason)
		}
	}
	sweep(119*time.Second, "job_orph_proof", schema.StateProving, "")
	sweep(121*time.Second, "job_orph_proof", schema.StateRejected, reasonProofFailed)
	sweep(121*time.Second, "job_orph_fetch", schema.StateFetching, "")
	sweep(time.Hour, "job_orph_anchor", schema.StateMonitorCheck, "")

	// The analysis time limit still binds a proof that has only just started.
	store.nowFn = func() time.Time { return base.Add(15 * time.Minute) }
	if err := store.TransitionJobInternal(ctx, "job_orph_fetch", []schema.JobState{schema.StateRejected}, schema.StateProving, ""); err != nil {
		t.Fatalf("back to PROVING: %v", err)
	}
	sweep(15*time.Minute, "job_orph_fetch", schema.StateRejected, reasonAnalysisTimeoutExceeded)
}

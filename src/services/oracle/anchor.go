package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"eth-adam/services/pkg/schema"
)

// Limits of the phases that outlive the caller, 175 s in all for one attestation.
const (
	proofTimeout     = 80 * time.Second
	submitTimeout    = 65 * time.Second // anchoring or revocation
	chainReadTimeout = 10 * time.Second
	dbWriteTimeout   = 5 * time.Second
)

const (
	// anchorStaleAfter is longer than the monitor takes to answer: until then the handler may still be working.
	anchorStaleAfter = 90 * time.Second

	reasonProofFailed        = "Prova ZK non completata: riprovare più tardi."
	reasonAnchorNotCompleted = "Ancoraggio su blockchain non completato: riprovare più tardi."
)

var (
	errAnchorPending = errors.New("the certificate may still reach the chain")
	errChainUnread   = errors.New("on-chain status not available")
)

// jobOutcome is the final state of a job. TxHash is set for a certified one, Reason for a rejected one.
type jobOutcome struct {
	State  schema.JobState
	TxHash string
	Reason string
}

func (s *oracleServer) transition(ctx context.Context, jobID string, from []schema.JobState, next schema.JobState, reason string) error {
	ctx, cancel := context.WithTimeout(ctx, dbWriteTimeout)
	defer cancel()
	return s.store.TransitionJobInternal(ctx, jobID, from, next, reason)
}

// anchorCertificate asks for the anchoring of a stored certificate and settles its job. With an error the job is still
// in MONITOR_CHECK, where the reconciler finds it.
func (s *oracleServer) anchorCertificate(ctx context.Context, req schema.MonitorEnforceRequest) (jobOutcome, error) {
	jobID, certHash := req.Job.JobID, req.CertHashSHA256
	enforceCtx, cancel := context.WithTimeout(ctx, submitTimeout)
	txHash, err := s.monitor.Enforce(enforceCtx, req)
	cancel()
	switch {
	case err == nil:
		return s.certifyJob(ctx, jobID, certHash, txHash)
	case errors.Is(err, errMonitorSafetyViolation):
		return s.rejectJob(ctx, jobID, certHash, schema.StateMonitorCheck, err.Error())
	}
	log.Printf("[oracle] job=%s no answer about the anchoring, reading the chain: %v", jobID, err)
	return s.settleAnchor(ctx, jobID, certHash)
}

// settleAnchor closes a job in MONITOR_CHECK according to what the chain says, and only then: with errAnchorPending,
// errChainUnread or a database error the job stays where it is.
func (s *oracleServer) settleAnchor(ctx context.Context, jobID, certHash string) (jobOutcome, error) {
	if certHash == "" { // The certificate is stored before anything is sent.
		return s.rejectJob(ctx, jobID, certHash, schema.StateMonitorCheck, reasonAnchorNotCompleted)
	}
	readCtx, cancel := context.WithTimeout(ctx, chainReadTimeout)
	status, err := s.monitor.CertificateStatus(readCtx, certHash)
	cancel()
	if err != nil {
		return jobOutcome{}, fmt.Errorf("%w: %w", errChainUnread, err)
	}
	switch status.Status {
	case schema.AnchorRegistered:
		return s.certifyJob(ctx, jobID, certHash, status.TxHash)
	case schema.AnchorAbsent:
		return s.rejectJob(ctx, jobID, certHash, schema.StateMonitorCheck, reasonAnchorNotCompleted)
	case schema.AnchorPending:
		return jobOutcome{}, errAnchorPending
	default:
		return jobOutcome{}, fmt.Errorf("%w: unknown status %q", errChainUnread, status.Status)
	}
}

func (s *oracleServer) certifyJob(ctx context.Context, jobID, certHash, txHash string) (jobOutcome, error) {
	writeCtx, cancel := context.WithTimeout(ctx, dbWriteTimeout)
	defer cancel()
	err := s.store.FinalizeCertification(writeCtx, finalizeCertParams{JobID: jobID, CertHash: certHash, TxHash: txHash, Now: s.now()})
	if errors.Is(err, errStateConflict) {
		settled, err := s.settledOutcome(ctx, jobID, certHash)
		if err == nil && settled.State == schema.StateRejected {
			log.Printf("[oracle] job=%s MISMATCH: rejected, but certificate %s is on chain (tx %s)", jobID, certHash, txHash)
		}
		return settled, err
	}
	if err != nil {
		return jobOutcome{}, fmt.Errorf("record the anchoring: %w", err)
	}
	log.Printf("[oracle] job=%s state=%s tx=%s", jobID, schema.StateCertified, txHash)
	return jobOutcome{State: schema.StateCertified, TxHash: txHash}, nil
}

func (s *oracleServer) rejectJob(ctx context.Context, jobID, certHash string, from schema.JobState, reason string) (jobOutcome, error) {
	err := s.transition(ctx, jobID, []schema.JobState{from}, schema.StateRejected, reason)
	if errors.Is(err, errStateConflict) {
		return s.settledOutcome(ctx, jobID, certHash)
	}
	if err != nil {
		return jobOutcome{}, fmt.Errorf("record the rejection: %w", err)
	}
	log.Printf("[oracle] job=%s state=%s reason=%q", jobID, schema.StateRejected, reason)
	return jobOutcome{State: schema.StateRejected, Reason: reason}, nil
}

// settledOutcome is for who comes second: the handler, the reconciler and the watchdog may close the same job.
func (s *oracleServer) settledOutcome(ctx context.Context, jobID, certHash string) (jobOutcome, error) {
	ctx, cancel := context.WithTimeout(ctx, dbWriteTimeout)
	defer cancel()
	stored, err := s.store.GetJobForAttest(ctx, jobID)
	if err != nil {
		return jobOutcome{}, fmt.Errorf("read the settled job: %w", err)
	}
	switch state := stored.Job.State; {
	case state == schema.StateRejected:
		return jobOutcome{State: state, Reason: stored.Job.RejectionReason}, nil
	case !isTerminalJobState(state):
		return jobOutcome{}, errStateConflict
	}
	cert, err := s.store.GetCertificateMetadata(ctx, certHash)
	if err != nil {
		return jobOutcome{}, fmt.Errorf("read the settled certificate: %w", err)
	}
	return jobOutcome{State: stored.Job.State, TxHash: cert.TxHash}, nil
}

// anchorReconciler closes the jobs left in MONITOR_CHECK by a lost answer, a database error or a restart.
type anchorReconciler struct {
	srv *oracleServer
	// outage is true from the first failed read of the chain, which is logged, to the first pass without failures.
	outage bool
}

func (rc *anchorReconciler) pass(ctx context.Context) {
	listCtx, cancel := context.WithTimeout(ctx, watchdogQueryTimeout)
	anchors, err := rc.srv.store.ListStaleAnchors(listCtx, rc.srv.now().Add(-anchorStaleAfter))
	cancel()
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("[oracle-reconciler] list pending anchors: %v", err)
		}
		return
	}
	unread := false
	for _, anchor := range anchors {
		_, err := rc.srv.settleAnchor(ctx, anchor.JobID, anchor.CertHash)
		switch {
		case ctx.Err() != nil:
			return
		case errors.Is(err, errChainUnread):
			unread = true
			if !rc.outage {
				rc.outage = true
				log.Printf("[oracle-reconciler] job=%s waiting for the chain: %v", anchor.JobID, err)
			}
		case err != nil && !errors.Is(err, errAnchorPending):
			log.Printf("[oracle-reconciler] job=%s: %v", anchor.JobID, err)
		}
	}
	if rc.outage && !unread {
		rc.outage = false
		log.Print("[oracle-reconciler] chain readable again")
	}
}

func startReconciler(ctx context.Context, srv *oracleServer, interval time.Duration) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		rc := &anchorReconciler{srv: srv}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				rc.pass(ctx)
			}
		}
	}()
	return done
}

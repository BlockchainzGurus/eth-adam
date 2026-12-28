package main

import (
	"context"
	"errors"
	"log"
	"time"
)

const (
	defaultWatchdogInterval       = 5 * time.Second
	watchdogQueryTimeout          = 5 * time.Second
	reasonConfirmationTTLExpired  = "Confirmation TTL expired"
	reasonAnalysisTimeoutExceeded = "Analysis timeout exceeded (Guarantee enforced)"
)

func (s *pgStore) SweepExpiredJobs(ctx context.Context, now time.Time, analysisTimeout time.Duration) (watchdogSweepResult, error) {
	conn, err := s.pool.acquire(ctx)
	if err != nil {
		return watchdogSweepResult{}, err
	}
	broken := false
	defer func() { s.pool.release(conn, broken) }()

	tx, err := conn.Begin(ctx)
	if err != nil {
		broken = conn.IsClosed()
		return watchdogSweepResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	nowUTC := now.UTC()
	var res watchdogSweepResult

	// 1) Scadenza conferma utente (MC-CLU-CODE-01): AWAITING_CONFIRMATION -> REJECTED.
	const expireConfirmQ = `
UPDATE jobs
SET state = 'REJECTED',
	rejection_reason = $1
WHERE state = 'AWAITING_CONFIRMATION'
	AND confirmation_expires_at IS NOT NULL
	AND confirmation_expires_at <= $2`
	tag1, err := tx.Exec(ctx, expireConfirmQ, reasonConfirmationTTLExpired, nowUTC)
	if err != nil {
		broken = conn.IsClosed()
		return watchdogSweepResult{}, err
	}
	res.ExpiredConfirmations = tag1.RowsAffected()

	// 2) Enforcement Guarantee (MONITOR_ANALYSIS_TIMEOUT): usa confirmedAt (o created_at come fallback),
	// mai updated_at così nessun PATCH parziale può resettare il bound temporale.
	const timeoutAnalysisQ = `
UPDATE jobs
SET state = 'REJECTED',
	rejection_reason = $1
WHERE state IN ('FETCHING', 'ANALYZING', 'AGGREGATING', 'PROVING', 'MONITOR_CHECK')
	AND COALESCE(NULLIF(details->>'confirmedAt', '')::timestamptz, created_at) <= $2`
	deadline := nowUTC.Add(-analysisTimeout)
	tag2, err := tx.Exec(ctx, timeoutAnalysisQ, reasonAnalysisTimeoutExceeded, deadline)
	if err != nil {
		broken = conn.IsClosed()
		return watchdogSweepResult{}, err
	}
	res.TimedOutAnalyses = tag2.RowsAffected()

	// 3) Scadenza certificati a 90 giorni (MC-CLU-CERT-02): CERTIFIED -> EXPIRED.
	const expireCertQ = `
UPDATE jobs
SET state = 'EXPIRED'
WHERE state = 'CERTIFIED'
	AND expires_at IS NOT NULL
	AND expires_at <= $1`
	tag3, err := tx.Exec(ctx, expireCertQ, nowUTC)
	if err != nil {
		broken = conn.IsClosed()
		return watchdogSweepResult{}, err
	}
	res.ExpiredCertificates = tag3.RowsAffected()

	if err := tx.Commit(ctx); err != nil {
		broken = conn.IsClosed()
		return watchdogSweepResult{}, err
	}
	return res, nil
}

func runWatchdogSweep(ctx context.Context, store certStore, now time.Time, analysisTimeout time.Duration) (watchdogSweepResult, error) {
	res, err := store.SweepExpiredJobs(ctx, now.UTC(), analysisTimeout)
	if err != nil {
		return watchdogSweepResult{}, err
	}
	if res.ExpiredConfirmations > 0 || res.TimedOutAnalyses > 0 || res.ExpiredCertificates > 0 {
		log.Printf(
			"[oracle-watchdog] swept confirmExpired=%d analysisTimeout=%d certExpired=%d",
			res.ExpiredConfirmations, res.TimedOutAnalyses, res.ExpiredCertificates,
		)
	}
	return res, nil
}

func startWatchdog(
	ctx context.Context,
	store certStore,
	interval, analysisTimeout time.Duration,
	nowFn func() time.Time,
) <-chan struct{} {
	if interval <= 0 {
		interval = defaultWatchdogInterval
	}
	if nowFn == nil {
		nowFn = time.Now
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				sweepCtx, cancel := context.WithTimeout(ctx, watchdogQueryTimeout)
				_, err := runWatchdogSweep(sweepCtx, store, nowFn().UTC(), analysisTimeout)
				cancel()
				if err != nil && !errors.Is(err, context.Canceled) {
					log.Printf("[oracle-watchdog] sweep error: %v", err)
				}
			}
		}
	}()
	return done
}

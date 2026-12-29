package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"eth-adam/services/pkg/schema"
)

const (
	// watchdogMargin ends a job before the watchdog of oracle, which sweeps every 5 s.
	watchdogMargin = 15 * time.Second
	// maxAttestReserve is the part of the job time kept for proof and anchoring (write timeout of oracle).
	maxAttestReserve = 120 * time.Second
)

var (
	errDeadline = errors.New("job deadline exceeded")
	errStopping = errors.New("verifier is stopping")
)

// deadlines divides MONITOR_ANALYSIS_TIMEOUT, which oracle counts from the confirmation: analyses is the end of download
// and analyses, total the end of the job.
func deadlines(confirmed time.Time, analysisTimeout time.Duration) (analyses, total time.Time) {
	total = confirmed.Add(analysisTimeout - watchdogMargin)
	return total.Add(-min(maxAttestReserve, analysisTimeout/4)), total
}

// results holds everything oracle needs. No field is nil when analyse returns without error.
type results struct {
	sbom            *sbomResult
	sast, dast, llm *signedResult
}

// run is the analysis pipeline of a job: analyses, then oracle, whatever the verdicts are.
func (v *verifier) run(ctx context.Context, s snapshotJob) error {
	res, err := v.analyse(ctx, s)
	if err != nil {
		return err
	}
	return v.attest(ctx, s, res)
}

// analyse runs SBOM, SAST and DAST together, and the LLM as soon as SBOM and SAST are done. A FAIL or an ERROR stops
// nothing; a missing result does, because the job can no longer be certified. It returns only when every call is over,
// so that the snapshot can be removed.
func (v *verifier) analyse(parent context.Context, s snapshotJob) (results, error) {
	ctx, stopTimer := context.WithDeadlineCause(parent, s.analysesEnd, errDeadline)
	defer stopTimer()
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)

	var res results
	var all, first sync.WaitGroup
	step := func(wg *sync.WaitGroup, kind schema.AnalyzerKind, f func() (schema.Verdict, error)) {
		wg.Go(func() {
			start := time.Now()
			verdict, err := guarded(f)
			if err != nil {
				cancel(&missingError{kind: kind, err: err}) // the first cause wins
				return
			}
			log.Printf("[verifier] job=%s %s verdict=%s in %s", s.job.JobID, kind, verdict, time.Since(start).Round(100*time.Millisecond))
		})
	}
	step(&all, schema.AnalyzerDAST, func() (_ schema.Verdict, err error) {
		if res.dast, err = v.analyzers.analyseDAST(ctx, s); err != nil {
			return "", err
		}
		return res.dast.att.Verdict, nil
	})
	step(&first, schema.AnalyzerSBOM, func() (_ schema.Verdict, err error) {
		if res.sbom, err = v.analyzers.generateSBOM(ctx, s); err != nil {
			return "", err
		}
		return res.sbom.doc.SBOMVerdict, nil
	})
	step(&first, schema.AnalyzerSAST, func() (_ schema.Verdict, err error) {
		if res.sast, err = v.analyzers.analyseSAST(ctx, s); err != nil {
			return "", err
		}
		return res.sast.att.Verdict, nil
	})
	first.Wait()
	if ctx.Err() == nil {
		step(&all, schema.AnalyzerLLM, func() (_ schema.Verdict, err error) {
			if res.llm, err = v.analyzers.analyseLLM(ctx, s, res.sbom, res.sast); err != nil {
				return "", err
			}
			return res.llm.att.Verdict, nil
		})
	}
	all.Wait()
	return res, context.Cause(ctx)
}

// guarded turns a panic into an error: the recover of process does not cover other goroutines.
func guarded(f func() (schema.Verdict, error)) (verdict schema.Verdict, err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("panic: %v", p)
		}
	}()
	return f()
}

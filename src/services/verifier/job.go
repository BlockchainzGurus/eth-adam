package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"eth-adam/services/pkg/crypto"
	"eth-adam/services/pkg/schema"
)

var (
	errLFS             = errors.New("repository with Git LFS files")
	errArchiveMismatch = errors.New("archive differs from the Git tree")
)

// Closed list of the reasons stored in rejectionReason and shown to the user. They never contain data of the
// repository or technical details, which only go to the log.
const (
	reasonLinks         = "Repository con symlink o submodule non supportato."
	reasonLFS           = "Repository con file Git LFS non supportato."
	reasonMismatch      = "Archivio diverso dal commit: export-ignore, export-subst o conversioni di fine riga non sono supportati."
	reasonTooLarge      = "Repository troppo grande."
	reasonNotAccessible = "Repository o commit non accessibile su GitHub."
	reasonRateLimited   = "Limite di richieste GitHub raggiunto: riprovare più tardi."
	reasonGitHub        = "GitHub non disponibile: riprovare più tardi."
	reasonSBOM          = "Analisi SBOM non completata: riprovare più tardi."
	reasonSAST          = "Analisi SAST non completata: riprovare più tardi."
	reasonDAST          = "Analisi DAST non completata: riprovare più tardi."
	reasonLLM           = "Analisi LLM non completata: riprovare più tardi."
	reasonAttestation   = "Risultato non valido ricevuto da un analizzatore."
	reasonCodeTooLarge  = "Codice sorgente troppo grande per l'analisi LLM."
	reasonSBOMTooLarge  = "SBOM troppo grande per la certificazione."
	reasonDeadline      = "Tempo massimo di analisi superato."
	reasonCertification = "Certificazione non completata: riprovare più tardi."
	reasonStopping      = "Verifica interrotta dal riavvio del servizio: riprovare."
	reasonInternal      = "Errore interno durante la verifica."
	reasonCancelled     = "Annullato dall'utente."
)

// pipelineReasons is in order of precedence: an interrupted job also carries the error of the call that was cut.
var pipelineReasons = []struct {
	err    error
	reason string
}{
	{errStopping, reasonStopping}, {errDeadline, reasonDeadline}, {errBadAttestation, reasonAttestation},
	{errCodeTooLarge, reasonCodeTooLarge}, {errSBOMTooLarge, reasonSBOMTooLarge}, {errCertification, reasonCertification},
}

var missingReasons = map[schema.AnalyzerKind]string{
	schema.AnalyzerSBOM: reasonSBOM, schema.AnalyzerSAST: reasonSAST, schema.AnalyzerDAST: reasonDAST, schema.AnalyzerLLM: reasonLLM,
}

func rejectionReason(err error) string {
	for _, r := range pipelineReasons {
		if errors.Is(err, r.err) {
			return r.reason
		}
	}
	var missing *missingError
	if errors.As(err, &missing) {
		return missingReasons[missing.kind]
	}
	return fetchReason(err)
}

func fetchReason(err error) string {
	var limited *rateLimitError
	switch {
	case errors.Is(err, errLinks):
		return reasonLinks
	case errors.Is(err, errLFS):
		return reasonLFS
	case errors.Is(err, errTooLarge):
		return reasonTooLarge
	case errors.Is(err, errArchiveMismatch), errors.Is(err, errUnsafeArchive):
		return reasonMismatch
	case errors.Is(err, errNotAccessible):
		return reasonNotAccessible
	case errors.As(err, &limited):
		return reasonRateLimited
	case errors.Is(err, errGitHub):
		return reasonGitHub
	default:
		return reasonInternal
	}
}

// snapshotJob is what the analysis pipeline receives: a verified read-only snapshot and its digest.
type snapshotJob struct {
	job            schema.AnalysisJob // State ANALYZING, SourceDigestSHA256 set
	snapshotPath   string
	dastEntrypoint string
	visibility     schema.RepoVisibility
	analysesEnd    time.Time // deadline of download and analyses
}

// verifier holds the state shared by the handlers and the background jobs.
type verifier struct {
	github          *githubClient
	oracle          *oracleClient
	analyzers       *analyzerClient
	snapshotRoot    string
	limits          limits
	confirmationTTL time.Duration
	requestTimeout  time.Duration // whole synchronous request
	fetchTimeout    time.Duration // visibility, tree, tarball and checks of one job
	analysisTimeout time.Duration // MONITOR_ANALYSIS_TIMEOUT, the same value as oracle
	retryDelay      time.Duration // between the attempts to record a rejection
	pipeline        func(context.Context, snapshotJob) error
	now             func() time.Time

	slots  chan struct{} // MAX_CONCURRENT_JOBS (AC-EXT-CERT-04)
	base   context.Context
	stop   context.CancelCauseFunc
	wg     sync.WaitGroup
	mu     sync.Mutex
	active map[string]bool
}

func newVerifier(gh *githubClient, or *oracleClient, an *analyzerClient, snapshotRoot string, maxJobs int, ttl, analysisTimeout time.Duration) *verifier {
	base, stop := context.WithCancelCause(context.Background())
	v := &verifier{
		github: gh, oracle: or, analyzers: an, analysisTimeout: analysisTimeout, snapshotRoot: snapshotRoot, limits: defaultLimits, confirmationTTL: ttl,
		requestTimeout: 15 * time.Second, fetchTimeout: 90 * time.Second, retryDelay: time.Second,
		now:   time.Now,
		slots: make(chan struct{}, maxJobs), base: base, stop: stop, active: make(map[string]bool),
	}
	v.pipeline = v.run
	return v
}

var errNoSlot = errors.New("no free job slot")

// reserve takes a slot for jobID without waiting: a refused job stays in AWAITING_CONFIRMATION.
func (v *verifier) reserve(jobID string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.active[jobID] {
		return errJobConflict
	}
	select {
	case v.slots <- struct{}{}:
		v.active[jobID] = true
		return nil
	default:
		return errNoSlot
	}
}

func (v *verifier) release(jobID string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	delete(v.active, jobID)
	<-v.slots
}

// start runs a reserved job, already FETCHING, in the background. It takes over the token and the slot.
func (v *verifier) start(job schema.AnalysisJob, token secret, entrypoint, requestID string, confirmedAt time.Time) {
	ctx := v.base
	if requestID != "" {
		ctx = context.WithValue(ctx, requestIDKey{}, requestID)
	}
	v.wg.Go(func() {
		defer v.release(job.JobID)
		if err := v.process(ctx, job, token, entrypoint, confirmedAt); err != nil {
			// %q: the error can quote paths of the repository, line breaks included.
			log.Printf("[verifier] job=%s rejected: %q", job.JobID, err.Error())
			v.reject(ctx, job.JobID, rejectionReason(err))
		}
	})
}

// process fetches, checks and analyses one job. The snapshot is always removed and the token always wiped.
func (v *verifier) process(ctx context.Context, job schema.AnalysisJob, token secret, entrypoint string, confirmedAt time.Time) (err error) {
	analysesEnd, end := deadlines(confirmedAt, v.analysisTimeout)
	ctx, cancel := context.WithDeadlineCause(ctx, end, errDeadline)
	defer cancel()
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("panic: %v", p)
		}
		if cause := context.Cause(ctx); err != nil && cause != nil {
			err = fmt.Errorf("%w: %w", cause, err) // the real reason is the deadline or the shutdown
		}
	}()
	defer token.wipe()
	dir := filepath.Join(v.snapshotRoot, job.JobID)
	// #nosec G301 -- the analyzers read the snapshot with UID 10001
	if err := os.Mkdir(dir, 0o755); err != nil {
		return fmt.Errorf("create snapshot: %w", err)
	}
	defer func() {
		if rmErr := os.RemoveAll(dir); rmErr != nil {
			log.Printf("[verifier] job=%s snapshot cleanup: %q", job.JobID, rmErr.Error())
		}
	}()

	fetchCtx, cancelFetch := context.WithDeadlineCause(ctx, analysesEnd, errDeadline)
	defer cancelFetch()
	visibility, digest, err := v.fetch(fetchCtx, job, dir, &token)
	if err != nil {
		if cause := context.Cause(fetchCtx); cause != nil {
			err = fmt.Errorf("%w: %w", cause, err)
		}
		return err
	}
	if err := v.update(ctx, job.JobID, updateJobRequest{State: schema.StateAnalyzing, SourceDigestSHA256: digest}); err != nil {
		return err
	}
	job.State, job.SourceDigestSHA256 = schema.StateAnalyzing, digest
	return v.pipeline(ctx, snapshotJob{job: job, snapshotPath: dir, dastEntrypoint: entrypoint,
		visibility: visibility, analysesEnd: analysesEnd})
}

// visibility tells whether the code may be sent to an external model (AC-INT-CODE-01). It is read after the confirmation,
// because it can change; anything but a clear "public" counts as private.
func (v *verifier) visibility(parent context.Context, job schema.AnalysisJob, token secret) schema.RepoVisibility {
	ctx, cancel := context.WithTimeout(parent, visibilityTimeout)
	defer cancel()
	repo, err := v.github.repository(ctx, job.Owner, job.Repo, token)
	if err != nil {
		log.Printf("[verifier] job=%s visibility unknown, treated as private: %q", job.JobID, err.Error())
		return schema.RepoPrivate
	}
	if repo.private {
		return schema.RepoPrivate
	}
	return schema.RepoPublic
}

// fetch reads the visibility of the repository, fills dir with the commit, proves that it is the whole commit and
// returns its sourceDigest (AC-INT-CODE-02). The token is wiped as soon as the download is over.
func (v *verifier) fetch(parent context.Context, job schema.AnalysisJob, dir string, token *secret) (schema.RepoVisibility, string, error) {
	ctx, cancel := context.WithTimeout(parent, v.fetchTimeout)
	defer cancel()
	visibility := v.visibility(ctx, job, *token)
	digest, err := v.fetchCommit(ctx, job, dir, token)
	return visibility, digest, err
}

func (v *verifier) fetchCommit(ctx context.Context, job schema.AnalysisJob, dir string, token *secret) (string, error) {
	tree, err := v.github.tree(ctx, job.Owner, job.Repo, job.CommitSHA, v.limits, *token)
	if err != nil {
		return "", err
	}
	err = v.download(ctx, job, dir, *token)
	token.wipe()
	if err != nil {
		return "", err
	}
	if err := rejectLFS(dir, tree); err != nil {
		return "", err
	}
	entries := make([]crypto.GitTreeEntry, len(tree))
	for i, e := range tree {
		entries[i] = e.GitTreeEntry
	}
	if err := crypto.VerifyGitTree(dir, entries); err != nil {
		return "", fmt.Errorf("%w: %w", errArchiveMismatch, err)
	}
	digest, err := crypto.ComputeSourceDigest(dir)
	if err != nil {
		return "", fmt.Errorf("source digest: %w", err)
	}
	return digest, nil
}

func (v *verifier) download(ctx context.Context, job schema.AnalysisJob, dir string, token secret) error {
	body, err := v.github.tarball(ctx, job.Owner, job.Repo, job.CommitSHA, token)
	if err != nil {
		return err
	}
	defer func() { _ = body.Close() }()
	err = extractTarGz(body, dir, v.limits)
	var pathErr *fs.PathError
	switch {
	case err == nil, errors.Is(err, errTooLarge), errors.Is(err, errUnsafeArchive), errors.As(err, &pathErr):
		return err
	default: // interrupted or corrupted download
		return fmt.Errorf("%w: %w", errGitHub, err)
	}
}

// maxPointerSize is the size limit of a pointer file in the Git LFS specification.
const maxPointerSize = 1024

const visibilityTimeout = 10 * time.Second

// rejectLFS refuses Git LFS pointers: the analyzers would certify the pointer and not the real file.
func rejectLFS(dir string, tree []treeEntry) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	for _, e := range tree {
		if e.Type != "blob" || e.Size > maxPointerSize {
			continue
		}
		info, err := root.Lstat(filepath.FromSlash(e.Path))
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxPointerSize {
			continue // VerifyGitTree reports the difference
		}
		data, err := root.ReadFile(filepath.FromSlash(e.Path))
		if err != nil {
			return fmt.Errorf("read %q: %w", e.Path, err)
		}
		if bytes.HasPrefix(data, []byte("version https://")) && bytes.Contains(data, []byte("\noid sha256:")) {
			return fmt.Errorf("%w: %q", errLFS, e.Path)
		}
	}
	return nil
}

// update sends one PATCH that must finish even if the caller goes away or the service is stopping.
func (v *verifier) update(ctx context.Context, jobID string, req updateJobRequest) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), v.requestTimeout)
	defer cancel()
	return v.oracle.updateJob(ctx, jobID, req)
}

// updateWithRetry repeats an update that failed, unless oracle refused it: repeating the same state is allowed.
func (v *verifier) updateWithRetry(ctx context.Context, jobID string, req updateJobRequest) error {
	const attempts = 3
	for i := 1; ; i++ {
		err := v.update(ctx, jobID, req)
		if err == nil || errors.Is(err, errJobConflict) || errors.Is(err, errJobNotFound) {
			return err
		}
		log.Printf("[verifier] job=%s record %s, attempt %d: %v", jobID, req.State, i, err)
		if i == attempts {
			return err
		}
		time.Sleep(v.retryDelay)
	}
}

// reject records the end of a job. A conflict means that oracle has already closed it, or that it is proving or
// anchoring and will decide the outcome. If oracle never answers, its watchdog closes the job.
func (v *verifier) reject(ctx context.Context, jobID, reason string) {
	err := v.updateWithRetry(ctx, jobID, updateJobRequest{State: schema.StateRejected, RejectionReason: reason})
	if errors.Is(err, errJobConflict) {
		log.Printf("[verifier] job=%s rejection not recorded: the outcome is up to oracle", jobID)
	} else if err != nil {
		log.Printf("[verifier] job=%s rejection not recorded: %v", jobID, err)
	}
}

// removeLeftovers deletes the snapshots of a previous run that was interrupted.
func removeLeftovers(root string) error {
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !jobIDRe.MatchString(e.Name()) {
			continue
		}
		log.Printf("[verifier] removing leftover snapshot %s", e.Name())
		if err := os.RemoveAll(filepath.Join(root, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// shutdown cancels the running jobs and waits, up to grace, until they are recorded and cleaned up.
func (v *verifier) shutdown(grace time.Duration) {
	v.stop(errStopping)
	done := make(chan struct{})
	go func() {
		v.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(grace):
		log.Print("[verifier] shutdown: some jobs were still running")
	}
}

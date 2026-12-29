package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"eth-adam/services/pkg/crypto"
	"eth-adam/services/pkg/schema"
)

// Questi test girano solo contro un PostgreSQL creato con deploy/postgres/init-cert.sh, con ORACLE_TEST_DATABASE_URL
// che punta al ruolo applicativo. Il database è condiviso: ogni test usa identificativi casuali propri.
const pgTestURLEnv = "ORACLE_TEST_DATABASE_URL"

func newPGTestStore(t *testing.T) *pgStore {
	t.Helper()
	url := os.Getenv(pgTestURLEnv)
	if url == "" {
		t.Skipf("%s non impostata", pgTestURLEnv)
	}
	store, err := newPGStore(t.Context(), url, 4)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(store.Close)
	return store
}

func pgTestConn(t *testing.T) *pgx.Conn {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), os.Getenv(pgTestURLEnv))
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	return conn
}

func randomHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("random: %v", err)
	}
	return hex.EncodeToString(b)
}

type pgTestJob struct {
	id     string
	userID string
	repo   string
	commit string
}

func createPGJob(t *testing.T, store *pgStore) pgTestJob {
	t.Helper()
	job := pgTestJob{
		id:     "job_" + randomHex(t, 8),
		userID: "00000000-0000-4000-8000-" + randomHex(t, 6),
		repo:   "repo-" + randomHex(t, 6),
		commit: randomHex(t, 20),
	}
	now := time.Now().UTC()
	if _, err := store.CreateJob(t.Context(), createJobRequest{
		JobID:                 job.id,
		UserID:                job.userID,
		CanonicalRepoURL:      "https://github.com/univpm/" + job.repo,
		Owner:                 "univpm",
		Repo:                  job.repo,
		CommitSHA:             job.commit,
		ConfirmationExpiresAt: now.Add(15 * time.Minute),
	}, now.Add(90*24*time.Hour), now); err != nil {
		t.Fatalf("create job: %v", err)
	}
	return job
}

func movePGJob(t *testing.T, store *pgStore, jobID string, next schema.JobState, reason string) {
	t.Helper()
	detail := pgJobDetail(t, store, jobID)
	if err := store.TransitionJobInternal(t.Context(), jobID, []schema.JobState{detail.State}, next, reason); err != nil {
		t.Fatalf("move job to %s: %v", next, err)
	}
}

func pgJobDetail(t *testing.T, store *pgStore, jobID string) jobDetail {
	t.Helper()
	detail, err := store.GetJobDetail(t.Context(), jobID, "")
	if err != nil {
		t.Fatalf("job detail: %v", err)
	}
	return detail
}

func makePGSBOM(t *testing.T, ruleset string, verdict schema.Verdict) schema.SBOMDocument {
	t.Helper()
	raw := []byte(`{"bomFormat":"CycloneDX","serialNumber":"` + randomHex(t, 16) + `"}`)
	return schema.SBOMDocument{
		SBOMHashSHA256:  crypto.SHA256Hex(raw),
		FormatCycloneDX: "1.6",
		CommitSHA:       randomHex(t, 20),
		SBOMVerdict:     verdict,
		EngineVersion:   "syft-1.20.0",
		RulesetHash:     ruleset,
		RawJSON:         raw,
	}
}

func pgArtifacts(t *testing.T, job pgTestJob, sbom schema.SBOMDocument) attestArtifactsParams {
	t.Helper()
	issuedAt := time.Now().UTC().Truncate(time.Second)
	doc := schema.CertificateDocument{
		SchemaVersion:      certificateSchemaVersion,
		JobID:              job.id,
		CanonicalRepoURL:   "https://github.com/univpm/" + job.repo,
		Owner:              "univpm",
		Repo:               job.repo,
		CommitSHA:          job.commit,
		SourceDigestSHA256: testSourceHash,
		SBOMHashSHA256:     sbom.SBOMHashSHA256,
		SBOMVerdict:        sbom.SBOMVerdict,
		OverallVerdict:     schema.VerdictPass,
		IssuedAt:           issuedAt,
		ExpiresAt:          issuedAt.Add(24 * time.Hour),
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal certificate: %v", err)
	}
	return attestArtifactsParams{
		JobID:          job.id,
		SourceDigest:   testSourceHash,
		ExpiresAt:      doc.ExpiresAt,
		SBOM:           sbom,
		CertHash:       crypto.SHA256Hex(raw),
		Doc:            doc,
		CertRawJSON:    raw,
		ZKProofPayload: []byte{0x01},
	}
}

func savePGArtifacts(t *testing.T, store *pgStore, job pgTestJob, sbom schema.SBOMDocument) attestArtifactsParams {
	t.Helper()
	movePGJob(t, store, job.id, schema.StateProving, "")
	params := pgArtifacts(t, job, sbom)
	if err := store.SaveAttestationArtifacts(t.Context(), params); err != nil {
		t.Fatalf("save artifacts: %v", err)
	}
	return params
}

func randomTxHash(t *testing.T) string {
	t.Helper()
	return "0x" + randomHex(t, 32)
}

func certifyPGJob(t *testing.T, store *pgStore, job pgTestJob, sbom schema.SBOMDocument) attestArtifactsParams {
	t.Helper()
	params := savePGArtifacts(t, store, job, sbom)
	if err := store.FinalizeCertification(t.Context(), finalizeCertParams{
		JobID: job.id, CertHash: params.CertHash, TxHash: randomTxHash(t), Now: time.Now(),
	}); err != nil {
		t.Fatalf("finalize: %v", err)
	}
	return params
}

// pgCertRow legge la riga direttamente, senza i filtri dei metodi dello store.
func pgCertRow(t *testing.T, jobID string) (rows int, txHash string, revoked bool) {
	t.Helper()
	err := pgTestConn(t).QueryRow(
		t.Context(),
		`SELECT count(*), COALESCE(max(tx_hash), ''), COALESCE(bool_or(revoked), FALSE) FROM certificates WHERE job_id = $1`,
		jobID,
	).Scan(&rows, &txHash, &revoked)
	if err != nil {
		t.Fatalf("read certificate row: %v", err)
	}
	return rows, txHash, revoked
}

func syncPGSBOM(t *testing.T, store *pgStore, ruleset string) {
	t.Helper()
	syncPG(t, store, schema.AnalyzerVersionInfo{Kind: schema.AnalyzerSBOM, EngineVersion: "syft-1.20.0", RulesetHash: ruleset})
}

func syncPG(t *testing.T, store *pgStore, versions ...schema.AnalyzerVersionInfo) {
	t.Helper()
	if _, _, err := store.SyncAnalyzerVersions(t.Context(), versions, time.Now()); err != nil {
		t.Fatalf("sync: %v", err)
	}
}

func TestPGPendingCertificateIsInvisible(t *testing.T) {
	store := newPGTestStore(t)
	ctx := t.Context()
	job := createPGJob(t, store)
	params := savePGArtifacts(t, store, job, makePGSBOM(t, randomHex(t, 32), schema.VerdictPass))

	if rows, txHash, _ := pgCertRow(t, job.id); rows != 1 || txHash != "" {
		t.Fatalf("expected one pending row, got rows=%d txHash=%q", rows, txHash)
	}

	_, lookupErr := store.LookupCertificate(ctx, params.Doc.CanonicalRepoURL, job.commit)
	_, rawErr := store.GetCertificateRaw(ctx, params.CertHash)
	_, metaErr := store.GetCertificateMetadata(ctx, params.CertHash)
	_, _, sbomErr := store.GetCertificateSBOMRaw(ctx, params.CertHash)
	_, revokeErr := store.GetCertificateForRevoke(ctx, params.CertHash)
	for name, err := range map[string]error{
		"lookup": lookupErr, "raw": rawErr, "metadata": metaErr, "sbom": sbomErr, "revoke target": revokeErr,
	} {
		if !errors.Is(err, errNotFound) {
			t.Errorf("%s: expected errNotFound, got %v", name, err)
		}
	}

	certs, err := store.ListCertificates(ctx, certListFilter{UserID: job.userID, Limit: 10, Now: time.Now()})
	if err != nil || len(certs.Items) != 0 {
		t.Errorf("list certificates: items=%+v err=%v", certs.Items, err)
	}
	jobs, err := store.ListJobs(ctx, jobListFilter{UserID: job.userID, Limit: 10})
	if err != nil || len(jobs.Items) != 1 || jobs.Items[0].CertHashSHA256 != "" || jobs.Items[0].SBOMHashSHA256 != "" {
		t.Errorf("list jobs: items=%+v err=%v", jobs.Items, err)
	}
	if d := pgJobDetail(t, store, job.id); d.CertHashSHA256 != "" || d.SBOMHashSHA256 != "" || d.TxHash != "" {
		t.Errorf("job detail exposes the pending certificate: %+v", d)
	}

	syncPGSBOM(t, store, randomHex(t, 32))
	syncPGSBOM(t, store, randomHex(t, 32))
	notifications, err := store.ListNotifications(ctx, job.userID, false, 10)
	if err != nil || len(notifications) != 0 {
		t.Errorf("sync notified a pending certificate: %+v err=%v", notifications, err)
	}

	if _, err := store.MarkCertificateRevoked(ctx, markRevokedParams{
		CertHash: params.CertHash, JobID: job.id, UserID: job.userID,
		Reason: "test", RevocationTxHash: randomTxHash(t), Now: time.Now(),
	}); !errors.Is(err, errConflict) {
		t.Errorf("revoke of a pending certificate: expected errConflict, got %v", err)
	}
	if _, _, revoked := pgCertRow(t, job.id); revoked {
		t.Error("pending certificate was marked revoked")
	}
}

func TestPGFinalizeOnlyFromMonitorCheck(t *testing.T) {
	store := newPGTestStore(t)

	t.Run("rejected job stays rejected", func(t *testing.T) {
		job := createPGJob(t, store)
		params := savePGArtifacts(t, store, job, makePGSBOM(t, randomHex(t, 32), schema.VerdictPass))
		movePGJob(t, store, job.id, schema.StateRejected, "rifiutato")

		err := store.FinalizeCertification(t.Context(), finalizeCertParams{JobID: job.id, CertHash: params.CertHash, TxHash: randomTxHash(t)})
		if !errors.Is(err, errStateConflict) {
			t.Fatalf("expected errStateConflict, got %v", err)
		}
		if d := pgJobDetail(t, store, job.id); d.State != schema.StateRejected || d.RejectionReason != "rifiutato" {
			t.Fatalf("job changed: %+v", d)
		}
		if _, txHash, _ := pgCertRow(t, job.id); txHash != "" {
			t.Fatalf("tx_hash written: %q", txHash)
		}
	})

	t.Run("no certificate row for the job", func(t *testing.T) {
		other := createPGJob(t, store)
		otherParams := savePGArtifacts(t, store, other, makePGSBOM(t, randomHex(t, 32), schema.VerdictPass))
		job := createPGJob(t, store)
		movePGJob(t, store, job.id, schema.StateMonitorCheck, "")

		err := store.FinalizeCertification(t.Context(), finalizeCertParams{JobID: job.id, CertHash: otherParams.CertHash, TxHash: randomTxHash(t)})
		if !errors.Is(err, errConflict) {
			t.Fatalf("expected errConflict, got %v", err)
		}
		if d := pgJobDetail(t, store, job.id); d.State != schema.StateMonitorCheck {
			t.Fatalf("job changed: %s", d.State)
		}
		if _, txHash, _ := pgCertRow(t, other.id); txHash != "" {
			t.Fatalf("tx_hash written on another job's certificate: %q", txHash)
		}
	})

	t.Run("unknown job", func(t *testing.T) {
		err := store.FinalizeCertification(t.Context(), finalizeCertParams{JobID: "job_" + randomHex(t, 8), CertHash: randomHex(t, 32), TxHash: randomTxHash(t)})
		if !errors.Is(err, errNotFound) {
			t.Fatalf("expected errNotFound, got %v", err)
		}
	})
}

func TestPGFinalizeClearsRejectionReason(t *testing.T) {
	store := newPGTestStore(t)
	job := createPGJob(t, store)
	params := savePGArtifacts(t, store, job, makePGSBOM(t, randomHex(t, 32), schema.VerdictPass))
	movePGJob(t, store, job.id, schema.StateMonitorCheck, "errore precedente")
	txHash := randomTxHash(t)

	if err := store.FinalizeCertification(t.Context(), finalizeCertParams{JobID: job.id, CertHash: params.CertHash, TxHash: txHash}); err != nil {
		t.Fatalf("finalize: %v", err)
	}
	d := pgJobDetail(t, store, job.id)
	if d.State != schema.StateCertified || d.RejectionReason != "" || d.TxHash != txHash || d.CertHashSHA256 != params.CertHash {
		t.Fatalf("unexpected job: %+v", d)
	}
	if d.ExpiresAt == nil || !d.ExpiresAt.Equal(params.Doc.ExpiresAt) {
		t.Fatalf("expiresAt = %v, want %s", d.ExpiresAt, params.Doc.ExpiresAt)
	}
	raw, err := store.GetCertificateRaw(t.Context(), params.CertHash)
	if err != nil || string(raw) != string(params.CertRawJSON) {
		t.Fatalf("raw certificate: %q err=%v", raw, err)
	}
}

func TestPGSaveArtifactsOnlyFromProving(t *testing.T) {
	store := newPGTestStore(t)
	for _, state := range []schema.JobState{schema.StateAggregating, schema.StateMonitorCheck, schema.StateRejected} {
		t.Run(string(state), func(t *testing.T) {
			job := createPGJob(t, store)
			movePGJob(t, store, job.id, state, "")

			err := store.SaveAttestationArtifacts(t.Context(), pgArtifacts(t, job, makePGSBOM(t, randomHex(t, 32), schema.VerdictPass)))
			if !errors.Is(err, errStateConflict) {
				t.Fatalf("expected errStateConflict, got %v", err)
			}
			if rows, _, _ := pgCertRow(t, job.id); rows != 0 {
				t.Fatalf("certificate rows written: %d", rows)
			}
			if d := pgJobDetail(t, store, job.id); d.State != state {
				t.Fatalf("job moved to %s", d.State)
			}
		})
	}
}

func TestPGWatchdogLeavesMonitorCheck(t *testing.T) {
	store := newPGTestStore(t)
	anchoring := createPGJob(t, store)
	movePGJob(t, store, anchoring.id, schema.StateMonitorCheck, "")
	proving := createPGJob(t, store)
	movePGJob(t, store, proving.id, schema.StateProving, "")

	if _, err := store.SweepExpiredJobs(t.Context(), time.Now().Add(time.Hour), time.Minute); err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if d := pgJobDetail(t, store, anchoring.id); d.State != schema.StateMonitorCheck {
		t.Fatalf("MONITOR_CHECK job moved to %s", d.State)
	}
	if d := pgJobDetail(t, store, proving.id); d.State != schema.StateRejected {
		t.Fatalf("PROVING job must still time out, got %s", d.State)
	}
}

func TestPGListStaleAnchors(t *testing.T) {
	store := newPGTestStore(t)
	saved := createPGJob(t, store)
	params := savePGArtifacts(t, store, saved, makePGSBOM(t, randomHex(t, 32), schema.VerdictPass))
	bare := createPGJob(t, store)
	movePGJob(t, store, bare.id, schema.StateMonitorCheck, "")
	certified := createPGJob(t, store)
	certifyPGJob(t, store, certified, makePGSBOM(t, randomHex(t, 32), schema.VerdictPass))

	staleAt := func(before time.Time) map[string]string {
		anchors, err := store.ListStaleAnchors(t.Context(), before)
		if err != nil {
			t.Fatalf("list stale anchors: %v", err)
		}
		out := make(map[string]string, len(anchors))
		for _, a := range anchors {
			out[a.JobID] = a.CertHash
		}
		return out
	}

	got := staleAt(time.Now().Add(time.Minute))
	if hash, ok := got[saved.id]; !ok || hash != params.CertHash {
		t.Errorf("saved job: hash=%q listed=%v", hash, ok)
	}
	if hash, ok := got[bare.id]; !ok || hash != "" {
		t.Errorf("job without certificate row: hash=%q listed=%v", hash, ok)
	}
	if _, ok := got[certified.id]; ok {
		t.Error("certified job listed")
	}
	if got := staleAt(time.Now().Add(-time.Minute)); got[saved.id] != "" {
		t.Error("recently updated job listed as stale")
	} else if _, ok := got[bare.id]; ok {
		t.Error("recently updated job listed as stale")
	}
}

func TestPGSBOMVersionPerCertificate(t *testing.T) {
	store := newPGTestStore(t)
	r1, r2 := randomHex(t, 32), randomHex(t, 32)
	syncPGSBOM(t, store, randomHex(t, 32))

	// Stessi byte SBOM certificati prima con R1 e poi con R2: la riga sboms resta quella di R1.
	sbom := makePGSBOM(t, r1, schema.VerdictPass)
	underR1 := certifyPGJob(t, store, createPGJob(t, store), sbom)
	sbom.RulesetHash = r2
	underR2 := certifyPGJob(t, store, createPGJob(t, store), sbom)

	// Certificato emesso prima di questa modifica: senza versioni nei propri metadata vale la riga sboms.
	legacyJob := createPGJob(t, store)
	legacySBOM := makePGSBOM(t, r2, schema.VerdictPass)
	certifyPGJob(t, store, createPGJob(t, store), legacySBOM)
	legacy := pgArtifacts(t, legacyJob, legacySBOM)
	if _, err := pgTestConn(t).Exec(t.Context(), `
INSERT INTO certificates (
	cert_hash_sha256, sbom_hash_sha256, job_id, canonical_repo_url, owner, repo, commit_sha,
	source_digest_sha256, overall_verdict, issued_at, expires_at, tx_hash, raw_json
) VALUES ($1, $2, $3, $4, 'univpm', $5, $6, $7, 'PASS', $8, $9, $10, $11)`,
		legacy.CertHash, legacySBOM.SBOMHashSHA256, legacyJob.id, legacy.Doc.CanonicalRepoURL, legacyJob.repo,
		legacyJob.commit, testSourceHash, legacy.Doc.IssuedAt, legacy.Doc.ExpiresAt, randomTxHash(t), legacy.CertRawJSON,
	); err != nil {
		t.Fatalf("insert legacy certificate: %v", err)
	}

	syncPGSBOM(t, store, r2)

	for name, want := range map[string]struct {
		certHash string
		marked   bool
	}{
		"under R1":           {underR1.CertHash, true},
		"under R2":           {underR2.CertHash, false},
		"legacy on R2 sboms": {legacy.CertHash, false},
	} {
		meta, err := store.GetCertificateMetadata(t.Context(), want.certHash)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if meta.NeedsReverification != want.marked {
			t.Errorf("%s: needsReverification = %v, want %v", name, meta.NeedsReverification, want.marked)
		}
	}
}

func TestPGJobDetailVerdictAfterEarlierError(t *testing.T) {
	store := newPGTestStore(t)
	sbom := makePGSBOM(t, randomHex(t, 32), schema.VerdictError)
	failed := createPGJob(t, store)
	if err := store.PersistRejectedAttestation(t.Context(), rejectAttestParams{
		JobID: failed.id, SourceDigest: testSourceHash, RejectionReason: "SBOM verdict is ERROR", SBOM: sbom,
	}); err != nil {
		t.Fatalf("persist rejected: %v", err)
	}

	sbom.SBOMVerdict = schema.VerdictPass
	job := createPGJob(t, store)
	certifyPGJob(t, store, job, sbom)

	if d := pgJobDetail(t, store, job.id); d.SBOMVerdict != schema.VerdictPass {
		t.Fatalf("sbomVerdict = %s, want PASS", d.SBOMVerdict)
	}
}

func TestPGPoolReplacesDeadConnection(t *testing.T) {
	store := newPGTestStore(t)
	ctx := t.Context()

	conn, err := store.pool.acquire(ctx)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	pid := conn.PgConn().PID()
	store.pool.release(conn, false)

	killer := pgTestConn(t)
	if _, err := killer.Exec(ctx, `SELECT pg_terminate_backend($1::int)`, pid); err != nil {
		t.Fatalf("terminate backend: %v", err)
	}
	waitBackendGone(t, killer, pid)
	agePGIdle(t, store.pool, time.Minute)

	if _, err := store.ListJobs(ctx, jobListFilter{UserID: testUserA, Limit: 1}); err != nil {
		t.Fatalf("call after the backend died: %v", err)
	}
}

func waitBackendGone(t *testing.T, conn *pgx.Conn, pid uint32) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var alive bool
		if err := conn.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid = $1::int)`, pid).Scan(&alive); err != nil {
			t.Fatalf("pg_stat_activity: %v", err)
		}
		if !alive {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("backend still alive")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// agePGIdle retrodata le connessioni inattive, per non aspettare la soglia del controllo.
func agePGIdle(t *testing.T, pool *pgConnPool, by time.Duration) {
	t.Helper()
	if len(pool.idle) == 0 {
		t.Fatal("no idle connection")
	}
	for range len(pool.idle) {
		item := <-pool.idle
		item.since = item.since.Add(-by)
		pool.idle <- item
	}
}

// fillPGIdle lascia n connessioni inattive e ne restituisce i pid, dalla prima che verrà riusata.
func fillPGIdle(t *testing.T, pool *pgConnPool, n int) []uint32 {
	t.Helper()
	conns := make([]*pgx.Conn, 0, n)
	for range n {
		conn, err := pool.acquire(t.Context())
		if err != nil {
			t.Fatalf("acquire: %v", err)
		}
		conns = append(conns, conn)
	}
	pids := make([]uint32, 0, n)
	for _, conn := range conns {
		pids = append(pids, conn.PgConn().PID())
		pool.release(conn, false)
	}
	return pids
}

func TestPGPoolKeepsIdleConnectionsOfCancelledCaller(t *testing.T) {
	pool := newPGTestStore(t).pool
	fillPGIdle(t, pool, 3)
	agePGIdle(t, pool, time.Minute)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	// Più tentativi: con il contesto già chiuso una select potrebbe comunque prendere il posto libero.
	for range 20 {
		conn, err := pool.acquire(ctx)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("acquire = %v, %v, want context.Canceled", conn, err)
		}
	}
	if len(pool.idle) != 3 || len(pool.sem) != 0 {
		t.Fatalf("idle = %d, in use = %d, want 3 and 0", len(pool.idle), len(pool.sem))
	}
}

func TestPGPoolDropsStaleConnectionsAfterOneFailedPing(t *testing.T) {
	pool := newPGTestStore(t).pool
	killer := pgTestConn(t)
	pids := fillPGIdle(t, pool, 4)
	agePGIdle(t, pool, time.Minute)
	// L'ultima è stata appena usata: non è tra quelle da scartare.
	for range 3 {
		pool.idle <- <-pool.idle
	}
	recent := <-pool.idle
	recent.since = time.Now()
	pool.idle <- recent
	if _, err := killer.Exec(t.Context(), `SELECT pg_terminate_backend($1::int)`, pids[0]); err != nil {
		t.Fatalf("terminate backend: %v", err)
	}
	waitBackendGone(t, killer, pids[0])

	conn, err := pool.acquire(t.Context())
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	defer pool.release(conn, false)
	// Le altre due inattive rispondono ancora: se una fosse stata controllata, sarebbe stata riusata.
	if slices.Contains(pids, conn.PgConn().PID()) {
		t.Fatalf("connection %d reused after a failed ping", conn.PgConn().PID())
	}
	waitBackendGone(t, killer, pids[1])
	waitBackendGone(t, killer, pids[2])
	if len(pool.idle) != 1 {
		t.Fatalf("idle connections = %d, want the recent one", len(pool.idle))
	}
	if kept := <-pool.idle; kept.conn.PgConn().PID() != pids[3] {
		t.Fatalf("kept connection %d, want %d", kept.conn.PgConn().PID(), pids[3])
	} else {
		pool.idle <- kept
	}
}

func TestPGSaveArtifactsIsAtomic(t *testing.T) {
	store := newPGTestStore(t)
	job := createPGJob(t, store)
	first := savePGArtifacts(t, store, job, makePGSBOM(t, randomHex(t, 32), schema.VerdictPass))
	movePGJob(t, store, job.id, schema.StateProving, "")

	again := pgArtifacts(t, job, makePGSBOM(t, randomHex(t, 32), schema.VerdictPass))
	again.Attestations = []schema.AnalyzerAttestation{pgAttestation(t, job, schema.AnalyzerSAST, "semgrep-1.100", randomHex(t, 32))}
	if err := store.SaveAttestationArtifacts(t.Context(), again); !errors.Is(err, errConflict) {
		t.Fatalf("expected errConflict, got %v", err)
	}

	if d := pgJobDetail(t, store, job.id); d.State != schema.StateProving {
		t.Errorf("job moved to %s", d.State)
	}
	var certHash string
	var attestations, sboms int
	if err := pgTestConn(t).QueryRow(t.Context(), `
SELECT (SELECT cert_hash_sha256 FROM certificates WHERE job_id = $1),
	(SELECT count(*) FROM analyzer_attestations WHERE job_id = $1),
	(SELECT count(*) FROM sboms WHERE sbom_hash_sha256 = $2)`,
		job.id, again.SBOM.SBOMHashSHA256,
	).Scan(&certHash, &attestations, &sboms); err != nil {
		t.Fatalf("read rows: %v", err)
	}
	if certHash != first.CertHash || attestations != 0 || sboms != 0 {
		t.Errorf("certificate = %s (want %s), attestations = %d, sboms = %d", certHash, first.CertHash, attestations, sboms)
	}
}

func pgAttestation(t *testing.T, job pgTestJob, kind schema.AnalyzerKind, engine, ruleset string) schema.AnalyzerAttestation {
	t.Helper()
	return schema.AnalyzerAttestation{
		JobID:            job.id,
		Kind:             kind,
		EngineVersion:    engine,
		RulesetHash:      ruleset,
		CommitSHA:        job.commit,
		SourceDigest:     testSourceHash,
		Verdict:          schema.VerdictPass,
		ReportHashSHA256: randomHex(t, 32),
		IssuedAt:         time.Now().UTC(),
		Signature:        []byte{0x01},
	}
}

func TestPGMonitorCheckIsProtected(t *testing.T) {
	store := newPGTestStore(t)
	for _, state := range []schema.JobState{schema.StateProving, schema.StateMonitorCheck} {
		t.Run(string(state), func(t *testing.T) {
			job := createPGJob(t, store)
			movePGJob(t, store, job.id, state, "")
			before := pgJobDetail(t, store, job.id)

			if err := store.TransitionJobInternal(t.Context(), job.id, statesBeforeProving, schema.StateProving, ""); !errors.Is(err, errStateConflict) {
				t.Errorf("second attestation, PASS: expected errStateConflict, got %v", err)
			}
			if err := store.PersistRejectedAttestation(t.Context(), rejectAttestParams{
				JobID: job.id, SourceDigest: testSourceHash, RejectionReason: "Analyzer SAST verdict is FAIL",
				SBOM: makePGSBOM(t, randomHex(t, 32), schema.VerdictPass),
			}); !errors.Is(err, errStateConflict) {
				t.Errorf("second attestation, FAIL: expected errStateConflict, got %v", err)
			}
			if state == schema.StateMonitorCheck {
				reason, digest, rejected := "annullato", randomHex(t, 32), schema.StateRejected
				for name, req := range map[string]updateJobRequest{
					"empty":   {},
					"details": {Details: map[string]any{"injectionDetected": true}},
					"reason":  {RejectionReason: &reason},
					"digest":  {SourceDigestSHA256: &digest},
					"state":   {State: &rejected},
				} {
					if _, err := store.UpdateJob(t.Context(), job.id, req, time.Now()); !errors.Is(err, errStateConflict) {
						t.Errorf("patch with %s: expected errStateConflict, got %v", name, err)
					}
				}
			}
			if after := pgJobDetail(t, store, job.id); !reflect.DeepEqual(after, before) {
				t.Errorf("job changed from %+v to %+v", before, after)
			}
		})
	}
}

func wantPGReverification(t *testing.T, store *pgStore, job pgTestJob, certHash, reason string, notifications int) {
	t.Helper()
	meta, err := store.GetCertificateMetadata(t.Context(), certHash)
	if err != nil {
		t.Fatalf("metadata: %v", err)
	}
	if meta.NeedsReverification != (reason != "") || meta.ReverificationReason != reason {
		t.Errorf("needsReverification = %v (%q), want reason %q", meta.NeedsReverification, meta.ReverificationReason, reason)
	}
	items, err := store.ListNotifications(t.Context(), job.userID, false, 10)
	if err != nil || len(items) != notifications {
		t.Fatalf("notifications = %+v, %v, want %d", items, err, notifications)
	}
	for _, n := range items {
		if n.CertHashSHA256 != certHash || n.Reason != reason || time.Since(n.CreatedAt).Abs() > time.Minute {
			t.Errorf("unexpected notification %+v", n)
		}
	}
}

func TestPGFinalizeAfterMissedSync(t *testing.T) {
	store := newPGTestStore(t)
	finalize := func(t *testing.T, params attestArtifactsParams) {
		t.Helper()
		if err := store.FinalizeCertification(t.Context(), finalizeCertParams{
			JobID: params.JobID, CertHash: params.CertHash, TxHash: randomTxHash(t), Now: time.Now(),
		}); err != nil {
			t.Fatalf("finalize: %v", err)
		}
	}
	version := func(kind schema.AnalyzerKind, engine string) schema.AnalyzerVersionInfo {
		return schema.AnalyzerVersionInfo{Kind: kind, EngineVersion: engine, RulesetHash: randomHex(t, 32)}
	}

	t.Run("sbom", func(t *testing.T) {
		r1, r2 := version(schema.AnalyzerSBOM, "syft-1.20.0"), version(schema.AnalyzerSBOM, "syft-1.20.0")
		syncPG(t, store, r1)
		// Già ancorato e già avvisato, con la notifica letta: la finalizzazione di un altro non lo riguarda.
		oldJob := createPGJob(t, store)
		old := certifyPGJob(t, store, oldJob, makePGSBOM(t, r1.RulesetHash, schema.VerdictPass))
		job := createPGJob(t, store)
		params := savePGArtifacts(t, store, job, makePGSBOM(t, r1.RulesetHash, schema.VerdictPass))
		syncPG(t, store, r2)
		sent, err := store.ListNotifications(t.Context(), oldJob.userID, true, 10)
		if err != nil || len(sent) != 1 {
			t.Fatalf("notifications of the anchored certificate = %+v, %v", sent, err)
		}
		if _, err := store.MarkNotificationRead(t.Context(), sent[0].ID, oldJob.userID, time.Now()); err != nil {
			t.Fatalf("mark read: %v", err)
		}

		finalize(t, params)
		syncPG(t, store, r2)

		wantPGReverification(t, store, job, params.CertHash, formatReverificationReason(r2), 1)
		wantPGReverification(t, store, oldJob, old.CertHash, formatReverificationReason(r2), 1)
	})

	t.Run("analyzer", func(t *testing.T) {
		v1, v2 := version(schema.AnalyzerSAST, "semgrep-1.100"), version(schema.AnalyzerSAST, "semgrep-1.101")
		syncPG(t, store, v1)
		job := createPGJob(t, store)
		movePGJob(t, store, job.id, schema.StateProving, "")
		params := pgArtifacts(t, job, makePGSBOM(t, randomHex(t, 32), schema.VerdictPass))
		params.Attestations = []schema.AnalyzerAttestation{pgAttestation(t, job, schema.AnalyzerSAST, v1.EngineVersion, v1.RulesetHash)}
		if err := store.SaveAttestationArtifacts(t.Context(), params); err != nil {
			t.Fatalf("save: %v", err)
		}
		syncPG(t, store, v2)
		finalize(t, params)
		wantPGReverification(t, store, job, params.CertHash, formatReverificationReason(v2), 1)
	})

	t.Run("version older than the certificate", func(t *testing.T) {
		r1, r2 := version(schema.AnalyzerSBOM, "syft-1.20.0"), version(schema.AnalyzerSBOM, "syft-1.20.0")
		syncPG(t, store, r2)
		job := createPGJob(t, store)
		params := savePGArtifacts(t, store, job, makePGSBOM(t, r1.RulesetHash, schema.VerdictPass))
		finalize(t, params)
		wantPGReverification(t, store, job, params.CertHash, "", 0)
	})

	t.Run("same version after a round trip", func(t *testing.T) {
		r1, r2 := version(schema.AnalyzerSBOM, "syft-1.20.0"), version(schema.AnalyzerSBOM, "syft-1.20.0")
		syncPG(t, store, r1)
		job := createPGJob(t, store)
		params := savePGArtifacts(t, store, job, makePGSBOM(t, r1.RulesetHash, schema.VerdictPass))
		syncPG(t, store, r2)
		syncPG(t, store, r1)
		finalize(t, params)
		wantPGReverification(t, store, job, params.CertHash, "", 0)
	})
}

// La sincronizzazione non vede il certificato e la finalizzazione non vede la nuova versione, se nessuna aspetta l'altra.
func TestPGFinalizeWaitsForRunningSync(t *testing.T) {
	store := newPGTestStore(t)
	r1 := randomHex(t, 32)
	syncPGSBOM(t, store, r1)
	job := createPGJob(t, store)
	params := savePGArtifacts(t, store, job, makePGSBOM(t, r1, schema.VerdictPass))

	next := schema.AnalyzerVersionInfo{Kind: schema.AnalyzerSBOM, EngineVersion: "syft-1.20.0", RulesetHash: randomHex(t, 32)}
	conn := pgTestConn(t)
	tx, err := conn.Begin(t.Context())
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	if _, _, err := syncSingleAnalyzerVersion(t.Context(), tx, next, time.Now()); err != nil {
		t.Fatalf("sync: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		done <- store.FinalizeCertification(t.Context(), finalizeCertParams{JobID: job.id, CertHash: params.CertHash, TxHash: randomTxHash(t), Now: time.Now()})
	}()
	watcher, pid := pgTestConn(t), conn.PgConn().PID()
	for blocked := false; !blocked; {
		select {
		case err := <-done:
			t.Fatalf("finalized without waiting for the running sync: %v", err)
		default:
		}
		if err := watcher.QueryRow(t.Context(),
			`SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1::int = ANY(pg_blocking_pids(pid)))`, pid,
		).Scan(&blocked); err != nil {
			t.Fatalf("pg_blocking_pids: %v", err)
		}
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatalf("commit sync: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("finalize: %v", err)
	}
	wantPGReverification(t, store, job, params.CertHash, formatReverificationReason(next), 1)
}

func TestPGWatchdogClosesOrphanedProofs(t *testing.T) {
	store := newPGTestStore(t)
	proving := createPGJob(t, store)
	movePGJob(t, store, proving.id, schema.StateProving, "")
	anchoring := createPGJob(t, store)
	movePGJob(t, store, anchoring.id, schema.StateMonitorCheck, "")
	updated := pgJobDetail(t, store, proving.id).UpdatedAt

	sweep := func(after time.Duration) jobDetail {
		t.Helper()
		if _, err := store.SweepExpiredJobs(t.Context(), updated.Add(after), 15*time.Minute); err != nil {
			t.Fatalf("sweep: %v", err)
		}
		return pgJobDetail(t, store, proving.id)
	}
	if d := sweep(119 * time.Second); d.State != schema.StateProving {
		t.Fatalf("after 119 s: %s", d.State)
	}
	if d := sweep(121 * time.Second); d.State != schema.StateRejected || d.RejectionReason != reasonProofFailed {
		t.Fatalf("after 121 s: state=%s reason=%q", d.State, d.RejectionReason)
	}
	if d := pgJobDetail(t, store, anchoring.id); d.State != schema.StateMonitorCheck {
		t.Fatalf("MONITOR_CHECK job moved to %s", d.State)
	}
}

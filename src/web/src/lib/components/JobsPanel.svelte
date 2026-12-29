<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import { getJob, listJobs, type JobDetail, type JobSummary } from '../api/client';
  import { errorText } from '../api/errors';
  import { isTerminal, pollJob } from '../jobs/poll';

  let {
    onCertified,
    onRequestError
  }: { onCertified?: () => void; onRequestError: (err: unknown) => void } = $props();

  let jobs = $state<JobSummary[]>([]);
  let details = $state<Record<string, JobDetail>>({});
  let jobErrors = $state<Record<string, string>>({});
  let expanded = $state<Record<string, boolean>>({});
  // Job il cui polling si è fermato per un errore che non si ritenta.
  let halted = $state<Record<string, boolean>>({});
  let nextCursor = $state<string | undefined>(undefined);
  let loading = $state(true);
  let error = $state('');
  // Cambia solo quando cambia lo stato di un job, non a ogni giro di polling.
  let announcement = $state('');

  const pollers = new Map<string, () => void>();
  // Una risposta arrivata dopo lo smontaggio non deve avviare altro polling.
  let destroyed = false;

  function apply(job: JobSummary): void {
    const index = jobs.findIndex((item) => item.jobId === job.jobId);
    // Solo il passaggio di stato di un job già in elenco, non la sua prima comparsa.
    if (index >= 0 && jobs[index].state !== job.state && job.state === 'CERTIFIED') onCertified?.();
    if (jobs[index]?.state !== job.state) {
      announcement = `Job ${job.owner}/${job.repo}: ${job.state}.`;
    }
    if (index < 0) {
      jobs = [job, ...jobs];
    } else {
      jobs[index] = job;
    }
  }

  function startPolling(jobId: string): void {
    if (destroyed || pollers.has(jobId)) return;
    delete halted[jobId];
    const stop = pollJob(
      jobId,
      (job) => {
        delete jobErrors[jobId];
        details[jobId] = job;
        apply(job);
        if (isTerminal(job.state)) pollers.delete(jobId);
      },
      {
        onError: (err, stopped) => {
          jobErrors[jobId] = errorText(err);
          if (stopped) {
            halted[jobId] = true;
            pollers.delete(jobId);
          }
          onRequestError(err);
        }
      }
    );
    pollers.set(jobId, stop);
  }

  // Un job in attesa di conferma cambia solo per un'azione dell'utente: non va interrogato.
  function follow(job: JobSummary): void {
    if (!isTerminal(job.state) && job.state !== 'AWAITING_CONFIRMATION') startPolling(job.jobId);
  }

  function stopPolling(): void {
    for (const stop of pollers.values()) stop();
    pollers.clear();
  }

  /** Aggiunge o aggiorna un job appena confermato o annullato. */
  export function track(job: JobSummary): void {
    if (destroyed) return;
    apply(job);
    if (!isTerminal(job.state)) startPolling(job.jobId);
  }

  async function load(cursor?: string): Promise<void> {
    loading = true;
    error = '';
    try {
      const page = await listJobs(cursor);
      if (destroyed) return;
      nextCursor = page.nextCursor;
      if (cursor) {
        const known = new Set(jobs.map((job) => job.jobId));
        const added = page.items.filter((job) => !known.has(job.jobId));
        jobs = [...jobs, ...added];
        added.forEach(follow);
      } else {
        // Per i job già seguiti lo stato locale è più recente dell'elenco.
        const followed = jobs.filter((job) => pollers.has(job.jobId));
        const listed = new Set(page.items.map((job) => job.jobId));
        jobs = [
          ...followed.filter((job) => !listed.has(job.jobId)),
          ...page.items.map((job) => followed.find((item) => item.jobId === job.jobId) ?? job)
        ];
        // Riavvia i cicli: l'aggiornamento manuale non aspetta il rallentamento.
        stopPolling();
        jobErrors = {};
        jobs.forEach(follow);
      }
    } catch (err) {
      error = errorText(err);
      onRequestError(err);
    } finally {
      loading = false;
    }
  }

  async function toggle(job: JobSummary): Promise<void> {
    const id = job.jobId;
    expanded[id] = !expanded[id];
    // Per un job seguito i dettagli arrivano dal polling.
    if (!expanded[id] || pollers.has(id) || details[id]?.state === job.state) return;
    delete jobErrors[id];
    try {
      const { job: detail } = await getJob(id);
      if (destroyed) return;
      details[id] = detail;
      apply(detail);
      follow(detail);
    } catch (err) {
      jobErrors[id] = errorText(err);
      onRequestError(err);
    }
  }

  function dateText(value: string): string {
    return new Date(value).toLocaleString('it-IT');
  }

  onMount(() => load());
  onDestroy(() => {
    destroyed = true;
    stopPolling();
  });
</script>

<section aria-labelledby="jobs-heading">
  <div class="section-heading">
    <h2 id="jobs-heading">I tuoi job</h2>
    <button type="button" class="secondary" onclick={() => load()} disabled={loading}>Aggiorna</button>
  </div>

  <p class="visually-hidden" role="status">{announcement}</p>
  {#if error}<p class="error" role="alert">{error}</p>{/if}
  {#if loading}<p>Caricamento job…</p>{/if}
  {#if !loading && !error && jobs.length === 0}<p>Nessun job.</p>{/if}

  <div class="job-list">
    {#each jobs as job (job.jobId)}
      {const detail = $derived(details[job.jobId])}
      <article class="job">
        <div class="job-heading">
          <h3 id="job-{job.jobId}">{job.owner}/{job.repo}</h3>
          <span class="badge">{job.state}</span>
        </div>
        <p><code>{job.commitSha}</code></p>
        {#if job.state === 'AWAITING_CONFIRMATION'}
          <p class="muted">in attesa di conferma</p>
        {:else if !isTerminal(job.state) && !halted[job.jobId]}
          <p class="muted">in corso…</p>
        {/if}
        {#if job.state === 'REJECTED' && detail?.rejectionReason}
          <p class="reason">{detail.rejectionReason}</p>
        {/if}
        {#if jobErrors[job.jobId]}
          <p class="error">Aggiornamento non riuscito: {jobErrors[job.jobId]}</p>
        {/if}
        <button
          type="button"
          class="secondary"
          aria-expanded={expanded[job.jobId] ?? false}
          aria-describedby="job-{job.jobId}"
          onclick={() => toggle(job)}
        >
          {expanded[job.jobId] ? 'Nascondi dettagli' : 'Dettagli'}
        </button>

        {#if expanded[job.jobId]}
          {#if !detail}
            {#if !jobErrors[job.jobId]}<p>Caricamento dettagli…</p>{/if}
          {:else}
            <div class="details">
              <p>Job ID: <code>{detail.jobId}</code></p>
              {#if detail.commitMessage}<p class="commit-message">{detail.commitMessage}</p>{/if}
              <p class="muted">Creato: {dateText(detail.createdAt)}</p>
              {#if detail.certHashSha256}<p>Certificato: <code>{detail.certHashSha256}</code></p>{/if}
              {#if detail.txHash}<p>Transazione: <code>{detail.txHash}</code></p>{/if}

              <h4>Verdetti</h4>
              {#if detail.analyzers?.length || detail.sbomVerdict}
                <ul>
                  {#if detail.sbomVerdict && !detail.analyzers?.some((item) => item.kind === 'SBOM')}
                    <li>SBOM: {detail.sbomVerdict}</li>
                  {/if}
                  {#each detail.analyzers ?? [] as analyzer}
                    <li>{analyzer.kind}: {analyzer.verdict}</li>
                  {/each}
                </ul>
              {:else}
                <p class="muted">Nessun verdetto disponibile.</p>
              {/if}
              {#if detail.injectionDetected}<p class="reason">Rilevato un tentativo di prompt injection.</p>{/if}

              {#if detail.cveFindings?.length}
                <h4>CVE</h4>
                <ul>
                  {#each detail.cveFindings as finding}
                    <li>
                      <strong>{finding.vulnerabilityId}</strong> ({finding.severity}):
                      {finding.packageName} {finding.installedVersion}{finding.fixedVersion
                        ? `, corretta in ${finding.fixedVersion}`
                        : ''}{finding.title ? ` — ${finding.title}` : ''}
                    </li>
                  {/each}
                </ul>
              {/if}

              {#if detail.unpinnedDependencies?.length}
                <h4>Dipendenze non fissate</h4>
                <ul>
                  {#each detail.unpinnedDependencies as dependency}
                    <li><code>{dependency.package}{dependency.specifier}</code> in {dependency.manifestPath}</li>
                  {/each}
                </ul>
              {/if}

              {#if detail.vendoredMatches?.length}
                <h4>Codice incluso da librerie</h4>
                <ul>
                  {#each detail.vendoredMatches as match}
                    <li>{match.filePath}: {match.matchedLibrary}</li>
                  {/each}
                </ul>
              {/if}
            </div>
          {/if}
        {/if}
      </article>
    {/each}
  </div>

  {#if nextCursor}
    <button type="button" class="secondary more" onclick={() => load(nextCursor)} disabled={loading}>
      Carica altri
    </button>
  {/if}
</section>

<style>
  section {
    background: #ffffff;
    border: 1px solid #e5e7eb;
    border-radius: 0.5rem;
    padding: 1.25rem;
    margin-block: 1.25rem;
  }

  .section-heading,
  .job-heading {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 1rem;
  }

  button {
    font: inherit;
    min-height: 48px;
    padding: 0.625rem 0.75rem;
    box-sizing: border-box;
    cursor: pointer;
    border: 1px solid #1d4ed8;
    border-radius: 0.375rem;
    background: #ffffff;
    color: #1d4ed8;
    font-weight: 600;
  }

  button:disabled {
    cursor: wait;
    opacity: 0.65;
  }

  .job-list {
    display: grid;
    gap: 0.75rem;
  }

  .job {
    border: 1px solid #e5e7eb;
    border-radius: 0.375rem;
    padding: 0.75rem;
    min-width: 0;
    overflow-wrap: anywhere;
  }

  .more {
    margin-block-start: 0.75rem;
  }

  .badge {
    border-radius: 999px;
    padding: 0.125rem 0.5rem;
    background: #dbeafe;
    color: #1e40af;
    font-size: 0.75rem;
    font-weight: 700;
  }

  .commit-message {
    white-space: pre-wrap;
  }

  .muted {
    color: #4b5563;
    font-size: 0.875rem;
  }

  .reason {
    color: #92400e;
  }

  .error {
    color: #b91c1c;
  }

  .visually-hidden {
    position: absolute;
    width: 1px;
    height: 1px;
    overflow: hidden;
    clip-path: inset(50%);
    white-space: nowrap;
  }
</style>

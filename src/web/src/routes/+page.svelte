<script lang="ts">
  import { prepareJob, type PrepareJobResult } from '../lib/api/client';

  let username = $state('');
  let password = $state('');
  let repoUrl = $state('');
  let commitSha = $state('');
  let prepared = $state<PrepareJobResult | null>(null);
  let statusMessage = $state('');
  let submitting = $state(false);

  async function handlePrepare(e: SubmitEvent) {
    e.preventDefault();
    submitting = true;
    statusMessage = '';
    prepared = null;
    try {
      prepared = await prepareJob(repoUrl, commitSha);
      statusMessage = `URL canonico pronto per conferma: ${prepared.canonicalRepoUrl}`;
    } catch (err) {
      statusMessage = err instanceof Error ? err.message : 'Errore imprevisto';
    } finally {
      submitting = false;
    }
  }
</script>

<header>
  <h1>eth-adam</h1>
  <p>Oracoli per SBOM e certificati di sicurezza su Hyperledger Besu.</p>
</header>

<div class="status" role="status" aria-live="polite">
  {#if statusMessage}
    <p>{statusMessage}</p>
  {/if}
</div>

<section aria-labelledby="login-heading">
  <h2 id="login-heading">Accesso Utente</h2>
  <form method="POST" action="/api/v1/auth/login" aria-labelledby="login-heading">
    <div class="field">
      <label for="login-username">Username</label>
      <input
        id="login-username"
        name="username"
        type="text"
        autocomplete="username"
        autocorrect="off"
        autocapitalize="none"
        spellcheck="false"
        required
        bind:value={username}
      />
    </div>
    <div class="field">
      <label for="login-password">Password</label>
      <input
        id="login-password"
        name="password"
        type="password"
        autocomplete="current-password"
        minlength="8"
        required
        bind:value={password}
      />
    </div>
    <button type="submit">Accedi</button>
  </form>
</section>

<section aria-labelledby="submit-heading">
  <h2 id="submit-heading">Sottomissione Repository &amp; Conferma Pre-Analisi</h2>
  <form onsubmit={handlePrepare} aria-labelledby="submit-heading">
    <div class="field">
      <label for="repo-url">URL Repository GitHub (HTTPS)</label>
      <input
        id="repo-url"
        name="repoUrl"
        type="url"
        placeholder="https://github.com/owner/repo"
        autocorrect="off"
        autocapitalize="none"
        spellcheck="false"
        required
        bind:value={repoUrl}
      />
    </div>
    <div class="field">
      <label for="commit-sha">Commit SHA (40 hex esadecimali)</label>
      <input
        id="commit-sha"
        name="commitSha"
        type="text"
        pattern="[0-9a-fA-F]{40}"
        minlength="40"
        maxlength="40"
        autocorrect="off"
        autocapitalize="none"
        spellcheck="false"
        bind:value={commitSha}
      />
    </div>
    <button type="submit" disabled={submitting}>Verifica Metadati Pre-Analisi</button>
  </form>

  {#if prepared}
    <div class="confirm-box">
      <p><strong>Job ID:</strong> {prepared.jobId} — <strong>Stato:</strong> {prepared.state}</p>
      <p><strong>Owner:</strong> {prepared.owner} — <strong>Repo:</strong> {prepared.repo}</p>
      <p><strong>URL Canonico:</strong> {prepared.canonicalRepoUrl}</p>
      <p><strong>Commit SHA:</strong> {prepared.commitSha || 'HEAD'}</p>
      <button type="button" onclick={() => (statusMessage = 'Conferma inviata al Verifier.')}>
        Conferma e Avvia Analisi
      </button>
    </div>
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

  .field {
    display: flex;
    flex-direction: column;
    gap: 0.25rem;
    margin-block-end: 1rem;
  }

  input,
  button {
    font: inherit;
    font-size: max(1rem, 1em);
    min-height: 48px;
    padding: 0.625rem 0.75rem;
    box-sizing: border-box;
  }

  input {
    border: 1px solid #767676;
    border-radius: 0.375rem;
  }

  input:user-invalid {
    border-color: #d93025;
    background-color: #fce8e6;
  }

  input:focus-visible,
  button:focus-visible {
    outline: 3px solid #0b57d0;
    outline-offset: 2px;
  }

  button {
    cursor: pointer;
    border-radius: 0.375rem;
    border: 1px solid #1d4ed8;
    background: #1d4ed8;
    color: #ffffff;
    font-weight: 600;
  }

  .confirm-box {
    margin-top: 1rem;
    padding: 1rem;
    background: #f0fdf4;
    border: 1px solid #86efac;
    border-radius: 0.375rem;
  }
</style>

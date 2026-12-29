<script lang="ts">
  import { onMount } from 'svelte';
  import {
    ApiError,
    cancelJob,
    confirmJob,
    getCurrentUser,
    loginUser,
    loginWithPasskey,
    logoutUser,
    prepareJob,
    registerPasskey,
    registerUser,
    stepUpWithPasskey,
    type PrepareJobResult,
    type UserProfile
  } from '../lib/api/client';
  import { errorText } from '../lib/api/errors';
  import DeveloperDashboard from '../lib/components/DeveloperDashboard.svelte';
  import JobsPanel from '../lib/components/JobsPanel.svelte';
  import RequesterView from '../lib/components/RequesterView.svelte';

  let user = $state<UserProfile | null>(null);
  let authChecked = $state(false);
  let busy = $state(false);
  let message = $state('');
  let error = $state('');
  let mode = $state<'login' | 'register'>('login');

  let identifier = $state('');
  let password = $state('');
  let username = $state('');
  let email = $state('');
  let role = $state<UserProfile['role']>('DEVELOPER');
  let passkeyLabel = $state('Il mio Passkey');

  let repoUrl = $state('');
  let commitSha = $state('');
  let githubToken = $state('');
  let dastEntrypoint = $state('');
  let prepared = $state<PrepareJobResult | null>(null);
  let jobsPanel = $state<ReturnType<typeof JobsPanel>>();
  let dashboard = $state<ReturnType<typeof DeveloperDashboard>>();
  let confirmationExpired = $state(false);

  $effect(() => {
    if (!prepared) return;
    const remaining = Date.parse(prepared.confirmationExpiresAt) - Date.now();
    confirmationExpired = remaining <= 0;
    if (remaining <= 0) return;
    const timer = setTimeout(() => (confirmationExpired = true), remaining);
    return () => clearTimeout(timer);
  });

  // Uno step-up concluso dopo il logout non deve riaprire la sessione a video.
  function updateUser(updated: UserProfile): void {
    if (user?.userId === updated.userId) user = updated;
  }

  function sessionLost(): void {
    user = null;
    prepared = null;
    githubToken = '';
    dastEntrypoint = '';
    message = '';
    error = 'Sessione scaduta: accedi di nuovo.';
  }

  // Un 401 può venire anche da una passkey rifiutata a sessione valida: decide /auth/me.
  async function checkSession(err: unknown): Promise<void> {
    const current = user;
    if (!current || !(err instanceof ApiError && err.status === 401)) return;
    try {
      await getCurrentUser();
    } catch (probe) {
      // La verifica di una sessione ormai sostituita non deve chiudere quella nuova.
      if (probe instanceof ApiError && probe.status === 401 && user === current) sessionLost();
    }
  }

  function timeText(value: string): string {
    return new Date(value).toLocaleTimeString('it-IT', { hour: '2-digit', minute: '2-digit' });
  }

  async function perform(action: () => Promise<void>): Promise<void> {
    busy = true;
    error = '';
    message = '';
    try {
      await action();
    } catch (err) {
      error = errorText(err);
      await checkSession(err);
    } finally {
      busy = false;
    }
  }

  onMount(async () => {
    try {
      user = await getCurrentUser();
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 401)) {
        error = errorText(err);
      }
    } finally {
      authChecked = true;
    }
  });

  async function handleLogin(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    await perform(async () => {
      user = await loginUser(identifier, password);
      password = '';
      message = `Accesso effettuato come ${user.username}.`;
    });
  }

  async function handleRegister(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    await perform(async () => {
      await registerUser({ username, email, password, role });
      identifier = username;
      password = '';
      mode = 'login';
      message = 'Registrazione completata. Ora puoi accedere.';
    });
  }

  async function handleLogout(): Promise<void> {
    await perform(async () => {
      await logoutUser();
      user = null;
      prepared = null;
      githubToken = '';
      dastEntrypoint = '';
      message = 'Sessione terminata.';
    });
  }

  async function handleRegisterPasskey(): Promise<void> {
    await perform(async () => {
      user = await registerPasskey(passkeyLabel);
      message = 'Passkey registrata: la sessione ora è AAL2.';
    });
  }

  async function handleLoginPasskey(): Promise<void> {
    await perform(async () => {
      user = await loginWithPasskey();
      message = `Accesso Passkey effettuato come ${user.username}.`;
    });
  }

  async function handleStepUp(): Promise<void> {
    await perform(async () => {
      user = await stepUpWithPasskey();
      message = 'Step-up completato: la sessione ora è AAL2.';
    });
  }

  async function handlePrepare(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    await perform(async () => {
      prepared = await prepareJob(repoUrl, commitSha, githubToken);
      message = `URL canonico pronto per conferma: ${prepared.canonicalRepoUrl}`;
    });
  }

  async function handleConfirm(): Promise<void> {
    await perform(async () => {
      if (!prepared) return;
      const result = await confirmJob(
        prepared.jobId,
        prepared.commitSha || commitSha,
        githubToken,
        dastEntrypoint
      );
      message = `Analisi avviata per il job ${result.jobId} (${result.state}).`;
      jobsPanel?.track(result);
      prepared = null;
      // Il PAT non viene mantenuto dopo il dispatch: per un nuovo job va
      // reinserito deliberatamente dall'utente.
      githubToken = '';
      dastEntrypoint = '';
    });
  }

  async function handleCancel(): Promise<void> {
    await perform(async () => {
      if (!prepared) return;
      const result = await cancelJob(prepared.jobId);
      message = `Job ${result.jobId} annullato (${result.state}).`;
      jobsPanel?.track(result);
      prepared = null;
      githubToken = '';
      dastEntrypoint = '';
    });
  }
</script>

<header>
  <h1>eth-adam</h1>
  <p>Oracoli per SBOM e certificati di sicurezza su Hyperledger Besu.</p>
</header>

<div class="status" aria-live="polite">
  {#if message}<p class="success">{message}</p>{/if}
  {#if error}<p class="error" role="alert">{error}</p>{/if}
</div>

{#if !authChecked}
  <p>Verifica della sessione…</p>
{:else if !user}
  <section aria-labelledby="auth-heading">
    <h2 id="auth-heading">{mode === 'login' ? 'Accesso' : 'Registrazione'}</h2>
    <div class="tabs" role="group" aria-label="Scelta accesso">
      <button type="button" onclick={() => (mode = 'login')} disabled={mode === 'login'}>Accedi</button>
      <button type="button" onclick={() => (mode = 'register')} disabled={mode === 'register'}>Registrati</button>
    </div>

    {#if mode === 'login'}
      <form onsubmit={handleLogin} aria-labelledby="auth-heading">
        <div class="field">
          <label for="login-identifier">Username o email</label>
          <input id="login-identifier" bind:value={identifier} autocomplete="username" required />
        </div>
        <div class="field">
          <label for="login-password">Password</label>
          <input
            id="login-password"
            type="password"
            bind:value={password}
            autocomplete="current-password"
            required
          />
        </div>
        <button type="submit" disabled={busy}>Accedi con password</button>
      </form>
      <button type="button" class="secondary" onclick={handleLoginPasskey} disabled={busy}>
        Accedi con Passkey
      </button>
    {:else}
      <form onsubmit={handleRegister} aria-labelledby="auth-heading">
        <div class="field">
          <label for="register-username">Username</label>
          <input id="register-username" bind:value={username} autocomplete="username" minlength="3" required />
        </div>
        <div class="field">
          <label for="register-email">Email</label>
          <input id="register-email" type="email" bind:value={email} autocomplete="email" required />
        </div>
        <div class="field">
          <label for="register-password">Password</label>
          <input
            id="register-password"
            type="password"
            bind:value={password}
            autocomplete="new-password"
            minlength="12"
            maxlength="128"
            required
          />
        </div>
        <div class="field">
          <label for="register-role">Ruolo</label>
          <select id="register-role" bind:value={role}>
            <option value="DEVELOPER">DEVELOPER</option>
            <option value="REQUESTER">REQUESTER</option>
          </select>
        </div>
        <button type="submit" disabled={busy}>Crea account</button>
      </form>
    {/if}
  </section>
{:else}
  <section aria-labelledby="profile-heading">
    <h2 id="profile-heading">Sessione attiva</h2>
    <p><strong>{user.username}</strong> · {user.role} · <span class="badge">{user.aal}</span></p>
    <p>Passkey: {user.hasPasskey ? 'registrata' : 'non registrata'}</p>
    <div class="actions">
      {#if !user.hasPasskey}
        <label for="passkey-label">Nome Passkey</label>
        <input id="passkey-label" bind:value={passkeyLabel} maxlength="100" />
        <button type="button" onclick={handleRegisterPasskey} disabled={busy}>Registra Passkey</button>
      {:else if user.aal === 'AAL1'}
        <button type="button" onclick={handleStepUp} disabled={busy}>Esegui step-up AAL2</button>
      {/if}
      <button type="button" class="secondary" onclick={handleLogout} disabled={busy}>Esci</button>
    </div>
  </section>

  {#if user.role === 'DEVELOPER'}
    <section aria-labelledby="submit-heading">
      <h2 id="submit-heading">Sottomissione Repository &amp; Conferma Pre-Analisi</h2>
      <form onsubmit={handlePrepare} aria-labelledby="submit-heading">
        <div class="field">
          <label for="repo-url">URL Repository GitHub (HTTPS)</label>
          <input
            id="repo-url"
            type="url"
            placeholder="https://github.com/owner/repo"
            bind:value={repoUrl}
            required
          />
        </div>
        <div class="field">
          <label for="commit-sha">Commit SHA (40 hex esadecimali)</label>
          <!-- Il pattern è una stringa Svelte: il quantificatore resta letterale nell'HTML. -->
          <input
            id="commit-sha"
            type="text"
            pattern={'[0-9a-fA-F]{40}'}
            minlength="40"
            maxlength="40"
            bind:value={commitSha}
          />
        </div>
        <div class="field">
          <label for="github-token">Token GitHub (opzionale, repository privati)</label>
          <input
            id="github-token"
            type="password"
            bind:value={githubToken}
            autocomplete="off"
            maxlength="256"
          />
          <small>Il token viene usato solo in RAM e va ripassato alla conferma.</small>
        </div>
        <button type="submit" disabled={busy}>Verifica Metadati Pre-Analisi</button>
      </form>
      {#if prepared}
        <div class="confirm-box">
          <p><strong>Job ID:</strong> {prepared.jobId} — <strong>Stato:</strong> {prepared.state}</p>
          <p><strong>Owner:</strong> {prepared.owner} — <strong>Repo:</strong> {prepared.repo}</p>
          <p><strong>URL canonico:</strong> {prepared.canonicalRepoUrl}</p>
          <p><strong>Commit SHA:</strong> {prepared.commitSha || 'HEAD'}</p>
          <p><strong>Messaggio:</strong></p>
          <p class="commit-message">{prepared.commitMessage}</p>
          <p>
            <strong>Data commit:</strong> {new Date(prepared.committedAt).toLocaleString('it-IT')} ·
            Conferma entro le {timeText(prepared.confirmationExpiresAt)}
          </p>
          <div class="field">
            <label for="dast-entrypoint">Entrypoint DAST (opzionale)</label>
            <input
              id="dast-entrypoint"
              bind:value={dastEntrypoint}
              maxlength="256"
              placeholder="es. app.py:app"
              aria-describedby="dast-entrypoint-help"
            />
            <small id="dast-entrypoint-help">File .py del repository, con oggetto facoltativo.</small>
          </div>
          <p id="confirm-expired" class="error" aria-live="polite">
            {#if confirmationExpired}Il termine per la conferma è scaduto: ripeti la verifica dei metadati.{/if}
          </p>
          <div class="actions">
            <button
              type="button"
              onclick={handleConfirm}
              disabled={busy || confirmationExpired}
              aria-describedby="confirm-expired"
            >
              Conferma e avvia analisi
            </button>
            <button type="button" class="secondary" onclick={handleCancel} disabled={busy}>Annulla job</button>
          </div>
        </div>
      {/if}
    </section>
    <JobsPanel
      bind:this={jobsPanel}
      onCertified={() => dashboard?.load()}
      onRequestError={checkSession}
    />
    <DeveloperDashboard
      bind:this={dashboard}
      {user}
      onUserChange={updateUser}
      onRequestError={checkSession}
    />
  {:else}
    <RequesterView />
  {/if}
{/if}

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
    gap: 0.375rem;
    margin-block-end: 1rem;
  }

  input,
  select,
  button {
    font: inherit;
    min-height: 48px;
    padding: 0.625rem 0.75rem;
    box-sizing: border-box;
  }

  input,
  select {
    border: 1px solid #767676;
    border-radius: 0.375rem;
  }

  button {
    cursor: pointer;
    border: 1px solid #1d4ed8;
    border-radius: 0.375rem;
    background: #1d4ed8;
    color: #ffffff;
    font-weight: 600;
    margin-block-end: 0.75rem;
  }

  button.secondary {
    background: #ffffff;
    color: #1d4ed8;
  }

  button:disabled {
    cursor: wait;
    opacity: 0.65;
  }

  .tabs,
  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: 0.75rem;
    align-items: center;
  }

  .badge {
    display: inline-block;
    border-radius: 999px;
    padding: 0.125rem 0.5rem;
    background: #dbeafe;
    color: #1e40af;
    font-weight: 700;
  }

  .success {
    color: #166534;
  }

  .error {
    color: #b91c1c;
  }

  .confirm-box {
    margin-top: 1rem;
    padding: 1rem;
    background: #f0fdf4;
    border: 1px solid #86efac;
    border-radius: 0.375rem;
    overflow-wrap: anywhere;
  }

  .commit-message {
    white-space: pre-wrap;
  }
</style>

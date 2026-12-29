<script lang="ts">
  import { onMount, tick } from 'svelte';
  import {
    ApiError,
    listCertificates,
    listNotifications,
    markNotificationRead,
    type CertificateSummary,
    type DeveloperNotification,
    type UserProfile
  } from '../api/client';
  import { errorText } from '../api/errors';
  import { revokeWithStepUp, StepUpError } from '../certificates/revoke';

  let {
    user,
    onUserChange,
    onRequestError
  }: {
    user: UserProfile;
    onUserChange: (user: UserProfile) => void;
    onRequestError: (err: unknown) => void;
  } = $props();

  let certificates = $state<CertificateSummary[]>([]);
  let notifications = $state<DeveloperNotification[]>([]);
  let loading = $state(true);
  let error = $state('');
  let acknowledging = $state<string | null>(null);
  let unread = $derived(notifications.filter((notification) => !notification.read));

  // Un solo form di revoca aperto alla volta; `revoking` blocca un secondo invio.
  let formHash = $state<string | null>(null);
  let reason = $state('');
  let revoking = $state(false);
  let revokeError = $state<{ certHash: string; text: string } | null>(null);
  let notice = $state('');
  let reasonValid = $derived(reason.trim().length >= 3 && reason.trim().length <= 200);

  // Con più caricamenti sovrapposti vale solo l'ultimo richiesto.
  let latestLoad = 0;

  function revocable(certificate: CertificateSummary): boolean {
    return !certificate.revoked && Date.parse(certificate.expiresAt) > Date.now();
  }

  function openForm(certHash: string): void {
    formHash = certHash;
    reason = '';
    revokeError = null;
    notice = '';
  }

  async function closeForm(certHash: string): Promise<void> {
    formHash = null;
    revokeError = null;
    await tick();
    document.getElementById(`revoke-${certHash}`)?.focus();
  }

  async function revoke(event: SubmitEvent, certHash: string): Promise<void> {
    event.preventDefault();
    if (revoking || !reasonValid) return;
    revoking = true;
    revokeError = null;
    notice = '';
    try {
      const result = await revokeWithStepUp(certHash, reason.trim(), onUserChange);
      certificates = certificates.map((item) =>
        item.certHashSha256 === certHash
          ? { ...item, revoked: true, revokedAt: result.revokedAt, revocationReason: result.revocationReason }
          : item
      );
      formHash = null;
      notice = 'Revoca completata.';
      // Scarta un elenco chiesto prima della revoca e non ancora arrivato.
      void load();
    } catch (err) {
      const status = err instanceof ApiError ? err.status : 0;
      // Errore del server o rete caduta: la revoca può essere già sulla chain.
      const unknownOutcome = status >= 500 || err instanceof TypeError;
      revokeError = {
        certHash,
        text: unknownOutcome
          ? 'Esito della revoca sconosciuto: potrebbe essere stata eseguita. Puoi ripetere la richiesta.'
          : errorText(err)
      };
      // La causa di uno step-up fallito può essere un 401 di sessione.
      onRequestError(err instanceof StepUpError ? err.cause : err);
      // Conflitto: lo stato sul server è diverso da quello mostrato.
      if (status === 409) await load();
    } finally {
      revoking = false;
    }
  }

  export async function load(): Promise<void> {
    const current = ++latestLoad;
    loading = true;
    error = '';
    try {
      const [certificateItems, notificationItems] = await Promise.all([
        listCertificates(),
        listNotifications()
      ]);
      if (current !== latestLoad) return;
      certificates = certificateItems;
      notifications = notificationItems;
    } catch (err) {
      if (current === latestLoad) error = errorText(err);
      onRequestError(err);
    } finally {
      if (current === latestLoad) loading = false;
    }
  }

  async function acknowledge(notificationId: string): Promise<void> {
    acknowledging = notificationId;
    error = '';
    try {
      const updated = await markNotificationRead(notificationId);
      notifications = notifications.map((notification) =>
        notification.id === updated.id ? updated : notification
      );
    } catch (err) {
      error = errorText(err);
      onRequestError(err);
    } finally {
      acknowledging = null;
    }
  }

  onMount(load);
</script>

<section aria-labelledby="dashboard-heading">
  <div class="section-heading">
    <div>
      <h2 id="dashboard-heading">Dashboard Developer</h2>
      <p>Certificati e avvisi di ri-verifica del tuo repository.</p>
    </div>
    <button
      type="button"
      class="secondary"
      aria-label="Aggiorna i certificati"
      onclick={load}
      disabled={loading}
    >
      Aggiorna
    </button>
  </div>

  {#if error}<p class="error" role="alert">{error}</p>{/if}
  {#if loading}<p>Caricamento dashboard…</p>{/if}

  {#if unread.length > 0}
    <div class="reverification-banner" role="status">
      <strong>{unread.length} avvis{unread.length === 1 ? 'o' : 'i'} di ri-verifica</strong>
      {#each unread as notification (notification.id)}
        <article class="notification">
          <p>
            <strong>{notification.owner}/{notification.repo}</strong><br />
            Commit: <code>{notification.commitSha}</code>
          </p>
          <p>{notification.reason}</p>
          <button
            type="button"
            class="secondary"
            onclick={() => acknowledge(notification.id)}
            disabled={acknowledging === notification.id}
          >
            {acknowledging === notification.id ? 'Salvataggio…' : 'Segna come letta'}
          </button>
        </article>
      {/each}
    </div>
  {/if}

  <h3>I tuoi certificati</h3>
  <p class="notice" role="status">{notice}</p>
  {#if !user.hasPasskey && certificates.some(revocable)}
    <p>Per revocare un certificato registra prima una Passkey.</p>
  {/if}
  {#if !loading && certificates.length === 0}
    <p>Nessun certificato disponibile.</p>
  {:else}
    <div class="certificate-list">
      {#each certificates as certificate (certificate.certHashSha256)}
        <article class="certificate {certificate.needsReverification ? 'needs-review' : ''}">
          <div class="certificate-heading">
            <h4 id="certificate-{certificate.certHashSha256}">{certificate.owner}/{certificate.repo}</h4>
            <span class="badge {certificate.needsReverification || certificate.revoked ? 'warning' : ''}">
              {certificate.revoked ? 'REVOKED' : certificate.overallVerdict}
            </span>
          </div>
          <p><code>{certificate.commitSha}</code></p>
          {#if certificate.needsReverification}
            <p class="warning-text">
              <strong>Ri-verifica richiesta:</strong> {certificate.reverificationReason || 'aggiornamento degli analyzer'}
            </p>
          {/if}
          {#if certificate.revoked}
            <p class="warning-text">Certificato revocato{certificate.revocationReason ? `: ${certificate.revocationReason}` : ''}.</p>
          {/if}
          <p class="muted">Scadenza: {certificate.expiresAt}</p>
          {#if revokeError?.certHash === certificate.certHashSha256}
            <p class="error" role="alert">{revokeError.text}</p>
          {/if}
          {#if user.hasPasskey && revocable(certificate)}
            {#if formHash === certificate.certHashSha256}
              <form onsubmit={(event) => revoke(event, certificate.certHashSha256)}>
                <p>La revoca è definitiva e viene registrata sulla blockchain.</p>
                <label for="revoke-reason">Motivo della revoca</label>
                <input
                  id="revoke-reason"
                  bind:value={reason}
                  maxlength="200"
                  required
                  readonly={revoking}
                  aria-describedby="revoke-reason-help"
                  {@attach (node) => node.focus()}
                />
                <small id="revoke-reason-help">Da 3 a 200 caratteri.</small>
                {#if revoking}
                  <p role="status">Revoca in corso: può richiedere fino a 100 secondi.</p>
                {/if}
                <div class="actions">
                  <button type="submit" disabled={revoking || !reasonValid}>
                    {revoking ? 'Revoca in corso…' : 'Conferma revoca'}
                  </button>
                  <button
                    type="button"
                    class="secondary"
                    onclick={() => closeForm(certificate.certHashSha256)}
                    disabled={revoking}
                  >
                    Annulla
                  </button>
                </div>
              </form>
            {:else}
              <button
                type="button"
                class="secondary"
                id="revoke-{certificate.certHashSha256}"
                aria-describedby="certificate-{certificate.certHashSha256}"
                onclick={() => openForm(certificate.certHashSha256)}
                disabled={revoking}
              >
                Revoca
              </button>
            {/if}
          {/if}
        </article>
      {/each}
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

  input,
  button {
    font: inherit;
    min-height: 48px;
    padding: 0.625rem 0.75rem;
    box-sizing: border-box;
  }

  input {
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
  }

  button.secondary {
    background: #ffffff;
    color: #1d4ed8;
  }

  button:disabled {
    cursor: wait;
    opacity: 0.65;
  }

  form {
    display: flex;
    flex-direction: column;
    gap: 0.375rem;
  }

  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: 0.75rem;
  }

  .notice {
    color: #166534;
  }

  .section-heading,
  .certificate-heading {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 1rem;
  }

  .reverification-banner {
    border: 1px solid #d97706;
    background: #fffbeb;
    border-radius: 0.5rem;
    padding: 1rem;
    margin-block: 1rem;
  }

  .notification {
    border-top: 1px solid #fcd34d;
    margin-top: 0.75rem;
    padding-top: 0.75rem;
  }

  .certificate-list {
    display: grid;
    gap: 0.75rem;
  }

  .certificate {
    border: 1px solid #e5e7eb;
    border-radius: 0.375rem;
    padding: 0.75rem;
  }

  .certificate.needs-review {
    border-color: #d97706;
    background: #fffbeb;
  }

  .badge {
    border-radius: 999px;
    padding: 0.125rem 0.5rem;
    background: #dcfce7;
    color: #166534;
    font-size: 0.75rem;
    font-weight: 700;
  }

  .badge.warning {
    background: #fef3c7;
    color: #92400e;
  }

  .warning-text,
  .error {
    color: #92400e;
  }

  .error {
    color: #b91c1c;
  }

  .muted {
    color: #4b5563;
    font-size: 0.875rem;
  }

  code {
    overflow-wrap: anywhere;
  }
</style>

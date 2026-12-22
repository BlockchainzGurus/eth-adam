<script lang="ts">
  import { onMount } from 'svelte';
  import {
    listCertificates,
    listNotifications,
    markNotificationRead,
    type CertificateSummary,
    type DeveloperNotification
  } from '../api/client';

  let certificates = $state<CertificateSummary[]>([]);
  let notifications = $state<DeveloperNotification[]>([]);
  let loading = $state(true);
  let error = $state('');
  let acknowledging = $state<string | null>(null);
  let unread = $derived(notifications.filter((notification) => !notification.read));

  function errorText(err: unknown): string {
    return err instanceof Error ? err.message : 'Errore durante il caricamento della dashboard';
  }

  async function load(): Promise<void> {
    loading = true;
    error = '';
    try {
      const [certificateItems, notificationItems] = await Promise.all([
        listCertificates(),
        listNotifications()
      ]);
      certificates = certificateItems;
      notifications = notificationItems;
    } catch (err) {
      error = errorText(err);
    } finally {
      loading = false;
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
    <button type="button" class="secondary" onclick={load} disabled={loading}>Aggiorna</button>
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
  {#if !loading && certificates.length === 0}
    <p>Nessun certificato disponibile.</p>
  {:else}
    <div class="certificate-list">
      {#each certificates as certificate (certificate.certHashSha256)}
        <article class="certificate {certificate.needsReverification ? 'needs-review' : ''}">
          <div class="certificate-heading">
            <h4>{certificate.owner}/{certificate.repo}</h4>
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
        </article>
      {/each}
    </div>
  {/if}
</section>

<style>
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

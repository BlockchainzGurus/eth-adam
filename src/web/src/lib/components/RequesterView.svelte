<script lang="ts">
  import { PUBLIC_BESU_RPC_URL, PUBLIC_REGISTRY_ADDRESS } from '$app/env/public';
  import { isAddress, type Address } from 'viem';
  import {
    downloadCertificate,
    downloadCertificateSBOM,
    lookupCertificate,
    type CertificateSummary
  } from '../api/client';
  import { verifyArtifactsOnChain } from '../blockchain/verify';
  import { assessCertificate, type VerificationAssessment } from '../blockchain/assessment';

  let repoUrl = $state('');
  let commitSha = $state('');
  let summary = $state<CertificateSummary | null>(null);
  let assessment = $state<VerificationAssessment | null>(null);
  let busy = $state(false);
  let error = $state('');
  let message = $state('');

  function errorText(err: unknown): string {
    return err instanceof Error ? err.message : 'Errore imprevisto';
  }

  async function search(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    busy = true;
    error = '';
    message = '';
    assessment = null;
    try {
      const normalizedSha = commitSha.trim().toLowerCase();
      if (!/^[0-9a-f]{40}$/.test(normalizedSha)) {
        throw new Error('Inserisci un commit SHA di 40 caratteri esadecimali');
      }
      summary = await lookupCertificate(repoUrl.trim(), normalizedSha);
      message = 'Metadati trovati. Esegui la verifica on-chain obbligatoria prima di fidarti del certificato.';
    } catch (err) {
      summary = null;
      error = errorText(err);
    } finally {
      busy = false;
    }
  }

  async function verify(): Promise<void> {
    if (!summary) return;
    busy = true;
    error = '';
    message = '';
    assessment = null;
    try {
      const registry = PUBLIC_REGISTRY_ADDRESS;
      if (!registry || !isAddress(registry)) {
        throw new Error('PUBLIC_REGISTRY_ADDRESS non configurato o non valido');
      }
      const rpcUrl = PUBLIC_BESU_RPC_URL || '/rpc';
      const [certificate, sbom] = await Promise.all([
        downloadCertificate(summary.certHashSha256),
        downloadCertificateSBOM(summary.certHashSha256)
      ]);
      const result = await verifyArtifactsOnChain({
        rpcUrl,
        registryAddress: registry as Address,
        certificateBytes: certificate.bytes,
        sbomBytes: sbom.bytes
      });
      assessment = assessCertificate(summary, result, certificate.contentSha256, sbom.contentSha256);
      message = assessment.valid
        ? 'Verifica on-chain completata: certificato valido, non revocato e non scaduto.'
        : 'Verifica on-chain fallita: consulta i motivi riportati sotto.';
    } catch (err) {
      error = errorText(err);
    } finally {
      busy = false;
    }
  }
</script>

<section aria-labelledby="requester-heading">
  <h2 id="requester-heading">Ricerca Requester</h2>
  <p>Inserisci il repository e il commit ricevuti fuori banda. Il lookup restituisce metadati, non una validità automatica.</p>

  <form onsubmit={search}>
    <div class="field">
      <label for="requester-repo">URL repository GitHub</label>
      <input id="requester-repo" type="url" bind:value={repoUrl} required />
    </div>
    <div class="field">
      <label for="requester-commit">Commit SHA</label>
      <!-- Il pattern è una stringa Svelte: il quantificatore resta letterale nell'HTML. -->
      <input
        id="requester-commit"
        bind:value={commitSha}
        pattern={'[0-9a-fA-F]{40}'}
        minlength="40"
        maxlength="40"
        required
      />
    </div>
    <button type="submit" disabled={busy}>Cerca certificato</button>
  </form>

  {#if error}<p class="error" role="alert">{error}</p>{/if}
  {#if message}<p class="status-message" aria-live="polite">{message}</p>{/if}

  {#if summary}
    <article class="metadata">
      <h3>Metadati ricevuti</h3>
      <p><strong>{summary.owner}/{summary.repo}</strong></p>
      <p><code>{summary.commitSha}</code></p>
      <p><code>certHash: {summary.certHashSha256}</code></p>
      <p>Stato dichiarato: {summary.revoked ? 'REVOKED' : summary.overallVerdict}</p>
      <button type="button" onclick={verify} disabled={busy}>
        {busy ? 'Verifica in corso…' : 'Verifica on-chain obbligatoria'}
      </button>
    </article>
  {/if}

  {#if assessment}
    <article class="assessment {assessment.valid ? 'valid' : 'invalid'}">
      <h3>Esito della verifica viem</h3>
      <p><strong>{assessment.valid ? 'CERTIFICATO VALIDO' : 'CERTIFICATO NON VALIDO'}</strong></p>
      {#if assessment.reasons.length > 0}
        <ul>
          {#each assessment.reasons as reason}
            <li>{reason}</li>
          {/each}
        </ul>
      {/if}
      <dl>
        <div><dt>Esiste on-chain</dt><dd>{assessment.result.exists ? 'sì' : 'no'}</dd></div>
        <div><dt>Revocato</dt><dd>{assessment.result.revoked ? 'sì' : 'no'}</dd></div>
        <div><dt>SBOM corrisponde</dt><dd>{assessment.result.onChainSbomMatches ? 'sì' : 'no'}</dd></div>
        <div><dt>Commit corrisponde</dt><dd>{assessment.result.onChainCommitMatches ? 'sì' : 'no'}</dd></div>
        <div><dt>Source digest corrisponde</dt><dd>{assessment.result.onChainSourceDigestMatches ? 'sì' : 'no'}</dd></div>
        <div><dt>Scadenza (timestamp)</dt><dd>{assessment.result.expiresAt.toString()}</dd></div>
      </dl>
      <p><code>certHash locale: {assessment.result.localCertHash}</code></p>
      <p><code>SBOM hash locale: {assessment.result.localSbomHash}</code></p>
    </article>
  {/if}
</section>

<style>
  .field {
    display: flex;
    flex-direction: column;
    gap: 0.375rem;
    margin-block-end: 1rem;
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

  button:disabled {
    cursor: wait;
    opacity: 0.65;
  }

  .metadata,
  .assessment {
    border: 1px solid #e5e7eb;
    border-radius: 0.375rem;
    padding: 1rem;
    margin-top: 1rem;
  }

  .assessment.valid {
    border-color: #16a34a;
    background: #f0fdf4;
  }

  .assessment.invalid {
    border-color: #dc2626;
    background: #fef2f2;
  }

  .error {
    color: #b91c1c;
  }

  .status-message {
    color: #1e40af;
  }

  dl > div {
    display: flex;
    justify-content: space-between;
    gap: 1rem;
    border-bottom: 1px solid #e5e7eb;
    padding-block: 0.25rem;
  }

  dd {
    margin: 0;
    font-weight: 600;
  }

  code {
    overflow-wrap: anywhere;
  }
</style>

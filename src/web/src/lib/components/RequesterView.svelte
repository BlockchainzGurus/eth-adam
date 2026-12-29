<script lang="ts">
  import { PUBLIC_BESU_RPC_URL, PUBLIC_REGISTRY_ADDRESS } from '$app/env/public';
  import { isAddress, zeroAddress, type Address } from 'viem';
  import {
    downloadCertificate,
    downloadCertificateSBOM,
    getCertificateMetadata,
    lookupCertificate,
    type CertificateSummary
  } from '../api/client';
  import { errorText } from '../api/errors';
  import { verifyArtifactsOnChain } from '../blockchain/verify';
  import {
    assessCertificate,
    parseGitHubRepo,
    type RequestedSource,
    type VerificationAssessment
  } from '../blockchain/assessment';

  type Request = Omit<RequestedSource, 'certificateBytes'>;
  interface Found {
    summary: CertificateSummary;
    // Assente nella ricerca per certHash: non c'è un repository con cui confrontare.
    request?: Request;
  }

  let repoUrl = $state('');
  let commitSha = $state('');
  let certHash = $state('');
  let summary = $state<CertificateSummary | null>(null);
  // Fissata all'avvio della ricerca: modifiche successive ai campi non la toccano.
  let request = $state.raw<Request | undefined>(undefined);
  let assessment = $state<VerificationAssessment | null>(null);
  // I byte che hanno superato la verifica: i download salvano questi, senza riscaricarli.
  let verified = $state.raw<{ certificate: Uint8Array; sbom: Uint8Array } | null>(null);
  let busy = $state(false);
  let error = $state('');
  let message = $state('');

  // Le risposte di una ricerca ormai abbandonata vengono scartate.
  let generation = 0;

  function reset(): void {
    generation += 1;
    summary = null;
    request = undefined;
    assessment = null;
    verified = null;
    busy = false;
    error = '';
    message = '';
  }

  async function search(event: SubmitEvent, find: () => Promise<Found>): Promise<void> {
    event.preventDefault();
    reset();
    const current = generation;
    busy = true;
    try {
      const found = await find();
      if (current !== generation) return;
      summary = found.summary;
      request = found.request;
      message = 'Metadati trovati. Esegui la verifica on-chain obbligatoria prima di fidarti del certificato.';
    } catch (err) {
      if (current === generation) error = errorText(err);
    } finally {
      if (current === generation) busy = false;
    }
  }

  async function findByCommit(): Promise<Found> {
    const normalizedSha = commitSha.trim().toLowerCase();
    if (!/^[0-9a-f]{40}$/.test(normalizedSha)) {
      throw new Error('Inserisci un commit SHA di 40 caratteri esadecimali');
    }
    const url = repoUrl.trim();
    const repo = parseGitHubRepo(url);
    if (!repo) {
      throw new Error("Inserisci l'URL di un repository GitHub, nel formato https://github.com/owner/repo.");
    }
    return { summary: await lookupCertificate(url, normalizedSha), request: { repo, commitSha: normalizedSha } };
  }

  async function findByHash(): Promise<Found> {
    const requested = certHash.trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(requested)) {
      throw new Error('Inserisci un certHash di 64 caratteri esadecimali');
    }
    const found = await getCertificateMetadata(requested);
    if (found.certHashSha256 !== requested) {
      throw new Error('I metadati ricevuti non corrispondono al certHash richiesto.');
    }
    return { summary: found };
  }

  async function verify(): Promise<void> {
    const target = summary;
    const asked = request;
    if (!target) return;
    const current = generation;
    busy = true;
    error = '';
    message = '';
    assessment = null;
    verified = null;
    try {
      const registry = PUBLIC_REGISTRY_ADDRESS;
      if (!registry || !isAddress(registry) || registry === zeroAddress) {
        throw new Error('Registro dei certificati non configurato.');
      }
      const rpcUrl = PUBLIC_BESU_RPC_URL || '/rpc';
      const [certificate, sbom] = await Promise.all([
        downloadCertificate(target.certHashSha256),
        downloadCertificateSBOM(target.certHashSha256)
      ]);
      const result = await verifyArtifactsOnChain({
        rpcUrl,
        registryAddress: registry as Address,
        certificateBytes: certificate.bytes,
        sbomBytes: sbom.bytes
      });
      if (current !== generation) return;
      assessment = assessCertificate(
        target,
        result,
        certificate.contentSha256,
        sbom.contentSha256,
        undefined,
        asked && { ...asked, certificateBytes: certificate.bytes }
      );
      if (assessment.valid) verified = { certificate: certificate.bytes, sbom: sbom.bytes };
      message = assessment.valid
        ? 'Verifica on-chain completata: certificato valido, non revocato e non scaduto.'
        : 'Verifica on-chain fallita: consulta i motivi riportati sotto.';
    } catch (err) {
      if (current === generation) error = errorText(err);
    } finally {
      if (current === generation) busy = false;
    }
  }

  // `hash` è calcolato qui sui byte verificati, quindi è un nome di file sicuro.
  function save(bytes: Uint8Array, prefix: 'certificate' | 'sbom', hash: string): void {
    const url = URL.createObjectURL(new Blob([bytes as Uint8Array<ArrayBuffer>], { type: 'application/json' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = `${prefix}-${hash.slice(2)}.json`;
    link.click();
    // Il rilascio immediato può precedere l'avvio del download.
    setTimeout(() => URL.revokeObjectURL(url), 0);
  }
</script>

<section aria-labelledby="requester-heading">
  <h2 id="requester-heading">Ricerca Requester</h2>
  <p>Inserisci il repository e il commit, oppure il certHash, ricevuti fuori banda. Il lookup restituisce metadati, non una validità automatica.</p>

  <form onsubmit={(event) => search(event, findByCommit)}>
    <div class="field">
      <label for="requester-repo">URL repository GitHub</label>
      <input id="requester-repo" type="url" bind:value={repoUrl} oninput={reset} required />
    </div>
    <div class="field">
      <label for="requester-commit">Commit SHA</label>
      <!-- Il pattern è una stringa Svelte: il quantificatore resta letterale nell'HTML. -->
      <input
        id="requester-commit"
        bind:value={commitSha}
        oninput={reset}
        pattern={'[0-9a-fA-F]{40}'}
        minlength="40"
        maxlength="40"
        required
      />
    </div>
    <button type="submit" disabled={busy}>Cerca certificato</button>
  </form>

  <form onsubmit={(event) => search(event, findByHash)}>
    <div class="field">
      <label for="requester-hash">certHash del certificato</label>
      <input id="requester-hash" bind:value={certHash} oninput={reset} required />
    </div>
    <button type="submit" disabled={busy}>Cerca per certHash</button>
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
      {#if verified}
        {const files = $derived(verified)}
        {const result = $derived(assessment.result)}
        <div class="downloads">
          <button type="button" onclick={() => save(files.certificate, 'certificate', result.localCertHash)}>
            Scarica certificato
          </button>
          <button type="button" onclick={() => save(files.sbom, 'sbom', result.localSbomHash)}>
            Scarica SBOM
          </button>
        </div>
      {/if}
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

  form + form {
    margin-top: 1.25rem;
  }

  .downloads {
    display: flex;
    flex-wrap: wrap;
    gap: 0.75rem;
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

import { expect, test, type Page } from '@playwright/test';

const commitSha = 'c'.repeat(40);
const developer = {
  userId: '00000000-0000-7000-8000-000000000001',
  username: 'developer',
  email: 'developer@example.org',
  role: 'DEVELOPER' as const,
  aal: 'AAL1' as const,
  hasPasskey: true,
  active: true,
  createdAt: '2026-01-01T00:00:00Z'
};

const prepared = {
  jobId: 'job-12345',
  canonicalRepoUrl: 'https://github.com/owner/repo',
  owner: 'owner',
  repo: 'repo',
  commitSha,
  commitMessage: 'fixture',
  committedAt: '2026-01-01T00:00:00Z',
  confirmationExpiresAt: new Date(Date.now() + 15 * 60_000).toISOString(),
  state: 'AWAITING_CONFIRMATION'
};

const jobSummary = {
  jobId: prepared.jobId,
  canonicalRepoUrl: prepared.canonicalRepoUrl,
  owner: prepared.owner,
  repo: prepared.repo,
  commitSha,
  state: 'FETCHING',
  createdAt: prepared.committedAt
};

interface JobMock {
  // Dettagli restituiti in ordine dalle GET del job; l'ultimo si ripete.
  details?: Record<string, unknown>[];
  detailRequests?: number;
  // Se impostato, le GET del job rispondono con questo errore.
  detailStatus?: number;
  pages?: Record<string, unknown>;
}

interface CertificateMock {
  user?: Partial<Omit<typeof developer, 'aal'>> & { aal?: 'AAL1' | 'AAL2' };
  items?: Record<string, unknown>[];
  // Risposte alle revoche, in ordine; una promessa trattiene la risposta.
  revocations?: (() => Promise<{ status: number; body: unknown }> | { status: number; body: unknown })[];
  revokeBodies?: unknown[];
  listRequests?: number;
  // Elenchi trattenuti: ciascuno fotografa i certificati alla richiesta e risponde quando si risolve.
  listGates?: Promise<void>[];
}

interface SessionMock {
  // Sessione scaduta: ogni rotta protetta risponde 401 fino a un nuovo login.
  expired?: boolean;
}

async function mockDeveloperApi(
  page: Page,
  requests: { prepare?: unknown; confirm?: unknown; cancel?: unknown },
  requireLogin = false,
  jobs: JobMock = {},
  preparedOverrides: Partial<typeof prepared> = {},
  certificates: CertificateMock = {},
  session: SessionMock = {}
): Promise<void> {
  const current = { ...developer, ...certificates.user };
  let authenticated = !requireLogin;
  await page.route('**/api/v1/**', async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    const json = (body: unknown, status = 200) =>
      route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });

    // Le rotte di login restano raggiungibili anche senza sessione, come nel Gateway.
    if (session.expired && !/\/auth\/(login|webauthn\/login\/(begin|finish))$/.test(path)) {
      return json({ error: 'Sessione assente o non valida.', code: 'UNAUTHORIZED' }, 401);
    }
    if (request.method() === 'GET' && path === '/api/v1/auth/me') {
      return authenticated ? json(current) : json({ error: 'Unauthorized', code: 'UNAUTHORIZED' }, 401);
    }
    if (request.method() === 'POST' && path === '/api/v1/auth/login') {
      authenticated = true;
      session.expired = false;
      return json(current);
    }
    if (request.method() === 'GET' && path === '/api/v1/certificates') {
      certificates.listRequests = (certificates.listRequests ?? 0) + 1;
      const items = certificates.items ?? [];
      await certificates.listGates?.shift();
      return json({ items });
    }
    if (request.method() === 'POST' && path.endsWith('/revoke')) {
      (certificates.revokeBodies ??= []).push(request.postDataJSON());
      const next = certificates.revocations?.shift();
      if (!next) return json({ error: 'Richiesta inattesa', code: 'UPSTREAM_ERROR' }, 500);
      const { status, body } = await next();
      // Stato 0: nessuna risposta, come una rete caduta.
      if (status === 0) return route.abort('failed');
      // Come sul server, gli elenchi successivi riportano la revoca.
      if (status === 200) {
        certificates.items = certificates.items?.map((item) =>
          path.includes(String(item.certHashSha256)) ? { ...item, ...(body as object) } : item
        );
      }
      return json(body, status);
    }
    if (request.method() === 'POST' && path === '/api/v1/auth/webauthn/login/begin') {
      return json({ ceremonyId: 'c1', options: { publicKey: { challenge: 'AAAA' } } });
    }
    if (request.method() === 'POST' && path === '/api/v1/auth/webauthn/login/finish') {
      return json({ ...current, aal: 'AAL2' });
    }
    if (request.method() === 'GET' && path === '/api/v1/notifications') {
      return json({ items: [] });
    }
    if (request.method() === 'GET' && path === '/api/v1/jobs') {
      const cursor = new URL(request.url()).searchParams.get('cursor') ?? '';
      return json(jobs.pages?.[cursor] ?? { items: [] });
    }
    if (request.method() === 'GET' && path === `/api/v1/jobs/${prepared.jobId}`) {
      const details = jobs.details ?? [jobSummary];
      const index = jobs.detailRequests ?? 0;
      jobs.detailRequests = index + 1;
      if (jobs.detailStatus) return json({ error: 'Job non trovato.', code: 'NOT_FOUND' }, jobs.detailStatus);
      const detail = details[Math.min(index, details.length - 1)];
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        headers: { 'Retry-After': '1' },
        body: JSON.stringify(detail)
      });
    }
    if (request.method() === 'POST' && path === '/api/v1/auth/logout') {
      authenticated = false;
      return route.fulfill({ status: 204 });
    }
    if (request.method() === 'POST' && path === '/api/v1/jobs/prepare') {
      requests.prepare = request.postDataJSON();
      return json({ ...prepared, ...preparedOverrides });
    }
    if (request.method() === 'POST' && path === `/api/v1/jobs/${prepared.jobId}/confirm`) {
      requests.confirm = request.postDataJSON();
      return json(jobSummary, 202);
    }
    if (request.method() === 'POST' && path === `/api/v1/jobs/${prepared.jobId}/cancel`) {
      requests.cancel = request.postDataJSON();
      return json({ ...jobSummary, state: 'REJECTED' });
    }
    return json({ error: 'Not found', code: 'NOT_FOUND' }, 404);
  });
}

test('Developer completa prepare, conferma e annulla il job', async ({ page }) => {
  const requests: { prepare?: unknown; confirm?: unknown; cancel?: unknown } = {};
  await mockDeveloperApi(page, requests);
  await page.goto('/');

  await expect(page.getByRole('heading', { name: 'Dashboard Developer' })).toBeVisible();
  await page.getByLabel('URL Repository GitHub').fill(prepared.canonicalRepoUrl);
  await page.getByLabel('Commit SHA (40 hex esadecimali)').fill(commitSha.toUpperCase());
  await page.getByLabel('Token GitHub (opzionale, repository privati)').fill('github-pat');
  await page.getByRole('button', { name: 'Verifica Metadati Pre-Analisi' }).click();
  await expect(page.getByRole('button', { name: 'Conferma e avvia analisi' })).toBeVisible();
  expect(requests.prepare).toMatchObject({ repoUrl: prepared.canonicalRepoUrl, commitSha, githubToken: 'github-pat' });

  await page.getByLabel('Entrypoint DAST (opzionale)').fill('app.py:app');
  await page.getByRole('button', { name: 'Conferma e avvia analisi' }).click();
  await expect(page.getByText('Analisi avviata per il job job-12345 (FETCHING).')).toBeVisible();
  expect(requests.confirm).toMatchObject({
    confirmedCommitSha: commitSha,
    githubToken: 'github-pat',
    dastEntrypoint: 'app.py:app'
  });

  // Dopo la conferma il PAT è stato azzerato; il nuovo prepare lo richiede
  // solo se l'utente lo reinserisce, mentre cancel non invia credenziali.
  await page.getByRole('button', { name: 'Verifica Metadati Pre-Analisi' }).click();
  await expect(page.getByRole('button', { name: 'Annulla job' })).toBeVisible();
  await page.getByRole('button', { name: 'Annulla job' }).click();
  await expect(page.getByText('Job job-12345 annullato (REJECTED).')).toBeVisible();
  expect(requests.cancel).toEqual({});
});

test('login password non impone la lunghezza di registrazione', async ({ page }) => {
  const requests: { prepare?: unknown; confirm?: unknown; cancel?: unknown } = {};
  await mockDeveloperApi(page, requests, true);
  await page.goto('/');

  await page.getByLabel('Username o email').fill('developer');
  await page.getByLabel('Password', { exact: true }).fill('x');
  await page.getByRole('button', { name: 'Accedi con password' }).click();
  await expect(page.getByText('Sessione attiva')).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Dashboard Developer' })).toBeVisible();
});

async function prepareAndConfirm(page: Page): Promise<void> {
  await page.goto('/');
  await page.getByLabel('URL Repository GitHub').fill(prepared.canonicalRepoUrl);
  await page.getByRole('button', { name: 'Verifica Metadati Pre-Analisi' }).click();
  await page.getByRole('button', { name: 'Conferma e avvia analisi' }).click();
}

const jobsPanel = (page: Page) => page.getByRole('region', { name: 'I tuoi job' });

test('il job confermato avanza fino a CERTIFIED', async ({ page }) => {
  const analyzing = { ...jobSummary, state: 'ANALYZING' };
  const certified = {
    ...jobSummary,
    state: 'CERTIFIED',
    certHashSha256: 'a'.repeat(64),
    analyzers: [{ kind: 'SAST', verdict: 'PASS', engineVersion: '1.0' }],
    cveFindings: [{ vulnerabilityId: 'CVE-2026-0001', packageName: 'flask', installedVersion: '1.0', fixedVersion: '2.0', severity: 'LOW' }],
    unpinnedDependencies: [{ manifestPath: 'requirements.txt', package: 'requests', specifier: '>=2' }]
  };
  const jobs: JobMock = { details: [analyzing, analyzing, certified] };
  await mockDeveloperApi(page, {}, false, jobs);
  await prepareAndConfirm(page);

  const panel = jobsPanel(page);
  await expect(panel.getByText('ANALYZING', { exact: true })).toBeVisible();
  await expect(panel.getByText('in corso…')).toBeVisible();
  await expect(panel.getByText('CERTIFIED', { exact: true })).toBeVisible();
  await expect(panel.getByRole('status')).toHaveText('Job owner/repo: CERTIFIED.');

  await panel.getByRole('button', { name: 'Dettagli' }).press('Enter');
  await expect(panel.getByText('SAST: PASS')).toBeVisible();
  await expect(panel.getByText('CVE-2026-0001')).toBeVisible();
  await expect(panel.getByText('requests>=2')).toBeVisible();
  await expect(panel.getByRole('button', { name: 'Nascondi dettagli' })).toHaveAttribute('aria-expanded', 'true');

  // Stato finale: nessun'altra richiesta.
  const requests = jobs.detailRequests;
  await page.waitForTimeout(1500);
  expect(jobs.detailRequests).toBe(requests);
});

test('un job rifiutato mostra il motivo come testo semplice', async ({ page }) => {
  const reason = 'Analyzer SAST verdict is FAIL <img src=x onerror=alert(1)>';
  const jobs: JobMock = { details: [{ ...jobSummary, state: 'REJECTED', rejectionReason: reason }] };
  await mockDeveloperApi(page, {}, false, jobs);
  await prepareAndConfirm(page);

  const panel = jobsPanel(page);
  await expect(panel.getByText('REJECTED', { exact: true })).toBeVisible();
  await expect(panel.getByText(reason)).toBeVisible();
  await expect(panel.locator('img')).toHaveCount(0);
});

test('l\'elenco carica le pagine successive e i dettagli di un job passato', async ({ page }) => {
  const rejected = { ...jobSummary, state: 'REJECTED' };
  const older = { ...jobSummary, jobId: 'job-older', repo: 'older', state: 'EXPIRED' };
  const jobs: JobMock = {
    pages: { '': { items: [rejected], nextCursor: 'page-2' }, 'page-2': { items: [older] } },
    details: [{ ...rejected, rejectionReason: 'Motivo storico' }]
  };
  await mockDeveloperApi(page, {}, false, jobs);
  await page.goto('/');

  const panel = jobsPanel(page);
  await panel.getByRole('button', { name: 'Carica altri' }).click();
  await expect(panel.getByRole('heading', { name: 'owner/older' })).toBeVisible();
  await expect(panel.getByRole('button', { name: 'Carica altri' })).toHaveCount(0);
  await panel.getByRole('button', { name: 'Dettagli' }).first().click();
  await expect(panel.getByText('Motivo storico')).toBeVisible();
});

test('il logout ferma il polling', async ({ page }) => {
  const jobs: JobMock = { details: [{ ...jobSummary, state: 'ANALYZING' }] };
  await mockDeveloperApi(page, {}, false, jobs);
  await prepareAndConfirm(page);
  await expect.poll(() => jobs.detailRequests ?? 0).toBeGreaterThan(1);

  await page.getByRole('button', { name: 'Esci' }).click();
  await expect(page.getByRole('heading', { name: 'Accesso' })).toBeVisible();
  const requests = jobs.detailRequests;
  await page.waitForTimeout(2500);
  expect(jobs.detailRequests).toBe(requests);
});

async function prepare(page: Page): Promise<void> {
  await page.goto('/');
  await page.getByLabel('URL Repository GitHub').fill(prepared.canonicalRepoUrl);
  await page.getByRole('button', { name: 'Verifica Metadati Pre-Analisi' }).click();
}

const confirmButton = (page: Page) => page.getByRole('button', { name: 'Conferma e avvia analisi' });
const expiredText = 'Il termine per la conferma è scaduto: ripeti la verifica dei metadati.';

test('la conferma mostra messaggio, data, scadenza e formato dell\'entrypoint', async ({ page }) => {
  const commitMessage = 'fix: login\n\n<img src=x onerror=alert(1)> seconda riga';
  await mockDeveloperApi(page, {}, false, {}, { commitMessage });
  await page.setViewportSize({ width: 390, height: 900 });
  await prepare(page);

  const message = page.getByText('seconda riga');
  await expect(message).toHaveText(commitMessage, { useInnerText: true });
  await expect(message.locator('img')).toHaveCount(0);
  await expect(page.getByText(/Data commit: \d{2}\/\d{2}\/2026/)).toBeVisible();
  await expect(page.getByText(/Conferma entro le \d{2}:\d{2}/)).toBeVisible();
  await expect(confirmButton(page)).toBeEnabled();
  await expect(page.getByText(expiredText)).toHaveCount(0);

  const entrypoint = page.getByLabel('Entrypoint DAST (opzionale)');
  await expect(entrypoint).toHaveAttribute('placeholder', 'es. app.py:app');
  await expect(entrypoint).toHaveAccessibleDescription('File .py del repository, con oggetto facoltativo.');

  // Lo SHA di 40 caratteri va a capo anche su schermi stretti.
  expect(await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)).toBeLessThanOrEqual(0);
});

test('oltre la scadenza la conferma è disabilitata con una spiegazione', async ({ page }) => {
  await mockDeveloperApi(page, {}, false, {}, { confirmationExpiresAt: '2026-01-01T00:15:00Z' });
  await prepare(page);

  await expect(confirmButton(page)).toBeDisabled();
  await expect(confirmButton(page)).toHaveAccessibleDescription(expiredText);
  await expect(page.getByRole('button', { name: 'Annulla job' })).toBeEnabled();
});

test('la scadenza disabilita la conferma anche a pagina aperta', async ({ page }) => {
  await page.clock.install();
  await mockDeveloperApi(page, {}, false, {}, {
    confirmationExpiresAt: new Date(Date.now() + 10 * 60_000).toISOString()
  });
  await prepare(page);
  await expect(confirmButton(page)).toBeEnabled();

  await page.clock.fastForward('11:00');
  await expect(confirmButton(page)).toBeDisabled();
  await expect(page.getByText(expiredText)).toBeVisible();
});

const certificate = (overrides: Record<string, unknown> = {}) => ({
  certHashSha256: 'a'.repeat(64),
  sbomHashSha256: 'b'.repeat(64),
  canonicalRepoUrl: prepared.canonicalRepoUrl,
  owner: 'owner',
  repo: 'valid',
  commitSha,
  sourceDigestSha256: 'd'.repeat(64),
  vendoredCodeDetected: false,
  overallVerdict: 'PASS',
  issuedAt: '2026-01-01T00:00:00Z',
  expiresAt: new Date(Date.now() + 30 * 24 * 3600_000).toISOString(),
  revoked: false,
  needsReverification: false,
  ...overrides
});

const revoked = () => ({
  status: 200,
  body: {
    certHashSha256: 'a'.repeat(64),
    revoked: true,
    revokedAt: new Date().toISOString(),
    revocationReason: 'chiave compromessa',
    txHash: `0x${'1'.repeat(64)}`,
    revocationTxHash: `0x${'2'.repeat(64)}`
  }
});
const unknownOutcome =
  'Esito della revoca sconosciuto: potrebbe essere stata eseguita. Puoi ripetere la richiesta.';
const stepUpRequired = () => ({ status: 403, body: { error: 'Serve AAL2.', code: 'STEP_UP_REQUIRED' } });

// Sostituisce solo il prompt del browser: conversione e chiamate restano quelle reali.
async function stubPasskey(page: Page, cancelled = false): Promise<void> {
  await page.addInitScript((cancel) => {
    navigator.credentials.get = async () => {
      if (cancel) throw new DOMException('annullato', 'NotAllowedError');
      const bytes = new Uint8Array([1]).buffer;
      return Object.create(PublicKeyCredential.prototype, {
        id: { value: 'cred' },
        rawId: { value: bytes },
        type: { value: 'public-key' },
        authenticatorAttachment: { value: null },
        response: { value: { clientDataJSON: bytes, authenticatorData: bytes, signature: bytes } }
      });
    };
  }, cancelled);
}

const certificatesPanel = (page: Page) => page.getByRole('region', { name: 'Dashboard Developer' });
const revokeButton = (page: Page) => certificatesPanel(page).getByRole('button', { name: 'Revoca', exact: true });
const confirmRevoke = (page: Page) => page.getByRole('button', { name: 'Conferma revoca' });
const reasonField = (page: Page) => page.getByLabel('Motivo della revoca');

async function openRevokeForm(page: Page, reason: string): Promise<void> {
  await page.goto('/');
  await revokeButton(page).click();
  await reasonField(page).fill(reason);
}

test('la revoca chiede la passkey, resta in corso e aggiorna la sessione', async ({ page }) => {
  let release = () => {};
  const gate = new Promise<void>((resolve) => (release = resolve));
  const certificates: CertificateMock = {
    items: [
      certificate(),
      certificate({ certHashSha256: 'e'.repeat(64), repo: 'revoked', revoked: true }),
      certificate({ certHashSha256: 'f'.repeat(64), repo: 'expired', expiresAt: '2026-01-01T00:00:00Z' })
    ],
    revocations: [
      stepUpRequired,
      async () => {
        await gate;
        return revoked();
      }
    ]
  };
  await stubPasskey(page);
  await mockDeveloperApi(page, {}, false, {}, {}, certificates);
  await page.goto('/');

  // Né il revocato né lo scaduto offrono la revoca.
  await expect(certificatesPanel(page).getByRole('heading', { level: 4 })).toHaveCount(3);
  await expect(revokeButton(page)).toHaveCount(1);
  await revokeButton(page).press('Enter');
  await expect(reasonField(page)).toBeFocused();

  // Meno di 3 caratteri dopo il trim: nessuna richiesta.
  await reasonField(page).fill('  ab  ');
  await expect(confirmRevoke(page)).toBeDisabled();
  await reasonField(page).press('Enter');
  await reasonField(page).fill('  chiave compromessa  ');
  await reasonField(page).press('Enter');

  await expect(page.getByText('Revoca in corso: può richiedere fino a 100 secondi.')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Revoca in corso…' })).toBeDisabled();
  await expect(page.getByRole('button', { name: 'Annulla', exact: true })).toBeDisabled();
  await expect(page.getByText('AAL2', { exact: true })).toBeVisible();
  release();

  await expect(page.getByText('Revoca completata.', { exact: true })).toBeVisible();
  await expect(page.getByText('Certificato revocato: chiave compromessa.')).toBeVisible();
  await expect(revokeButton(page)).toHaveCount(0);
  expect(certificates.revokeBodies).toEqual([{ reason: 'chiave compromessa' }, { reason: 'chiave compromessa' }]);
});

test('passkey annullata: nessuna revoca e form ancora utilizzabile', async ({ page }) => {
  const certificates: CertificateMock = { items: [certificate()], revocations: [stepUpRequired] };
  await stubPasskey(page, true);
  await mockDeveloperApi(page, {}, false, {}, {}, certificates);
  await openRevokeForm(page, 'chiave compromessa');
  await confirmRevoke(page).click();

  await expect(certificatesPanel(page).getByRole('alert')).toHaveText(
    'Verifica con passkey annullata: il certificato non è stato revocato.'
  );
  await expect(confirmRevoke(page)).toBeEnabled();
  await expect(reasonField(page)).toHaveValue('chiave compromessa');
  await expect(page.getByText('AAL1', { exact: true })).toBeVisible();
  expect(certificates.revokeBodies).toHaveLength(1);
});

test('su 502 l\'esito è sconosciuto e la richiesta si può ripetere', async ({ page }) => {
  const certificates: CertificateMock = {
    items: [certificate()],
    revocations: [
      () => ({ status: 502, body: { error: 'Errore upstream.', code: 'UPSTREAM_ERROR' } }),
      revoked
    ]
  };
  await mockDeveloperApi(page, {}, false, {}, {}, certificates);
  await openRevokeForm(page, 'chiave compromessa');
  await confirmRevoke(page).click();

  await expect(certificatesPanel(page).getByRole('alert')).toHaveText(unknownOutcome);
  await confirmRevoke(page).click();
  await expect(page.getByText('Revoca completata.', { exact: true })).toBeVisible();
});

for (const [name, status] of [
  ['503', 503],
  ['504', 504],
  ['rete caduta', 0]
] as const) {
  test(`su ${name} l'esito della revoca è sconosciuto`, async ({ page }) => {
    const certificates: CertificateMock = {
      items: [certificate()],
      revocations: [() => ({ status, body: { error: 'Errore.', code: 'SERVICE_UNAVAILABLE' } }), revoked]
    };
    await mockDeveloperApi(page, {}, false, {}, {}, certificates);
    await openRevokeForm(page, 'chiave compromessa');
    await confirmRevoke(page).click();

    await expect(certificatesPanel(page).getByRole('alert')).toHaveText(unknownOutcome);
    await confirmRevoke(page).click();
    await expect(page.getByText('Revoca completata.', { exact: true })).toBeVisible();
  });
}

test('su 409 l\'elenco viene ricaricato', async ({ page }) => {
  const certificates: CertificateMock = {
    items: [certificate()],
    revocations: [
      () => {
        certificates.items = [certificate({ revoked: true })];
        return { status: 409, body: { error: 'Certificato già revocato.', code: 'CONFLICT' } };
      }
    ]
  };
  await mockDeveloperApi(page, {}, false, {}, {}, certificates);
  await openRevokeForm(page, 'chiave compromessa');
  await confirmRevoke(page).click();

  await expect(certificatesPanel(page).getByRole('alert')).toContainText('già revocato');
  await expect(revokeButton(page)).toHaveCount(0);
});

test('annullare la revoca chiude il form senza richieste', async ({ page }) => {
  const certificates: CertificateMock = { items: [certificate()] };
  await mockDeveloperApi(page, {}, false, {}, {}, certificates);
  await openRevokeForm(page, 'chiave compromessa');
  await page.getByRole('button', { name: 'Annulla', exact: true }).click();

  await expect(reasonField(page)).toHaveCount(0);
  await expect(revokeButton(page)).toBeFocused();
  expect(certificates.revokeBodies).toBeUndefined();
});

test('senza passkey invita a registrarla', async ({ page }) => {
  const certificates: CertificateMock = { user: { hasPasskey: false }, items: [certificate()] };
  await mockDeveloperApi(page, {}, false, {}, {}, certificates);
  await page.goto('/');

  await expect(page.getByText('Per revocare un certificato registra prima una Passkey.')).toBeVisible();
  await expect(revokeButton(page)).toHaveCount(0);
});

test('ordine della pagina, pulsanti distinti e ricarica dopo CERTIFIED', async ({ page }) => {
  const certificates: CertificateMock = {};
  const jobs: JobMock = {
    details: [
      { ...jobSummary, state: 'ANALYZING' },
      { ...jobSummary, state: 'CERTIFIED' }
    ]
  };
  await mockDeveloperApi(page, {}, false, jobs, {}, certificates);
  await page.goto('/');

  await expect(page.getByRole('heading', { level: 2 })).toHaveText([
    'Sessione attiva',
    'Sottomissione Repository & Conferma Pre-Analisi',
    'I tuoi job',
    'Dashboard Developer'
  ]);
  await expect(page.getByRole('button', { name: 'Aggiorna', exact: true })).toHaveCount(1);
  await expect(page.getByRole('button', { name: 'Aggiorna i certificati', exact: true })).toHaveCount(1);
  await expect(page.getByText('Nessun certificato disponibile.')).toBeVisible();

  certificates.items = [certificate()];
  await page.getByLabel('URL Repository GitHub').fill(prepared.canonicalRepoUrl);
  await page.getByRole('button', { name: 'Verifica Metadati Pre-Analisi' }).click();
  await page.getByRole('button', { name: 'Conferma e avvia analisi' }).click();

  await expect(certificatesPanel(page).getByRole('heading', { name: 'owner/valid' })).toBeVisible();
  expect(certificates.listRequests).toBe(2);
});

for (const status of [403, 404]) {
  test(`dopo un ${status} il job non risulta più in corso`, async ({ page }) => {
    const jobs: JobMock = { pages: { '': { items: [jobSummary] } }, detailStatus: status };
    await mockDeveloperApi(page, {}, false, jobs);
    await page.goto('/');

    const panel = jobsPanel(page);
    await expect(panel.getByText('Aggiornamento non riuscito: Job non trovato.')).toBeVisible();
    await expect(panel.getByText('in corso…')).toHaveCount(0);

    // L'aggiornamento manuale riavvia il polling, e con esso l'indicazione.
    jobs.detailStatus = undefined;
    await panel.getByRole('button', { name: 'Aggiorna' }).click();
    await expect(panel.getByText('in corso…')).toBeVisible();
  });
}

test('un elenco chiesto prima della revoca non riporta il certificato', async ({ page }) => {
  let release = () => {};
  const gate = new Promise<void>((resolve) => (release = resolve));
  const certificates: CertificateMock = { items: [certificate()], revocations: [revoked] };
  await mockDeveloperApi(page, {}, false, {}, {}, certificates);
  await page.goto('/');
  await expect(revokeButton(page)).toBeVisible();

  certificates.listGates = [gate];
  await page.getByRole('button', { name: 'Aggiorna i certificati' }).click();
  await expect.poll(() => certificates.listRequests).toBe(2);
  await revokeButton(page).click();
  await reasonField(page).fill('chiave compromessa');
  await confirmRevoke(page).click();
  await expect(page.getByText('Revoca completata.', { exact: true })).toBeVisible();

  const stale = page.waitForResponse((response) => response.url().endsWith('/api/v1/certificates'));
  release();
  await (await stale).finished();
  await page.waitForTimeout(500);
  await expect(page.getByText('Certificato revocato: chiave compromessa.')).toBeVisible();
  await expect(revokeButton(page)).toHaveCount(0);
});

const sessionExpired = 'Sessione scaduta: accedi di nuovo.';
const loginHeading = (page: Page) => page.getByRole('heading', { name: 'Accesso' });
const tokenField = (page: Page) => page.getByLabel('Token GitHub (opzionale, repository privati)');

async function loginAgain(page: Page): Promise<void> {
  await page.getByLabel('Username o email').fill('developer');
  await page.getByLabel('Password', { exact: true }).fill('password');
  await page.getByRole('button', { name: 'Accedi con password' }).click();
  await expect(page.getByText('Sessione attiva')).toBeVisible();
}

test('sessione scaduta durante il polling: torna al login, poi elenco e polling riprendono', async ({ page }) => {
  const session: SessionMock = {};
  const jobs: JobMock = { pages: { '': { items: [{ ...jobSummary, state: 'ANALYZING' }] } }, details: [{ ...jobSummary, state: 'ANALYZING' }] };
  await mockDeveloperApi(page, {}, false, jobs, {}, {}, session);
  await page.goto('/');
  await page.getByLabel('URL Repository GitHub').fill(prepared.canonicalRepoUrl);
  await tokenField(page).fill('github-pat');
  await page.getByRole('button', { name: 'Verifica Metadati Pre-Analisi' }).click();
  await expect(confirmButton(page)).toBeVisible();

  session.expired = true;
  await expect(loginHeading(page)).toBeVisible();
  await expect(page.getByRole('alert')).toHaveText(sessionExpired);
  await expect(page.getByText('URL canonico pronto per conferma')).toHaveCount(0);

  const requests = jobs.detailRequests ?? 0;
  await loginAgain(page);
  await expect(page.getByRole('alert')).toHaveCount(0);
  await expect(confirmButton(page)).toHaveCount(0);
  await expect(tokenField(page)).toHaveValue('');
  await expect(jobsPanel(page).getByRole('heading', { name: 'owner/repo' })).toBeVisible();
  await expect.poll(() => jobs.detailRequests ?? 0).toBeGreaterThan(requests + 1);
});

test('sessione scaduta su "Esci": torna al login', async ({ page }) => {
  const session: SessionMock = {};
  await mockDeveloperApi(page, {}, false, {}, {}, {}, session);
  await page.goto('/');
  await expect(page.getByText('Nessun job.')).toBeVisible();

  session.expired = true;
  await page.getByRole('button', { name: 'Esci' }).click();
  await expect(loginHeading(page)).toBeVisible();
  await expect(page.getByRole('alert')).toHaveText(sessionExpired);
  await loginAgain(page);
});

test('sessione scaduta alla revoca: torna al login', async ({ page }) => {
  const session: SessionMock = {};
  const certificates: CertificateMock = { items: [certificate()] };
  await mockDeveloperApi(page, {}, false, {}, {}, certificates, session);
  await openRevokeForm(page, 'chiave compromessa');

  session.expired = true;
  await confirmRevoke(page).click();
  await expect(loginHeading(page)).toBeVisible();
  await expect(page.getByRole('alert')).toHaveText(sessionExpired);
  await loginAgain(page);
  await expect(revokeButton(page)).toBeVisible();
});

const stepUpFailed = 'Verifica con passkey non riuscita: il certificato non è stato revocato.';

for (const [name, url, status] of [
  ['503 su login/begin', '**/webauthn/login/begin', 503],
  ['rete caduta su login/finish', '**/webauthn/login/finish', 0]
] as const) {
  test(`step-up della revoca fallito (${name}): la revoca non risulta inviata`, async ({ page }) => {
    const certificates: CertificateMock = { items: [certificate()], revocations: [stepUpRequired] };
    await stubPasskey(page);
    await mockDeveloperApi(page, {}, false, {}, {}, certificates);
    await page.route(url, (route) =>
      status ? route.fulfill({ status, json: { error: 'Errore.', code: 'SERVICE_UNAVAILABLE' } }) : route.abort('failed')
    );
    await openRevokeForm(page, 'chiave compromessa');
    await confirmRevoke(page).click();

    await expect(certificatesPanel(page).getByRole('alert')).toHaveText(stepUpFailed);
    await expect(confirmRevoke(page)).toBeEnabled();
    expect(certificates.revokeBodies).toHaveLength(1);
  });
}

test('503 sul secondo tentativo dopo lo step-up: esito sconosciuto', async ({ page }) => {
  const certificates: CertificateMock = {
    items: [certificate()],
    revocations: [stepUpRequired, () => ({ status: 503, body: { error: 'Errore.', code: 'SERVICE_UNAVAILABLE' } })]
  };
  await stubPasskey(page);
  await mockDeveloperApi(page, {}, false, {}, {}, certificates);
  await openRevokeForm(page, 'chiave compromessa');
  await confirmRevoke(page).click();

  await expect(certificatesPanel(page).getByRole('alert')).toHaveText(unknownOutcome);
  expect(certificates.revokeBodies).toHaveLength(2);
});

const passkeyRejected = { error: 'Autenticazione richiesta.', code: 'UNAUTHORIZED' };

test('passkey rifiutata nello step-up della revoca: la sessione resta', async ({ page }) => {
  const certificates: CertificateMock = { items: [certificate()], revocations: [stepUpRequired] };
  await stubPasskey(page);
  await mockDeveloperApi(page, {}, false, {}, {}, certificates);
  await page.route('**/webauthn/login/finish', (route) => route.fulfill({ status: 401, json: passkeyRejected }));
  await openRevokeForm(page, 'chiave compromessa');
  const probe = page.waitForResponse('**/api/v1/auth/me');
  await confirmRevoke(page).click();

  await probe;
  await expect(certificatesPanel(page).getByRole('alert')).toHaveText(stepUpFailed);
  await expect(page.getByText('Sessione attiva')).toBeVisible();
  await expect(page.getByText(sessionExpired)).toHaveCount(0);
});

test('passkey rifiutata nello step-up esplicito: la sessione resta', async ({ page }) => {
  await stubPasskey(page);
  await mockDeveloperApi(page, {});
  await page.route('**/webauthn/login/finish', (route) => route.fulfill({ status: 401, json: passkeyRejected }));
  await page.goto('/');
  // Senza questa attesa la sonda potrebbe prendere il primo /auth/me della pagina.
  await expect(page.getByText('Nessun job.')).toBeVisible();
  const probe = page.waitForResponse('**/api/v1/auth/me');
  await page.getByRole('button', { name: 'Esegui step-up AAL2' }).click();

  await probe;
  await expect(page.getByRole('alert')).toHaveText('Autenticazione richiesta.');
  await expect(page.getByText('Sessione attiva')).toBeVisible();
});

test('password errata al login: nessun avviso di sessione scaduta', async ({ page }) => {
  await mockDeveloperApi(page, {}, true);
  await page.route('**/api/v1/auth/login', (route) =>
    route.fulfill({ status: 401, json: { error: 'Credenziali non valide.', code: 'UNAUTHORIZED' } })
  );
  await page.goto('/');
  await page.getByLabel('Username o email').fill('developer');
  await page.getByLabel('Password', { exact: true }).fill('sbagliata');
  await page.getByRole('button', { name: 'Accedi con password' }).click();

  await expect(page.getByRole('alert')).toHaveText('Credenziali non valide.');
});

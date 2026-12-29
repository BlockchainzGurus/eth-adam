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
  confirmationExpiresAt: '2026-01-01T00:15:00Z',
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
  pages?: Record<string, unknown>;
}

async function mockDeveloperApi(
  page: Page,
  requests: { prepare?: unknown; confirm?: unknown; cancel?: unknown },
  requireLogin = false,
  jobs: JobMock = {}
): Promise<void> {
  let authenticated = !requireLogin;
  await page.route('**/api/v1/**', async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    const json = (body: unknown, status = 200) =>
      route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });

    if (request.method() === 'GET' && path === '/api/v1/auth/me') {
      return authenticated ? json(developer) : json({ error: 'Unauthorized', code: 'UNAUTHORIZED' }, 401);
    }
    if (request.method() === 'POST' && path === '/api/v1/auth/login') {
      authenticated = true;
      return json(developer);
    }
    if (request.method() === 'GET' && path === '/api/v1/certificates') {
      return json({ items: [] });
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
      return json(prepared);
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

  await page.getByLabel('Entrypoint DAST (opzionale)').fill('uvicorn app:app --port 8000');
  await page.getByRole('button', { name: 'Conferma e avvia analisi' }).click();
  await expect(page.getByText('Analisi avviata per il job job-12345 (FETCHING).')).toBeVisible();
  expect(requests.confirm).toMatchObject({
    confirmedCommitSha: commitSha,
    githubToken: 'github-pat',
    dastEntrypoint: 'uvicorn app:app --port 8000'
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

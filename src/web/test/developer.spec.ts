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

async function mockDeveloperApi(
  page: Page,
  requests: { prepare?: unknown; confirm?: unknown; cancel?: unknown },
  requireLogin = false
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

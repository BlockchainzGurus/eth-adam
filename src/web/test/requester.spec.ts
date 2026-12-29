import { expect, test, type Page, type Route } from '@playwright/test';
import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import {
  encodeFunctionResult,
  parseAbi,
  toFunctionSelector,
  type Address,
  type Hex
} from 'viem';
import type { CertificateSummary } from '../src/lib/api/client';

const registryAbi = parseAbi([
  'function isValid(bytes32 certHash) view returns (bool)',
  'function getCertificate(bytes32 certHash) view returns ((bytes32 certHash, bytes32 sbomHash, bytes32 commitHash, bytes32 sourceDigest, address issuer, uint64 issuedAt, uint64 expiresAt, bool revoked, bool exists))'
]);

const user = {
  userId: '00000000-0000-7000-8000-000000000001',
  username: 'requester',
  email: 'requester@example.org',
  role: 'REQUESTER' as const,
  aal: 'AAL1' as const,
  hasPasskey: false,
  active: true,
  createdAt: '2026-01-01T00:00:00Z'
};

interface RpcRequest {
  id: number | string;
  method: string;
  params?: Array<{ data?: string }>;
}

function createFixture() {
  const commitSha = 'c'.repeat(40);
  const sourceDigest = 'd'.repeat(64);
  const issuedAt = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
  const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString();
  const sbomBytes = new TextEncoder().encode(JSON.stringify({ sbom: 'fixture' }));
  const sbomHash = createHash('sha256').update(sbomBytes).digest('hex');
  const certificateBytes = new TextEncoder().encode(
    JSON.stringify({
      schemaVersion: '1.0',
      jobId: 'job-12345',
      canonicalRepoUrl: 'https://github.com/owner/repo',
      owner: 'owner',
      repo: 'repo',
      commitSha,
      sourceDigestSha256: sourceDigest,
      sbomHashSha256: sbomHash,
      sbomVerdict: 'PASS',
      vendoredCodeDetected: false,
      overallVerdict: 'PASS',
      analyzers: [],
      issuedAt,
      expiresAt
    })
  );
  const certHash = createHash('sha256').update(certificateBytes).digest('hex');
  const summary: CertificateSummary = {
    certHashSha256: certHash,
    sbomHashSha256: sbomHash,
    canonicalRepoUrl: 'https://github.com/owner/repo',
    owner: 'owner',
    repo: 'repo',
    commitSha,
    sourceDigestSha256: sourceDigest,
    vendoredCodeDetected: false,
    overallVerdict: 'PASS',
    issuedAt,
    expiresAt,
    revoked: false,
    needsReverification: false
  };
  const certificateTuple: [Hex, Hex, Hex, Hex, Address, bigint, bigint, boolean, boolean] = [
    `0x${certHash}`,
    `0x${sbomHash}`,
    `0x${commitSha.padStart(64, '0')}`,
    `0x${sourceDigest}`,
    '0x0000000000000000000000000000000000000001',
    BigInt(Math.floor(Date.parse(issuedAt) / 1000)),
    BigInt(Math.floor(Date.parse(expiresAt) / 1000)),
    false,
    true
  ];
  return { commitSha, certHash, sbomHash, certificateBytes, sbomBytes, summary, certificateTuple };
}

type Fixture = ReturnType<typeof createFixture>;

async function mockRequesterApi(page: Page, fixture: Fixture): Promise<void> {
  const json = (route: Route, body: unknown, status = 200) =>
    route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });

  // Le API HTTP sono mockate, ma i byte e gli hash sono calcolati come nel prodotto reale.
  await page.route('**/api/v1/**', async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    if (request.method() === 'GET' && url.pathname === '/api/v1/auth/me') {
      return json(route, user);
    }
    if (request.method() === 'GET' && url.pathname === '/api/v1/certificates/lookup') {
      return json(route, fixture.summary);
    }
    if (request.method() === 'GET' && url.pathname === `/api/v1/certificates/${fixture.certHash}`) {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        headers: { 'X-Content-SHA256': fixture.certHash },
        body: Buffer.from(fixture.certificateBytes)
      });
    }
    if (request.method() === 'GET' && url.pathname === `/api/v1/certificates/${fixture.certHash}/sbom`) {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        headers: { 'X-Content-SHA256': fixture.sbomHash },
        body: Buffer.from(fixture.sbomBytes)
      });
    }
    return json(route, { error: 'Not found', code: 'NOT_FOUND' }, 404);
  });

  // Il transport viem resta reale: il test risponde soltanto alle chiamate JSON-RPC
  // con i valori ABI attesi da CertificateRegistry.
  await page.route('**/rpc', async (route) => {
    const request = route.request();
    const payload = request.postDataJSON() as RpcRequest;
    if (payload.method === 'eth_chainId') {
      return json(route, { jsonrpc: '2.0', id: payload.id, result: '0x539' });
    }
    const data = payload.params?.[0]?.data ?? '';
    if (data.startsWith(toFunctionSelector('isValid(bytes32)'))) {
      return json(route, {
        jsonrpc: '2.0',
        id: payload.id,
        result: encodeFunctionResult({ abi: registryAbi, functionName: 'isValid', result: true })
      });
    }
    if (data.startsWith(toFunctionSelector('getCertificate(bytes32)'))) {
      return json(route, {
        jsonrpc: '2.0',
        id: payload.id,
        result: encodeFunctionResult({
          abi: registryAbi,
          functionName: 'getCertificate',
          result: {
            certHash: fixture.certificateTuple[0],
            sbomHash: fixture.certificateTuple[1],
            commitHash: fixture.certificateTuple[2],
            sourceDigest: fixture.certificateTuple[3],
            issuer: fixture.certificateTuple[4],
            issuedAt: fixture.certificateTuple[5],
            expiresAt: fixture.certificateTuple[6],
            revoked: fixture.certificateTuple[7],
            exists: fixture.certificateTuple[8]
          }
        })
      });
    }
    return json(route, {
      jsonrpc: '2.0',
      id: payload.id,
      error: { code: -32601, message: 'Metodo RPC non mockato' }
    });
  });
}

test('Requester verifica un certificate con viem tramite RPC mockato', async ({ page }) => {
  const fixture = createFixture();
  await mockRequesterApi(page, fixture);
  await page.goto('/');

  await page.getByLabel('URL repository GitHub').fill('https://github.com/owner/repo');
  await page.getByLabel('Commit SHA').fill(fixture.commitSha);
  await page.getByRole('button', { name: 'Cerca certificato' }).click();
  await expect(page.getByText('Metadati ricevuti')).toBeVisible();

  await page.getByRole('button', { name: 'Verifica on-chain obbligatoria' }).click();
  await expect(page.getByText('CERTIFICATO VALIDO', { exact: true })).toBeVisible();
});

const certHashButton = (page: Page) => page.getByRole('button', { name: 'Cerca per certHash' });
const verifyButton = (page: Page) => page.getByRole('button', { name: 'Verifica on-chain obbligatoria' });
const certificateDownload = (page: Page) => page.getByRole('button', { name: 'Scarica certificato' });
const sbomDownload = (page: Page) => page.getByRole('button', { name: 'Scarica SBOM' });

function mockMetadata(page: Page, fixture: Fixture, metadata: CertificateSummary = fixture.summary) {
  return page.route(`**/api/v1/certificates/*/metadata`, (route) =>
    route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(metadata) })
  );
}

async function searchByHash(page: Page, certHash: string): Promise<void> {
  await page.getByLabel('certHash del certificato').fill(certHash);
  await certHashButton(page).click();
}

async function savedFile(page: Page, button: ReturnType<typeof certificateDownload>) {
  const [download] = await Promise.all([page.waitForEvent('download'), button.press('Enter')]);
  return { name: download.suggestedFilename(), bytes: await readFile(await download.path()) };
}

test('ricerca per certHash, verifica e download dei byte verificati', async ({ page }) => {
  const fixture = createFixture();
  await mockRequesterApi(page, fixture);
  await mockMetadata(page, fixture);
  await page.addInitScript(() => {
    const urls = { created: 0, revoked: 0 };
    Object.assign(window, { urls });
    const create = URL.createObjectURL.bind(URL);
    const revoke = URL.revokeObjectURL.bind(URL);
    URL.createObjectURL = (blob) => (urls.created++, create(blob));
    URL.revokeObjectURL = (url) => (urls.revoked++, revoke(url));
  });
  const fetched: string[] = [];
  page.on('request', (request) => {
    const path = new URL(request.url()).pathname;
    if (path.startsWith(`/api/v1/certificates/${fixture.certHash}`)) fetched.push(path);
  });
  await page.goto('/');

  await searchByHash(page, ` ${fixture.certHash.toUpperCase()} `);
  await expect(page.getByText('Metadati ricevuti')).toBeVisible();
  await expect(certificateDownload(page)).toHaveCount(0);
  await verifyButton(page).click();
  await expect(page.getByText('CERTIFICATO VALIDO', { exact: true })).toBeVisible();
  const afterVerification = fetched.length;

  const certificate = await savedFile(page, certificateDownload(page));
  expect(certificate.name).toBe(`certificate-${fixture.certHash}.json`);
  expect(certificate.bytes.equals(Buffer.from(fixture.certificateBytes))).toBe(true);
  const sbom = await savedFile(page, sbomDownload(page));
  expect(sbom.name).toBe(`sbom-${fixture.sbomHash}.json`);
  expect(sbom.bytes.equals(Buffer.from(fixture.sbomBytes))).toBe(true);

  expect(fetched).toHaveLength(afterVerification);
  await expect
    .poll(() => page.evaluate(() => (window as unknown as { urls: unknown }).urls))
    .toEqual({ created: 2, revoked: 2 });

  // Modificare la ricerca elimina esito e download.
  await page.getByLabel('certHash del certificato').fill('a');
  await expect(page.getByText('CERTIFICATO VALIDO', { exact: true })).toHaveCount(0);
  await expect(page.getByText('Metadati ricevuti')).toHaveCount(0);
  await expect(certificateDownload(page)).toHaveCount(0);
  await expect(sbomDownload(page)).toHaveCount(0);
});

test('una verifica fallita non offre download', async ({ page }) => {
  const fixture = createFixture();
  fixture.certificateTuple[7] = true;
  await mockRequesterApi(page, fixture);
  await mockMetadata(page, fixture);
  await page.goto('/');

  await searchByHash(page, fixture.certHash);
  await verifyButton(page).click();
  await expect(page.getByText('CERTIFICATO NON VALIDO', { exact: true })).toBeVisible();
  await expect(certificateDownload(page)).toHaveCount(0);
  await expect(sbomDownload(page)).toHaveCount(0);
});

test('i metadati di un altro certHash sono rifiutati', async ({ page }) => {
  const fixture = createFixture();
  await mockRequesterApi(page, fixture);
  await mockMetadata(page, fixture);
  await page.goto('/');

  await searchByHash(page, 'b'.repeat(64));
  await expect(page.getByRole('alert')).toHaveText('I metadati ricevuti non corrispondono al certHash richiesto.');
  await expect(page.getByText('Metadati ricevuti', { exact: true })).toHaveCount(0);
});

test('una risposta arrivata dopo una nuova ricerca viene scartata', async ({ page }) => {
  const fixture = createFixture();
  await mockRequesterApi(page, fixture);
  let release = () => {};
  const gate = new Promise<void>((resolve) => (release = resolve));
  await page.route(`**/api/v1/certificates/${fixture.certHash}`, async (route) => {
    await gate;
    await route.fallback();
  });
  await mockMetadata(page, fixture);
  await page.goto('/');

  await searchByHash(page, fixture.certHash);
  await verifyButton(page).click();
  await page.getByLabel('certHash del certificato').fill('a');
  await expect(certHashButton(page)).toBeEnabled();
  const finished = page.waitForResponse((response) => response.url().endsWith('/rpc') && response.request().postData()!.includes(toFunctionSelector('getCertificate(bytes32)')));
  release();
  await finished;
  await page.waitForTimeout(300);
  await expect(page.getByText('CERTIFICATO VALIDO', { exact: true })).toHaveCount(0);
  await expect(certificateDownload(page)).toHaveCount(0);
});

test('con il registro a indirizzo zero non parte nessuna chiamata alla chain', async ({ page }) => {
  const fixture = createFixture();
  await mockRequesterApi(page, fixture);
  await mockMetadata(page, fixture);
  // L'indirizzo pubblico è incorporato nell'HTML: lo si azzera solo per questo test.
  await page.route('http://localhost:4173/', async (route) => {
    const response = await route.fetch();
    const body = (await response.text()).replace(`0x${'0'.repeat(39)}1`, `0x${'0'.repeat(40)}`);
    await route.fulfill({ response, body });
  });
  const chainCalls: string[] = [];
  page.on('request', (request) => {
    if (request.url().endsWith('/rpc')) chainCalls.push(request.url());
  });
  await page.goto('/');

  await searchByHash(page, fixture.certHash);
  await verifyButton(page).click();
  await expect(page.getByRole('alert')).toHaveText('Registro dei certificati non configurato.');
  expect(chainCalls).toEqual([]);
});

const otherRepoReason = 'Il certificato appartiene a un altro repository o commit.';

async function searchByRepo(page: Page, repoUrl: string, commitSha: string): Promise<void> {
  await page.getByLabel('URL repository GitHub').fill(repoUrl);
  await page.getByLabel('Commit SHA').fill(commitSha);
  await page.getByRole('button', { name: 'Cerca certificato' }).click();
}

for (const [name, claimed] of [
  ['con i suoi metadati', {}],
  ['con metadati che dichiarano il repository richiesto', { canonicalRepoUrl: 'https://github.com/owner/asked', repo: 'asked' }]
] as const) {
  test(`un certificato di un altro repository è rifiutato, ${name}`, async ({ page }) => {
    const fixture = createFixture();
    await mockRequesterApi(page, { ...fixture, summary: { ...fixture.summary, ...claimed } });
    await page.goto('/');

    await searchByRepo(page, 'https://github.com/owner/asked', fixture.commitSha);
    // La richiesta confrontata è quella della ricerca, non il contenuto attuale dei campi.
    await verifyButton(page).click();

    await expect(page.getByText('CERTIFICATO NON VALIDO', { exact: true })).toBeVisible();
    await expect(page.getByRole('listitem').filter({ hasText: otherRepoReason })).toHaveText(otherRepoReason);
    await expect(certificateDownload(page)).toHaveCount(0);
    await expect(sbomDownload(page)).toHaveCount(0);
  });
}

test('un URL non canonico del repository giusto resta valido', async ({ page }) => {
  const fixture = createFixture();
  await mockRequesterApi(page, fixture);
  await page.goto('/');

  await searchByRepo(page, 'https://GitHub.com/Owner/Repo.git/', fixture.commitSha.toUpperCase());
  await verifyButton(page).click();
  await expect(page.getByText('CERTIFICATO VALIDO', { exact: true })).toBeVisible();
  await expect(certificateDownload(page)).toBeVisible();
});

test('un URL che non è un repository GitHub ferma la ricerca senza richieste', async ({ page }) => {
  const fixture = createFixture();
  await mockRequesterApi(page, fixture);
  const lookups: string[] = [];
  page.on('request', (request) => {
    if (request.url().includes('/certificates/lookup')) lookups.push(request.url());
  });
  await page.goto('/');

  await searchByRepo(page, 'https://example.org/owner/repo', fixture.commitSha);
  await expect(page.getByRole('alert')).toHaveText(
    'Inserisci l\'URL di un repository GitHub, nel formato https://github.com/owner/repo.'
  );
  expect(lookups).toEqual([]);
});

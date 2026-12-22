import { expect, test, type Page, type Route } from '@playwright/test';
import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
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

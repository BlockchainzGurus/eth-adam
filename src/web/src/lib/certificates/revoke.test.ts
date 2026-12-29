import { afterEach, describe, expect, it, vi } from 'vitest';
import { getPasskey } from '../api/webauthn';
import { revokeWithStepUp, StepUpError } from './revoke';

vi.mock('../api/webauthn', () => ({ createPasskey: vi.fn(), getPasskey: vi.fn() }));

const certHash = 'a'.repeat(64);
const revocation = {
  certHashSha256: certHash,
  revoked: true,
  revokedAt: '2026-01-02T00:00:00Z',
  revocationReason: 'chiave compromessa',
  txHash: `0x${'1'.repeat(64)}`,
  revocationTxHash: `0x${'2'.repeat(64)}`
};
const user = { userId: 'u1', aal: 'AAL2' };

const json = (payload: unknown, status = 200) => new Response(JSON.stringify(payload), { status });
const stepUpRequired = () => json({ error: 'Serve AAL2.', code: 'STEP_UP_REQUIRED' }, 403);

// Risponde alle revoche nell'ordine dato e completa sempre lo step-up.
function stubApi(...revocations: (() => Response)[]) {
  const fetchMock = vi.fn().mockImplementation(async (path: string) => {
    if (path.endsWith('/login/begin')) return json({ ceremonyId: 'c1', options: {} });
    if (path.endsWith('/login/finish')) return json(user);
    const next = revocations.shift();
    if (!next) throw new Error(`richiesta inattesa: ${path}`);
    return next();
  });
  vi.stubGlobal('fetch', fetchMock);
  return fetchMock;
}

const paths = (fetchMock: ReturnType<typeof stubApi>) => fetchMock.mock.calls.map((call) => call[0]);
const revokePath = `/api/v1/certificates/${certHash}/revoke`;

afterEach(() => {
  vi.unstubAllGlobals();
  vi.mocked(getPasskey).mockReset();
});

describe('revokeWithStepUp', () => {
  it('revoca senza step-up quando la sessione basta', async () => {
    const fetchMock = stubApi(() => json(revocation));
    const onStepUp = vi.fn();

    await expect(revokeWithStepUp(certHash, 'chiave compromessa', onStepUp)).resolves.toEqual(revocation);

    expect(paths(fetchMock)).toEqual([revokePath]);
    expect(onStepUp).not.toHaveBeenCalled();
    expect(getPasskey).not.toHaveBeenCalled();
  });

  it('su STEP_UP_REQUIRED usa la passkey e riprova una volta', async () => {
    vi.mocked(getPasskey).mockResolvedValue({ id: 'cred' });
    const fetchMock = stubApi(stepUpRequired, () => json(revocation));
    const onStepUp = vi.fn();

    await expect(revokeWithStepUp(certHash, 'chiave compromessa', onStepUp)).resolves.toEqual(revocation);

    expect(paths(fetchMock)).toEqual([
      revokePath,
      '/api/v1/auth/webauthn/login/begin',
      '/api/v1/auth/webauthn/login/finish',
      revokePath
    ]);
    expect(onStepUp).toHaveBeenCalledExactlyOnceWith(user);
  });

  it('un secondo STEP_UP_REQUIRED è un errore, senza cicli', async () => {
    vi.mocked(getPasskey).mockResolvedValue({ id: 'cred' });
    const fetchMock = stubApi(stepUpRequired, stepUpRequired);

    await expect(revokeWithStepUp(certHash, 'motivo')).rejects.toMatchObject({
      status: 403,
      code: 'STEP_UP_REQUIRED'
    });
    expect(getPasskey).toHaveBeenCalledTimes(1);
    expect(paths(fetchMock).filter((path) => path === revokePath)).toHaveLength(2);
  });

  it('una passkey annullata non produce una seconda richiesta', async () => {
    vi.mocked(getPasskey).mockRejectedValue(new DOMException('annullato', 'NotAllowedError'));
    const fetchMock = stubApi(stepUpRequired);

    await expect(revokeWithStepUp(certHash, 'motivo')).rejects.toThrow(
      'Verifica con passkey annullata: il certificato non è stato revocato.'
    );
    expect(paths(fetchMock)).toEqual([revokePath, '/api/v1/auth/webauthn/login/begin']);
  });

  it.each([
    [
      '503 su login/begin',
      '/login/begin',
      () => json({ error: 'Non disponibile.', code: 'SERVICE_UNAVAILABLE' }, 503),
      { name: 'ApiError', status: 503 }
    ],
    [
      'rete caduta su login/finish',
      '/login/finish',
      () => {
        throw new TypeError('Failed to fetch');
      },
      { name: 'TypeError' }
    ]
  ])('step-up fallito (%s): revoca non inviata, causa conservata', async (_name, suffix, fail, cause) => {
    vi.mocked(getPasskey).mockResolvedValue({ id: 'cred' });
    const fetchMock = stubApi(stepUpRequired);
    const respond = fetchMock.getMockImplementation()!;
    fetchMock.mockImplementation(async (path: string) => (path.endsWith(suffix) ? fail() : respond(path)));

    const err = await revokeWithStepUp(certHash, 'motivo').catch((reason: unknown) => reason);

    expect(err).toBeInstanceOf(StepUpError);
    expect(err).toMatchObject({ message: 'Verifica con passkey non riuscita: il certificato non è stato revocato.', cause });
    expect(paths(fetchMock).filter((path) => path === revokePath)).toHaveLength(1);
  });

  it('un errore sul secondo tentativo resta quello del server', async () => {
    vi.mocked(getPasskey).mockResolvedValue({ id: 'cred' });
    stubApi(stepUpRequired, () => json({ error: 'Non disponibile.', code: 'SERVICE_UNAVAILABLE' }, 503));

    await expect(revokeWithStepUp(certHash, 'motivo')).rejects.toMatchObject({ name: 'ApiError', status: 503 });
  });

  it('non fa step-up per gli altri errori', async () => {
    stubApi(() => json({ error: 'Vietato.', code: 'FORBIDDEN' }, 403));

    await expect(revokeWithStepUp(certHash, 'motivo')).rejects.toMatchObject({ code: 'FORBIDDEN' });
    expect(getPasskey).not.toHaveBeenCalled();
  });
});

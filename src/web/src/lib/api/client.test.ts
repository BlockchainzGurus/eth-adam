import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  ApiError,
  cancelJob,
  confirmJob,
  downloadCertificate,
  getCertificateMetadata,
  getJob,
  listJobs,
  markNotificationRead,
  prepareJob,
  revokeCertificate
} from './client';
import { errorText } from './errors';

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { 'Content-Type': 'application/json' }
  });
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('job API client', () => {
  it('invia il PAT solo nel body di prepare e normalizza il commit', async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ jobId: 'job-12345' }));
    vi.stubGlobal('fetch', fetchMock);

    await prepareJob('https://github.com/owner/repo', 'C'.repeat(40), 'github-pat');

    const init = fetchMock.mock.calls[0][1];
    expect(JSON.parse(String(init.body))).toEqual({
      repoUrl: 'https://github.com/owner/repo',
      commitSha: 'c'.repeat(40),
      githubToken: 'github-pat'
    });
  });

  it('ripassa PAT e entrypoint DAST alla conferma', async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ jobId: 'job-12345', state: 'RUNNING' }, 202));
    vi.stubGlobal('fetch', fetchMock);

    await confirmJob('job-12345', 'C'.repeat(40), 'github-pat', 'uvicorn app:app --port 8000');

    expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/jobs/job-12345/confirm');
    expect(JSON.parse(String(fetchMock.mock.calls[0][1].body))).toEqual({
      confirmedCommitSha: 'c'.repeat(40),
      githubToken: 'github-pat',
      dastEntrypoint: 'uvicorn app:app --port 8000'
    });
  });

  it('annulla il job con un body vuoto e rifiuta SHA non validi', async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ jobId: 'job-12345', state: 'REJECTED' }));
    vi.stubGlobal('fetch', fetchMock);

    await cancelJob('job-12345');
    expect(JSON.parse(String(fetchMock.mock.calls[0][1].body))).toEqual({});

    await expect(confirmJob('job-12345', 'not-a-sha')).rejects.toThrow('40 caratteri');
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});

describe('errori API', () => {
  const unavailable = (retryAfter?: string) =>
    new Response(JSON.stringify({ error: 'Servizio occupato.', code: 'SERVICE_UNAVAILABLE' }), {
      status: 503,
      headers: retryAfter === undefined ? {} : { 'Retry-After': retryAfter }
    });

  it('ApiError riporta status, code e retryAfter', async () => {
    vi.stubGlobal('fetch', vi.fn().mockImplementation(async () => unavailable('42')));

    for (const call of [() => getJob('job-12345'), () => downloadCertificate('a'.repeat(64))]) {
      const err = await call().catch((e: unknown) => e);
      expect(err).toBeInstanceOf(ApiError);
      expect(err).toMatchObject({ status: 503, code: 'SERVICE_UNAVAILABLE', retryAfter: 42 });
    }
  });

  it.each([undefined, '0', '-3', '1.5', 'Wed, 21 Oct 2026 07:28:00 GMT'])(
    'ignora Retry-After non valido (%s)',
    async (value) => {
      vi.stubGlobal('fetch', vi.fn().mockResolvedValue(unavailable(value)));
      const err = (await getJob('job-12345').catch((e: unknown) => e)) as ApiError;
      expect(err.retryAfter).toBeUndefined();
    }
  );

  it('errorText dice quando riprovare solo su 503 con retryAfter', () => {
    expect(errorText(new ApiError('Occupato.', 503, 'SERVICE_UNAVAILABLE', 42))).toBe(
      'Occupato. Riprova tra 42 secondi.'
    );
    expect(errorText(new ApiError('Occupato.', 503, undefined, 1))).toBe('Occupato. Riprova tra 1 secondo.');
    expect(errorText(new ApiError('Occupato.', 503))).toBe('Occupato.');
    expect(errorText(new ApiError('Limite.', 429, 'RATE_LIMITED', 9))).toBe('Limite.');
    expect(errorText('boh')).toBe('Errore imprevisto');
  });
});

describe('revoca', () => {
  it('invia il motivo con una POST', async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ revoked: true }));
    vi.stubGlobal('fetch', fetchMock);

    await revokeCertificate('a'.repeat(64), 'chiave compromessa');

    const [path, init] = fetchMock.mock.calls[0];
    expect(path).toBe(`/api/v1/certificates/${'a'.repeat(64)}/revoke`);
    expect(init.method).toBe('POST');
    expect(JSON.parse(String(init.body))).toEqual({ reason: 'chiave compromessa' });
  });
});

describe('percorsi e job', () => {
  it('codifica i parametri di percorso e il cursore', async () => {
    const fetchMock = vi.fn().mockImplementation(async () => jsonResponse({ items: [] }));
    vi.stubGlobal('fetch', fetchMock);
    const hostile = 'a/../b?c';
    const encoded = encodeURIComponent(hostile);

    await getJob(hostile);
    await markNotificationRead(hostile);
    await getCertificateMetadata(hostile);
    await downloadCertificate(hostile);
    await revokeCertificate(hostile, 'motivo');
    await listJobs();
    await listJobs('x&limit=999');

    expect(fetchMock.mock.calls.map((call) => call[0])).toEqual([
      `/api/v1/jobs/${encoded}`,
      `/api/v1/notifications/${encoded}/read`,
      `/api/v1/certificates/${encoded}/metadata`,
      `/api/v1/certificates/${encoded}`,
      `/api/v1/certificates/${encoded}/revoke`,
      '/api/v1/jobs',
      '/api/v1/jobs?cursor=x%26limit%3D999'
    ]);
  });
});

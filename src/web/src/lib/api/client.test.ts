import { afterEach, describe, expect, it, vi } from 'vitest';
import { cancelJob, confirmJob, prepareJob } from './client';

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

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { isTerminal, pollJob } from './poll';

function job(state: string, retryAfter?: string): Response {
  return new Response(JSON.stringify({ jobId: 'job-12345', state }), {
    status: 200,
    headers: retryAfter === undefined ? {} : { 'Retry-After': retryAfter }
  });
}

function failure(status: number): Response {
  return new Response(JSON.stringify({ error: 'Errore.', code: 'X' }), { status });
}

const fetchMock = vi.fn();
const tick = (ms: number) => vi.advanceTimersByTimeAsync(ms);

beforeEach(() => {
  vi.useFakeTimers();
  fetchMock.mockReset();
  vi.stubGlobal('fetch', fetchMock);
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe('isTerminal', () => {
  it('riconosce i soli stati finali', () => {
    for (const state of ['CERTIFIED', 'REJECTED', 'EXPIRED', 'REVOKED']) {
      expect(isTerminal(state)).toBe(true);
    }
    for (const state of ['SUBMITTED', 'AWAITING_CONFIRMATION', 'FETCHING', 'ANALYZING', 'MONITOR_CHECK']) {
      expect(isTerminal(state)).toBe(false);
    }
  });
});

describe('pollJob', () => {
  it('segue Retry-After e usa 3 secondi se manca', async () => {
    fetchMock
      .mockResolvedValueOnce(job('FETCHING', '7'))
      .mockImplementation(async () => job('ANALYZING'));
    const onUpdate = vi.fn();
    const stop = pollJob('job-12345', onUpdate);

    await tick(0);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(onUpdate).toHaveBeenLastCalledWith(expect.objectContaining({ state: 'FETCHING' }));
    await tick(6999);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    await tick(1);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    await tick(2999);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    await tick(1);
    expect(fetchMock).toHaveBeenCalledTimes(3);
    stop();
  });

  it.each(['CERTIFIED', 'REJECTED', 'EXPIRED', 'REVOKED'])('si ferma su %s', async (state) => {
    fetchMock.mockImplementation(async () => job(state));
    const onUpdate = vi.fn();
    pollJob('job-12345', onUpdate);

    await tick(60_000);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(onUpdate).toHaveBeenCalledTimes(1);
  });

  it('stop annulla il prossimo giro', async () => {
    fetchMock.mockImplementation(async () => job('ANALYZING'));
    const stop = pollJob('job-12345', vi.fn());
    await tick(0);
    stop();
    await tick(60_000);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it.each(['risposta', 'errore'])('stop con richiesta in volo ignora la %s', async (outcome) => {
    let release: () => void = () => {};
    fetchMock.mockImplementation(
      () =>
        new Promise<Response>((resolve) => {
          release = () => resolve(outcome === 'risposta' ? job('ANALYZING') : failure(502));
        })
    );
    const onUpdate = vi.fn();
    const onError = vi.fn();
    const stop = pollJob('job-12345', onUpdate, { onError });
    await tick(0);
    stop();
    release();
    await tick(60_000);
    expect(onUpdate).not.toHaveBeenCalled();
    expect(onError).not.toHaveBeenCalled();
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('raddoppia l\'attesa sugli errori fino a 30 secondi e riparte dopo un successo', async () => {
    fetchMock.mockImplementation(async () => failure(502));
    const onError = vi.fn();
    const stop = pollJob('job-12345', vi.fn(), { onError });
    await tick(0);
    let calls = 1;
    for (const delay of [6000, 12_000, 24_000, 30_000, 30_000]) {
      await tick(delay - 1);
      expect(fetchMock).toHaveBeenCalledTimes(calls);
      await tick(1);
      expect(fetchMock).toHaveBeenCalledTimes(++calls);
    }
    expect(onError).toHaveBeenLastCalledWith(expect.objectContaining({ status: 502 }), false);

    fetchMock.mockImplementation(async () => job('ANALYZING'));
    await tick(30_000);
    calls++;
    fetchMock.mockImplementation(async () => failure(502));
    await tick(3000);
    calls++;
    await tick(6000);
    expect(fetchMock).toHaveBeenCalledTimes(++calls);
    stop();
  });

  it('riprova anche su un errore di rete', async () => {
    fetchMock.mockRejectedValueOnce(new TypeError('Failed to fetch')).mockImplementation(async () => job('CERTIFIED'));
    const onUpdate = vi.fn();
    pollJob('job-12345', onUpdate);
    await tick(6000);
    expect(onUpdate).toHaveBeenCalledTimes(1);
  });

  it.each([401, 403, 404])('si ferma su %i', async (status) => {
    fetchMock.mockImplementation(async () => failure(status));
    const onError = vi.fn();
    pollJob('job-12345', vi.fn(), { onError });
    await tick(120_000);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(onError).toHaveBeenCalledWith(expect.objectContaining({ status }), true);
  });
});

import { ApiError, getJob, type JobDetail } from '../api/client';

const DEFAULT_DELAY_MS = 3000;
const MAX_ERROR_DELAY_MS = 30_000;
const TERMINAL_STATES = new Set(['CERTIFIED', 'REJECTED', 'EXPIRED', 'REVOKED']);
// Ripetere la richiesta non può cambiare l'esito: sessione finita o job non accessibile.
const FATAL_STATUSES = new Set([401, 403, 404]);

export interface PollOptions {
  /** `stopped` è vero quando il polling non ritenterà. */
  onError?: (err: unknown, stopped: boolean) => void;
}

export function isTerminal(state: string): boolean {
  return TERMINAL_STATES.has(state);
}

/** Interroga il job finché non è in uno stato finale; restituisce la funzione che lo ferma. */
export function pollJob(
  jobId: string,
  onUpdate: (job: JobDetail) => void,
  options: PollOptions = {}
): () => void {
  let stopped = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let errorDelay = DEFAULT_DELAY_MS;

  async function tick(): Promise<void> {
    let delay: number;
    try {
      const { job, retryAfter } = await getJob(jobId);
      if (stopped) return;
      errorDelay = DEFAULT_DELAY_MS;
      onUpdate(job);
      if (isTerminal(job.state)) return;
      delay = retryAfter === undefined ? DEFAULT_DELAY_MS : retryAfter * 1000;
    } catch (err) {
      if (stopped) return;
      const fatal = err instanceof ApiError && FATAL_STATUSES.has(err.status);
      options.onError?.(err, fatal);
      if (fatal) return;
      errorDelay = Math.min(errorDelay * 2, MAX_ERROR_DELAY_MS);
      delay = errorDelay;
    }
    // onUpdate o onError possono aver chiamato stop().
    if (!stopped) timer = setTimeout(tick, delay);
  }

  void tick();
  return () => {
    stopped = true;
    clearTimeout(timer);
  };
}

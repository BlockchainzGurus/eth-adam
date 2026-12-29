import { ApiError } from './client';

export function errorText(err: unknown): string {
  if (err instanceof ApiError && err.status === 503 && err.retryAfter !== undefined) {
    const unit = err.retryAfter === 1 ? 'secondo' : 'secondi';
    return `${err.message} Riprova tra ${err.retryAfter} ${unit}.`;
  }
  return err instanceof Error ? err.message : 'Errore imprevisto';
}

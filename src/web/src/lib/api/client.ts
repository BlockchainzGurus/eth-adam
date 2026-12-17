export interface PrepareJobResult {
  jobId: string;
  canonicalRepoUrl: string;
  owner: string;
  repo: string;
  commitSha: string;
  commitMessage: string;
  committedAt: string;
  confirmationExpiresAt: string;
  state: 'AWAITING_CONFIRMATION';
}

export async function prepareJob(repoUrl: string, commitSha?: string): Promise<PrepareJobResult> {
  const body: { repoUrl: string; commitSha?: string } = { repoUrl };
  const trimmedSha = commitSha?.trim();
  if (trimmedSha) {
    body.commitSha = trimmedSha.toLowerCase();
  }

  const res = await fetch('/api/v1/jobs/prepare', {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });

  const payload = await res.json();
  if (!res.ok) {
    throw new Error(payload?.error || 'Errore nella validazione del repository');
  }
  return payload as PrepareJobResult;
}

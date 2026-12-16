export interface PrepareJobResult {
  canonicalRepoUrl: string;
  owner: string;
  repo: string;
  status: string;
}

export async function prepareJob(repoUrl: string): Promise<PrepareJobResult> {
  const res = await fetch('/api/v1/jobs/prepare', {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ repoUrl })
  });

  const payload = await res.json();
  if (!res.ok) {
    throw new Error(payload?.error || 'Errore nella validazione del repository');
  }
  return payload as PrepareJobResult;
}

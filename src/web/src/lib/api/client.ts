import {
  createPasskey,
  getPasskey,
  type JsonObject,
  type WebAuthnBeginResponse
} from './webauthn';

export interface UserProfile {
  userId: string;
  username: string;
  email: string;
  role: 'DEVELOPER' | 'REQUESTER';
  aal: 'AAL1' | 'AAL2';
  hasPasskey: boolean;
  active: boolean;
  createdAt: string;
}

export interface RegisterRequest {
  username: string;
  email: string;
  password: string;
  role: UserProfile['role'];
}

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

export interface JobSummary {
  jobId: string;
  canonicalRepoUrl: string;
  owner: string;
  repo: string;
  commitSha: string;
  state: string;
  createdAt: string;
  certHashSha256?: string;
  sbomHashSha256?: string;
  sourceDigestSha256?: string;
  expiresAt?: string;
}

export interface AnalyzerSummary {
  kind: 'SBOM' | 'SAST' | 'DAST' | 'LLM';
  engineVersion: string;
  rulesetHash: string;
  verdict: 'PASS' | 'FAIL' | 'ERROR';
  reportHashSha256: string;
  issuedAt: string;
}

export interface VendoredMatch {
  filePath: string;
  matchedLibrary: string;
  fileSha256: string;
}

export interface UnpinnedDependency {
  manifestPath: string;
  package: string;
  specifier: string;
}

export interface CVEFinding {
  vulnerabilityId: string;
  packageName: string;
  installedVersion: string;
  fixedVersion?: string;
  severity: string;
  title?: string;
}

export interface JobDetail extends JobSummary {
  commitMessage?: string;
  committedAt?: string;
  confirmationExpiresAt?: string;
  updatedAt?: string;
  txHash?: string;
  vendoredCodeDetected?: boolean;
  vendoredMatches?: VendoredMatch[];
  sbomVerdict?: 'PASS' | 'FAIL' | 'ERROR';
  unpinnedDependencies?: UnpinnedDependency[];
  cveFindings?: CVEFinding[];
  injectionDetected?: boolean;
  analyzers?: AnalyzerSummary[];
  rejectionReason?: string;
}

export interface JobListResponse {
  items: JobSummary[];
  nextCursor?: string;
}

export class ApiError extends Error {
  constructor(
    message: string,
    public readonly status: number,
    public readonly code?: string,
    public readonly retryAfter?: number
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

function textField(payload: unknown, field: 'error' | 'code'): string | undefined {
  if (payload === null || typeof payload !== 'object') return undefined;
  const value = (payload as Record<string, unknown>)[field];
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}

// Solo secondi interi positivi: la forma data HTTP non è emessa dalle nostre API.
function retryAfterSeconds(response: Response): number | undefined {
  const value = response.headers.get('Retry-After') ?? '';
  return /^[1-9][0-9]*$/.test(value) ? Number(value) : undefined;
}

function apiError(response: Response, text: string): ApiError {
  const payload = parseJson(text);
  return new ApiError(
    textField(payload, 'error') ?? `Errore HTTP ${response.status}`,
    response.status,
    textField(payload, 'code'),
    retryAfterSeconds(response)
  );
}

async function send<T>(path: string, init: RequestInit = {}): Promise<{ payload: T; response: Response }> {
  const headers = new Headers(init.headers);
  if (init.body !== undefined && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  const response = await fetch(path, {
    ...init,
    credentials: 'include',
    headers
  });
  const text = await response.text();
  if (!response.ok) {
    throw apiError(response, text);
  }
  return { payload: parseJson(text) as T, response };
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  return (await send<T>(path, init)).payload;
}

export function registerUser(input: RegisterRequest): Promise<UserProfile> {
  return request<UserProfile>('/api/v1/auth/register', {
    method: 'POST',
    body: JSON.stringify(input)
  });
}

export function loginUser(identifier: string, password: string): Promise<UserProfile> {
  return request<UserProfile>('/api/v1/auth/login', {
    method: 'POST',
    body: JSON.stringify({ identifier, password })
  });
}

export function logoutUser(): Promise<void> {
  return request<void>('/api/v1/auth/logout', { method: 'POST', body: '{}' });
}

export function getCurrentUser(): Promise<UserProfile> {
  return request<UserProfile>('/api/v1/auth/me');
}

export function beginWebAuthnRegister(label?: string): Promise<WebAuthnBeginResponse> {
  return request<WebAuthnBeginResponse>('/api/v1/auth/webauthn/register/begin', {
    method: 'POST',
    body: JSON.stringify(label ? { label } : {})
  });
}

export function finishWebAuthnRegister(
  begin: WebAuthnBeginResponse,
  credential: JsonObject,
  label?: string
): Promise<UserProfile> {
  return request<UserProfile>('/api/v1/auth/webauthn/register/finish', {
    method: 'POST',
    body: JSON.stringify({ ceremonyId: begin.ceremonyId, credential, label })
  });
}

export function beginWebAuthnLogin(identifier?: string): Promise<WebAuthnBeginResponse> {
  return request<WebAuthnBeginResponse>('/api/v1/auth/webauthn/login/begin', {
    method: 'POST',
    body: JSON.stringify(identifier ? { identifier } : {})
  });
}

export function finishWebAuthnLogin(
  begin: WebAuthnBeginResponse,
  credential: JsonObject
): Promise<UserProfile> {
  return request<UserProfile>('/api/v1/auth/webauthn/login/finish', {
    method: 'POST',
    body: JSON.stringify({ ceremonyId: begin.ceremonyId, credential })
  });
}

export async function registerPasskey(label: string): Promise<UserProfile> {
  const begin = await beginWebAuthnRegister(label);
  const credential = await createPasskey(begin);
  return finishWebAuthnRegister(begin, credential, label);
}

export async function loginWithPasskey(identifier?: string): Promise<UserProfile> {
  const begin = await beginWebAuthnLogin(identifier);
  const credential = await getPasskey(begin);
  return finishWebAuthnLogin(begin, credential);
}

export async function stepUpWithPasskey(): Promise<UserProfile> {
  const begin = await beginWebAuthnLogin();
  const credential = await getPasskey(begin);
  return finishWebAuthnLogin(begin, credential);
}

export async function prepareJob(
  repoUrl: string,
  commitSha?: string,
  githubToken?: string
): Promise<PrepareJobResult> {
  const body: { repoUrl: string; commitSha?: string; githubToken?: string } = { repoUrl };
  const trimmedSha = commitSha?.trim();
  if (trimmedSha) {
    body.commitSha = trimmedSha.toLowerCase();
  }
  // Il PAT viaggia solo nel body HTTPS in RAM e non viene mai persistito.
  if (githubToken) {
    body.githubToken = githubToken;
  }
  return request<PrepareJobResult>('/api/v1/jobs/prepare', {
    method: 'POST',
    body: JSON.stringify(body)
  });
}

export function confirmJob(
  jobId: string,
  confirmedCommitSha: string,
  githubToken?: string,
  dastEntrypoint?: string
): Promise<JobSummary> {
  const commit = confirmedCommitSha.trim().toLowerCase();
  if (!/^[0-9a-f]{40}$/.test(commit)) {
    return Promise.reject(new Error('Conferma un commit SHA di 40 caratteri esadecimali'));
  }
  const body: {
    confirmedCommitSha: string;
    githubToken?: string;
    dastEntrypoint?: string;
  } = { confirmedCommitSha: commit };
  // Per i repository privati il token va ripassato: prepare non lo persiste.
  if (githubToken) {
    body.githubToken = githubToken;
  }
  if (dastEntrypoint?.trim()) {
    body.dastEntrypoint = dastEntrypoint.trim();
  }
  return request<JobSummary>(`/api/v1/jobs/${encodeURIComponent(jobId)}/confirm`, {
    method: 'POST',
    body: JSON.stringify(body)
  });
}

export function cancelJob(jobId: string): Promise<JobSummary> {
  return request<JobSummary>(`/api/v1/jobs/${encodeURIComponent(jobId)}/cancel`, {
    method: 'POST',
    body: '{}'
  });
}

export function listJobs(cursor?: string): Promise<JobListResponse> {
  const query = cursor ? `?${new URLSearchParams({ cursor }).toString()}` : '';
  return request<JobListResponse>(`/api/v1/jobs${query}`);
}

export async function getJob(jobId: string): Promise<{ job: JobDetail; retryAfter?: number }> {
  const { payload, response } = await send<JobDetail>(`/api/v1/jobs/${encodeURIComponent(jobId)}`);
  return { job: payload, retryAfter: retryAfterSeconds(response) };
}

export interface DeveloperNotification {
  id: string;
  userId: string;
  certHashSha256: string;
  owner: string;
  repo: string;
  commitSha: string;
  reason: string;
  read: boolean;
  createdAt: string;
  readAt?: string;
}

export interface CertificateSummary {
  certHashSha256: string;
  sbomHashSha256: string;
  canonicalRepoUrl: string;
  owner: string;
  repo: string;
  commitSha: string;
  sourceDigestSha256: string;
  vendoredCodeDetected: boolean;
  overallVerdict: 'PASS' | 'FAIL' | 'ERROR';
  issuedAt: string;
  expiresAt: string;
  revoked: boolean;
  revokedAt?: string;
  revocationReason?: string;
  txHash?: string;
  revocationTxHash?: string;
  needsReverification: boolean;
  reverificationReason?: string;
}

export interface RevokeResult {
  certHashSha256: string;
  revoked: boolean;
  revokedAt: string;
  revocationReason: string;
  txHash: string;
  revocationTxHash: string;
}

export interface NotificationListResponse {
  items: DeveloperNotification[];
}

export interface CertificateListResponse {
  items: CertificateSummary[];
  nextCursor?: string;
}

export interface ArtifactDownload {
  bytes: Uint8Array;
  contentSha256?: string;
}

export async function listNotifications(onlyUnread = false): Promise<DeveloperNotification[]> {
  const query = onlyUnread ? '?onlyUnread=true' : '';
  const response = await request<NotificationListResponse>(`/api/v1/notifications${query}`);
  return response.items;
}

export function markNotificationRead(notificationId: string): Promise<DeveloperNotification> {
  return request<DeveloperNotification>(`/api/v1/notifications/${encodeURIComponent(notificationId)}/read`, {
    method: 'POST',
    body: '{}'
  });
}

export async function listCertificates(): Promise<CertificateSummary[]> {
  const response = await request<CertificateListResponse>('/api/v1/certificates');
  return response.items;
}

export function lookupCertificate(repoUrl: string, commitSha: string): Promise<CertificateSummary> {
  const query = new URLSearchParams({ repoUrl, commitSha });
  return request<CertificateSummary>(`/api/v1/certificates/lookup?${query.toString()}`);
}

export function getCertificateMetadata(certHash: string): Promise<CertificateSummary> {
  return request<CertificateSummary>(`/api/v1/certificates/${encodeURIComponent(certHash)}/metadata`);
}

export function revokeCertificate(certHash: string, reason: string): Promise<RevokeResult> {
  return request<RevokeResult>(`/api/v1/certificates/${encodeURIComponent(certHash)}/revoke`, {
    method: 'POST',
    body: JSON.stringify({ reason })
  });
}

async function downloadArtifact(path: string): Promise<ArtifactDownload> {
  const response = await fetch(path, { credentials: 'include' });
  if (!response.ok) {
    throw apiError(response, await response.text());
  }
  return {
    bytes: new Uint8Array(await response.arrayBuffer()),
    contentSha256: response.headers.get('X-Content-SHA256') ?? undefined
  };
}

export function downloadCertificate(certHash: string): Promise<ArtifactDownload> {
  return downloadArtifact(`/api/v1/certificates/${encodeURIComponent(certHash)}`);
}

export function downloadCertificateSBOM(certHash: string): Promise<ArtifactDownload> {
  return downloadArtifact(`/api/v1/certificates/${encodeURIComponent(certHash)}/sbom`);
}

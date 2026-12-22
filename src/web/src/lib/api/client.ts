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

export class ApiError extends Error {
  constructor(
    message: string,
    public readonly status: number
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

function errorMessage(payload: unknown, fallback: string): string {
  if (payload !== null && typeof payload === 'object' && 'error' in payload) {
    const message = (payload as { error?: unknown }).error;
    if (typeof message === 'string' && message.length > 0) {
      return message;
    }
  }
  return fallback;
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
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
  let payload: unknown = undefined;
  if (text.length > 0) {
    try {
      payload = JSON.parse(text);
    } catch {
      payload = undefined;
    }
  }
  if (!response.ok) {
    throw new ApiError(errorMessage(payload, `Errore HTTP ${response.status}`), response.status);
  }
  return payload as T;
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

export async function prepareJob(repoUrl: string, commitSha?: string): Promise<PrepareJobResult> {
  const body: { repoUrl: string; commitSha?: string } = { repoUrl };
  const trimmedSha = commitSha?.trim();
  if (trimmedSha) {
    body.commitSha = trimmedSha.toLowerCase();
  }
  return request<PrepareJobResult>('/api/v1/jobs/prepare', {
    method: 'POST',
    body: JSON.stringify(body)
  });
}

export type JsonObject = Record<string, unknown>;

export interface WebAuthnBeginResponse {
  ceremonyId: string;
  options: JsonObject;
}

function asObject(value: unknown): JsonObject | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as JsonObject)
    : null;
}

export function base64UrlToArrayBuffer(value: string): ArrayBuffer {
  const base64 = value.replace(/-/g, '+').replace(/_/g, '/');
  const padded = base64.padEnd(Math.ceil(base64.length / 4) * 4, '=');
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes.buffer;
}

export function arrayBufferToBase64Url(value: ArrayBuffer): string {
  const bytes = new Uint8Array(value);
  let binary = '';
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function requiredString(object: JsonObject, key: string): string {
  const value = object[key];
  if (typeof value !== 'string' || value.length === 0) {
    throw new Error(`Opzione WebAuthn mancante: ${key}`);
  }
  return value;
}

function transformDescriptors(value: unknown): unknown {
  if (!Array.isArray(value)) {
    return value;
  }
  return value.map((entry) => {
    const descriptor = asObject(entry);
    if (!descriptor) {
      return entry;
    }
    return {
      ...descriptor,
      id: base64UrlToArrayBuffer(requiredString(descriptor, 'id'))
    };
  });
}

export function creationOptions(options: JsonObject): CredentialCreationOptions {
  const wrapper = asObject(options.publicKey) ?? options;
  const publicKey: JsonObject = {
    ...wrapper,
    challenge: base64UrlToArrayBuffer(requiredString(wrapper, 'challenge'))
  };
  const user = asObject(wrapper.user);
  if (!user) {
    throw new Error('Opzione WebAuthn user mancante');
  }
  publicKey.user = {
    ...user,
    id: base64UrlToArrayBuffer(requiredString(user, 'id'))
  };
  if (wrapper.excludeCredentials !== undefined) {
    publicKey.excludeCredentials = transformDescriptors(wrapper.excludeCredentials);
  }

  const result: CredentialCreationOptions & { mediation?: CredentialMediationRequirement } = {
    publicKey: publicKey as unknown as PublicKeyCredentialCreationOptions
  };
  if (typeof options.mediation === 'string') {
    result.mediation = options.mediation as CredentialMediationRequirement;
  }
  return result;
}

export function requestOptions(options: JsonObject): CredentialRequestOptions {
  const wrapper = asObject(options.publicKey) ?? options;
  const publicKey: JsonObject = {
    ...wrapper,
    challenge: base64UrlToArrayBuffer(requiredString(wrapper, 'challenge'))
  };
  if (wrapper.allowCredentials !== undefined) {
    publicKey.allowCredentials = transformDescriptors(wrapper.allowCredentials);
  }

  const result: CredentialRequestOptions = {
    publicKey: publicKey as unknown as PublicKeyCredentialRequestOptions
  };
  if (typeof options.mediation === 'string') {
    result.mediation = options.mediation as CredentialMediationRequirement;
  }
  return result;
}

export function credentialToJSON(credential: PublicKeyCredential): JsonObject {
  const response: JsonObject = {
    clientDataJSON: arrayBufferToBase64Url(credential.response.clientDataJSON)
  };

  if ('attestationObject' in credential.response) {
    const attestation = credential.response as AuthenticatorAttestationResponse;
    response.attestationObject = arrayBufferToBase64Url(attestation.attestationObject);
  } else {
    const assertion = credential.response as AuthenticatorAssertionResponse;
    response.authenticatorData = arrayBufferToBase64Url(assertion.authenticatorData);
    response.signature = arrayBufferToBase64Url(assertion.signature);
    if (assertion.userHandle) {
      response.userHandle = arrayBufferToBase64Url(assertion.userHandle);
    }
  }

  const result: JsonObject = {
    id: credential.id,
    rawId: arrayBufferToBase64Url(credential.rawId),
    type: credential.type,
    response
  };
  if (credential.authenticatorAttachment) {
    result.authenticatorAttachment = credential.authenticatorAttachment;
  }
  return result;
}

export async function createPasskey(begin: WebAuthnBeginResponse): Promise<JsonObject> {
  if (!navigator.credentials) {
    throw new Error('WebAuthn nonsupportato da questo browser');
  }
  const credential = await navigator.credentials.create(creationOptions(begin.options));
  if (!(credential instanceof PublicKeyCredential)) {
    throw new Error('Registrazione Passkey annullata o non completata');
  }
  return credentialToJSON(credential);
}

export async function getPasskey(begin: WebAuthnBeginResponse): Promise<JsonObject> {
  if (!navigator.credentials) {
    throw new Error('WebAuthn nonsupportato da questo browser');
  }
  const credential = await navigator.credentials.get(requestOptions(begin.options));
  if (!(credential instanceof PublicKeyCredential)) {
    throw new Error('Accesso Passkey annullato o non completato');
  }
  return credentialToJSON(credential);
}

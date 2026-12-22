import { describe, expect, it } from 'vitest';
import {
  arrayBufferToBase64Url,
  base64UrlToArrayBuffer,
  creationOptions,
  credentialToJSON,
  requestOptions
} from './webauthn';

describe('WebAuthn JSON conversion', () => {
  it('converte base64url senza padding in ArrayBuffer e viceversa', () => {
    const buffer = base64UrlToArrayBuffer('AQID');
    expect(Array.from(new Uint8Array(buffer))).toEqual([1, 2, 3]);
    expect(arrayBufferToBase64Url(buffer)).toBe('AQID');
  });

  it('converte challenge, user e credential descriptor per la registrazione', () => {
    const options = creationOptions({
      publicKey: {
        challenge: 'AQID',
        user: { id: 'BAUG', name: 'alice' },
        excludeCredentials: [{ id: 'Bwg' }]
      }
    });
    expect(Array.from(new Uint8Array(options.publicKey!.challenge as ArrayBuffer))).toEqual([1, 2, 3]);
    expect(Array.from(new Uint8Array(options.publicKey!.user.id as ArrayBuffer))).toEqual([4, 5, 6]);
    const excluded = options.publicKey!.excludeCredentials?.[0];
    expect(excluded).toBeDefined();
    expect(Array.from(new Uint8Array(excluded?.id as ArrayBuffer))).toEqual([7, 8]);
  });

  it('converte allowCredentials per il login', () => {
    const options = requestOptions({
      publicKey: { challenge: 'AQID', allowCredentials: [{ id: 'Bwg' }] }
    });
    const allowed = options.publicKey!.allowCredentials?.[0];
    expect(Array.from(new Uint8Array(allowed?.id as ArrayBuffer))).toEqual([7, 8]);
  });

  it('serializza la risposta di attestation senza esporre ArrayBuffer', () => {
    const bytes = new Uint8Array([1, 2, 3]).buffer;
    const credential = {
      id: 'credential-id',
      rawId: bytes,
      type: 'public-key',
      response: { clientDataJSON: bytes, attestationObject: bytes }
    } as unknown as PublicKeyCredential;
    expect(credentialToJSON(credential)).toEqual({
      id: 'credential-id',
      rawId: 'AQID',
      type: 'public-key',
      response: { clientDataJSON: 'AQID', attestationObject: 'AQID' }
    });
  });
});

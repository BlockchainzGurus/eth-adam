import {
  ApiError,
  revokeCertificate,
  stepUpWithPasskey,
  type RevokeResult,
  type UserProfile
} from '../api/client';

/**
 * Revoca e, se il server chiede AAL2, esegue un solo step-up con passkey e un solo nuovo tentativo.
 * `onStepUp` è chiamata appena la sessione sale ad AAL2, anche se poi il nuovo tentativo fallisce.
 */
export async function revokeWithStepUp(
  certHash: string,
  reason: string,
  onStepUp?: (user: UserProfile) => void
): Promise<RevokeResult> {
  try {
    return await revokeCertificate(certHash, reason);
  } catch (err) {
    if (!(err instanceof ApiError && err.status === 403 && err.code === 'STEP_UP_REQUIRED')) throw err;
  }
  let user: UserProfile;
  try {
    user = await stepUpWithPasskey();
  } catch (err) {
    if (err instanceof Error && err.name === 'NotAllowedError') {
      throw new Error('Verifica con passkey annullata: il certificato non è stato revocato.');
    }
    throw err;
  }
  onStepUp?.(user);
  return revokeCertificate(certHash, reason);
}

import type { CertificateSummary } from '../api/client';
import type { OnChainVerificationResult } from './verify';

export interface VerificationAssessment {
  result: OnChainVerificationResult;
  valid: boolean;
  reasons: string[];
}

function checkHeader(
  label: string,
  localHash: string,
  header: string | undefined,
  reasons: string[]
): void {
  if (!header) {
    reasons.push(`${label}: header X-Content-SHA256 mancante`);
    return;
  }
  if (!/^[0-9a-f]{64}$/i.test(header) || localHash.slice(2).toLowerCase() !== header.toLowerCase()) {
    reasons.push(`${label}: digest locale diverso dall'header di download`);
  }
}

export function assessCertificate(
  certificate: CertificateSummary,
  result: OnChainVerificationResult,
  certificateHeader: string | undefined,
  sbomHeader: string | undefined,
  now = BigInt(Math.floor(Date.now() / 1000))
): VerificationAssessment {
  const reasons: string[] = [];
  if (!result.exists) reasons.push('Certificato non presente on-chain');
  if (!result.valid) reasons.push('Almeno un binding o hash on-chain non corrisponde');
  if (result.revoked) reasons.push('Certificato revocato');
  if (certificate.revoked) reasons.push('Certificato revocato nei metadati');
  if (certificate.revoked !== result.revoked) reasons.push('Stato di revoca non coerente tra metadati e chain');
  if (result.expiresAt <= now) reasons.push('Certificato scaduto');

  if (certificate.certHashSha256.toLowerCase() !== result.localCertHash.slice(2).toLowerCase()) {
    reasons.push('Il certHash dei metadati non coincide con il documento scaricato');
  }
  if (certificate.sbomHashSha256.toLowerCase() !== result.localSbomHash.slice(2).toLowerCase()) {
    reasons.push('Lo SBOM hash dei metadati non coincide con la SBOM scaricata');
  }
  const expectedCommit = `0x${certificate.commitSha.padStart(64, '0')}`;
  if (expectedCommit.toLowerCase() !== result.localCommitHash.toLowerCase()) {
    reasons.push('Il commit dei metadati non coincide con il CertificateDocument');
  }
  if (certificate.sourceDigestSha256.toLowerCase() !== result.localSourceDigest.slice(2).toLowerCase()) {
    reasons.push('Il sourceDigest dei metadati non coincide con il documento');
  }

  checkHeader('Certificate', result.localCertHash, certificateHeader, reasons);
  checkHeader('SBOM', result.localSbomHash, sbomHeader, reasons);

  return {
    result,
    valid: reasons.length === 0 && result.valid && !result.revoked && result.expiresAt > now,
    reasons
  };
}

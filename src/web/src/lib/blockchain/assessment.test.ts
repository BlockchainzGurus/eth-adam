import { describe, expect, it } from 'vitest';
import type { CertificateSummary } from '../api/client';
import { assessCertificate } from './assessment';
import type { OnChainVerificationResult } from './verify';

const certHash = 'a'.repeat(64);
const sbomHash = 'b'.repeat(64);
const commitSha = 'c'.repeat(40);
const sourceDigest = 'd'.repeat(64);

const certificate: CertificateSummary = {
  certHashSha256: certHash,
  sbomHashSha256: sbomHash,
  canonicalRepoUrl: 'https://github.com/owner/repo',
  owner: 'owner',
  repo: 'repo',
  commitSha,
  sourceDigestSha256: sourceDigest,
  vendoredCodeDetected: false,
  overallVerdict: 'PASS',
  issuedAt: '2026-01-01T00:00:00Z',
  expiresAt: '2026-04-01T00:00:00Z',
  revoked: false,
  needsReverification: false
};

function result(overrides: Partial<OnChainVerificationResult> = {}): OnChainVerificationResult {
  return {
    valid: true,
    exists: true,
    localCertHash: `0x${certHash}`,
    localSbomHash: `0x${sbomHash}`,
    localCommitHash: `0x${commitSha.padStart(64, '0')}`,
    localSourceDigest: `0x${sourceDigest}`,
    onChainSbomMatches: true,
    onChainCommitMatches: true,
    onChainSourceDigestMatches: true,
    revoked: false,
    expiresAt: 2_000_000_000n,
    ...overrides
  };
}

function assess(
  overrides: Partial<OnChainVerificationResult> = {},
  certificateHeader: string | undefined = certHash,
  sbomHeader: string | undefined = sbomHash
) {
  return assessCertificate(certificate, result(overrides), certificateHeader, sbomHeader, 1_000_000_000n);
}

describe('assessCertificate', () => {
  it('accetta un certificato con tutti i binding e gli header corretti', () => {
    const assessment = assess();
    expect(assessment.valid).toBe(true);
    expect(assessment.reasons).toEqual([]);
  });

  it('rifiuta un certificato revocato o scaduto', () => {
    expect(assess({ revoked: true }).valid).toBe(false);
    const expired = assess({ expiresAt: 999_999_999n });
    expect(expired.valid).toBe(false);
    expect(expired.reasons.join(' ')).toContain('scaduto');
  });

  it('rifiuta metadati revocati anche se la chain risulta diversa', () => {
    const assessment = assessCertificate(
      { ...certificate, revoked: true },
      result(),
      certHash,
      sbomHash,
      1_000_000_000n
    );
    expect(assessment.valid).toBe(false);
    expect(assessment.reasons.join(' ')).toContain('revoca');
  });

  it('rifiuta header mancanti o non coincidenti', () => {
    const missing = assessCertificate(certificate, result(), undefined, sbomHash, 1_000_000_000n);
    expect(missing.valid).toBe(false);
    const mismatch = assess({}, '0'.repeat(64), sbomHash);
    expect(mismatch.valid).toBe(false);
    expect(mismatch.reasons.join(' ')).toContain('header');
  });

  it('rifiuta metadati che non corrispondono ai byte scaricati', () => {
    const assessment = assessCertificate(
      { ...certificate, certHashSha256: 'e'.repeat(64) },
      result(),
      certHash,
      sbomHash,
      1_000_000_000n
    );
    expect(assessment.valid).toBe(false);
    expect(assessment.reasons.join(' ')).toContain('certHash');
  });
});

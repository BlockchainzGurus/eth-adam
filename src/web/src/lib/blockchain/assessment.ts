import type { CertificateSummary } from '../api/client';
import type { OnChainVerificationResult } from './verify';

export interface VerificationAssessment {
  result: OnChainVerificationResult;
  valid: boolean;
  reasons: string[];
}

export interface GitHubRepo {
  owner: string;
  repo: string;
}

/** Repository e commit chiesti dall'utente, con i byte del certificato verificato on-chain. */
export interface RequestedSource {
  repo: GitHubRepo;
  commitSha: string;
  certificateBytes: Uint8Array;
}

const GITHUB_SEGMENT_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;

// Stesse regole di CanonicalizeGitHubRepoURL (src/services/pkg/validate). Non usa `URL`, che
// accetterebbe forme rifiutate dal backend, come la porta esplicita o i segmenti `..`.
export function parseGitHubRepo(raw: string): GitHubRepo | null {
  const path = /^https:\/\/github\.com(\/[^?#]*)$/i.exec(raw.trim())?.[1];
  const parts = path?.replace(/^\/+|\/+$/g, '').split('/');
  if (parts?.length !== 2) return null;
  const owner = parts[0];
  const repo = parts[1].replace(/\.git$/, '');
  return GITHUB_SEGMENT_RE.test(owner) && GITHUB_SEGMENT_RE.test(repo) ? { owner, repo } : null;
}

// I nomi GitHub non distinguono le maiuscole. Un campo assente o malformato conta come diverso.
function matchesRequest({ repo, commitSha, certificateBytes }: RequestedSource): boolean {
  try {
    const document = JSON.parse(new TextDecoder().decode(certificateBytes)) as {
      canonicalRepoUrl?: unknown;
      commitSha?: unknown;
    } | null;
    if (typeof document?.canonicalRepoUrl !== 'string') return false;
    const certified = parseGitHubRepo(document.canonicalRepoUrl);
    return (
      certified !== null &&
      certified.owner.toLowerCase() === repo.owner.toLowerCase() &&
      certified.repo.toLowerCase() === repo.repo.toLowerCase() &&
      document.commitSha === commitSha
    );
  } catch {
    return false;
  }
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
  now = BigInt(Math.floor(Date.now() / 1000)),
  requested?: RequestedSource
): VerificationAssessment {
  const reasons: string[] = [];
  if (requested && !matchesRequest(requested)) {
    reasons.push('Il certificato appartiene a un altro repository o commit.');
  }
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

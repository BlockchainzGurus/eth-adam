import { createPublicClient, http, parseAbi, type Address, type Hex } from 'viem';

const REGISTRY_ABI = parseAbi([
  'function isValid(bytes32 certHash) view returns (bool)',
  'function getCertificate(bytes32 certHash) view returns ((bytes32 certHash, bytes32 sbomHash, bytes32 commitHash, bytes32 sourceDigest, address issuer, uint64 issuedAt, uint64 expiresAt, bool revoked, bool exists))'
]);

const ZERO_BYTES32: Hex = '0x0000000000000000000000000000000000000000000000000000000000000000';
const COMMIT_SHA_RE = /^[0-9a-f]{40}$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

export interface OnChainVerificationResult {
  valid: boolean;
  exists: boolean;
  localCertHash: Hex;
  localSbomHash: Hex;
  localCommitHash: Hex;
  localSourceDigest: Hex;
  onChainSbomMatches: boolean;
  onChainCommitMatches: boolean;
  onChainSourceDigestMatches: boolean;
  revoked: boolean;
  expiresAt: bigint;
}

async function sha256Hex(bytes: Uint8Array): Promise<Hex> {
  const buf = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
  const digest = await crypto.subtle.digest('SHA-256', buf);
  const hex = Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  return `0x${hex}`;
}

function extractCertificateBindings(certificateBytes: Uint8Array): {
  docFieldsValid: boolean;
  localCommitHash: Hex;
  localSourceDigest: Hex;
} {
  try {
    const parsed = JSON.parse(new TextDecoder().decode(certificateBytes)) as {
      commitSha?: unknown;
      sourceDigestSha256?: unknown;
    };
    const commitSha = typeof parsed.commitSha === 'string' ? parsed.commitSha : '';
    const sourceDigest = typeof parsed.sourceDigestSha256 === 'string' ? parsed.sourceDigestSha256 : '';

    const commitValid = COMMIT_SHA_RE.test(commitSha);
    const sourceValid = SHA256_HEX_RE.test(sourceDigest);

    return {
      docFieldsValid: commitValid && sourceValid,
      localCommitHash: commitValid ? (`0x${commitSha.padStart(64, '0')}` as Hex) : ZERO_BYTES32,
      localSourceDigest: sourceValid ? (`0x${sourceDigest}` as Hex) : ZERO_BYTES32
    };
  } catch {
    return {
      docFieldsValid: false,
      localCommitHash: ZERO_BYTES32,
      localSourceDigest: ZERO_BYTES32
    };
  }
}

/**
 * Verifica indipendente lato browser (AC-EXT-SBOM-01, AC-INT-CODE-02, MC-CLU-CERT-01, MC-CLU-CERT-02):
 * calcola localmente SHA-256 di certificato e SBOM, estrae commitSha e sourceDigestSha256
 * e interroga direttamente Besu via /rpc read-only.
 */
export async function verifyArtifactsOnChain(params: {
  rpcUrl: string;
  registryAddress: Address;
  certificateBytes: Uint8Array;
  sbomBytes: Uint8Array;
}): Promise<OnChainVerificationResult> {
  const [localCertHash, localSbomHash] = await Promise.all([
    sha256Hex(params.certificateBytes),
    sha256Hex(params.sbomBytes)
  ]);
  const { docFieldsValid, localCommitHash, localSourceDigest } = extractCertificateBindings(params.certificateBytes);

  const client = createPublicClient({
    transport: http(params.rpcUrl)
  });

  const validOnChain = await client.readContract({
    address: params.registryAddress,
    abi: REGISTRY_ABI,
    functionName: 'isValid',
    args: [localCertHash]
  });

  let record:
    | {
        certHash: Hex;
        sbomHash: Hex;
        commitHash: Hex;
        sourceDigest: Hex;
        issuer: Address;
        issuedAt: bigint;
        expiresAt: bigint;
        revoked: boolean;
        exists: boolean;
      }
    | null = null;

  try {
    record = await client.readContract({
      address: params.registryAddress,
      abi: REGISTRY_ABI,
      functionName: 'getCertificate',
      args: [localCertHash]
    });
  } catch {
    // CertificateRegistry.getCertificate() fa revert CertificateNotFound se assente on-chain.
    record = null;
  }

  if (!record || !record.exists) {
    return {
      valid: false,
      exists: false,
      localCertHash,
      localSbomHash,
      localCommitHash,
      localSourceDigest,
      onChainSbomMatches: false,
      onChainCommitMatches: false,
      onChainSourceDigestMatches: false,
      revoked: false,
      expiresAt: 0n
    };
  }

  const onChainSbomMatches = record.sbomHash.toLowerCase() === localSbomHash.toLowerCase();
  const onChainCommitMatches = record.commitHash.toLowerCase() === localCommitHash.toLowerCase();
  const onChainSourceDigestMatches = record.sourceDigest.toLowerCase() === localSourceDigest.toLowerCase();

  return {
    valid:
      docFieldsValid &&
      Boolean(validOnChain) &&
      onChainSbomMatches &&
      onChainCommitMatches &&
      onChainSourceDigestMatches,
    exists: true,
    localCertHash,
    localSbomHash,
    localCommitHash,
    localSourceDigest,
    onChainSbomMatches,
    onChainCommitMatches,
    onChainSourceDigestMatches,
    revoked: record.revoked,
    expiresAt: record.expiresAt
  };
}

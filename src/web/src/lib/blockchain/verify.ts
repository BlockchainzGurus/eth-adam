import { createPublicClient, http, parseAbi, type Address, type Hex } from 'viem';

const REGISTRY_ABI = parseAbi([
  'function isValid(bytes32 certHash) view returns (bool)',
  'function getCertificate(bytes32 certHash) view returns ((bytes32 certHash, bytes32 sbomHash, bytes32 commitHash, address issuer, uint64 issuedAt, uint64 expiresAt, bool revoked, bool exists))'
]);

export interface OnChainVerificationResult {
  valid: boolean;
  localCertHash: Hex;
  localSbomHash: Hex;
  onChainSbomMatches: boolean;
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

/**
 * Verifica indipendente lato browser (AC-EXT-SBOM-01, MC-CLU-CERT-01, MC-CLU-CERT-02):
 * calcola localmente SHA-256 di certificato e SBOM e interroga direttamente Besu via RPC.
 */
export async function verifyArtifactsOnChain(params: {
  rpcUrl: string;
  registryAddress: Address;
  certificateBytes: Uint8Array;
  sbomBytes: Uint8Array;
}): Promise<OnChainVerificationResult> {
  const localCertHash = await sha256Hex(params.certificateBytes);
  const localSbomHash = await sha256Hex(params.sbomBytes);

  const client = createPublicClient({
    transport: http(params.rpcUrl)
  });

  const [valid, record] = await Promise.all([
    client.readContract({
      address: params.registryAddress,
      abi: REGISTRY_ABI,
      functionName: 'isValid',
      args: [localCertHash]
    }),
    client.readContract({
      address: params.registryAddress,
      abi: REGISTRY_ABI,
      functionName: 'getCertificate',
      args: [localCertHash]
    })
  ]);

  const onChainSbomMatches = record.sbomHash.toLowerCase() === localSbomHash.toLowerCase();

  return {
    valid: Boolean(valid) && onChainSbomMatches,
    localCertHash,
    localSbomHash,
    onChainSbomMatches,
    revoked: record.revoked,
    expiresAt: record.expiresAt
  };
}

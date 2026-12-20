// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {IZKVerifier} from "../interfaces/IZKVerifier.sol";

/// @title TLSNotaryZKTLSAdapter
/// @author eth-adam
/// @notice Adapter IZKVerifier per la verifica on-chain su Hyperledger Besu degli header canonici
///         firmati dal Notary ufficiale `tlsnotary/tlsn` (`notary-server:v0.1.0-alpha.12`).
/// @dev Verifica la firma secp256k1 su `sha256(headerBytes)` (precompilato EVM `0x02`, senza prefisso
///      EIP-191) e la prova di inclusione Merkle della foglia legata al dominio verso la `merkleRoot`
///      estratta dall'header BCS da 54 byte.
contract TLSNotaryZKTLSAdapter is IZKVerifier {
    /// @notice Errore emesso se l'indirizzo del Notary MPC-TLS è nullo.
    error ZeroNotaryAddress();

    /// @notice Tag di dominio per evitare firme cross-protocollo o cross-versione.
    bytes32 public constant DOMAIN_TAG = keccak256("eth-adam:tlsnotary:v1");

    /// @notice Lunghezza esatta dell'header canonico BCS (`bcs::to_bytes(&header)`) in TLSNotary v0.1.0-alpha.12.
    uint256 public constant HEADER_LENGTH = 54;

    /// @notice Lunghezza esatta della firma ECDSA secp256k1 concatenata `(r, s, v)` con `v ∈ {27, 28}`.
    uint256 public constant SIGNATURE_LENGTH = 65;

    /// @notice Profondità massima ammessa per la prova Merkle (limite anti-DoS sul consumo di gas).
    uint256 public constant MAX_MERKLE_DEPTH = 32;

    /// @notice Identificativo `HashAlgId` TLSNotary per SHA-256 (precompilato EVM `0x02`).
    uint8 public constant HASH_ALG_SHA256 = 0x01;

    /// @notice Identificativo `HashAlgId` TLSNotary per Keccak-256 (opcode nativo EVM).
    uint8 public constant HASH_ALG_KECCAK256 = 0x03;

    /// @notice Prefisso di lunghezza ULEB128 BCS atteso per digest a 32 byte (`0x20`).
    uint8 public constant DIGEST_LENGTH_BYTE = 0x20;

    /// @notice Indirizzo ECDSA/secp256k1 immutabile del Notary ufficiale (`ZK_NOTARY_ADDRESS`).
    address public immutable NOTARY_SIGNER;

    /// @notice Inizializza l'adapter vincolandolo al firmatario `notarySigner`.
    /// @param notarySigner Indirizzo pubblico Ethereum corrispondente alla chiave secp256k1 del Notary.
    constructor(address notarySigner) {
        if (notarySigner == address(0)) revert ZeroNotaryAddress();
        NOTARY_SIGNER = notarySigner;
    }

    /// @inheritdoc IZKVerifier
    /// @dev `proof` è l'ABI-encoding di `(bytes headerBytes, bytes signature, bytes32[] merkleProof, uint256 leafIndex)`:
    ///      - `headerBytes` (54 byte BCS):
    ///        - `[0..16]`: `id` (`Uid`, 16 byte)
    ///        - `[16..20]`: `version` (`u32` little-endian, deve essere `0x00000000`)
    ///        - `[20]`: `root.alg` (`0x01` SHA-256 oppure `0x03` Keccak-256; altri valori come BLAKE3 `0x02` rifiutati)
    ///        - `[21]`: lunghezza digest ULEB128 (`0x20`)
    ///        - `[22..54]`: `bytes32 merkleRoot` (non nulla)
    ///      - `signature` (65 byte): firma secp256k1 su `sha256(headerBytes)` con low-S verificato via OZ `ECDSA.tryRecover`.
    ///      - `merkleProof` (`<= 32` elementi) e `leafIndex` (`0` se profondità `0`, altrimenti `< 2^depth`).
    ///      `publicInputs` è l'envelope ABI prodotto da `CertificateRegistry`:
    ///      `(bytes32 certHash, bytes32 sbomHash, bytes32 commitHash, bytes32 sourceDigest, bytes verifierInputs)`
    ///      dove `verifierInputs` è l'ABI-encoding di `(bytes32 transcriptCommitment)` (32 byte, non nullo).
    ///      La foglia vincolata al dominio usa sempre `keccak256(abi.encode(DOMAIN_TAG, block.chainid, certHash,
    ///      sbomHash, commitHash, sourceDigest, transcriptCommitment))` mentre i nodi interni dell'albero Merkle
    ///      usano la funzione di hash dichiarata nell'header (`HASH_ALG_SHA256` o `HASH_ALG_KECCAK256`).
    /// @param proof Payload ABI-encoded contenente header BCS, firma del Notary, prova Merkle e indice della foglia.
    /// @param publicInputs Envelope ABI prodotto da `CertificateRegistry` con hash vincolati e `verifierInputs`.
    /// @return True se header, firma secp256k1 del Notary e inclusione Merkle sono tutti validi.
    function verify(bytes calldata proof, bytes calldata publicInputs) external view override returns (bool) {
        if (proof.length == 0 || publicInputs.length == 0) {
            return false;
        }

        (bool inputsValid, bytes32 commitmentLeaf) = _decodePublicInputs(publicInputs);
        if (!inputsValid) return false;

        (bytes memory headerBytes, bytes memory signature, bytes32[] memory merkleProof, uint256 leafIndex) =
            abi.decode(proof, (bytes, bytes, bytes32[], uint256));
        if (headerBytes.length != HEADER_LENGTH || signature.length != SIGNATURE_LENGTH) return false;
        if (merkleProof.length > MAX_MERKLE_DEPTH) return false;
        if (!_isValidLeafIndex(merkleProof.length, leafIndex)) return false;

        (bool sigValid, uint8 hashAlg, bytes32 merkleRoot) = _verifyHeaderAndSignature(headerBytes, signature);
        if (!sigValid) return false;

        return _verifyMerkleProof(hashAlg, merkleProof, leafIndex, commitmentLeaf) == merkleRoot;
    }

    /// @notice Decodifica e valida gli input pubblici producendo la foglia vincolata al dominio.
    /// @param publicInputs Envelope ABI prodotto da `CertificateRegistry`.
    /// @return valid True se tutti gli hash e `verifierInputs` sono validi e non nulli.
    /// @return commitmentLeaf Digest `keccak256` della foglia vincolata a `DOMAIN_TAG` e `block.chainid`.
    function _decodePublicInputs(bytes calldata publicInputs)
        internal
        view
        returns (bool valid, bytes32 commitmentLeaf)
    {
        (bytes32 certHash, bytes32 sbomHash, bytes32 commitHash, bytes32 sourceDigest, bytes memory verifierInputs) =
            abi.decode(publicInputs, (bytes32, bytes32, bytes32, bytes32, bytes));
        if (certHash == bytes32(0) || sbomHash == bytes32(0)) return (false, bytes32(0));
        if (commitHash == bytes32(0) || sourceDigest == bytes32(0)) return (false, bytes32(0));
        if (verifierInputs.length != 32) return (false, bytes32(0));

        bytes32 transcriptCommitment = abi.decode(verifierInputs, (bytes32));
        if (transcriptCommitment == bytes32(0)) return (false, bytes32(0));

        commitmentLeaf = keccak256(
            abi.encode(DOMAIN_TAG, block.chainid, certHash, sbomHash, commitHash, sourceDigest, transcriptCommitment)
        );
        return (true, commitmentLeaf);
    }

    /// @notice Verifica formato dell'header BCS e firma secp256k1 del Notary su `sha256(headerBytes)`.
    /// @param headerBytes Header canonico BCS da 54 byte.
    /// @param signature Firma ECDSA concatenata `(r, s, v)` da 65 byte.
    /// @return valid True se header e firma del Notary sono entrambi validi.
    /// @return hashAlg Identificativo `HashAlgId` validato (`HASH_ALG_SHA256` o `HASH_ALG_KECCAK256`).
    /// @return merkleRoot Radice Merkle a 32 byte estratta dall'header.
    function _verifyHeaderAndSignature(bytes memory headerBytes, bytes memory signature)
        internal
        view
        returns (bool valid, uint8 hashAlg, bytes32 merkleRoot)
    {
        (valid, hashAlg, merkleRoot) = _parseHeader(headerBytes);
        if (!valid) {
            return (false, 0, bytes32(0));
        }

        bytes32 headerDigest = sha256(headerBytes);
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecover(headerDigest, signature);
        if (err != ECDSA.RecoverError.NoError || recovered != NOTARY_SIGNER) {
            return (false, 0, bytes32(0));
        }

        return (true, hashAlg, merkleRoot);
    }

    /// @notice Verifica che `leafIndex` sia coerente con la profondità `depth` della prova Merkle.
    /// @param depth Profondità della prova Merkle (attesa `<= MAX_MERKLE_DEPTH`).
    /// @param leafIndex Indice posizionale della foglia nell'albero Merkle.
    /// @return True se `leafIndex` è valido (`0` per profondità `0`, altrimenti `< 2^depth`).
    function _isValidLeafIndex(uint256 depth, uint256 leafIndex) internal pure returns (bool) {
        if (depth == 0) {
            return leafIndex == 0;
        }
        return leafIndex < (uint256(1) << depth);
    }

    /// @notice Valida e decodifica l'header canonico BCS da 54 byte di TLSNotary v0.1.0-alpha.12.
    /// @param headerBytes Byte raw dell'header firmato dal Notary (lunghezza attesa `HEADER_LENGTH`).
    /// @return valid True se versione, algoritmo di hash, lunghezza digest e `merkleRoot` sono validi.
    /// @return hashAlg Identificativo `HashAlgId` validato (`HASH_ALG_SHA256` o `HASH_ALG_KECCAK256`).
    /// @return merkleRoot Radice Merkle a 32 byte estratta dai byte `22..54`.
    function _parseHeader(bytes memory headerBytes)
        internal
        pure
        returns (bool valid, uint8 hashAlg, bytes32 merkleRoot)
    {
        if (headerBytes.length != HEADER_LENGTH) {
            return (false, 0, bytes32(0));
        }
        // Versione BCS u32 little-endian: richiesta versione 0 (byte 16..20 tutti a zero).
        if (headerBytes[16] != 0x00 || headerBytes[17] != 0x00 || headerBytes[18] != 0x00 || headerBytes[19] != 0x00) {
            return (false, 0, bytes32(0));
        }

        hashAlg = uint8(headerBytes[20]);
        if (hashAlg != HASH_ALG_SHA256 && hashAlg != HASH_ALG_KECCAK256) {
            return (false, 0, bytes32(0));
        }

        if (uint8(headerBytes[21]) != DIGEST_LENGTH_BYTE) {
            return (false, 0, bytes32(0));
        }

        uint256 rootAcc = 0;
        for (uint256 i = 0; i < 32; ++i) {
            rootAcc = (rootAcc << 8) | uint256(uint8(headerBytes[22 + i]));
        }
        merkleRoot = bytes32(rootAcc);
        if (merkleRoot == bytes32(0)) {
            return (false, 0, bytes32(0));
        }

        return (true, hashAlg, merkleRoot);
    }

    /// @notice Ricostruisce la radice Merkle partendo da `leaf` e risalendo tramite `merkleProof`.
    /// @param hashAlg Algoritmo dei nodi interni (`HASH_ALG_SHA256` o `HASH_ALG_KECCAK256`).
    /// @param merkleProof Array di nodi fratelli dal livello foglia verso la radice.
    /// @param leafIndex Indice della foglia i cui bit determinano l'ordine `(left, right)` ad ogni livello.
    /// @param leaf Digest della foglia vincolata al dominio.
    /// @return computed Radice Merkle calcolata.
    function _verifyMerkleProof(uint8 hashAlg, bytes32[] memory merkleProof, uint256 leafIndex, bytes32 leaf)
        internal
        pure
        returns (bytes32 computed)
    {
        computed = leaf;
        for (uint256 i = 0; i < merkleProof.length; ++i) {
            bytes32 sibling = merkleProof[i];
            if ((leafIndex >> i) & 1 == 0) {
                computed = _hashPair(hashAlg, computed, sibling);
            } else {
                computed = _hashPair(hashAlg, sibling, computed);
            }
        }
    }

    /// @notice Calcola l'hash di un nodo interno dell'albero Merkle secondo l'algoritmo dichiarato nell'header.
    /// @param hashAlg Algoritmo validato (`HASH_ALG_SHA256` o `HASH_ALG_KECCAK256`).
    /// @param left Figlio sinistro (32 byte).
    /// @param right Figlio destro (32 byte).
    /// @return Digest a 32 byte del nodo padre.
    function _hashPair(uint8 hashAlg, bytes32 left, bytes32 right) internal pure returns (bytes32) {
        if (hashAlg == HASH_ALG_SHA256) {
            return sha256(abi.encodePacked(left, right));
        }
        return keccak256(abi.encodePacked(left, right));
    }
}

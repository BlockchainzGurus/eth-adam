// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {IZKVerifier} from "../interfaces/IZKVerifier.sol";

/// @title TLSNotaryZKTLSAdapter
/// @author eth-adam
/// @notice Adapter IZKVerifier per la verifica on-chain su Hyperledger Besu delle attestazioni
///         firmate dal Notary MPC-TLS locale (`zk-notary`, `tlsn v0.1.0-beta.1`).
/// @dev Non e' una verifica ZK on-chain: e' la verifica di una firma di attestazione secp256k1 (EIP-191)
///      del `NOTARY_SIGNER` sul digest che lega i 4 hash e il commitment del transcript TLS al dominio.
contract TLSNotaryZKTLSAdapter is IZKVerifier {
    /// @notice Errore emesso se l'indirizzo del Notary MPC-TLS è nullo.
    error ZeroNotaryAddress();

    /// @notice Tag di dominio per evitare firme cross-protocollo o cross-versione.
    bytes32 public constant DOMAIN_TAG = keccak256("eth-adam:tlsnotary:v1");

    /// @notice Indirizzo ECDSA/secp256k1 immutabile del Notary MPC-TLS locale (`ZK_NOTARY_ADDRESS`).
    address public immutable NOTARY_SIGNER;

    /// @notice Inizializza l'adapter vincolandolo al firmatario `notarySigner`.
    /// @param notarySigner Indirizzo pubblico del servizio locale `zk-notary`.
    constructor(address notarySigner) {
        if (notarySigner == address(0)) revert ZeroNotaryAddress();
        NOTARY_SIGNER = notarySigner;
    }

    /// @inheritdoc IZKVerifier
    /// @dev `proof` è l'ABI-encoding di `(bytes32 transcriptCommitment, bytes signature)` (firma `r || s || v`, 65 byte).
    ///      `publicInputs` è l'envelope ABI prodotto da `CertificateRegistry`:
    ///      `(bytes32 certHash, bytes32 sbomHash, bytes32 commitHash, bytes32 sourceDigest, bytes verifierInputs)`
    ///      dove `verifierInputs` codifica `(bytes32 expectedTranscriptCommitment)` (32 byte).
    ///      Il digest firmato è `keccak256(abi.encode(DOMAIN_TAG, block.chainid, certHash, sbomHash, commitHash,
    ///      sourceDigest, transcriptCommitment))` con prefisso EIP-191 a 32 byte.
    ///      Restituisce `false` per hash nulli, commitment diverso da quello atteso, firma di lunghezza errata,
    ///      malleabile (`s` alto), di altro firmatario o di altra chain. Una codifica ABI non decodificabile
    ///      (`proof` o `publicInputs` troncati o con offset non validi) fa invece revertire la chiamata:
    ///      in entrambi i casi non viene mai restituito `true`.
    /// @param proof Payload ABI-encoded contenente il commitment del transcript e la firma del Notary.
    /// @param publicInputs Envelope ABI prodotto da `CertificateRegistry` con hash vincolati e `verifierInputs`.
    /// @return True se la firma EIP-191 del `NOTARY_SIGNER` copre esattamente gli input pubblici ricevuti.
    function verify(bytes calldata proof, bytes calldata publicInputs) external view override returns (bool) {
        if (proof.length == 0 || publicInputs.length == 0) {
            return false;
        }

        (bytes32 certHash, bytes32 sbomHash, bytes32 commitHash, bytes32 sourceDigest, bytes memory verifierInputs) =
            abi.decode(publicInputs, (bytes32, bytes32, bytes32, bytes32, bytes));
        if (certHash == bytes32(0) || sbomHash == bytes32(0)) return false;
        if (commitHash == bytes32(0) || sourceDigest == bytes32(0)) return false;
        if (verifierInputs.length != 32) return false;

        (bytes32 transcriptCommitment, bytes memory signature) = abi.decode(proof, (bytes32, bytes));
        if (transcriptCommitment == bytes32(0) || signature.length != 65) return false;

        bytes32 expectedCommitment = abi.decode(verifierInputs, (bytes32));
        if (transcriptCommitment != expectedCommitment) return false;

        bytes32 digest = keccak256(
            abi.encode(DOMAIN_TAG, block.chainid, certHash, sbomHash, commitHash, sourceDigest, transcriptCommitment)
        );
        // Prefisso EIP-191 standard (evita import MessageHashUtils che in OZ v5.7 richiede solc ^0.8.31).
        bytes32 ethSignedHash = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest));
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecover(ethSignedHash, signature);
        return err == ECDSA.RecoverError.NoError && recovered == NOTARY_SIGNER;
    }
}

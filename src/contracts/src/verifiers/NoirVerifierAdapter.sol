// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IZKVerifier} from "../interfaces/IZKVerifier.sol";
import {HonkVerifier, VK_HASH} from "./HonkVerifier.sol";

/// @title NoirVerifierAdapter
/// @author eth-adam
/// @notice Adapter IZKVerifier per la verifica on-chain su Hyperledger Besu delle prove UltraHonk (Noir)
///         generate dal circuito locale di aggregazione delle 4 attestazioni Ed25519 di analizzatori e `sbom-gen`.
/// @dev Verifica la prova crittografica contro le 4 chiavi pubbliche Ed25519 immutabili (SAST, DAST, LLM, SBOM),
///      il `block.chainid` corrente, i 4 hash ancorati nel registro e la freschezza temporale (`oldest`, `newest`)
///      rispetto a `block.timestamp`. `HonkVerifier` viene deployato dal costruttore cosi' da mantenere
///      `CertificateRegistry` a nonce=1 dell'account admin.
contract NoirVerifierAdapter is IZKVerifier {
    /// @notice Errore emesso se almeno una delle 4 chiavi pubbliche Ed25519 degli analizzatori e' nulla.
    error ZeroAnalyzerKey();

    /// @notice Eta' massima consentita dell'attestazione piu' vecchia rispetto a `block.timestamp`.
    uint256 public constant MAX_AGE = 24 hours;
    /// @notice Tolleranza massima nel futuro per l'attestazione piu' recente rispetto a `block.timestamp`.
    uint256 public constant MAX_CLOCK_SKEW = 5 minutes;
    /// @notice Hash della verification key del circuito Noir compilato in `HonkVerifier`.
    bytes32 public constant CIRCUIT_VK_HASH = bytes32(VK_HASH);

    /// @notice Contratto `HonkVerifier` generato da Barretenberg per questo circuito.
    HonkVerifier public immutable HONK;
    /// @notice Chiave pubblica Ed25519 (32 byte) dell'analizzatore SAST.
    bytes32 public immutable SAST_KEY;
    /// @notice Chiave pubblica Ed25519 (32 byte) dell'analizzatore DAST.
    bytes32 public immutable DAST_KEY;
    /// @notice Chiave pubblica Ed25519 (32 byte) dell'analizzatore LLM.
    bytes32 public immutable LLM_KEY;
    /// @notice Chiave pubblica Ed25519 (32 byte) di `sbom-gen`, che firma l'hash della SBOM ancorata.
    bytes32 public immutable SBOM_KEY;

    /// @notice Inizializza l'adapter deployando `HonkVerifier` e fissando le 4 chiavi degli analizzatori.
    /// @param sastKey Chiave pubblica Ed25519 (32 byte) dell'analizzatore SAST.
    /// @param dastKey Chiave pubblica Ed25519 (32 byte) dell'analizzatore DAST.
    /// @param llmKey Chiave pubblica Ed25519 (32 byte) dell'analizzatore LLM.
    /// @param sbomKey Chiave pubblica Ed25519 (32 byte) di `sbom-gen`.
    constructor(bytes32 sastKey, bytes32 dastKey, bytes32 llmKey, bytes32 sbomKey) {
        if (sastKey == bytes32(0) || dastKey == bytes32(0) || llmKey == bytes32(0) || sbomKey == bytes32(0)) {
            revert ZeroAnalyzerKey();
        }
        HONK = new HonkVerifier();
        SAST_KEY = sastKey;
        DAST_KEY = dastKey;
        LLM_KEY = llmKey;
        SBOM_KEY = sbomKey;
    }

    /// @inheritdoc IZKVerifier
    /// @dev `publicInputs` e' l'envelope ABI prodotto da `CertificateRegistry`:
    ///      `(bytes32 certHash, bytes32 sbomHash, bytes32 commitHash, bytes32 sourceDigest, bytes verifierInputs)`
    ///      dove `verifierInputs` codifica `(uint64 oldest, uint64 newest)` (64 byte).
    ///      Gli input pubblici passati a `HONK.verify` seguono l'ordine spec §4.2 (18 elementi).
    ///      Restituisce `false` per input vuoti, lunghezza di `verifierInputs` diversa da 64 byte,
    ///      timestamp fuori finestra o prova non valida / che provoca revert in `HonkVerifier`.
    /// @param proof Prova binaria UltraHonk generata da Barretenberg.
    /// @param publicInputs Envelope ABI prodotto da `CertificateRegistry` con hash vincolati e `(oldest, newest)`.
    /// @return True se la prova UltraHonk e' valida e coerente con catena, chiavi, hash e finestra temporale.
    function verify(bytes calldata proof, bytes calldata publicInputs) external view override returns (bool) {
        if (proof.length == 0 || publicInputs.length == 0) {
            return false;
        }

        (bytes32 cert, bytes32 sbom, bytes32 commit, bytes32 source, bytes memory extra) =
            abi.decode(publicInputs, (bytes32, bytes32, bytes32, bytes32, bytes));
        if (extra.length != 64) {
            return false;
        }

        (uint64 oldest, uint64 newest) = abi.decode(extra, (uint64, uint64));
        if (uint256(oldest) + MAX_AGE < block.timestamp || newest > block.timestamp + MAX_CLOCK_SKEW) {
            return false;
        }

        bytes32[] memory inputs = new bytes32[](18);
        inputs[0] = bytes32(block.chainid);
        (inputs[1], inputs[2]) = _split(cert);
        (inputs[3], inputs[4]) = _split(sbom);
        inputs[5] = commit;
        (inputs[6], inputs[7]) = _split(source);
        (inputs[8], inputs[9]) = _split(SAST_KEY);
        (inputs[10], inputs[11]) = _split(DAST_KEY);
        (inputs[12], inputs[13]) = _split(LLM_KEY);
        (inputs[14], inputs[15]) = _split(SBOM_KEY);
        inputs[16] = bytes32(uint256(oldest));
        inputs[17] = bytes32(uint256(newest));

        try HONK.verify(proof, inputs) returns (bool ok) {
            return ok;
        } catch {
            return false;
        }
    }

    /// @dev Suddivide un valore a 256 bit in due limb da 128 bit big-endian `(high, low)`.
    function _split(bytes32 value) private pure returns (bytes32 high, bytes32 low) {
        high = bytes32(uint256(value) >> 128);
        low = bytes32(uint256(value) & type(uint128).max);
    }
}

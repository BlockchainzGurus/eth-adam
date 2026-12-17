// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IZKVerifier} from "../interfaces/IZKVerifier.sol";

/// @title IPrimusZKTLS
/// @author eth-adam
/// @notice Sottoinsieme dell'interfaccia ufficiale @primuslabs/zktls-contracts/src/IPrimusZKTLS.sol.
///         Dopo `forge install primus-labs/zktls-contracts`, è possibile importare direttamente IPrimusZKTLS.
interface IPrimusZKTLS {
    struct AttNode {
        string name;
        string value;
    }

    struct AttNetworkRequest {
        string url;
        string header;
        string method;
        string body;
    }

    struct AttNetworkResponseResolve {
        string keyName;
        string parseType;
        string parsePath;
    }

    struct Attestation {
        address recipient;
        AttNetworkRequest request;
        AttNetworkResponseResolve[] reponseResolve;
        string data;
        string attConditions;
        uint64 timestamp;
        string additionParams;
        AttNode[] attestors;
        bytes[] signatures;
    }

    /// @notice Verifica on-chain un'attestazione Primus zkTLS.
    /// @param attestation Struttura dell'attestazione da verificare.
    function verifyAttestation(Attestation calldata attestation) external view;
}

/// @title PrimusZKTLSAdapter
/// @author eth-adam
/// @notice Adapter IZKVerifier per la verifica on-chain delle attestazioni Primus zkTLS su Hyperledger Besu.
contract PrimusZKTLSAdapter is IZKVerifier {
    error ZeroPrimusAddress();

    /// @notice Istanza immutabile del contratto Primus zkTLS.
    IPrimusZKTLS public immutable PRIMUS;

    constructor(address primusAddress) {
        if (primusAddress == address(0)) revert ZeroPrimusAddress();
        PRIMUS = IPrimusZKTLS(primusAddress);
    }

    /// @inheritdoc IZKVerifier
    /// @dev `proof` contiene l'ABI-encoding di `IPrimusZKTLS.Attestation`.
    ///      `publicInputs` e' l'envelope ABI prodotto da CertificateRegistry:
    ///      `(certHash, sbomHash, commitHash, sourceDigest, verifierInputs)` dove
    ///      `verifierInputs` codifica `(bytes32 expectedDataHash)`.
    function verify(bytes calldata proof, bytes calldata publicInputs) external view override returns (bool) {
        if (proof.length == 0 || publicInputs.length == 0) {
            return false;
        }
        (bytes32 certHash, bytes32 sbomHash, bytes32 commitHash, bytes32 sourceDigest, bytes memory verifierInputs) =
            abi.decode(publicInputs, (bytes32, bytes32, bytes32, bytes32, bytes));
        if (certHash == bytes32(0) || sbomHash == bytes32(0)) return false;
        if (commitHash == bytes32(0) || sourceDigest == bytes32(0)) return false;
        if (verifierInputs.length == 0) return false;

        IPrimusZKTLS.Attestation memory attestation = abi.decode(proof, (IPrimusZKTLS.Attestation));
        PRIMUS.verifyAttestation(attestation);

        bytes32 expectedDataHash = abi.decode(verifierInputs, (bytes32));
        return keccak256(bytes(attestation.data)) == expectedDataHash;
    }
}

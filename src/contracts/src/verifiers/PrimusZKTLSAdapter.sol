// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IZKVerifier} from "../interfaces/IZKVerifier.sol";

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

    function verifyAttestation(Attestation calldata attestation) external view;
}

/// @title PrimusZKTLSAdapter
/// @notice Adapter IZKVerifier per la verifica on-chain delle attestazioni Primus zkTLS su Hyperledger Besu.
contract PrimusZKTLSAdapter is IZKVerifier {
    error ZeroPrimusAddress();

    IPrimusZKTLS public immutable PRIMUS;

    constructor(address primusAddress) {
        if (primusAddress == address(0)) revert ZeroPrimusAddress();
        PRIMUS = IPrimusZKTLS(primusAddress);
    }

    /// @inheritdoc IZKVerifier
    /// @dev `proof` contiene l'ABI-encoding di `IPrimusZKTLS.Attestation`.
    ///      `publicInputs` codifica `(bytes32 commitHash, bytes32 expectedRecipientHash)` per il binding.
    function verify(bytes calldata proof, bytes calldata publicInputs) external view override returns (bool) {
        if (proof.length == 0 || publicInputs.length == 0) {
            return false;
        }
        IPrimusZKTLS.Attestation memory attestation = abi.decode(proof, (IPrimusZKTLS.Attestation));
        PRIMUS.verifyAttestation(attestation);

        (bytes32 expectedDataHash) = abi.decode(publicInputs, (bytes32));
        return keccak256(bytes(attestation.data)) == expectedDataHash;
    }
}

// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IZKVerifier} from "../interfaces/IZKVerifier.sol";

/// @title MockZKVerifier
/// @author eth-adam
/// @notice DEV/TEST ONLY — NON usare in produzione.
///         Permette di testare CertificateRegistry su rete privata Besu quando ZKTLS_MODE=mock.
contract MockZKVerifier is IZKVerifier {
    /// @inheritdoc IZKVerifier
    function verify(bytes calldata proof, bytes calldata publicInputs) external pure override returns (bool) {
        return proof.length > 0 && publicInputs.length > 0;
    }
}

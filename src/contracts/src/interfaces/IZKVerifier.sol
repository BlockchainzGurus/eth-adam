// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title IZKVerifier
/// @author eth-adam
/// @notice Interfaccia comune per la verifica on-chain di prove Zero-Knowledge
///         (v1: TLSNotary MPC-TLS locale; evoluzione futura: Groth16 zkVM).
interface IZKVerifier {
    /// @notice Verifica una prova crittografica rispetto agli input pubblici attesi.
    /// @param proof Payload binario della prova/attestazione ZK.
    /// @param publicInputs Input pubblici codificati (ABI) legati a repo, commit e digest.
    /// @return valid True se la prova è valida.
    function verify(bytes calldata proof, bytes calldata publicInputs) external view returns (bool valid);
}

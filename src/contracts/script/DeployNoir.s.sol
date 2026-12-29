// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Script} from "forge-std/Script.sol";
import {CertificateRegistry} from "../src/CertificateRegistry.sol";
import {VK_HASH} from "../src/verifiers/HonkVerifier.sol";
import {NoirVerifierAdapter} from "../src/verifiers/NoirVerifierAdapter.sol";

/// @title DeployNoirScript
/// @author eth-adam
/// @notice Deploy e collegamento di `NoirVerifierAdapter` (con le librerie esterne di `HonkVerifier`)
///         su un `CertificateRegistry` gia' deployato a nonce=1 da `DeployScript`.
/// @dev Separato da `Deploy.s.sol` cosi' il bootstrap deterministico non emette transazioni di deploy
///      per `RelationsLib` e `ZKTranscriptLib` prima di `CertificateRegistry`.
contract DeployNoirScript is Script {
    /// @notice `ADMIN_ADDRESS` impostato ma diverso dall'indirizzo derivato da `ADMIN_SIGNER_PRIVATE_KEY`.
    error AdminAddressMismatch(address expected, address derived);
    /// @notice Il registro non ha bytecode all'indirizzo indicato.
    error RegistryNotDeployed(address registry);

    /// @notice Restituisce l'hash atteso della verification key del circuito Noir compilato in `HonkVerifier`.
    /// @return vkHash Valore di `VK_HASH` espresso come `bytes32`.
    function expectedCircuitVkHash() external pure returns (bytes32 vkHash) {
        return bytes32(VK_HASH);
    }

    /// @notice Deploya `NoirVerifierAdapter` e aggiorna `zkVerifier` leggendo chiave admin e chiavi Ed25519 da env.
    /// @dev Entry point `forge script --sig 'syncVerifier(address)'`, invocato da `entrypoint-deploy.sh` per
    ///      `ZKTLS_MODE=noir`. Legge `ADMIN_SIGNER_PRIVATE_KEY`, `ADMIN_ADDRESS` (opzionale), `ZK_SAST_PUBLIC_KEY`,
    ///      `ZK_DAST_PUBLIC_KEY`, `ZK_LLM_PUBLIC_KEY`, `ZK_SBOM_PUBLIC_KEY`.
    /// @param registryAddr Indirizzo del `CertificateRegistry` esistente.
    /// @return verifierAddr Il nuovo `NoirVerifierAdapter` impostato nel registro.
    function syncVerifier(address registryAddr) external returns (address verifierAddr) {
        uint256 adminKey = vm.envUint("ADMIN_SIGNER_PRIVATE_KEY");
        address admin = vm.addr(adminKey);
        address expected = vm.envOr("ADMIN_ADDRESS", address(0));
        if (expected != address(0) && expected != admin) revert AdminAddressMismatch(expected, admin);

        bytes32[4] memory analyzerKeys = [
            vm.envOr("ZK_SAST_PUBLIC_KEY", bytes32(0)),
            vm.envOr("ZK_DAST_PUBLIC_KEY", bytes32(0)),
            vm.envOr("ZK_LLM_PUBLIC_KEY", bytes32(0)),
            vm.envOr("ZK_SBOM_PUBLIC_KEY", bytes32(0))
        ];
        return sync(registryAddr, adminKey, analyzerKeys);
    }

    /// @notice Deploya `NoirVerifierAdapter` e invoca `setZKVerifier` sul registro indicato.
    /// @dev Richiede `registryAddr` con bytecode, tutte e 4 le chiavi diverse da zero e `adminKey` con
    ///      `DEFAULT_ADMIN_ROLE` sul registro.
    /// @param registryAddr Indirizzo del `CertificateRegistry` esistente.
    /// @param adminKey Chiave privata di un account con `DEFAULT_ADMIN_ROLE` sul registro.
    /// @param analyzerKeys Chiavi pubbliche Ed25519 `[SAST, DAST, LLM, SBOM]`.
    /// @return verifierAddr Il nuovo `NoirVerifierAdapter` impostato nel registro.
    function sync(address registryAddr, uint256 adminKey, bytes32[4] memory analyzerKeys)
        public
        returns (address verifierAddr)
    {
        if (registryAddr.code.length == 0) revert RegistryNotDeployed(registryAddr);
        if (
            analyzerKeys[0] == bytes32(0) || analyzerKeys[1] == bytes32(0) || analyzerKeys[2] == bytes32(0)
                || analyzerKeys[3] == bytes32(0)
        ) {
            revert NoirVerifierAdapter.ZeroAnalyzerKey();
        }

        vm.startBroadcast(adminKey);
        verifierAddr =
            address(new NoirVerifierAdapter(analyzerKeys[0], analyzerKeys[1], analyzerKeys[2], analyzerKeys[3]));
        CertificateRegistry(registryAddr).setZKVerifier(verifierAddr);
        vm.stopBroadcast();
    }
}

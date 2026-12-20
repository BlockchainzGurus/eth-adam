// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Script} from "forge-std/Script.sol";
import {CertificateRegistry} from "../src/CertificateRegistry.sol";
import {MockZKVerifier} from "../src/verifiers/MockZKVerifier.sol";
import {TLSNotaryZKTLSAdapter} from "../src/verifiers/TLSNotaryZKTLSAdapter.sol";

/// @title DeployScript
/// @notice Deploy deterministico su Hyperledger Besu QBFT:
///         esattamente 1 verifier a nonce=0 (`MockZKVerifier` o `TLSNotaryZKTLSAdapter`)
///         seguito da `CertificateRegistry` a nonce=1.
contract DeployScript is Script {
    function run() external returns (CertificateRegistry registry, address verifierAddr) {
        uint256 deployerKey = vm.envUint("ORACLE_SIGNER_PRIVATE_KEY");
        address admin = vm.addr(deployerKey);
        uint256 revokerKey = vm.envOr("REVOKER_SIGNER_PRIVATE_KEY", deployerKey);
        address oracle = vm.envOr("ORACLE_ADDRESS", admin);
        address revoker = vm.envOr("REVOKER_ADDRESS", vm.addr(revokerKey));
        string memory zktlsMode = vm.envOr("ZKTLS_MODE", string("mock"));
        address notaryAddress = vm.envOr("ZK_NOTARY_ADDRESS", address(0));

        bool useTLSNotary = keccak256(bytes(zktlsMode)) == keccak256(bytes("tlsnotary")) && notaryAddress != address(0);

        vm.startBroadcast(deployerKey);
        // Invariante nonce=0: esattamente un solo contratto verifier
        if (useTLSNotary) {
            verifierAddr = address(new TLSNotaryZKTLSAdapter(notaryAddress));
        } else {
            verifierAddr = address(new MockZKVerifier());
        }
        // Invariante nonce=1: CertificateRegistry
        registry = new CertificateRegistry(admin, oracle, revoker, verifierAddr);
        vm.stopBroadcast();
    }
}

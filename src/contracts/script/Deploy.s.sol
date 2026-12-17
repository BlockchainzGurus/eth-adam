// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Script} from "forge-std/Script.sol";
import {CertificateRegistry} from "../src/CertificateRegistry.sol";
import {MockZKVerifier} from "../src/verifiers/MockZKVerifier.sol";
import {PrimusZKTLSAdapter} from "../src/verifiers/PrimusZKTLSAdapter.sol";

/// @title DeployScript
/// @notice Deploy di CertificateRegistry e relativo IZKVerifier su Hyperledger Besu QBFT.
contract DeployScript is Script {
    function run() external returns (CertificateRegistry registry, address verifierAddr) {
        uint256 deployerKey = vm.envUint("ORACLE_SIGNER_PRIVATE_KEY");
        address admin = vm.addr(deployerKey);
        uint256 revokerKey = vm.envOr("REVOKER_SIGNER_PRIVATE_KEY", deployerKey);
        address oracle = vm.envOr("ORACLE_ADDRESS", admin);
        address revoker = vm.envOr("REVOKER_ADDRESS", vm.addr(revokerKey));
        address primusAddress = vm.envOr("PRIMUS_ZKTLS_ADDRESS", address(0));

        vm.startBroadcast(deployerKey);
        if (primusAddress == address(0)) {
            verifierAddr = address(new MockZKVerifier());
        } else {
            verifierAddr = address(new PrimusZKTLSAdapter(primusAddress));
        }
        registry = new CertificateRegistry(admin, oracle, revoker, verifierAddr);
        vm.stopBroadcast();
    }
}

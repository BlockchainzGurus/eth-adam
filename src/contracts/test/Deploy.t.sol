// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {CertificateRegistry} from "../src/CertificateRegistry.sol";
import {MockZKVerifier} from "../src/verifiers/MockZKVerifier.sol";
import {TLSNotaryZKTLSAdapter} from "../src/verifiers/TLSNotaryZKTLSAdapter.sol";
import {DeployScript} from "../script/Deploy.s.sol";

contract DeployScriptTest is Test {
    DeployScript internal deployScript;

    uint256 internal adminKey = 0xA11CE001;
    uint256 internal oracleKey = 0x02AC1E02;
    uint256 internal revokerKey = 0x2E70CE03;
    address internal admin;
    address internal oracle;
    address internal revoker;
    address internal notary = address(0xB07A27);

    bytes32 internal constant ADMIN_ROLE = 0x00;

    function setUp() public {
        deployScript = new DeployScript();
        admin = vm.addr(adminKey);
        oracle = vm.addr(oracleKey);
        revoker = vm.addr(revokerKey);
    }

    function _isMock(address verifier) internal view returns (bool) {
        (bool ok, bytes memory ret) = verifier.staticcall(abi.encodeWithSignature("NOTARY_SIGNER()"));
        // `MockZKVerifier` non espone NOTARY_SIGNER(): la chiamata fallisce.
        return !ok && ret.length == 0 && MockZKVerifier(verifier).verify(hex"01", hex"02");
    }

    function _assertRoles(CertificateRegistry registry) internal view {
        // admin: solo amministrazione e pausa
        assertTrue(registry.hasRole(ADMIN_ROLE, admin));
        assertTrue(registry.hasRole(registry.PAUSER_ROLE(), admin));
        assertFalse(registry.hasRole(registry.ORACLE_ROLE(), admin));
        assertFalse(registry.hasRole(registry.REVOKER_ROLE(), admin));
        // oracle: solo ORACLE_ROLE
        assertTrue(registry.hasRole(registry.ORACLE_ROLE(), oracle));
        assertFalse(registry.hasRole(ADMIN_ROLE, oracle));
        assertFalse(registry.hasRole(registry.PAUSER_ROLE(), oracle));
        assertFalse(registry.hasRole(registry.REVOKER_ROLE(), oracle));
        // revoker: solo REVOKER_ROLE
        assertTrue(registry.hasRole(registry.REVOKER_ROLE(), revoker));
        assertFalse(registry.hasRole(ADMIN_ROLE, revoker));
        assertFalse(registry.hasRole(registry.PAUSER_ROLE(), revoker));
        assertFalse(registry.hasRole(registry.ORACLE_ROLE(), revoker));
    }

    // ---------------------------------------------------------------------
    // DeployScript
    // ---------------------------------------------------------------------

    function testDeployMockModeAssignsSeparatedRoles() public {
        (CertificateRegistry registry, address verifier) =
            deployScript.deploy(adminKey, oracle, revoker, "mock", address(0));

        assertTrue(_isMock(verifier));
        assertEq(address(registry.zkVerifier()), verifier);
        _assertRoles(registry);
    }

    function testDeployTLSNotaryModeUsesNotarySigner() public {
        (CertificateRegistry registry, address verifier) =
            deployScript.deploy(adminKey, oracle, revoker, "tlsnotary", notary);

        assertEq(TLSNotaryZKTLSAdapter(verifier).NOTARY_SIGNER(), notary);
        assertEq(address(registry.zkVerifier()), verifier);
        _assertRoles(registry);
    }

    function testDeployUsesDeterministicNonces() public {
        // Verifier a nonce=0 e registro a nonce=1 dell'admin: e' l'indirizzo che `setup.sh` scrive nell'.env.
        (CertificateRegistry registry, address verifier) =
            deployScript.deploy(adminKey, oracle, revoker, "mock", address(0));

        assertEq(verifier, vm.computeCreateAddress(admin, 0));
        assertEq(address(registry), vm.computeCreateAddress(admin, 1));
    }

    function testDeployRejectsTLSNotaryWithoutNotaryAddress() public {
        vm.expectRevert(DeployScript.ZeroNotaryAddress.selector);
        deployScript.deploy(adminKey, oracle, revoker, "tlsnotary", address(0));
    }

    function testDeployRejectsUnsupportedModesWithoutFallingBackToMock() public {
        string[6] memory modes = ["", "MOCK", "Mock", "tlsnotary ", "production", "zkvm"];
        for (uint256 i = 0; i < modes.length; ++i) {
            vm.expectRevert(abi.encodeWithSelector(DeployScript.UnsupportedZKTLSMode.selector, modes[i]));
            deployScript.deploy(adminKey, oracle, revoker, modes[i], notary);
        }
    }

    function testDeployRejectsAdminAsOracleOrRevoker() public {
        vm.expectRevert(DeployScript.AdminCannotBeOracle.selector);
        deployScript.deploy(adminKey, admin, revoker, "mock", address(0));

        vm.expectRevert(DeployScript.AdminCannotBeRevoker.selector);
        deployScript.deploy(adminKey, oracle, admin, "mock", address(0));

        vm.expectRevert(DeployScript.OracleCannotBeRevoker.selector);
        deployScript.deploy(adminKey, oracle, oracle, "mock", address(0));
    }

    function testDeployRejectsZeroOracleOrRevoker() public {
        vm.expectRevert(abi.encodeWithSelector(DeployScript.MissingRoleAddress.selector, "ORACLE"));
        deployScript.deploy(adminKey, address(0), revoker, "mock", address(0));

        vm.expectRevert(abi.encodeWithSelector(DeployScript.MissingRoleAddress.selector, "REVOKER"));
        deployScript.deploy(adminKey, oracle, address(0), "mock", address(0));
    }

    /// @dev Unico test che scrive nell'ambiente di processo: le variabili sono condivise tra i test in parallelo.
    function testRunReadsConfigurationFromEnvironment() public {
        vm.setEnv("ADMIN_SIGNER_PRIVATE_KEY", vm.toString(bytes32(adminKey)));
        vm.setEnv("ORACLE_ADDRESS", vm.toString(oracle));
        vm.setEnv("REVOKER_SIGNER_PRIVATE_KEY", vm.toString(bytes32(revokerKey)));
        vm.setEnv("ZK_NOTARY_ADDRESS", vm.toString(notary));

        // ZKTLS_MODE assente: errore, mai il mock.
        vm.expectRevert(abi.encodeWithSelector(DeployScript.UnsupportedZKTLSMode.selector, ""));
        deployScript.run();

        vm.setEnv("ZKTLS_MODE", "");
        vm.expectRevert(abi.encodeWithSelector(DeployScript.UnsupportedZKTLSMode.selector, ""));
        deployScript.run();

        vm.setEnv("ZKTLS_MODE", "devnet");
        vm.expectRevert(abi.encodeWithSelector(DeployScript.UnsupportedZKTLSMode.selector, "devnet"));
        deployScript.run();

        // ADMIN_ADDRESS non coerente con la chiave: errore.
        vm.setEnv("ZKTLS_MODE", "tlsnotary");
        vm.setEnv("ADMIN_ADDRESS", vm.toString(oracle));
        vm.expectRevert(abi.encodeWithSelector(DeployScript.AdminAddressMismatch.selector, oracle, admin));
        deployScript.run();

        // ADMIN_ADDRESS coerente: deploy riuscito; REVOKER_ADDRESS derivato dalla chiave.
        vm.setEnv("ADMIN_ADDRESS", vm.toString(admin));
        (CertificateRegistry registry, address verifier) = deployScript.run();
        assertEq(TLSNotaryZKTLSAdapter(verifier).NOTARY_SIGNER(), notary);
        _assertRoles(registry);

        // ORACLE_ADDRESS vuoto: derivato da ORACLE_SIGNER_PRIVATE_KEY.
        vm.setEnv("ORACLE_ADDRESS", vm.toString(address(0)));
        vm.setEnv("ORACLE_SIGNER_PRIVATE_KEY", vm.toString(bytes32(oracleKey)));
        (registry,) = deployScript.run();
        _assertRoles(registry);

        // Oracle assente sia come indirizzo sia come chiave: errore.
        vm.setEnv("ORACLE_SIGNER_PRIVATE_KEY", vm.toString(bytes32(0)));
        vm.expectRevert(abi.encodeWithSelector(DeployScript.MissingRoleAddress.selector, "ORACLE"));
        deployScript.run();
    }

    // ---------------------------------------------------------------------
    // DeployScript.syncVerifier
    // ---------------------------------------------------------------------

    function testSyncSwitchesVerifierBetweenModesWithoutChangingRoles() public {
        (CertificateRegistry registry, address mockVerifier) =
            deployScript.deploy(adminKey, oracle, revoker, "mock", address(0));
        assertTrue(_isMock(mockVerifier));

        address adapterVerifier = deployScript.sync(address(registry), adminKey, "tlsnotary", notary);
        assertEq(address(registry.zkVerifier()), adapterVerifier);
        assertTrue(adapterVerifier != mockVerifier);
        assertEq(TLSNotaryZKTLSAdapter(adapterVerifier).NOTARY_SIGNER(), notary);

        // Cambio del Notary: nuovo adapter con il nuovo firmatario.
        address otherNotary = address(0xB07A28);
        address otherAdapter = deployScript.sync(address(registry), adminKey, "tlsnotary", otherNotary);
        assertEq(address(registry.zkVerifier()), otherAdapter);
        assertEq(TLSNotaryZKTLSAdapter(otherAdapter).NOTARY_SIGNER(), otherNotary);

        // Ritorno a mock.
        address backToMock = deployScript.sync(address(registry), adminKey, "mock", address(0));
        assertEq(address(registry.zkVerifier()), backToMock);
        assertTrue(_isMock(backToMock));

        _assertRoles(registry);
    }

    function testSyncRejectsUnsupportedModeAndKeepsVerifier() public {
        (CertificateRegistry registry, address verifier) =
            deployScript.deploy(adminKey, oracle, revoker, "mock", address(0));

        vm.expectRevert(abi.encodeWithSelector(DeployScript.UnsupportedZKTLSMode.selector, ""));
        deployScript.sync(address(registry), adminKey, "", notary);
        vm.expectRevert(DeployScript.ZeroNotaryAddress.selector);
        deployScript.sync(address(registry), adminKey, "tlsnotary", address(0));

        assertEq(address(registry.zkVerifier()), verifier);
    }

    function testSyncRequiresAdminRoleAndDeployedRegistry() public {
        (CertificateRegistry registry,) = deployScript.deploy(adminKey, oracle, revoker, "mock", address(0));

        // L'oracle non puo' cambiare il verifier: e' il motivo per cui admin e oracle sono separati.
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, oracle, ADMIN_ROLE)
        );
        deployScript.sync(address(registry), oracleKey, "tlsnotary", notary);

        vm.expectRevert(abi.encodeWithSelector(DeployScript.RegistryNotDeployed.selector, address(0xDEAD)));
        deployScript.sync(address(0xDEAD), adminKey, "mock", address(0));
    }
}

// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {CertificateRegistry} from "../src/CertificateRegistry.sol";
import {VK_HASH} from "../src/verifiers/HonkVerifier.sol";
import {MockZKVerifier} from "../src/verifiers/MockZKVerifier.sol";
import {NoirVerifierAdapter} from "../src/verifiers/NoirVerifierAdapter.sol";
import {TLSNotaryZKTLSAdapter} from "../src/verifiers/TLSNotaryZKTLSAdapter.sol";
import {BootstrapVerifier, DeployScript} from "../script/Deploy.s.sol";
import {DeployNoirScript} from "../script/DeployNoir.s.sol";

contract DeployScriptTest is Test {
    DeployScript internal deployScript;
    DeployNoirScript internal deployNoirScript;

    uint256 internal adminKey = 0xA11CE001;
    uint256 internal oracleKey = 0x02AC1E02;
    uint256 internal revokerKey = 0x2E70CE03;
    address internal admin;
    address internal oracle;
    address internal revoker;
    address internal notary = address(0xB07A27);
    bytes32[4] internal analyzerKeys = [
        bytes32(0x1111111111111111111111111111111111111111111111111111111111111111),
        bytes32(0x2222222222222222222222222222222222222222222222222222222222222222),
        bytes32(0x3333333333333333333333333333333333333333333333333333333333333333),
        bytes32(0x4444444444444444444444444444444444444444444444444444444444444444)
    ];

    bytes32 internal constant ADMIN_ROLE = 0x00;
    bytes32 internal constant BOOTSTRAP_TAG = keccak256("eth-adam:bootstrap:v1");

    function setUp() public {
        deployScript = new DeployScript();
        deployNoirScript = new DeployNoirScript();
        admin = vm.addr(adminKey);
        oracle = vm.addr(oracleKey);
        revoker = vm.addr(revokerKey);
    }

    function _isMock(address verifier) internal view returns (bool) {
        (bool okSigner, bytes memory retSigner) = verifier.staticcall(abi.encodeWithSignature("NOTARY_SIGNER()"));
        (bool okBootstrap, bytes memory retBootstrap) = verifier.staticcall(abi.encodeWithSignature("BOOTSTRAP_TAG()"));
        // `MockZKVerifier` non espone ne' NOTARY_SIGNER() ne' BOOTSTRAP_TAG(): entrambe le chiamate falliscono.
        return !okSigner && retSigner.length == 0 && !okBootstrap && retBootstrap.length == 0
            && MockZKVerifier(verifier).verify(hex"01", hex"02");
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

    function testDeployNoirModeUsesBootstrapVerifierAndDeterministicNonces() public {
        (CertificateRegistry registry, address verifier) =
            deployScript.deploy(adminKey, oracle, revoker, "noir", address(0), analyzerKeys);

        assertEq(verifier, vm.computeCreateAddress(admin, 0));
        assertEq(address(registry), vm.computeCreateAddress(admin, 1));
        assertEq(address(registry.zkVerifier()), verifier);
        BootstrapVerifier bootstrap = BootstrapVerifier(verifier);
        assertEq(bootstrap.BOOTSTRAP_TAG(), BOOTSTRAP_TAG);
        assertFalse(bootstrap.verify(hex"01", hex"02"));
        assertFalse(_isMock(verifier));
        _assertRoles(registry);
    }

    function testDeployRejectsNoirWithoutAllAnalyzerKeys() public {
        assertEq(DeployScript.ZeroAnalyzerKey.selector, NoirVerifierAdapter.ZeroAnalyzerKey.selector);

        // Overload retrocompatibile senza chiavi: rifiuta `noir` con ZeroAnalyzerKey.
        vm.expectRevert(DeployScript.ZeroAnalyzerKey.selector);
        deployScript.deploy(adminKey, oracle, revoker, "noir", address(0));

        for (uint256 i = 0; i < analyzerKeys.length; ++i) {
            bytes32[4] memory missingKey = analyzerKeys;
            missingKey[i] = bytes32(0);
            vm.expectRevert(DeployScript.ZeroAnalyzerKey.selector);
            deployScript.deploy(adminKey, oracle, revoker, "noir", address(0), missingKey);
        }
    }

    function testDeployRejectsTLSNotaryWithoutNotaryAddress() public {
        vm.expectRevert(DeployScript.ZeroNotaryAddress.selector);
        deployScript.deploy(adminKey, oracle, revoker, "tlsnotary", address(0));
    }

    function testDeployRejectsUnsupportedModesWithoutFallingBackToMock() public {
        string[8] memory modes = ["", "MOCK", "Mock", "tlsnotary ", "NOIR", "noir ", "production", "zkvm"];
        for (uint256 i = 0; i < modes.length; ++i) {
            vm.expectRevert(abi.encodeWithSelector(DeployScript.UnsupportedZKTLSMode.selector, modes[i]));
            deployScript.deploy(adminKey, oracle, revoker, modes[i], notary, analyzerKeys);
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

        // ADMIN_ADDRESS non coerente con la chiave: errore sia in run() sia in adminAddress().
        vm.setEnv("ZKTLS_MODE", "tlsnotary");
        vm.setEnv("ADMIN_ADDRESS", vm.toString(oracle));
        vm.expectRevert(abi.encodeWithSelector(DeployScript.AdminAddressMismatch.selector, oracle, admin));
        deployScript.run();
        vm.expectRevert(abi.encodeWithSelector(DeployScript.AdminAddressMismatch.selector, oracle, admin));
        deployScript.adminAddress();

        // ADMIN_ADDRESS coerente: adminAddress() ritorna l'indirizzo atteso; REVOKER_ADDRESS derivato dalla chiave.
        vm.setEnv("ADMIN_ADDRESS", vm.toString(admin));
        assertEq(deployScript.adminAddress(), admin);
        (CertificateRegistry registry, address verifier) = deployScript.run();
        assertEq(TLSNotaryZKTLSAdapter(verifier).NOTARY_SIGNER(), notary);
        _assertRoles(registry);

        // syncVerifier per tlsnotary da ambiente tramite DeployScript.
        address otherNotary = address(0xB07A29);
        vm.setEnv("ZK_NOTARY_ADDRESS", vm.toString(otherNotary));
        address syncedTls = deployScript.syncVerifier(address(registry));
        assertEq(address(registry.zkVerifier()), syncedTls);
        assertEq(TLSNotaryZKTLSAdapter(syncedTls).NOTARY_SIGNER(), otherNotary);
        vm.setEnv("ZK_NOTARY_ADDRESS", vm.toString(notary));

        // Modalita' noir da ambiente: DeployScript rifiuta chiavi mancanti, poi deploya BootstrapVerifier.
        vm.setEnv("ZKTLS_MODE", "noir");
        vm.setEnv("ZK_SAST_PUBLIC_KEY", vm.toString(bytes32(0)));
        vm.setEnv("ZK_DAST_PUBLIC_KEY", vm.toString(analyzerKeys[1]));
        vm.setEnv("ZK_LLM_PUBLIC_KEY", vm.toString(analyzerKeys[2]));
        vm.setEnv("ZK_SBOM_PUBLIC_KEY", vm.toString(analyzerKeys[3]));
        vm.expectRevert(DeployScript.ZeroAnalyzerKey.selector);
        deployScript.run();

        vm.setEnv("ZK_SAST_PUBLIC_KEY", vm.toString(analyzerKeys[0]));
        (registry, verifier) = deployScript.run();
        assertEq(BootstrapVerifier(verifier).BOOTSTRAP_TAG(), BOOTSTRAP_TAG);
        assertFalse(BootstrapVerifier(verifier).verify(hex"01", hex"02"));
        _assertRoles(registry);

        // DeployScript.syncVerifier rifiuta `noir` (non installa mai BootstrapVerifier su registro esistente).
        vm.expectRevert(DeployScript.UseDeployNoirScript.selector);
        deployScript.syncVerifier(address(registry));

        // DeployNoirScript.syncVerifier verifica ADMIN_ADDRESS e installa NoirVerifierAdapter.
        bytes32[4] memory rotatedKeys =
            [bytes32(uint256(0xA1)), bytes32(uint256(0xB2)), bytes32(uint256(0xC3)), bytes32(uint256(0xD4))];
        vm.setEnv("ZK_SAST_PUBLIC_KEY", vm.toString(rotatedKeys[0]));
        vm.setEnv("ZK_DAST_PUBLIC_KEY", vm.toString(rotatedKeys[1]));
        vm.setEnv("ZK_LLM_PUBLIC_KEY", vm.toString(rotatedKeys[2]));
        vm.setEnv("ZK_SBOM_PUBLIC_KEY", vm.toString(rotatedKeys[3]));

        vm.setEnv("ADMIN_ADDRESS", vm.toString(oracle));
        vm.expectRevert(abi.encodeWithSelector(DeployNoirScript.AdminAddressMismatch.selector, oracle, admin));
        deployNoirScript.syncVerifier(address(registry));

        vm.setEnv("ADMIN_ADDRESS", vm.toString(admin));
        address syncedNoir = deployNoirScript.syncVerifier(address(registry));
        assertEq(address(registry.zkVerifier()), syncedNoir);
        assertEq(NoirVerifierAdapter(syncedNoir).SAST_KEY(), rotatedKeys[0]);
        assertEq(NoirVerifierAdapter(syncedNoir).DAST_KEY(), rotatedKeys[1]);
        assertEq(NoirVerifierAdapter(syncedNoir).LLM_KEY(), rotatedKeys[2]);
        assertEq(NoirVerifierAdapter(syncedNoir).SBOM_KEY(), rotatedKeys[3]);
        assertEq(NoirVerifierAdapter(syncedNoir).CIRCUIT_VK_HASH(), bytes32(VK_HASH));

        // ADMIN_ADDRESS assente (zero): DeployNoirScript.syncVerifier funziona comunque.
        vm.setEnv("ADMIN_ADDRESS", vm.toString(address(0)));
        address syncedNoirNoExpected = deployNoirScript.syncVerifier(address(registry));
        assertEq(address(registry.zkVerifier()), syncedNoirNoExpected);
        assertEq(NoirVerifierAdapter(syncedNoirNoExpected).SAST_KEY(), rotatedKeys[0]);

        // ORACLE_ADDRESS vuoto: derivato da ORACLE_SIGNER_PRIVATE_KEY.
        vm.setEnv("ZKTLS_MODE", "tlsnotary");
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
    // DeployScript.sync / DeployNoirScript
    // ---------------------------------------------------------------------

    function testSyncSwitchesVerifierBetweenModesWithoutChangingRoles() public {
        (CertificateRegistry registry, address mockVerifier) =
            deployScript.deploy(adminKey, oracle, revoker, "mock", address(0));
        assertTrue(_isMock(mockVerifier));

        address noirVerifier = deployNoirScript.sync(address(registry), adminKey, analyzerKeys);
        assertEq(address(registry.zkVerifier()), noirVerifier);
        assertTrue(noirVerifier != mockVerifier);
        assertEq(NoirVerifierAdapter(noirVerifier).SAST_KEY(), analyzerKeys[0]);
        assertEq(NoirVerifierAdapter(noirVerifier).DAST_KEY(), analyzerKeys[1]);
        assertEq(NoirVerifierAdapter(noirVerifier).LLM_KEY(), analyzerKeys[2]);
        assertEq(NoirVerifierAdapter(noirVerifier).SBOM_KEY(), analyzerKeys[3]);
        assertEq(NoirVerifierAdapter(noirVerifier).CIRCUIT_VK_HASH(), bytes32(VK_HASH));
        assertEq(deployNoirScript.expectedCircuitVkHash(), bytes32(VK_HASH));

        bytes32[4] memory rotatedKeys =
            [bytes32(uint256(0xD1)), bytes32(uint256(0xE2)), bytes32(uint256(0xF3)), bytes32(uint256(0x1A4))];
        address rotatedNoir = deployNoirScript.sync(address(registry), adminKey, rotatedKeys);
        assertEq(address(registry.zkVerifier()), rotatedNoir);
        assertTrue(rotatedNoir != noirVerifier);
        assertEq(NoirVerifierAdapter(rotatedNoir).SAST_KEY(), rotatedKeys[0]);
        assertEq(NoirVerifierAdapter(rotatedNoir).DAST_KEY(), rotatedKeys[1]);
        assertEq(NoirVerifierAdapter(rotatedNoir).LLM_KEY(), rotatedKeys[2]);
        assertEq(NoirVerifierAdapter(rotatedNoir).SBOM_KEY(), rotatedKeys[3]);

        address backToMockFromNoir = deployScript.sync(address(registry), adminKey, "mock", address(0));
        assertEq(address(registry.zkVerifier()), backToMockFromNoir);
        assertTrue(_isMock(backToMockFromNoir));

        address adapterVerifier = deployScript.sync(address(registry), adminKey, "tlsnotary", notary);
        assertEq(address(registry.zkVerifier()), adapterVerifier);
        assertTrue(adapterVerifier != mockVerifier);
        assertEq(TLSNotaryZKTLSAdapter(adapterVerifier).NOTARY_SIGNER(), notary);

        address noirFromTls = deployNoirScript.sync(address(registry), adminKey, analyzerKeys);
        assertEq(address(registry.zkVerifier()), noirFromTls);
        assertEq(NoirVerifierAdapter(noirFromTls).SAST_KEY(), analyzerKeys[0]);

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

    function testSyncRejectsNoirAndUnsupportedModeAndKeepsVerifier() public {
        (CertificateRegistry registry, address verifier) =
            deployScript.deploy(adminKey, oracle, revoker, "mock", address(0));

        vm.expectRevert(abi.encodeWithSelector(DeployScript.UnsupportedZKTLSMode.selector, ""));
        deployScript.sync(address(registry), adminKey, "", notary);
        vm.expectRevert(DeployScript.ZeroNotaryAddress.selector);
        deployScript.sync(address(registry), adminKey, "tlsnotary", address(0));
        vm.expectRevert(DeployScript.UseDeployNoirScript.selector);
        deployScript.sync(address(registry), adminKey, "noir", address(0));
        vm.expectRevert(DeployScript.UseDeployNoirScript.selector);
        deployScript.sync(address(registry), adminKey, "noir", address(0), analyzerKeys);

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

    function testDeployNoirScriptRejectsInvalidRegistryKeysAndNonAdmin() public {
        (CertificateRegistry registry, address bootstrap) =
            deployScript.deploy(adminKey, oracle, revoker, "noir", address(0), analyzerKeys);

        vm.expectRevert(abi.encodeWithSelector(DeployNoirScript.RegistryNotDeployed.selector, address(0xDEAD)));
        deployNoirScript.sync(address(0xDEAD), adminKey, analyzerKeys);

        for (uint256 i = 0; i < analyzerKeys.length; ++i) {
            bytes32[4] memory missingKey = analyzerKeys;
            missingKey[i] = bytes32(0);
            vm.expectRevert(NoirVerifierAdapter.ZeroAnalyzerKey.selector);
            deployNoirScript.sync(address(registry), adminKey, missingKey);
        }

        // Il verifier di bootstrap resta invariato dopo i revert di validazione pre-broadcast.
        assertEq(address(registry.zkVerifier()), bootstrap);
        assertFalse(BootstrapVerifier(bootstrap).verify(hex"01", hex"02"));

        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, oracle, ADMIN_ROLE)
        );
        deployNoirScript.sync(address(registry), oracleKey, analyzerKeys);
    }

    function testDeployNoirScriptReplacesBootstrapVerifier() public {
        (CertificateRegistry registry, address bootstrap) =
            deployScript.deploy(adminKey, oracle, revoker, "noir", address(0), analyzerKeys);
        assertFalse(BootstrapVerifier(bootstrap).verify(hex"01", hex"02"));

        address noirVerifier = deployNoirScript.sync(address(registry), adminKey, analyzerKeys);
        assertEq(address(registry.zkVerifier()), noirVerifier);
        assertEq(NoirVerifierAdapter(noirVerifier).SAST_KEY(), analyzerKeys[0]);
        assertEq(NoirVerifierAdapter(noirVerifier).DAST_KEY(), analyzerKeys[1]);
        assertEq(NoirVerifierAdapter(noirVerifier).LLM_KEY(), analyzerKeys[2]);
        assertEq(NoirVerifierAdapter(noirVerifier).SBOM_KEY(), analyzerKeys[3]);
        assertEq(NoirVerifierAdapter(noirVerifier).CIRCUIT_VK_HASH(), bytes32(VK_HASH));
        _assertRoles(registry);
    }
}

// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {CertificateRegistry} from "../src/CertificateRegistry.sol";
import {IZKVerifier} from "../src/interfaces/IZKVerifier.sol";
import {MockZKVerifier} from "../src/verifiers/MockZKVerifier.sol";

contract CertificateRegistryTest is Test {
    CertificateRegistry internal registry;
    MockZKVerifier internal mockVerifier;

    address internal admin = address(0xA11CE);
    address internal oracle = address(0x02AC1E);
    address internal revoker = address(0x2E70CE);
    address internal attacker = address(0xBAD);
    bytes32 internal constant COMMIT = 0x0000000000000000000000000123456789abcdef0123456789abcdef01234567;

    function setUp() public {
        mockVerifier = new MockZKVerifier();
        registry = new CertificateRegistry(admin, oracle, revoker, address(mockVerifier));
    }

    function testRegisterAndValidate() public {
        bytes32 certHash = keccak256("cert-1");
        bytes32 sbomHash = keccak256("sbom-1");
        bytes32 commitHash = COMMIT;
        bytes32 sourceDigest = keccak256("source-1");
        uint64 expiresAt = uint64(block.timestamp + 30 days);

        vm.prank(oracle);
        registry.registerCertificate(certHash, sbomHash, commitHash, sourceDigest, expiresAt, hex"01", hex"02");

        assertTrue(registry.isValid(certHash));
        CertificateRegistry.CertificateRecord memory rec = registry.getCertificate(certHash);
        assertEq(rec.sbomHash, sbomHash);
        assertEq(rec.commitHash, commitHash);
        assertEq(rec.sourceDigest, sourceDigest);
        assertFalse(rec.revoked);
    }

    function testOnlyOracleCanRegister() public {
        bytes32 certHash = keccak256("cert-2");
        uint64 expiresAt = uint64(block.timestamp + 1 days);

        vm.prank(attacker);
        vm.expectRevert();
        registry.registerCertificate(certHash, keccak256("s"), COMMIT, keccak256("d"), expiresAt, hex"01", hex"02");
    }

    function testExpiresAndRevokes() public {
        bytes32 certHash = keccak256("cert-3");
        uint64 expiresAt = uint64(block.timestamp + 7 days);

        vm.prank(oracle);
        registry.registerCertificate(certHash, keccak256("s"), COMMIT, keccak256("d"), expiresAt, hex"01", hex"02");
        assertTrue(registry.isValid(certHash));

        vm.warp(expiresAt + 1);
        assertFalse(registry.isValid(certHash));
    }

    function testRevokeCertificate() public {
        bytes32 certHash = keccak256("cert-revoke");
        uint64 expiresAt = uint64(block.timestamp + 7 days);

        vm.prank(oracle);
        registry.registerCertificate(certHash, keccak256("s"), COMMIT, keccak256("d"), expiresAt, hex"01", hex"02");
        assertTrue(registry.isValid(certHash));

        vm.prank(revoker);
        registry.revokeCertificate(certHash, "CVE-2026-0001");
        assertFalse(registry.isValid(certHash));
    }

    function testOnlyRevokerCanRevoke() public {
        bytes32 certHash = keccak256("cert-auth-revoke");
        uint64 expiresAt = uint64(block.timestamp + 7 days);

        vm.prank(oracle);
        registry.registerCertificate(certHash, keccak256("s"), COMMIT, keccak256("d"), expiresAt, hex"01", hex"02");

        vm.prank(attacker);
        vm.expectRevert();
        registry.revokeCertificate(certHash, "unauthorized");
    }

    function testRejectZeroSourceDigestAndEmptyProof() public {
        bytes32 certHash = keccak256("cert-zero-src");
        uint64 expiresAt = uint64(block.timestamp + 7 days);

        vm.prank(oracle);
        vm.expectRevert(CertificateRegistry.ZeroHash.selector);
        registry.registerCertificate(certHash, keccak256("s"), COMMIT, bytes32(0), expiresAt, hex"01", hex"02");

        vm.prank(oracle);
        vm.expectRevert(CertificateRegistry.InvalidZKProof.selector);
        registry.registerCertificate(certHash, keccak256("s"), COMMIT, keccak256("d"), expiresAt, hex"", hex"02");

        vm.prank(oracle);
        vm.expectRevert(CertificateRegistry.InvalidZKProof.selector);
        registry.registerCertificate(certHash, keccak256("s"), COMMIT, keccak256("d"), expiresAt, hex"01", hex"");
    }

    function testFuzzRejectZeroHashes(bytes32 sbomHash, bytes32 commitHash, bytes32 sourceDigest) public {
        uint64 expiresAt = uint64(block.timestamp + 10 days);
        vm.prank(oracle);
        vm.expectRevert(CertificateRegistry.ZeroHash.selector);
        registry.registerCertificate(bytes32(0), sbomHash, commitHash, sourceDigest, expiresAt, hex"01", hex"02");
    }

    function testAcceptsExactMaxValidityDuration() public {
        bytes32 certHash = keccak256("cert-90d");
        uint64 maxDuration = registry.MAX_VALIDITY_DURATION();
        assertEq(maxDuration, 90 days);
        uint64 expiresAt = uint64(block.timestamp + maxDuration);

        vm.prank(oracle);
        registry.registerCertificate(certHash, keccak256("s"), COMMIT, keccak256("d"), expiresAt, hex"01", hex"02");
        assertTrue(registry.isValid(certHash));
    }

    function testRejectsExpirationBeyond90Days() public {
        bytes32 certHash = keccak256("cert-90d-plus-1");
        uint64 expiresAt = uint64(block.timestamp + 90 days + 1);

        vm.prank(oracle);
        vm.expectRevert(
            abi.encodeWithSelector(CertificateRegistry.InvalidExpiration.selector, expiresAt, block.timestamp)
        );
        registry.registerCertificate(certHash, keccak256("s"), COMMIT, keccak256("d"), expiresAt, hex"01", hex"02");
    }

    function testRejectsPastOrCurrentExpiration() public {
        bytes32 certHash = keccak256("cert-expired");
        uint64 expiresAt = uint64(block.timestamp);

        vm.prank(oracle);
        vm.expectRevert(
            abi.encodeWithSelector(CertificateRegistry.InvalidExpiration.selector, expiresAt, block.timestamp)
        );
        registry.registerCertificate(certHash, keccak256("s"), COMMIT, keccak256("d"), expiresAt, hex"01", hex"02");
    }

    function _register(bytes32 certHash) internal {
        uint64 expiresAt = uint64(block.timestamp + 7 days);
        vm.prank(oracle);
        registry.registerCertificate(certHash, keccak256("s"), COMMIT, keccak256("d"), expiresAt, hex"01", hex"02");
    }

    function testRejectsVerifierWithoutCode() public {
        address eoa = address(0xE0A);

        vm.expectRevert(abi.encodeWithSelector(CertificateRegistry.InvalidVerifierContract.selector, eoa));
        new CertificateRegistry(admin, oracle, revoker, eoa);

        address previous = address(registry.zkVerifier());
        vm.prank(admin);
        vm.expectRevert(abi.encodeWithSelector(CertificateRegistry.InvalidVerifierContract.selector, eoa));
        registry.setZKVerifier(eoa);
        assertEq(address(registry.zkVerifier()), previous);
    }

    function testFuzzRejectsNonCanonicalCommitHash(bytes32 commitHash) public {
        vm.assume(uint256(commitHash) >> 160 != 0);
        bytes32 certHash = keccak256("cert-non-canonical");
        uint64 expiresAt = uint64(block.timestamp + 7 days);

        vm.prank(oracle);
        vm.expectRevert(abi.encodeWithSelector(CertificateRegistry.InvalidCommitHash.selector, commitHash));
        registry.registerCertificate(certHash, keccak256("s"), commitHash, keccak256("d"), expiresAt, hex"01", hex"02");
    }

    function testRejectsEmptyRevocationReason() public {
        bytes32 certHash = keccak256("cert-empty-reason");
        _register(certHash);

        vm.prank(revoker);
        vm.expectRevert(CertificateRegistry.EmptyRevocationReason.selector);
        registry.revokeCertificate(certHash, "");
        assertTrue(registry.isValid(certHash));
    }

    function testPauseBlocksRegistrationButNotRevocation() public {
        bytes32 beforeHash = keccak256("before");
        bytes32 afterHash = keccak256("after");
        _register(beforeHash);

        vm.prank(admin);
        registry.pause();

        uint64 expiresAt = uint64(block.timestamp + 7 days);
        vm.prank(oracle);
        vm.expectRevert(Pausable.EnforcedPause.selector);
        registry.registerCertificate(afterHash, keccak256("s"), COMMIT, keccak256("d"), expiresAt, hex"01", hex"02");

        vm.prank(revoker);
        registry.revokeCertificate(beforeHash, "CVE-2026-0099");
        assertFalse(registry.isValid(beforeHash));

        vm.prank(admin);
        registry.unpause();

        vm.prank(oracle);
        registry.registerCertificate(afterHash, keccak256("s"), COMMIT, keccak256("d"), expiresAt, hex"01", hex"02");
        assertTrue(registry.isValid(afterHash));
    }

    function testConstructorRejectsZeroAddresses() public {
        address verifierAddr = address(mockVerifier);

        vm.expectRevert(CertificateRegistry.ZeroAddress.selector);
        new CertificateRegistry(address(0), oracle, revoker, verifierAddr);

        vm.expectRevert(CertificateRegistry.ZeroAddress.selector);
        new CertificateRegistry(admin, address(0), revoker, verifierAddr);

        vm.expectRevert(CertificateRegistry.ZeroAddress.selector);
        new CertificateRegistry(admin, oracle, address(0), verifierAddr);

        vm.expectRevert(CertificateRegistry.ZeroAddress.selector);
        new CertificateRegistry(admin, oracle, revoker, address(0));
    }

    function testSetZKVerifierPermissionsAndEvent() public {
        MockZKVerifier nextVerifier = new MockZKVerifier();
        address previous = address(registry.zkVerifier());
        bytes32 adminRole = registry.DEFAULT_ADMIN_ROLE();

        vm.prank(attacker);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, attacker, adminRole)
        );
        registry.setZKVerifier(address(nextVerifier));

        vm.prank(admin);
        vm.expectRevert(CertificateRegistry.ZeroAddress.selector);
        registry.setZKVerifier(address(0));

        vm.prank(admin);
        vm.expectEmit(true, true, false, false, address(registry));
        emit CertificateRegistry.ZKVerifierUpdated(previous, address(nextVerifier));
        registry.setZKVerifier(address(nextVerifier));
        assertEq(address(registry.zkVerifier()), address(nextVerifier));
    }

    function testOnlyPauserCanPauseAndUnpause() public {
        bytes32 pauserRole = registry.PAUSER_ROLE();

        vm.prank(attacker);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, attacker, pauserRole)
        );
        registry.pause();

        vm.prank(admin);
        registry.pause();

        vm.prank(attacker);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, attacker, pauserRole)
        );
        registry.unpause();
    }

    function testRejectsDuplicateCertificate() public {
        bytes32 certHash = keccak256("cert-dup");
        _register(certHash);
        CertificateRegistry.CertificateRecord memory original = registry.getCertificate(certHash);

        uint64 newExpiresAt = uint64(block.timestamp + 30 days);
        vm.prank(oracle);
        vm.expectRevert(abi.encodeWithSelector(CertificateRegistry.CertificateAlreadyExists.selector, certHash));
        registry.registerCertificate(certHash, keccak256("s2"), COMMIT, keccak256("d2"), newExpiresAt, hex"03", hex"04");

        CertificateRegistry.CertificateRecord memory afterAttempt = registry.getCertificate(certHash);
        assertEq(afterAttempt.sbomHash, original.sbomHash);
        assertEq(afterAttempt.commitHash, original.commitHash);
        assertEq(afterAttempt.sourceDigest, original.sourceDigest);
        assertEq(afterAttempt.issuer, original.issuer);
        assertEq(afterAttempt.issuedAt, original.issuedAt);
        assertEq(afterAttempt.expiresAt, original.expiresAt);
        assertEq(afterAttempt.revoked, original.revoked);
        assertEq(afterAttempt.exists, original.exists);
    }

    function testRejectsProofRefusedByVerifier() public {
        bytes32 certHash = keccak256("cert-refused");
        uint64 expiresAt = uint64(block.timestamp + 7 days);

        vm.mockCall(address(mockVerifier), abi.encodeWithSelector(IZKVerifier.verify.selector), abi.encode(false));

        vm.prank(oracle);
        vm.expectRevert(CertificateRegistry.InvalidZKProof.selector);
        registry.registerCertificate(certHash, keccak256("s"), COMMIT, keccak256("d"), expiresAt, hex"01", hex"02");
        assertFalse(registry.isValid(certHash));
    }

    function testRevokeErrors() public {
        bytes32 missingHash = keccak256("cert-missing");
        vm.prank(revoker);
        vm.expectRevert(abi.encodeWithSelector(CertificateRegistry.CertificateNotFound.selector, missingHash));
        registry.revokeCertificate(missingHash, "missing");

        bytes32 certHash = keccak256("cert-already-revoked");
        _register(certHash);
        vm.prank(revoker);
        registry.revokeCertificate(certHash, "first-reason");

        vm.prank(revoker);
        vm.expectRevert(abi.encodeWithSelector(CertificateRegistry.CertificateAlreadyRevoked.selector, certHash));
        registry.revokeCertificate(certHash, "second-reason");
    }

    function testGetCertificateNotFound() public {
        bytes32 missingHash = keccak256("cert-not-found");
        vm.expectRevert(abi.encodeWithSelector(CertificateRegistry.CertificateNotFound.selector, missingHash));
        registry.getCertificate(missingHash);
    }

    function testValidityBoundary() public {
        bytes32 certHash = keccak256("cert-boundary");
        uint64 expiresAt = uint64(block.timestamp + 7 days);
        _register(certHash);

        vm.warp(expiresAt - 1);
        assertTrue(registry.isValid(certHash));

        vm.warp(expiresAt);
        assertFalse(registry.isValid(certHash));
    }
}

// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {CertificateRegistry} from "../src/CertificateRegistry.sol";
import {MockZKVerifier} from "../src/verifiers/MockZKVerifier.sol";

contract CertificateRegistryTest is Test {
    CertificateRegistry internal registry;
    MockZKVerifier internal mockVerifier;

    address internal admin = address(0xA11CE);
    address internal oracle = address(0x02AC1E);
    address internal revoker = address(0x2E70CE);
    address internal attacker = address(0xBAD);

    function setUp() public {
        mockVerifier = new MockZKVerifier();
        registry = new CertificateRegistry(admin, oracle, revoker, address(mockVerifier));
    }

    function testRegisterAndValidate() public {
        bytes32 certHash = keccak256("cert-1");
        bytes32 sbomHash = keccak256("sbom-1");
        bytes32 commitHash = keccak256("commit-1");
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
        registry.registerCertificate(
            certHash, keccak256("s"), keccak256("c"), keccak256("d"), expiresAt, hex"01", hex"02"
        );
    }

    function testExpiresAndRevokes() public {
        bytes32 certHash = keccak256("cert-3");
        uint64 expiresAt = uint64(block.timestamp + 7 days);

        vm.prank(oracle);
        registry.registerCertificate(
            certHash, keccak256("s"), keccak256("c"), keccak256("d"), expiresAt, hex"01", hex"02"
        );
        assertTrue(registry.isValid(certHash));

        vm.warp(expiresAt + 1);
        assertFalse(registry.isValid(certHash));
    }

    function testRevokeCertificate() public {
        bytes32 certHash = keccak256("cert-revoke");
        uint64 expiresAt = uint64(block.timestamp + 7 days);

        vm.prank(oracle);
        registry.registerCertificate(
            certHash, keccak256("s"), keccak256("c"), keccak256("d"), expiresAt, hex"01", hex"02"
        );
        assertTrue(registry.isValid(certHash));

        vm.prank(revoker);
        registry.revokeCertificate(certHash, "CVE-2026-0001");
        assertFalse(registry.isValid(certHash));
    }

    function testOnlyRevokerCanRevoke() public {
        bytes32 certHash = keccak256("cert-auth-revoke");
        uint64 expiresAt = uint64(block.timestamp + 7 days);

        vm.prank(oracle);
        registry.registerCertificate(
            certHash, keccak256("s"), keccak256("c"), keccak256("d"), expiresAt, hex"01", hex"02"
        );

        vm.prank(attacker);
        vm.expectRevert();
        registry.revokeCertificate(certHash, "unauthorized");
    }

    function testRejectZeroSourceDigestAndEmptyProof() public {
        bytes32 certHash = keccak256("cert-zero-src");
        uint64 expiresAt = uint64(block.timestamp + 7 days);

        vm.prank(oracle);
        vm.expectRevert(CertificateRegistry.ZeroHash.selector);
        registry.registerCertificate(certHash, keccak256("s"), keccak256("c"), bytes32(0), expiresAt, hex"01", hex"02");

        vm.prank(oracle);
        vm.expectRevert(CertificateRegistry.InvalidZKProof.selector);
        registry.registerCertificate(
            certHash, keccak256("s"), keccak256("c"), keccak256("d"), expiresAt, hex"", hex"02"
        );

        vm.prank(oracle);
        vm.expectRevert(CertificateRegistry.InvalidZKProof.selector);
        registry.registerCertificate(
            certHash, keccak256("s"), keccak256("c"), keccak256("d"), expiresAt, hex"01", hex""
        );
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
        registry.registerCertificate(
            certHash, keccak256("s"), keccak256("c"), keccak256("d"), expiresAt, hex"01", hex"02"
        );
        assertTrue(registry.isValid(certHash));
    }

    function testRejectsExpirationBeyond90Days() public {
        bytes32 certHash = keccak256("cert-90d-plus-1");
        uint64 expiresAt = uint64(block.timestamp + 90 days + 1);

        vm.prank(oracle);
        vm.expectRevert(
            abi.encodeWithSelector(CertificateRegistry.InvalidExpiration.selector, expiresAt, block.timestamp)
        );
        registry.registerCertificate(
            certHash, keccak256("s"), keccak256("c"), keccak256("d"), expiresAt, hex"01", hex"02"
        );
    }

    function testRejectsPastOrCurrentExpiration() public {
        bytes32 certHash = keccak256("cert-expired");
        uint64 expiresAt = uint64(block.timestamp);

        vm.prank(oracle);
        vm.expectRevert(
            abi.encodeWithSelector(CertificateRegistry.InvalidExpiration.selector, expiresAt, block.timestamp)
        );
        registry.registerCertificate(
            certHash, keccak256("s"), keccak256("c"), keccak256("d"), expiresAt, hex"01", hex"02"
        );
    }
}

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
    address internal attacker = address(0xBAD);

    function setUp() public {
        mockVerifier = new MockZKVerifier();
        registry = new CertificateRegistry(admin, oracle, address(mockVerifier));
    }

    function testRegisterAndValidate() public {
        bytes32 certHash = keccak256("cert-1");
        bytes32 sbomHash = keccak256("sbom-1");
        bytes32 commitHash = keccak256("commit-1");
        uint64 expiresAt = uint64(block.timestamp + 30 days);

        vm.prank(oracle);
        registry.registerCertificate(certHash, sbomHash, commitHash, expiresAt, hex"01", hex"02");

        assertTrue(registry.isValid(certHash));
        CertificateRegistry.CertificateRecord memory rec = registry.getCertificate(certHash);
        assertEq(rec.sbomHash, sbomHash);
        assertEq(rec.commitHash, commitHash);
        assertFalse(rec.revoked);
    }

    function testOnlyOracleCanRegister() public {
        bytes32 certHash = keccak256("cert-2");
        uint64 expiresAt = uint64(block.timestamp + 1 days);

        vm.prank(attacker);
        vm.expectRevert();
        registry.registerCertificate(certHash, keccak256("s"), keccak256("c"), expiresAt, hex"01", hex"02");
    }

    function testExpiresAndRevokes() public {
        bytes32 certHash = keccak256("cert-3");
        uint64 expiresAt = uint64(block.timestamp + 7 days);

        vm.prank(oracle);
        registry.registerCertificate(certHash, keccak256("s"), keccak256("c"), expiresAt, hex"01", hex"02");
        assertTrue(registry.isValid(certHash));

        vm.warp(expiresAt + 1);
        assertFalse(registry.isValid(certHash));
    }

    function testRevokeCertificate() public {
        bytes32 certHash = keccak256("cert-revoke");
        uint64 expiresAt = uint64(block.timestamp + 7 days);

        vm.prank(oracle);
        registry.registerCertificate(certHash, keccak256("s"), keccak256("c"), expiresAt, hex"01", hex"02");
        assertTrue(registry.isValid(certHash));

        vm.prank(admin);
        registry.revokeCertificate(certHash, "CVE-2026-0001");
        assertFalse(registry.isValid(certHash));
    }

    function testFuzzRejectZeroHashes(bytes32 sbomHash, bytes32 commitHash) public {
        uint64 expiresAt = uint64(block.timestamp + 10 days);
        vm.prank(oracle);
        vm.expectRevert(CertificateRegistry.ZeroHash.selector);
        registry.registerCertificate(bytes32(0), sbomHash, commitHash, expiresAt, hex"01", hex"02");
    }
}

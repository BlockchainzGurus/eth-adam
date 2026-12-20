// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {CertificateRegistry} from "../src/CertificateRegistry.sol";
import {MockZKVerifier} from "../src/verifiers/MockZKVerifier.sol";

contract RegistryHandler is Test {
    CertificateRegistry internal immutable REGISTRY;
    address internal immutable ADMIN;
    address internal immutable ORACLE;
    address internal immutable REVOKER;

    bytes32[] internal _registeredHashes;
    bytes32[] internal _revokedHashes;
    mapping(bytes32 certHash => CertificateRegistry.CertificateRecord record) internal _snapshots;
    mapping(bytes32 certHash => bool revoked) internal _trackedRevoked;
    uint256 public successfulRegistrations;

    constructor(CertificateRegistry registry_, address admin_, address oracle_, address revoker_) {
        REGISTRY = registry_;
        ADMIN = admin_;
        ORACLE = oracle_;
        REVOKER = revoker_;
    }

    function register(uint256 seed, uint64 duration) external {
        if (REGISTRY.paused()) return;

        uint256 bucket = seed % 32;
        bytes32 certHash = bytes32(uint256(keccak256(abi.encodePacked("cert", bucket))) | 1);
        if (_snapshots[certHash].exists) return;

        uint64 validDuration = uint64(bound(duration, 1, REGISTRY.MAX_VALIDITY_DURATION()));
        if (block.timestamp > type(uint64).max - validDuration) return;

        bytes32 sbomHash = bytes32(uint256(keccak256(abi.encodePacked("sbom", seed))) | 1);
        bytes32 commitHash = bytes32(uint256(uint160(uint256(keccak256(abi.encodePacked("commit", seed))))) | 1);
        bytes32 sourceDigest = bytes32(uint256(keccak256(abi.encodePacked("source", seed))) | 1);
        uint64 expiresAt = uint64(block.timestamp) + validDuration;

        vm.prank(ORACLE);
        REGISTRY.registerCertificate(certHash, sbomHash, commitHash, sourceDigest, expiresAt, hex"01", hex"02");

        _snapshots[certHash] = REGISTRY.getCertificate(certHash);
        _registeredHashes.push(certHash);
        successfulRegistrations++;
    }

    function revoke(uint256 seed) external {
        uint256 count = _registeredHashes.length;
        if (count == 0) return;

        bytes32 certHash = _registeredHashes[seed % count];
        if (_trackedRevoked[certHash]) return;

        vm.prank(REVOKER);
        REGISTRY.revokeCertificate(certHash, "invariant-revocation");

        _trackedRevoked[certHash] = true;
        _revokedHashes.push(certHash);
    }

    function warp(uint32 delta) external {
        uint256 boundedDelta = bound(delta, 1, 30 days);
        if (block.timestamp > type(uint64).max - 365 days) return;
        vm.warp(block.timestamp + boundedDelta);
    }

    function togglePause() external {
        bool isPaused = REGISTRY.paused();
        vm.prank(ADMIN);
        if (isPaused) {
            REGISTRY.unpause();
        } else {
            REGISTRY.pause();
        }
    }

    function registeredCount() external view returns (uint256) {
        return _registeredHashes.length;
    }

    function registeredHashAt(uint256 index) external view returns (bytes32) {
        return _registeredHashes[index];
    }

    function revokedCount() external view returns (uint256) {
        return _revokedHashes.length;
    }

    function revokedHashAt(uint256 index) external view returns (bytes32) {
        return _revokedHashes[index];
    }

    function snapshotOf(bytes32 certHash) external view returns (CertificateRegistry.CertificateRecord memory) {
        return _snapshots[certHash];
    }
}

contract CertificateRegistryInvariantTest is Test {
    CertificateRegistry internal registry;
    MockZKVerifier internal mockVerifier;
    RegistryHandler internal handler;

    address internal admin = address(0xA11CE);
    address internal oracle = address(0x02AC1E);
    address internal revoker = address(0x2E70CE);

    function setUp() public {
        mockVerifier = new MockZKVerifier();
        registry = new CertificateRegistry(admin, oracle, revoker, address(mockVerifier));
        handler = new RegistryHandler(registry, admin, oracle, revoker);
        targetContract(address(handler));
    }

    function invariant_RevokedNeverValid() public view {
        uint256 count = handler.revokedCount();
        for (uint256 i = 0; i < count; i++) {
            bytes32 certHash = handler.revokedHashAt(i);
            assertFalse(registry.isValid(certHash));
        }
    }

    function invariant_RecordNeverOverwritten() public view {
        uint256 count = handler.registeredCount();
        for (uint256 i = 0; i < count; i++) {
            bytes32 certHash = handler.registeredHashAt(i);
            CertificateRegistry.CertificateRecord memory expected = handler.snapshotOf(certHash);
            CertificateRegistry.CertificateRecord memory actual = registry.getCertificate(certHash);

            assertEq(actual.certHash, expected.certHash);
            assertEq(actual.sbomHash, expected.sbomHash);
            assertEq(actual.commitHash, expected.commitHash);
            assertEq(actual.sourceDigest, expected.sourceDigest);
            assertEq(actual.issuer, expected.issuer);
            assertEq(actual.issuedAt, expected.issuedAt);
            assertEq(actual.expiresAt, expected.expiresAt);
            assertEq(actual.exists, expected.exists);
        }
    }

    function invariant_ValidityAtMost90Days() public view {
        uint256 count = handler.registeredCount();
        uint64 maxDuration = registry.MAX_VALIDITY_DURATION();
        for (uint256 i = 0; i < count; i++) {
            bytes32 certHash = handler.registeredHashAt(i);
            CertificateRegistry.CertificateRecord memory record = registry.getCertificate(certHash);
            assertLe(record.expiresAt - record.issuedAt, maxDuration);
        }
    }

    function afterInvariant() public view {
        assertGt(handler.successfulRegistrations(), 0);
    }
}

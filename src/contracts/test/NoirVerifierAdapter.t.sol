// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {CertificateRegistry} from "../src/CertificateRegistry.sol";
import {VK_HASH} from "../src/verifiers/HonkVerifier.sol";
import {NoirVerifierAdapter} from "../src/verifiers/NoirVerifierAdapter.sol";

contract NoirVerifierAdapterTest is Test {
    CertificateRegistry internal registry;
    NoirVerifierAdapter internal adapter;

    bytes internal proof;
    bytes32 internal certHash;
    bytes32 internal sbomHash;
    bytes32 internal commitHash;
    bytes32 internal sourceDigest;
    uint64 internal oldest;
    uint64 internal newest;
    bytes32[3] internal keys;

    function setUp() public {
        vm.chainId(13370);
        string memory json = vm.readFile("../services/testdata/noir/proof.json");
        proof = vm.parseJsonBytes(json, ".proof");
        certHash = vm.parseJsonBytes32(json, ".cert");
        sbomHash = vm.parseJsonBytes32(json, ".sbom");
        commitHash = vm.parseJsonBytes32(json, ".commit");
        sourceDigest = vm.parseJsonBytes32(json, ".source");
        keys =
            [vm.parseJsonBytes32(json, ".sast"), vm.parseJsonBytes32(json, ".dast"), vm.parseJsonBytes32(json, ".llm")];
        oldest = uint64(vm.parseJsonUint(json, ".oldest"));
        newest = uint64(vm.parseJsonUint(json, ".newest"));
        vm.warp(newest);

        adapter = _deployAdapter(keys[0], keys[1], keys[2]);
        registry = _deployRegistry(adapter);
    }

    function _deployAdapter(bytes32 sastKey, bytes32 dastKey, bytes32 llmKey) internal returns (NoirVerifierAdapter) {
        return new NoirVerifierAdapter(sastKey, dastKey, llmKey);
    }

    function _deployRegistry(NoirVerifierAdapter verifier) internal returns (CertificateRegistry) {
        return new CertificateRegistry(address(this), address(this), address(this), address(verifier));
    }

    function _send(
        CertificateRegistry target,
        bytes32 cert,
        bytes32 sbom,
        bytes32 commit,
        bytes32 source,
        uint64 oldestTs,
        uint64 newestTs,
        bytes memory proofBytes
    ) internal {
        target.registerCertificate(
            cert, sbom, commit, source, uint64(block.timestamp + 7 days), proofBytes, abi.encode(oldestTs, newestTs)
        );
    }

    function _expectInvalidProof(
        bytes32 cert,
        bytes32 sbom,
        bytes32 commit,
        bytes32 source,
        uint64 oldestTs,
        uint64 newestTs,
        bytes memory proofBytes
    ) internal {
        vm.expectRevert(CertificateRegistry.InvalidZKProof.selector);
        _send(registry, cert, sbom, commit, source, oldestTs, newestTs, proofBytes);
    }

    function testAcceptsRealProof() public {
        assertEq(adapter.CIRCUIT_VK_HASH(), bytes32(VK_HASH));
        assertEq(adapter.MAX_AGE(), 24 hours);
        assertEq(adapter.MAX_CLOCK_SKEW(), 5 minutes);
        assertEq(adapter.SAST_KEY(), keys[0]);
        assertEq(adapter.DAST_KEY(), keys[1]);
        assertEq(adapter.LLM_KEY(), keys[2]);

        _send(registry, certHash, sbomHash, commitHash, sourceDigest, oldest, newest, proof);
        assertTrue(registry.isValid(certHash));
    }

    function testAgeBoundary() public {
        vm.warp(uint256(oldest) + 24 hours);
        _send(registry, certHash, sbomHash, commitHash, sourceDigest, oldest, newest, proof);
        assertTrue(registry.isValid(certHash));

        CertificateRegistry freshRegistry = _deployRegistry(adapter);
        vm.warp(uint256(oldest) + 24 hours + 1);
        vm.expectRevert(CertificateRegistry.InvalidZKProof.selector);
        _send(freshRegistry, certHash, sbomHash, commitHash, sourceDigest, oldest, newest, proof);
    }

    function testFutureBoundary() public {
        vm.warp(uint256(newest) - 5 minutes);
        _send(registry, certHash, sbomHash, commitHash, sourceDigest, oldest, newest, proof);
        assertTrue(registry.isValid(certHash));

        CertificateRegistry freshRegistry = _deployRegistry(adapter);
        vm.warp(uint256(newest) - 5 minutes - 1);
        vm.expectRevert(CertificateRegistry.InvalidZKProof.selector);
        _send(freshRegistry, certHash, sbomHash, commitHash, sourceDigest, oldest, newest, proof);
    }

    function testFalseDatesAreRejected() public {
        vm.warp(uint256(oldest) + 25 hours);
        _expectInvalidProof(certHash, sbomHash, commitHash, sourceDigest, oldest + 2 hours, newest + 2 hours, proof);
    }

    function testAlteredHashesAreRejected() public {
        bytes32 flip = bytes32(uint256(1));
        _expectInvalidProof(certHash ^ flip, sbomHash, commitHash, sourceDigest, oldest, newest, proof);
        _expectInvalidProof(certHash, sbomHash ^ flip, commitHash, sourceDigest, oldest, newest, proof);
        _expectInvalidProof(certHash, sbomHash, commitHash ^ flip, sourceDigest, oldest, newest, proof);
        _expectInvalidProof(certHash, sbomHash, commitHash, sourceDigest ^ flip, oldest, newest, proof);
    }

    function testOtherChainOrKeyIsRejected() public {
        vm.chainId(1);
        _expectInvalidProof(certHash, sbomHash, commitHash, sourceDigest, oldest, newest, proof);

        vm.chainId(13370);
        bytes32 flip = bytes32(uint256(1));

        registry = _deployRegistry(_deployAdapter(keys[0] ^ flip, keys[1], keys[2]));
        _expectInvalidProof(certHash, sbomHash, commitHash, sourceDigest, oldest, newest, proof);

        registry = _deployRegistry(_deployAdapter(keys[0], keys[1] ^ flip, keys[2]));
        _expectInvalidProof(certHash, sbomHash, commitHash, sourceDigest, oldest, newest, proof);

        registry = _deployRegistry(_deployAdapter(keys[0], keys[1], keys[2] ^ flip));
        _expectInvalidProof(certHash, sbomHash, commitHash, sourceDigest, oldest, newest, proof);
    }

    function testAlteredProofIsRejected() public {
        bytes memory encodedPublicInputs =
            abi.encode(certHash, sbomHash, commitHash, sourceDigest, abi.encode(oldest, newest));
        assertFalse(adapter.verify(hex"", encodedPublicInputs));
        assertFalse(adapter.verify(proof, hex""));

        _expectInvalidProof(certHash, sbomHash, commitHash, sourceDigest, oldest, newest, hex"");

        bytes memory truncated = new bytes(proof.length - 1);
        for (uint256 i = 0; i < truncated.length; ++i) {
            truncated[i] = proof[i];
        }
        _expectInvalidProof(certHash, sbomHash, commitHash, sourceDigest, oldest, newest, truncated);

        bytes memory altered = proof;
        for (uint256 step = 0; step < 32; ++step) {
            uint256 idx = step * (proof.length / 32) + 31;
            altered[idx] ^= 0x01;
            _expectInvalidProof(certHash, sbomHash, commitHash, sourceDigest, oldest, newest, altered);
            altered[idx] ^= 0x01;
        }
    }

    function testWrongInputLengthIsRejected() public {
        bytes[3] memory invalidInputs = [bytes(hex"01"), new bytes(63), new bytes(65)];
        for (uint256 i = 0; i < invalidInputs.length; ++i) {
            vm.expectRevert(CertificateRegistry.InvalidZKProof.selector);
            registry.registerCertificate(
                certHash, sbomHash, commitHash, sourceDigest, uint64(block.timestamp + 7 days), proof, invalidInputs[i]
            );
        }
    }

    function testConstructorRejectsZeroKey() public {
        vm.expectRevert(NoirVerifierAdapter.ZeroAnalyzerKey.selector);
        _deployAdapter(bytes32(0), keys[1], keys[2]);

        vm.expectRevert(NoirVerifierAdapter.ZeroAnalyzerKey.selector);
        _deployAdapter(keys[0], bytes32(0), keys[2]);

        vm.expectRevert(NoirVerifierAdapter.ZeroAnalyzerKey.selector);
        _deployAdapter(keys[0], keys[1], bytes32(0));
    }
}

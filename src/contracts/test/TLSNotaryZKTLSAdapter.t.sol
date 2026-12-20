// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {CertificateRegistry} from "../src/CertificateRegistry.sol";
import {TLSNotaryZKTLSAdapter} from "../src/verifiers/TLSNotaryZKTLSAdapter.sol";

contract TLSNotaryZKTLSAdapterTest is Test {
    TLSNotaryZKTLSAdapter internal adapter;
    CertificateRegistry internal registry;

    uint256 internal notaryKey = 0xBEEF1234;
    address internal notaryAddr;
    uint256 internal wrongKey = 0xDEAD5678;

    address internal admin = address(0xA11CE);
    address internal oracle = address(0x02AC1E);
    address internal revoker = address(0x2E70CE);

    bytes16 internal constant SAMPLE_UID = 0x0102030405060708090a0b0c0d0e0f10;
    uint256 internal constant SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    function setUp() public {
        notaryAddr = vm.addr(notaryKey);
        adapter = new TLSNotaryZKTLSAdapter(notaryAddr);
        registry = new CertificateRegistry(admin, oracle, revoker, address(adapter));
    }

    function _computeLeaf(
        bytes32 certHash,
        bytes32 sbomHash,
        bytes32 commitHash,
        bytes32 sourceDigest,
        bytes32 transcriptCommitment
    ) internal view returns (bytes32) {
        return keccak256(
            abi.encode(
                adapter.DOMAIN_TAG(), block.chainid, certHash, sbomHash, commitHash, sourceDigest, transcriptCommitment
            )
        );
    }

    function _hashPair(uint8 hashAlg, bytes32 left, bytes32 right) internal pure returns (bytes32) {
        if (hashAlg == 0x01) {
            return sha256(abi.encodePacked(left, right));
        }
        return keccak256(abi.encodePacked(left, right));
    }

    function _buildHeader(bytes16 uid, bytes4 versionLE, uint8 hashAlg, uint8 lenByte, bytes32 merkleRoot)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(uid, versionLE, hashAlg, lenByte, merkleRoot);
    }

    function _signHeader(uint256 privKey, bytes memory headerBytes) internal pure returns (bytes memory) {
        bytes32 digest = sha256(headerBytes);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privKey, digest);
        return abi.encodePacked(r, s, v);
    }

    function _buildSingleLeafProof(
        uint256 privKey,
        uint8 hashAlg,
        bytes32 certHash,
        bytes32 sbomHash,
        bytes32 commitHash,
        bytes32 sourceDigest,
        bytes32 transcriptCommitment
    ) internal view returns (bytes memory proof, bytes memory verifierInputs) {
        bytes32 leaf = _computeLeaf(certHash, sbomHash, commitHash, sourceDigest, transcriptCommitment);
        bytes memory headerBytes = _buildHeader(SAMPLE_UID, bytes4(0), hashAlg, 0x20, leaf);
        bytes memory signature = _signHeader(privKey, headerBytes);
        bytes32[] memory emptyMerkleProof = new bytes32[](0);
        proof = abi.encode(headerBytes, signature, emptyMerkleProof, uint256(0));
        verifierInputs = abi.encode(transcriptCommitment);
    }

    function _buildFourLeafTree(uint8 hashAlg, bytes32[4] memory leaves)
        internal
        pure
        returns (bytes32 root, bytes32[2] memory level1)
    {
        level1[0] = _hashPair(hashAlg, leaves[0], leaves[1]);
        level1[1] = _hashPair(hashAlg, leaves[2], leaves[3]);
        root = _hashPair(hashAlg, level1[0], level1[1]);
    }

    function _proofForFourLeafIndex(uint256 index, bytes32[4] memory leaves, bytes32[2] memory level1)
        internal
        pure
        returns (bytes32[] memory merkleProof)
    {
        merkleProof = new bytes32[](2);
        if (index == 0) {
            merkleProof[0] = leaves[1];
            merkleProof[1] = level1[1];
        } else if (index == 1) {
            merkleProof[0] = leaves[0];
            merkleProof[1] = level1[1];
        } else if (index == 2) {
            merkleProof[0] = leaves[3];
            merkleProof[1] = level1[0];
        } else {
            merkleProof[0] = leaves[2];
            merkleProof[1] = level1[0];
        }
    }

    function testConstructorRejectsZeroAddress() public {
        vm.expectRevert(TLSNotaryZKTLSAdapter.ZeroNotaryAddress.selector);
        new TLSNotaryZKTLSAdapter(address(0));
    }

    function testVerifySingleLeafSHA256AndRegister() public {
        bytes32 certHash = keccak256("cert-tlsn-sha256-1");
        bytes32 sbomHash = keccak256("sbom-tlsn-sha256-1");
        bytes32 commitHash = 0x0000000000000000000000000123456789abcdef0123456789abcdef01234567;
        bytes32 sourceDigest = keccak256("source-tlsn-sha256-1");
        bytes32 commitment = keccak256("transcript-tlsn-sha256-1");

        (bytes memory proof, bytes memory verifierInputs) = _buildSingleLeafProof(
            notaryKey, adapter.HASH_ALG_SHA256(), certHash, sbomHash, commitHash, sourceDigest, commitment
        );
        bytes memory boundInputs = abi.encode(certHash, sbomHash, commitHash, sourceDigest, verifierInputs);

        assertTrue(adapter.verify(proof, boundInputs));

        uint64 expiresAt = uint64(block.timestamp + 90 days);
        vm.prank(oracle);
        registry.registerCertificate(certHash, sbomHash, commitHash, sourceDigest, expiresAt, proof, verifierInputs);
        assertTrue(registry.isValid(certHash));
    }

    function testVerifySingleLeafKeccak256AndRegister() public {
        bytes32 certHash = keccak256("cert-tlsn-keccak-1");
        bytes32 sbomHash = keccak256("sbom-tlsn-keccak-1");
        bytes32 commitHash = 0x000000000000000000000000fedcba9876543210fedcba9876543210fedcba98;
        bytes32 sourceDigest = keccak256("source-tlsn-keccak-1");
        bytes32 commitment = keccak256("transcript-tlsn-keccak-1");

        (bytes memory proof, bytes memory verifierInputs) = _buildSingleLeafProof(
            notaryKey, adapter.HASH_ALG_KECCAK256(), certHash, sbomHash, commitHash, sourceDigest, commitment
        );
        bytes memory boundInputs = abi.encode(certHash, sbomHash, commitHash, sourceDigest, verifierInputs);

        assertTrue(adapter.verify(proof, boundInputs));

        uint64 expiresAt = uint64(block.timestamp + 60 days);
        vm.prank(oracle);
        registry.registerCertificate(certHash, sbomHash, commitHash, sourceDigest, expiresAt, proof, verifierInputs);
        assertTrue(registry.isValid(certHash));
    }

    function _buildMultiLeafFixture(uint8 hashAlg, uint256 idx, bytes32 targetLeaf)
        internal
        view
        returns (bytes memory headerBytes, bytes memory signature, bytes32[] memory merkleProof)
    {
        bytes32[4] memory leaves = [keccak256("leaf-0"), keccak256("leaf-1"), keccak256("leaf-2"), keccak256("leaf-3")];
        leaves[idx] = targetLeaf;

        (bytes32 root, bytes32[2] memory level1) = _buildFourLeafTree(hashAlg, leaves);
        headerBytes = _buildHeader(SAMPLE_UID, bytes4(0), hashAlg, 0x20, root);
        signature = _signHeader(notaryKey, headerBytes);
        merkleProof = _proofForFourLeafIndex(idx, leaves, level1);
    }

    function _assertMultiLeafCase(uint8 hashAlg, uint256 idx, bytes32 targetLeaf, bytes memory boundInputs)
        internal
        view
    {
        (bytes memory headerBytes, bytes memory signature, bytes32[] memory merkleProof) =
            _buildMultiLeafFixture(hashAlg, idx, targetLeaf);

        assertTrue(adapter.verify(abi.encode(headerBytes, signature, merkleProof, idx), boundInputs));

        // Wrong leaf index must fail
        assertFalse(adapter.verify(abi.encode(headerBytes, signature, merkleProof, (idx + 1) % 4), boundInputs));

        // Tampered sibling must fail
        merkleProof[0] ^= bytes32(uint256(1));
        assertFalse(adapter.verify(abi.encode(headerBytes, signature, merkleProof, idx), boundInputs));
    }

    function testVerifyMultiLeafMerkleTreeBothAlgorithms() public view {
        uint8[2] memory algs = [adapter.HASH_ALG_SHA256(), adapter.HASH_ALG_KECCAK256()];
        bytes32 certHash = keccak256("cert-multi");
        bytes32 sbomHash = keccak256("sbom-multi");
        bytes32 commitHash = keccak256("commit-multi");
        bytes32 sourceDigest = keccak256("source-multi");
        bytes32 commitment = keccak256("transcript-multi");
        bytes32 targetLeaf = _computeLeaf(certHash, sbomHash, commitHash, sourceDigest, commitment);
        bytes memory boundInputs = abi.encode(certHash, sbomHash, commitHash, sourceDigest, abi.encode(commitment));

        for (uint256 a = 0; a < algs.length; ++a) {
            for (uint256 idx = 0; idx < 4; ++idx) {
                _assertMultiLeafCase(algs[a], idx, targetLeaf, boundInputs);
            }
        }
    }

    function testRejectsWrongSignerAndHighSMalleability() public {
        bytes32 certHash = keccak256("cert-tlsn-2");
        bytes32 sbomHash = keccak256("sbom-tlsn-2");
        bytes32 commitHash = keccak256("commit-tlsn-2");
        bytes32 sourceDigest = keccak256("source-tlsn-2");
        bytes32 commitment = keccak256("transcript-tlsn-2");

        (bytes memory proof, bytes memory verifierInputs) = _buildSingleLeafProof(
            wrongKey, adapter.HASH_ALG_SHA256(), certHash, sbomHash, commitHash, sourceDigest, commitment
        );
        bytes memory boundInputs = abi.encode(certHash, sbomHash, commitHash, sourceDigest, verifierInputs);

        assertFalse(adapter.verify(proof, boundInputs));

        uint64 expiresAt = uint64(block.timestamp + 30 days);
        vm.prank(oracle);
        vm.expectRevert(CertificateRegistry.InvalidZKProof.selector);
        registry.registerCertificate(certHash, sbomHash, commitHash, sourceDigest, expiresAt, proof, verifierInputs);

        // Malleated high-S signature derived from a valid Notary signature must be rejected
        bytes32 leaf = _computeLeaf(certHash, sbomHash, commitHash, sourceDigest, commitment);
        bytes memory headerBytes = _buildHeader(SAMPLE_UID, bytes4(0), adapter.HASH_ALG_SHA256(), 0x20, leaf);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(notaryKey, sha256(headerBytes));
        uint8 flippedV = v == 27 ? 28 : 27;
        bytes32 highS = bytes32(SECP256K1_N - uint256(s));
        bytes memory malleableProof = abi.encode(headerBytes, abi.encodePacked(r, highS, flippedV), new bytes32[](0), 0);
        assertFalse(adapter.verify(malleableProof, boundInputs));
    }

    function testRejectsTamperedHeaders() public view {
        bytes32 certHash = keccak256("cert-hdr");
        bytes32 sbomHash = keccak256("sbom-hdr");
        bytes32 commitHash = keccak256("commit-hdr");
        bytes32 sourceDigest = keccak256("source-hdr");
        bytes32 commitment = keccak256("transcript-hdr");
        bytes32 leaf = _computeLeaf(certHash, sbomHash, commitHash, sourceDigest, commitment);
        bytes memory boundInputs = abi.encode(certHash, sbomHash, commitHash, sourceDigest, abi.encode(commitment));
        bytes32[] memory emptyProof = new bytes32[](0);

        // Wrong header lengths: 53 bytes and 55 bytes
        bytes memory shortHeader = abi.encodePacked(SAMPLE_UID, bytes4(0), uint8(0x01), uint8(0x20), bytes31(leaf));
        bytes memory longHeader = abi.encodePacked(SAMPLE_UID, bytes4(0), uint8(0x01), uint8(0x20), leaf, bytes1(0x00));
        assertFalse(
            adapter.verify(abi.encode(shortHeader, _signHeader(notaryKey, shortHeader), emptyProof, 0), boundInputs)
        );
        assertFalse(
            adapter.verify(abi.encode(longHeader, _signHeader(notaryKey, longHeader), emptyProof, 0), boundInputs)
        );

        // Non-zero version (version = 1 little-endian)
        bytes memory badVersionHeader = _buildHeader(SAMPLE_UID, bytes4(hex"01000000"), 0x01, 0x20, leaf);
        assertFalse(
            adapter.verify(
                abi.encode(badVersionHeader, _signHeader(notaryKey, badVersionHeader), emptyProof, 0), boundInputs
            )
        );

        // Unsupported hash algorithms: 0x00, 0x02 (BLAKE3), 0x99
        uint8[3] memory badAlgs = [uint8(0x00), uint8(0x02), uint8(0x99)];
        for (uint256 i = 0; i < badAlgs.length; ++i) {
            bytes memory badAlgHeader = _buildHeader(SAMPLE_UID, bytes4(0), badAlgs[i], 0x20, leaf);
            assertFalse(
                adapter.verify(
                    abi.encode(badAlgHeader, _signHeader(notaryKey, badAlgHeader), emptyProof, 0), boundInputs
                )
            );
        }

        // Invalid digest length bytes: 0x1f and 0x21
        uint8[2] memory badLens = [uint8(0x1f), uint8(0x21)];
        for (uint256 i = 0; i < badLens.length; ++i) {
            bytes memory badLenHeader = _buildHeader(SAMPLE_UID, bytes4(0), 0x01, badLens[i], leaf);
            assertFalse(
                adapter.verify(
                    abi.encode(badLenHeader, _signHeader(notaryKey, badLenHeader), emptyProof, 0), boundInputs
                )
            );
        }

        // Zero merkleRoot
        bytes memory zeroRootHeader = _buildHeader(SAMPLE_UID, bytes4(0), 0x01, 0x20, bytes32(0));
        assertFalse(
            adapter.verify(
                abi.encode(zeroRootHeader, _signHeader(notaryKey, zeroRootHeader), emptyProof, 0), boundInputs
            )
        );
    }

    function testRejectsTamperedBoundInputs() public view {
        bytes32 certHash = keccak256("cert-tlsn-3");
        bytes32 sbomHash = keccak256("sbom-tlsn-3");
        bytes32 commitHash = keccak256("commit-tlsn-3");
        bytes32 sourceDigest = keccak256("source-tlsn-3");
        bytes32 commitment = keccak256("transcript-tlsn-3");

        (bytes memory proof, bytes memory verifierInputs) = _buildSingleLeafProof(
            notaryKey, adapter.HASH_ALG_SHA256(), certHash, sbomHash, commitHash, sourceDigest, commitment
        );

        assertFalse(
            adapter.verify(proof, abi.encode(keccak256("tampered"), sbomHash, commitHash, sourceDigest, verifierInputs))
        );
        assertFalse(
            adapter.verify(proof, abi.encode(certHash, keccak256("tampered"), commitHash, sourceDigest, verifierInputs))
        );
        assertFalse(
            adapter.verify(proof, abi.encode(certHash, sbomHash, keccak256("tampered"), sourceDigest, verifierInputs))
        );
        assertFalse(
            adapter.verify(proof, abi.encode(certHash, sbomHash, commitHash, keccak256("tampered"), verifierInputs))
        );
        assertFalse(
            adapter.verify(
                proof, abi.encode(certHash, sbomHash, commitHash, sourceDigest, abi.encode(keccak256("tampered")))
            )
        );
    }

    function testRejectsBoundsEmptyZeroAndMalformedLengths() public view {
        bytes32 certHash = keccak256("cert-tlsn-4");
        bytes32 sbomHash = keccak256("sbom-tlsn-4");
        bytes32 commitHash = keccak256("commit-tlsn-4");
        bytes32 sourceDigest = keccak256("source-tlsn-4");
        bytes32 commitment = keccak256("transcript-tlsn-4");
        bytes32 leaf = _computeLeaf(certHash, sbomHash, commitHash, sourceDigest, commitment);
        bytes memory verifierInputs = abi.encode(commitment);
        bytes memory boundInputs = abi.encode(certHash, sbomHash, commitHash, sourceDigest, verifierInputs);
        bytes memory headerBytes = _buildHeader(SAMPLE_UID, bytes4(0), 0x01, 0x20, leaf);
        bytes memory signature = _signHeader(notaryKey, headerBytes);

        // Empty proof / publicInputs
        assertFalse(adapter.verify(hex"", boundInputs));
        assertFalse(adapter.verify(abi.encode(headerBytes, signature, new bytes32[](0), uint256(0)), hex""));

        // Zero hashes in publicInputs / verifierInputs
        bytes memory validProof = abi.encode(headerBytes, signature, new bytes32[](0), uint256(0));
        assertFalse(
            adapter.verify(validProof, abi.encode(bytes32(0), sbomHash, commitHash, sourceDigest, verifierInputs))
        );
        assertFalse(
            adapter.verify(validProof, abi.encode(certHash, bytes32(0), commitHash, sourceDigest, verifierInputs))
        );
        assertFalse(
            adapter.verify(validProof, abi.encode(certHash, sbomHash, bytes32(0), sourceDigest, verifierInputs))
        );
        assertFalse(adapter.verify(validProof, abi.encode(certHash, sbomHash, commitHash, bytes32(0), verifierInputs)));
        assertFalse(
            adapter.verify(validProof, abi.encode(certHash, sbomHash, commitHash, sourceDigest, abi.encode(bytes32(0))))
        );

        // Wrong verifierInputs length
        assertFalse(adapter.verify(validProof, abi.encode(certHash, sbomHash, commitHash, sourceDigest, hex"0102")));

        // Wrong signature length (64 bytes)
        assertFalse(adapter.verify(abi.encode(headerBytes, new bytes(64), new bytes32[](0), uint256(0)), boundInputs));

        // Depth > MAX_MERKLE_DEPTH (33)
        bytes32[] memory tooDeepProof = new bytes32[](33);
        assertFalse(adapter.verify(abi.encode(headerBytes, signature, tooDeepProof, uint256(0)), boundInputs));

        // leafIndex out of bounds for depth 0 and depth 2
        assertFalse(adapter.verify(abi.encode(headerBytes, signature, new bytes32[](0), uint256(1)), boundInputs));
        bytes32[] memory depthTwoProof = new bytes32[](2);
        assertFalse(adapter.verify(abi.encode(headerBytes, signature, depthTwoProof, uint256(4)), boundInputs));
    }

    function testFuzzVerifyValidSingleLeaf(
        bytes16 uid,
        bool useKeccak,
        bytes32 certHash,
        bytes32 sbomHash,
        bytes32 commitHash,
        bytes32 sourceDigest,
        bytes32 transcriptCommitment
    ) public view {
        vm.assume(certHash != bytes32(0));
        vm.assume(sbomHash != bytes32(0));
        vm.assume(commitHash != bytes32(0));
        vm.assume(sourceDigest != bytes32(0));
        vm.assume(transcriptCommitment != bytes32(0));

        uint8 hashAlg = useKeccak ? adapter.HASH_ALG_KECCAK256() : adapter.HASH_ALG_SHA256();
        bytes32 leaf = _computeLeaf(certHash, sbomHash, commitHash, sourceDigest, transcriptCommitment);
        bytes memory headerBytes = _buildHeader(uid, bytes4(0), hashAlg, 0x20, leaf);
        bytes memory signature = _signHeader(notaryKey, headerBytes);
        bytes memory proof = abi.encode(headerBytes, signature, new bytes32[](0), uint256(0));
        bytes memory boundInputs =
            abi.encode(certHash, sbomHash, commitHash, sourceDigest, abi.encode(transcriptCommitment));

        assertTrue(adapter.verify(proof, boundInputs));
    }

    function testFuzzRejectsWrongSignerOrTamperedHash(
        uint256 attackerKey,
        bytes32 certHash,
        bytes32 sbomHash,
        bytes32 commitHash,
        bytes32 sourceDigest,
        bytes32 transcriptCommitment,
        bytes32 tamperedCertHash
    ) public view {
        vm.assume(attackerKey > 0 && attackerKey < SECP256K1_N && attackerKey != notaryKey);
        vm.assume(certHash != bytes32(0) && sbomHash != bytes32(0));
        vm.assume(commitHash != bytes32(0) && sourceDigest != bytes32(0));
        vm.assume(transcriptCommitment != bytes32(0) && tamperedCertHash != certHash);

        (bytes memory wrongSignerProof, bytes memory verifierInputs) = _buildSingleLeafProof(
            attackerKey, adapter.HASH_ALG_SHA256(), certHash, sbomHash, commitHash, sourceDigest, transcriptCommitment
        );
        bytes memory boundInputs = abi.encode(certHash, sbomHash, commitHash, sourceDigest, verifierInputs);
        assertFalse(adapter.verify(wrongSignerProof, boundInputs));

        (bytes memory validProof,) = _buildSingleLeafProof(
            notaryKey, adapter.HASH_ALG_SHA256(), certHash, sbomHash, commitHash, sourceDigest, transcriptCommitment
        );
        bytes memory tamperedInputs = abi.encode(tamperedCertHash, sbomHash, commitHash, sourceDigest, verifierInputs);
        assertFalse(adapter.verify(validProof, tamperedInputs));
    }
}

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

    function setUp() public {
        notaryAddr = vm.addr(notaryKey);
        adapter = new TLSNotaryZKTLSAdapter(notaryAddr);
        registry = new CertificateRegistry(admin, oracle, revoker, address(adapter));
    }

    function _signCommitment(
        uint256 privKey,
        bytes32 certHash,
        bytes32 sbomHash,
        bytes32 commitHash,
        bytes32 sourceDigest,
        bytes32 transcriptCommitment
    ) internal view returns (bytes memory proof, bytes memory verifierInputs) {
        bytes32 digest = keccak256(
            abi.encode(
                adapter.DOMAIN_TAG(), block.chainid, certHash, sbomHash, commitHash, sourceDigest, transcriptCommitment
            )
        );
        bytes32 ethSigned = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privKey, ethSigned);
        proof = abi.encode(transcriptCommitment, abi.encodePacked(r, s, v));
        verifierInputs = abi.encode(transcriptCommitment);
    }

    function testConstructorRejectsZeroAddress() public {
        vm.expectRevert(TLSNotaryZKTLSAdapter.ZeroNotaryAddress.selector);
        new TLSNotaryZKTLSAdapter(address(0));
    }

    function testVerifyValidNotarySignatureAndRegister() public {
        bytes32 certHash = keccak256("cert-tlsn-1");
        bytes32 sbomHash = keccak256("sbom-tlsn-1");
        bytes32 commitHash = 0x0000000000000000000000000123456789abcdef0123456789abcdef01234567;
        bytes32 sourceDigest = keccak256("source-tlsn-1");
        bytes32 commitment = keccak256("transcript-tlsn-1");

        (bytes memory proof, bytes memory verifierInputs) =
            _signCommitment(notaryKey, certHash, sbomHash, commitHash, sourceDigest, commitment);
        bytes memory boundInputs = abi.encode(certHash, sbomHash, commitHash, sourceDigest, verifierInputs);

        assertTrue(adapter.verify(proof, boundInputs));

        uint64 expiresAt = uint64(block.timestamp + 90 days);
        vm.prank(oracle);
        registry.registerCertificate(certHash, sbomHash, commitHash, sourceDigest, expiresAt, proof, verifierInputs);
        assertTrue(registry.isValid(certHash));
    }

    function testRejectsWrongSigner() public {
        bytes32 certHash = keccak256("cert-tlsn-2");
        bytes32 sbomHash = keccak256("sbom-tlsn-2");
        bytes32 commitHash = keccak256("commit-tlsn-2");
        bytes32 sourceDigest = keccak256("source-tlsn-2");
        bytes32 commitment = keccak256("transcript-tlsn-2");

        (bytes memory proof, bytes memory verifierInputs) =
            _signCommitment(wrongKey, certHash, sbomHash, commitHash, sourceDigest, commitment);
        bytes memory boundInputs = abi.encode(certHash, sbomHash, commitHash, sourceDigest, verifierInputs);

        assertFalse(adapter.verify(proof, boundInputs));

        uint64 expiresAt = uint64(block.timestamp + 30 days);
        vm.prank(oracle);
        vm.expectRevert(CertificateRegistry.InvalidZKProof.selector);
        registry.registerCertificate(certHash, sbomHash, commitHash, sourceDigest, expiresAt, proof, verifierInputs);
    }

    function testRejectsTamperedBoundInputs() public view {
        bytes32 certHash = keccak256("cert-tlsn-3");
        bytes32 sbomHash = keccak256("sbom-tlsn-3");
        bytes32 commitHash = keccak256("commit-tlsn-3");
        bytes32 sourceDigest = keccak256("source-tlsn-3");
        bytes32 commitment = keccak256("transcript-tlsn-3");

        (bytes memory proof, bytes memory verifierInputs) =
            _signCommitment(notaryKey, certHash, sbomHash, commitHash, sourceDigest, commitment);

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
    }

    function testRejectsMismatchedCommitmentAndZeroHashes() public view {
        bytes32 certHash = keccak256("cert-tlsn-4");
        bytes32 sbomHash = keccak256("sbom-tlsn-4");
        bytes32 commitHash = keccak256("commit-tlsn-4");
        bytes32 sourceDigest = keccak256("source-tlsn-4");
        bytes32 commitment = keccak256("transcript-tlsn-4");

        (bytes memory proof,) = _signCommitment(notaryKey, certHash, sbomHash, commitHash, sourceDigest, commitment);
        bytes memory wrongInputs = abi.encode(keccak256("other-commitment"));
        assertFalse(adapter.verify(proof, abi.encode(certHash, sbomHash, commitHash, sourceDigest, wrongInputs)));

        assertFalse(adapter.verify(hex"", abi.encode(certHash, sbomHash, commitHash, sourceDigest, wrongInputs)));
        assertFalse(adapter.verify(proof, hex""));
        assertFalse(adapter.verify(proof, abi.encode(bytes32(0), sbomHash, commitHash, sourceDigest, wrongInputs)));
        assertFalse(adapter.verify(proof, abi.encode(certHash, sbomHash, commitHash, sourceDigest, hex"0102")));
        assertFalse(
            adapter.verify(
                abi.encode(commitment, new bytes(64)),
                abi.encode(certHash, sbomHash, commitHash, sourceDigest, abi.encode(commitment))
            )
        );
    }
}

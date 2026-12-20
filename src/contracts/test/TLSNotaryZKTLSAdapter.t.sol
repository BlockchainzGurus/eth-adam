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

    uint256 internal constant SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    // Fixture condivisa con Rust e Go: src/services/testdata/zktls/expected.json (docs/piano_correzione_main.md, 1.3).
    // `forge` non puo' leggere quel percorso (CI e hook montano solo src/contracts): i valori sono copiati qui.
    uint256 internal constant FIXTURE_CHAIN_ID = 13370;
    bytes32 internal constant FIXTURE_DOMAIN_TAG = 0x675d980cffa05c8ed8bf335c9bfefaaeb4cd022f980f148ca048991d3a52ef14;
    bytes32 internal constant FIXTURE_CERT_HASH = 0xd460735196861dff799765ed94ab3708434f74309ca0c79e4cb5b6589c3fca53;
    bytes32 internal constant FIXTURE_SBOM_HASH = 0xccd9c102536c7020d482b52faf72e841ccf8d1512af14d0919bc793ce0b595e3;
    bytes32 internal constant FIXTURE_COMMIT_HASH = 0x0000000000000000000000000123456789abcdef0123456789abcdef01234567;
    bytes32 internal constant FIXTURE_SOURCE_DIGEST =
        0x7e1338a0a9c1c535968286f9392e742b8d5526ebadb3bf93bd6701daebc62e51;
    bytes32 internal constant FIXTURE_TRANSCRIPT_COMMITMENT =
        0x2bffd6f8929965c7d25bcb2cb22663f0d637c7cdaa8ef5343f65e996b1a713b9;
    bytes32 internal constant FIXTURE_DIGEST = 0x58957eadc03ff46660a7c7480e98c28c08aaadcdf333a642b4b143b54a44a2d1;
    bytes32 internal constant FIXTURE_ETH_SIGNED_HASH =
        0x5e98fdb2577a040593a149ca0cd17b08768dae94ad7107e86064558b4407b057;
    address internal constant FIXTURE_NOTARY = 0xfdaF6389e2960ac94E5F4Cf759CB2E27dA833Fb1;
    bytes internal constant FIXTURE_SIGNATURE =
        hex"f5eea6c3d61ac69405dd16afd1d38853c117f4fffc289bca8f54f986c079da50633d87d73c0d9d5669bf847c693492806b4642f484799b3d90591a8c382d90861c";
    bytes internal constant FIXTURE_PROOF =
        hex"2bffd6f8929965c7d25bcb2cb22663f0d637c7cdaa8ef5343f65e996b1a713b900000000000000000000000000000000000000000000000000000000000000400000000000000000000000000000000000000000000000000000000000000041f5eea6c3d61ac69405dd16afd1d38853c117f4fffc289bca8f54f986c079da50633d87d73c0d9d5669bf847c693492806b4642f484799b3d90591a8c382d90861c00000000000000000000000000000000000000000000000000000000000000";
    bytes internal constant FIXTURE_PUBLIC_INPUTS =
        hex"2bffd6f8929965c7d25bcb2cb22663f0d637c7cdaa8ef5343f65e996b1a713b9";

    function setUp() public {
        notaryAddr = vm.addr(notaryKey);
        adapter = new TLSNotaryZKTLSAdapter(notaryAddr);
        registry = new CertificateRegistry(admin, oracle, revoker, address(adapter));
    }

    function _digest(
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

    function _signCommitment(
        uint256 privKey,
        bytes32 certHash,
        bytes32 sbomHash,
        bytes32 commitHash,
        bytes32 sourceDigest,
        bytes32 transcriptCommitment
    ) internal view returns (bytes memory proof, bytes memory verifierInputs) {
        bytes32 digest = _digest(certHash, sbomHash, commitHash, sourceDigest, transcriptCommitment);
        bytes32 ethSigned = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privKey, ethSigned);
        proof = abi.encode(transcriptCommitment, abi.encodePacked(r, s, v));
        verifierInputs = abi.encode(transcriptCommitment);
    }

    function _envelope(
        bytes32 certHash,
        bytes32 sbomHash,
        bytes32 commitHash,
        bytes32 sourceDigest,
        bytes memory verifierInputs
    ) internal pure returns (bytes memory) {
        return abi.encode(certHash, sbomHash, commitHash, sourceDigest, verifierInputs);
    }

    /// @dev Firma valida per un set di hash fissi, con il commitment scelto dal chiamante.
    function _validCase() internal view returns (bytes memory proof, bytes memory boundInputs) {
        bytes32 certHash = keccak256("cert-tlsn-v");
        bytes32 sbomHash = keccak256("sbom-tlsn-v");
        bytes32 commitHash = bytes32(uint256(uint160(uint256(keccak256("commit-tlsn-v")))));
        bytes32 sourceDigest = keccak256("source-tlsn-v");
        bytes memory verifierInputs;
        (proof, verifierInputs) =
            _signCommitment(notaryKey, certHash, sbomHash, commitHash, sourceDigest, keccak256("transcript-tlsn-v"));
        boundInputs = _envelope(certHash, sbomHash, commitHash, sourceDigest, verifierInputs);
    }

    function _fixtureEnvelope() internal pure returns (bytes memory) {
        return _envelope(
            FIXTURE_CERT_HASH, FIXTURE_SBOM_HASH, FIXTURE_COMMIT_HASH, FIXTURE_SOURCE_DIGEST, FIXTURE_PUBLIC_INPUTS
        );
    }

    // ---------------------------------------------------------------------
    // Fixture condivisa (Go / Rust / Solidity devono produrre gli stessi byte)
    // ---------------------------------------------------------------------

    function testFixtureDomainTagAndNotary() public view {
        assertEq(adapter.DOMAIN_TAG(), FIXTURE_DOMAIN_TAG);
        assertEq(adapter.DOMAIN_TAG(), keccak256("eth-adam:tlsnotary:v1"));
        assertEq(vm.addr(notaryKey), notaryAddr);
        assertEq(adapter.NOTARY_SIGNER(), notaryAddr);
    }

    function testFixtureDigestMatchesExpectedJson() public {
        vm.chainId(FIXTURE_CHAIN_ID);
        bytes32 digest = _digest(
            FIXTURE_CERT_HASH,
            FIXTURE_SBOM_HASH,
            FIXTURE_COMMIT_HASH,
            FIXTURE_SOURCE_DIGEST,
            FIXTURE_TRANSCRIPT_COMMITMENT
        );
        assertEq(digest, FIXTURE_DIGEST);
        assertEq(keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest)), FIXTURE_ETH_SIGNED_HASH);
        assertEq(abi.encode(FIXTURE_TRANSCRIPT_COMMITMENT, FIXTURE_SIGNATURE), FIXTURE_PROOF);
        assertEq(abi.encode(FIXTURE_TRANSCRIPT_COMMITMENT), FIXTURE_PUBLIC_INPUTS);
    }

    function testFixtureSignatureAcceptedAndRegisteredThroughRegistry() public {
        vm.chainId(FIXTURE_CHAIN_ID);
        TLSNotaryZKTLSAdapter fixtureAdapter = new TLSNotaryZKTLSAdapter(FIXTURE_NOTARY);
        CertificateRegistry fixtureRegistry = new CertificateRegistry(admin, oracle, revoker, address(fixtureAdapter));

        assertTrue(fixtureAdapter.verify(FIXTURE_PROOF, _fixtureEnvelope()));

        vm.prank(oracle);
        fixtureRegistry.registerCertificate(
            FIXTURE_CERT_HASH,
            FIXTURE_SBOM_HASH,
            FIXTURE_COMMIT_HASH,
            FIXTURE_SOURCE_DIGEST,
            uint64(block.timestamp + 30 days),
            FIXTURE_PROOF,
            FIXTURE_PUBLIC_INPUTS
        );
        assertTrue(fixtureRegistry.isValid(FIXTURE_CERT_HASH));
    }

    function testFixtureSignatureRejectedOnOtherChainOrNotary() public {
        TLSNotaryZKTLSAdapter fixtureAdapter = new TLSNotaryZKTLSAdapter(FIXTURE_NOTARY);
        vm.chainId(1);
        assertFalse(fixtureAdapter.verify(FIXTURE_PROOF, _fixtureEnvelope()));

        vm.chainId(FIXTURE_CHAIN_ID);
        assertTrue(fixtureAdapter.verify(FIXTURE_PROOF, _fixtureEnvelope()));
        // Stessa firma, adapter legato a un altro Notary.
        assertFalse(adapter.verify(FIXTURE_PROOF, _fixtureEnvelope()));
    }

    // ---------------------------------------------------------------------
    // Casi funzionali
    // ---------------------------------------------------------------------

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

        assertTrue(adapter.verify(proof, _envelope(certHash, sbomHash, commitHash, sourceDigest, verifierInputs)));

        uint64 expiresAt = uint64(block.timestamp + 90 days);
        vm.prank(oracle);
        registry.registerCertificate(certHash, sbomHash, commitHash, sourceDigest, expiresAt, proof, verifierInputs);
        assertTrue(registry.isValid(certHash));
    }

    function testRejectsWrongSigner() public {
        bytes32 certHash = keccak256("cert-tlsn-2");
        bytes32 sbomHash = keccak256("sbom-tlsn-2");
        bytes32 commitHash = bytes32(uint256(uint160(uint256(keccak256("commit-tlsn-2")))));
        bytes32 sourceDigest = keccak256("source-tlsn-2");
        bytes32 commitment = keccak256("transcript-tlsn-2");

        (bytes memory proof, bytes memory verifierInputs) =
            _signCommitment(wrongKey, certHash, sbomHash, commitHash, sourceDigest, commitment);

        assertFalse(adapter.verify(proof, _envelope(certHash, sbomHash, commitHash, sourceDigest, verifierInputs)));

        uint64 expiresAt = uint64(block.timestamp + 30 days);
        vm.prank(oracle);
        vm.expectRevert(CertificateRegistry.InvalidZKProof.selector);
        registry.registerCertificate(certHash, sbomHash, commitHash, sourceDigest, expiresAt, proof, verifierInputs);
        assertFalse(registry.isValid(certHash));
    }

    function testRejectsTamperedBoundInputs() public view {
        bytes32 certHash = keccak256("cert-tlsn-3");
        bytes32 sbomHash = keccak256("sbom-tlsn-3");
        bytes32 commitHash = keccak256("commit-tlsn-3");
        bytes32 sourceDigest = keccak256("source-tlsn-3");
        bytes32 commitment = keccak256("transcript-tlsn-3");

        (bytes memory proof, bytes memory verifierInputs) =
            _signCommitment(notaryKey, certHash, sbomHash, commitHash, sourceDigest, commitment);
        bytes32 tampered = keccak256("tampered");

        assertFalse(adapter.verify(proof, _envelope(tampered, sbomHash, commitHash, sourceDigest, verifierInputs)));
        assertFalse(adapter.verify(proof, _envelope(certHash, tampered, commitHash, sourceDigest, verifierInputs)));
        assertFalse(adapter.verify(proof, _envelope(certHash, sbomHash, tampered, sourceDigest, verifierInputs)));
        assertFalse(adapter.verify(proof, _envelope(certHash, sbomHash, commitHash, tampered, verifierInputs)));
    }

    function testRejectsMismatchedCommitmentAndZeroHashes() public view {
        bytes32 certHash = keccak256("cert-tlsn-4");
        bytes32 sbomHash = keccak256("sbom-tlsn-4");
        bytes32 commitHash = keccak256("commit-tlsn-4");
        bytes32 sourceDigest = keccak256("source-tlsn-4");
        bytes32 commitment = keccak256("transcript-tlsn-4");

        (bytes memory proof, bytes memory verifierInputs) =
            _signCommitment(notaryKey, certHash, sbomHash, commitHash, sourceDigest, commitment);
        bytes memory wrongInputs = abi.encode(keccak256("other-commitment"));

        // Commitment del proof diverso da quello atteso dal registro.
        assertFalse(adapter.verify(proof, _envelope(certHash, sbomHash, commitHash, sourceDigest, wrongInputs)));
        // Controprova: con gli input corretti la stessa prova e' valida.
        assertTrue(adapter.verify(proof, _envelope(certHash, sbomHash, commitHash, sourceDigest, verifierInputs)));

        assertFalse(adapter.verify(hex"", _envelope(certHash, sbomHash, commitHash, sourceDigest, verifierInputs)));
        assertFalse(adapter.verify(proof, hex""));

        // Hash nulli.
        assertFalse(adapter.verify(proof, _envelope(bytes32(0), sbomHash, commitHash, sourceDigest, verifierInputs)));
        assertFalse(adapter.verify(proof, _envelope(certHash, bytes32(0), commitHash, sourceDigest, verifierInputs)));
        assertFalse(adapter.verify(proof, _envelope(certHash, sbomHash, bytes32(0), sourceDigest, verifierInputs)));
        assertFalse(adapter.verify(proof, _envelope(certHash, sbomHash, commitHash, bytes32(0), verifierInputs)));
    }

    function testRejectsBadVerifierInputsLengthAndZeroCommitment() public view {
        bytes32 certHash = keccak256("cert-tlsn-5");
        bytes32 sbomHash = keccak256("sbom-tlsn-5");
        bytes32 commitHash = keccak256("commit-tlsn-5");
        bytes32 sourceDigest = keccak256("source-tlsn-5");

        (bytes memory proof, bytes memory verifierInputs) =
            _signCommitment(notaryKey, certHash, sbomHash, commitHash, sourceDigest, keccak256("transcript-tlsn-5"));

        assertFalse(adapter.verify(proof, _envelope(certHash, sbomHash, commitHash, sourceDigest, hex"0102")));
        assertFalse(adapter.verify(proof, _envelope(certHash, sbomHash, commitHash, sourceDigest, hex"")));
        assertFalse(
            adapter.verify(
                proof,
                _envelope(certHash, sbomHash, commitHash, sourceDigest, abi.encodePacked(verifierInputs, hex"00"))
            )
        );

        // Commitment nullo: anche se firmato dal Notary non viene accettato.
        (bytes memory zeroProof, bytes memory zeroInputs) =
            _signCommitment(notaryKey, certHash, sbomHash, commitHash, sourceDigest, bytes32(0));
        assertFalse(adapter.verify(zeroProof, _envelope(certHash, sbomHash, commitHash, sourceDigest, zeroInputs)));
    }

    function testRejectsSignatureWrongLengthHighSAndBadV() public view {
        (bytes memory proof, bytes memory boundInputs) = _validCase();
        assertTrue(adapter.verify(proof, boundInputs));

        (bytes32 commitment, bytes memory signature) = abi.decode(proof, (bytes32, bytes));
        bytes32 r;
        bytes32 s;
        uint8 v;
        (r, s, v) = (bytes32(_slice(signature, 0, 32)), bytes32(_slice(signature, 32, 32)), uint8(signature[64]));

        // Lunghezza 64 e 66.
        assertFalse(adapter.verify(abi.encode(commitment, abi.encodePacked(r, s)), boundInputs));
        assertFalse(adapter.verify(abi.encode(commitment, abi.encodePacked(r, s, v, uint8(0))), boundInputs));

        // Malleabilita': (r, n - s, v ^ 1) recupera lo stesso indirizzo ma OZ rifiuta `s` alto.
        bytes32 highS = bytes32(SECP256K1_N - uint256(s));
        uint8 flippedV = v == 27 ? 28 : 27;
        assertFalse(adapter.verify(abi.encode(commitment, abi.encodePacked(r, highS, flippedV)), boundInputs));

        // `v` fuori da {27, 28}.
        assertFalse(adapter.verify(abi.encode(commitment, abi.encodePacked(r, s, uint8(0))), boundInputs));
        assertFalse(adapter.verify(abi.encode(commitment, abi.encodePacked(r, s, uint8(1))), boundInputs));
        assertFalse(adapter.verify(abi.encode(commitment, abi.encodePacked(r, s, uint8(29))), boundInputs));
        // `v` invertito: recupera un altro indirizzo.
        assertFalse(adapter.verify(abi.encode(commitment, abi.encodePacked(r, s, flippedV)), boundInputs));
    }

    function testRejectsSignatureForOtherChain() public {
        vm.chainId(13370);
        (bytes memory proof, bytes memory boundInputs) = _validCase();
        assertTrue(adapter.verify(proof, boundInputs));

        vm.chainId(13371);
        assertFalse(adapter.verify(proof, boundInputs));
    }

    // ---------------------------------------------------------------------
    // Input malformati: mai `true` (revert di decodifica oppure `false`)
    // ---------------------------------------------------------------------

    function testMalformedProofRevertsOrReturnsFalseNeverTrue() public {
        (bytes memory proof, bytes memory boundInputs) = _validCase();

        // Vuoti: false.
        assertFalse(adapter.verify(hex"", boundInputs));
        assertFalse(adapter.verify(proof, hex""));

        // ABI non decodificabile: revert (stesso esito tramite il registro, che non registra nulla).
        bytes memory truncatedProof = _slice(proof, 0, 40);
        vm.expectRevert();
        adapter.verify(truncatedProof, boundInputs);
        vm.expectRevert();
        adapter.verify(hex"0102", boundInputs);
        vm.expectRevert();
        adapter.verify(proof, hex"0102");
        vm.expectRevert();
        adapter.verify(proof, _slice(boundInputs, 0, 100));

        // Offset della firma fuori dal payload: revert.
        bytes memory badOffset =
            abi.encodePacked(_slice(proof, 0, 32), uint256(0x1000), _slice(proof, 64, proof.length - 64));
        vm.expectRevert();
        adapter.verify(badOffset, boundInputs);

        // Stesso comportamento attraverso CertificateRegistry: nessuna registrazione.
        bytes32 certHash = keccak256("cert-tlsn-v");
        vm.prank(oracle);
        vm.expectRevert();
        registry.registerCertificate(
            certHash,
            keccak256("sbom-tlsn-v"),
            bytes32(uint256(uint160(uint256(keccak256("commit-tlsn-v"))))),
            keccak256("source-tlsn-v"),
            uint64(block.timestamp + 1 days),
            truncatedProof,
            abi.encode(keccak256("transcript-tlsn-v"))
        );
        assertFalse(registry.isValid(certHash));
    }

    function testFuzzNeverAcceptsArbitraryBytes(bytes calldata proof, bytes calldata publicInputs) public view {
        bytes memory envelope = _envelope(keccak256("a"), keccak256("b"), keccak256("c"), keccak256("d"), publicInputs);
        assertFalse(_acceptedOrFalse(proof, publicInputs));
        assertFalse(_acceptedOrFalse(proof, envelope));
    }

    /// @dev `true` solo se `verify` restituisce `true`; un revert di decodifica conta come rifiuto.
    function _acceptedOrFalse(bytes memory proof, bytes memory publicInputs) internal view returns (bool accepted) {
        try adapter.verify(proof, publicInputs) returns (bool ok) {
            accepted = ok;
        } catch {
            accepted = false;
        }
    }

    function testFuzzRejectsWrongSignerOrTamperedHash(
        uint256 otherKey,
        bytes32 certHash,
        bytes32 sbomHash,
        bytes32 commitHash,
        bytes32 sourceDigest,
        bytes32 commitment,
        bytes32 tampered
    ) public view {
        otherKey = bound(otherKey, 1, SECP256K1_N - 1);
        vm.assume(otherKey != notaryKey);
        vm.assume(certHash != bytes32(0) && sbomHash != bytes32(0));
        vm.assume(commitHash != bytes32(0) && sourceDigest != bytes32(0));
        vm.assume(commitment != bytes32(0));
        vm.assume(tampered != certHash && tampered != bytes32(0));

        (bytes memory wrongProof, bytes memory inputs) =
            _signCommitment(otherKey, certHash, sbomHash, commitHash, sourceDigest, commitment);
        assertFalse(adapter.verify(wrongProof, _envelope(certHash, sbomHash, commitHash, sourceDigest, inputs)));

        (bytes memory goodProof,) = _signCommitment(notaryKey, certHash, sbomHash, commitHash, sourceDigest, commitment);
        assertTrue(adapter.verify(goodProof, _envelope(certHash, sbomHash, commitHash, sourceDigest, inputs)));
        assertFalse(adapter.verify(goodProof, _envelope(tampered, sbomHash, commitHash, sourceDigest, inputs)));
    }

    function _slice(bytes memory data, uint256 start, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; ++i) {
            out[i] = data[start + i];
        }
    }
}

// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {IZKVerifier} from "./interfaces/IZKVerifier.sol";

/// @title CertificateRegistry
/// @author eth-adam
/// @notice Registro immutabile su Hyperledger Besu degli hash di certificati di sicurezza,
///         SBOM e commit verificati dall'oracolo e da una prova ZK (EthTrust SL v2 / OpenZeppelin).
contract CertificateRegistry is AccessControl, Pausable {
    /// @notice Ruolo autorizzato a registrare nuovi certificati.
    bytes32 public constant ORACLE_ROLE = keccak256("ORACLE_ROLE");
    /// @notice Ruolo autorizzato a revocare certificati esistenti.
    bytes32 public constant REVOKER_ROLE = keccak256("REVOKER_ROLE");
    /// @notice Ruolo autorizzato a mettere in pausa o riattivare il registro.
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");
    /// @notice Durata massima consentita di validità di un certificato (90 giorni / 3 mesi).
    uint64 public constant MAX_VALIDITY_DURATION = 90 days;

    struct CertificateRecord {
        bytes32 certHash;
        bytes32 sbomHash;
        bytes32 commitHash;
        bytes32 sourceDigest;
        address issuer;
        uint64 issuedAt;
        uint64 expiresAt;
        bool revoked;
        bool exists;
    }

    /// @notice Contratto verifier ZK attivo per la validazione delle prove.
    IZKVerifier public zkVerifier;
    mapping(bytes32 certHash => CertificateRecord record) private _certificates;

    /// @notice Emesso quando un nuovo certificato viene registrato on-chain.
    /// @param certHash Hash univoco del certificato.
    /// @param sbomHash Hash dello SBOM associato.
    /// @param commitHash Hash del commit sorgente codificato in bytes32.
    /// @param sourceDigest Digest SHA-256 canonico dello snapshot sorgente.
    /// @param issuer Indirizzo dell'oracolo che ha registrato il certificato.
    /// @param issuedAt Timestamp UNIX di emissione.
    /// @param expiresAt Timestamp UNIX di scadenza.
    event CertificateRegistered(
        bytes32 indexed certHash,
        bytes32 indexed sbomHash,
        bytes32 indexed commitHash,
        bytes32 sourceDigest,
        address issuer,
        uint64 issuedAt,
        uint64 expiresAt
    );
    /// @notice Emesso quando un certificato viene revocato.
    /// @param certHash Hash del certificato revocato.
    /// @param revoker Indirizzo che ha eseguito la revoca.
    /// @param reason Motivazione della revoca.
    event CertificateRevoked(bytes32 indexed certHash, address indexed revoker, string reason);
    /// @notice Emesso quando il contratto verifier ZK viene aggiornato.
    /// @param previousVerifier Indirizzo del verifier precedente.
    /// @param newVerifier Indirizzo del nuovo verifier.
    event ZKVerifierUpdated(address indexed previousVerifier, address indexed newVerifier);

    error ZeroAddress();
    error ZeroHash();
    error InvalidExpiration(uint64 expiresAt, uint256 currentTimestamp);
    error CertificateAlreadyExists(bytes32 certHash);
    error CertificateNotFound(bytes32 certHash);
    error CertificateAlreadyRevoked(bytes32 certHash);
    error InvalidZKProof();
    /// @notice Emesso quando l'indirizzo del verifier ZK non contiene codice bytecode.
    /// @param verifier Indirizzo fornito come verifier ZK.
    error InvalidVerifierContract(address verifier);
    /// @notice Emesso quando `commitHash` non è codificato come bytes20 big-endian zero-left-padded.
    /// @param commitHash Valore non canonico fornito per `commitHash`.
    error InvalidCommitHash(bytes32 commitHash);
    /// @notice Emesso quando si tenta di revocare un certificato con una motivazione vuota.
    error EmptyRevocationReason();

    constructor(address admin, address initialOracle, address initialRevoker, address initialVerifier) {
        if (admin == address(0) || initialOracle == address(0)) revert ZeroAddress();
        if (initialRevoker == address(0) || initialVerifier == address(0)) revert ZeroAddress();
        if (initialVerifier.code.length == 0) revert InvalidVerifierContract(initialVerifier);
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(ORACLE_ROLE, initialOracle);
        _grantRole(REVOKER_ROLE, initialRevoker);
        _grantRole(PAUSER_ROLE, admin);
        zkVerifier = IZKVerifier(initialVerifier);
    }

    /// @notice Registra un certificato ancorando gli hash off-chain previa verifica ZK.
    /// @dev `commitHash` codifica il commit SHA a 40 hex come bytes20 big-endian zero-left-padded
    ///      (`0x000000000000000000000000<commitSha>`). `sourceDigest` e' lo SHA-256 canonico dello snapshot.
    /// @param certHash Hash univoco del certificato.
    /// @param sbomHash Hash dello SBOM associato.
    /// @param commitHash Hash del commit sorgente codificato in bytes32.
    /// @param sourceDigest Digest SHA-256 canonico dello snapshot sorgente.
    /// @param expiresAt Timestamp UNIX di scadenza del certificato.
    /// @param proof Prova crittografica ZK.
    /// @param publicInputs Input pubblici aggiuntivi per il verifier ZK.
    function registerCertificate(
        bytes32 certHash,
        bytes32 sbomHash,
        bytes32 commitHash,
        bytes32 sourceDigest,
        uint64 expiresAt,
        bytes calldata proof,
        bytes calldata publicInputs
    ) external onlyRole(ORACLE_ROLE) whenNotPaused {
        if (certHash == bytes32(0) || sbomHash == bytes32(0)) revert ZeroHash();
        if (commitHash == bytes32(0) || sourceDigest == bytes32(0)) revert ZeroHash();
        if (uint256(commitHash) >> 160 != 0) revert InvalidCommitHash(commitHash);
        if (expiresAt <= block.timestamp || expiresAt > block.timestamp + MAX_VALIDITY_DURATION) {
            revert InvalidExpiration(expiresAt, block.timestamp);
        }
        if (_certificates[certHash].exists) {
            revert CertificateAlreadyExists(certHash);
        }
        if (proof.length == 0 || publicInputs.length == 0) {
            revert InvalidZKProof();
        }
        bytes memory boundInputs = abi.encode(certHash, sbomHash, commitHash, sourceDigest, publicInputs);
        if (!zkVerifier.verify(proof, boundInputs)) {
            revert InvalidZKProof();
        }

        uint64 issuedAt = uint64(block.timestamp);
        _certificates[certHash] = CertificateRecord({
            certHash: certHash,
            sbomHash: sbomHash,
            commitHash: commitHash,
            sourceDigest: sourceDigest,
            issuer: msg.sender,
            issuedAt: issuedAt,
            expiresAt: expiresAt,
            revoked: false,
            exists: true
        });

        emit CertificateRegistered(certHash, sbomHash, commitHash, sourceDigest, msg.sender, issuedAt, expiresAt);
    }

    /// @notice Revoca un certificato esistente in caso di nuova vulnerabilità o compromissione.
    /// @param certHash Hash del certificato da revocare.
    /// @param reason Motivazione della revoca.
    function revokeCertificate(bytes32 certHash, string calldata reason) external onlyRole(REVOKER_ROLE) {
        CertificateRecord storage record = _certificates[certHash];
        if (!record.exists) {
            revert CertificateNotFound(certHash);
        }
        if (record.revoked) {
            revert CertificateAlreadyRevoked(certHash);
        }
        if (bytes(reason).length == 0) {
            revert EmptyRevocationReason();
        }

        record.revoked = true;
        emit CertificateRevoked(certHash, msg.sender, reason);
    }

    /// @notice Aggiorna il contratto verifier ZK (es. migrazione futura da zkTLS a zkVM).
    /// @param newVerifier Indirizzo del nuovo contratto verifier ZK.
    function setZKVerifier(address newVerifier) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (newVerifier == address(0)) revert ZeroAddress();
        if (newVerifier.code.length == 0) revert InvalidVerifierContract(newVerifier);
        address previous = address(zkVerifier);
        zkVerifier = IZKVerifier(newVerifier);
        emit ZKVerifierUpdated(previous, newVerifier);
    }

    /// @notice Mette in pausa la registrazione di nuovi certificati.
    function pause() external onlyRole(PAUSER_ROLE) {
        _pause();
    }

    /// @notice Riattiva la registrazione di nuovi certificati.
    function unpause() external onlyRole(PAUSER_ROLE) {
        _unpause();
    }

    /// @notice Controlla validità on-chain (MC-CLU-CERT-02): esistente, non revocato e non scaduto.
    /// @param certHash Hash del certificato da verificare.
    function isValid(bytes32 certHash) external view returns (bool) {
        CertificateRecord storage record = _certificates[certHash];
        return record.exists && !record.revoked && block.timestamp < record.expiresAt;
    }

    /// @notice Restituisce tutti i metadati ancorati per la verifica indipendente lato client.
    /// @param certHash Hash del certificato da recuperare.
    function getCertificate(bytes32 certHash) external view returns (CertificateRecord memory) {
        CertificateRecord memory record = _certificates[certHash];
        if (!record.exists) {
            revert CertificateNotFound(certHash);
        }
        return record;
    }
}

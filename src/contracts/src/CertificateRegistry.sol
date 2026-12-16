// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {IZKVerifier} from "./interfaces/IZKVerifier.sol";

/// @title CertificateRegistry
/// @notice Registro immutabile su Hyperledger Besu degli hash di certificati di sicurezza,
///         SBOM e commit verificati dall'oracolo e da una prova ZK (EthTrust SL v2 / OpenZeppelin).
contract CertificateRegistry is AccessControl, Pausable {
    bytes32 public constant ORACLE_ROLE = keccak256("ORACLE_ROLE");
    bytes32 public constant REVOKER_ROLE = keccak256("REVOKER_ROLE");
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");

    struct CertificateRecord {
        bytes32 certHash;
        bytes32 sbomHash;
        bytes32 commitHash;
        address issuer;
        uint64 issuedAt;
        uint64 expiresAt;
        bool revoked;
        bool exists;
    }

    IZKVerifier public zkVerifier;
    mapping(bytes32 certHash => CertificateRecord record) private _certificates;

    event CertificateRegistered(
        bytes32 indexed certHash,
        bytes32 indexed sbomHash,
        bytes32 indexed commitHash,
        address issuer,
        uint64 issuedAt,
        uint64 expiresAt
    );
    event CertificateRevoked(bytes32 indexed certHash, address indexed revoker, string reason);
    event ZKVerifierUpdated(address indexed previousVerifier, address indexed newVerifier);

    error ZeroAddress();
    error ZeroHash();
    error InvalidExpiration(uint64 expiresAt, uint256 currentTimestamp);
    error CertificateAlreadyExists(bytes32 certHash);
    error CertificateNotFound(bytes32 certHash);
    error CertificateAlreadyRevoked(bytes32 certHash);
    error InvalidZKProof();

    constructor(address admin, address initialOracle, address initialVerifier) {
        if (admin == address(0) || initialOracle == address(0) || initialVerifier == address(0)) {
            revert ZeroAddress();
        }
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(ORACLE_ROLE, initialOracle);
        _grantRole(REVOKER_ROLE, admin);
        _grantRole(PAUSER_ROLE, admin);
        zkVerifier = IZKVerifier(initialVerifier);
    }

    /// @notice Registra un certificato ancorando gli hash off-chain previa verifica ZK.
    function registerCertificate(
        bytes32 certHash,
        bytes32 sbomHash,
        bytes32 commitHash,
        uint64 expiresAt,
        bytes calldata proof,
        bytes calldata publicInputs
    ) external onlyRole(ORACLE_ROLE) whenNotPaused {
        if (certHash == bytes32(0) || sbomHash == bytes32(0) || commitHash == bytes32(0)) {
            revert ZeroHash();
        }
        if (expiresAt <= block.timestamp) {
            revert InvalidExpiration(expiresAt, block.timestamp);
        }
        if (_certificates[certHash].exists) {
            revert CertificateAlreadyExists(certHash);
        }
        if (!zkVerifier.verify(proof, publicInputs)) {
            revert InvalidZKProof();
        }

        uint64 issuedAt = uint64(block.timestamp);
        _certificates[certHash] = CertificateRecord({
            certHash: certHash,
            sbomHash: sbomHash,
            commitHash: commitHash,
            issuer: msg.sender,
            issuedAt: issuedAt,
            expiresAt: expiresAt,
            revoked: false,
            exists: true
        });

        emit CertificateRegistered(certHash, sbomHash, commitHash, msg.sender, issuedAt, expiresAt);
    }

    /// @notice Revoca un certificato esistente in caso di nuova vulnerabilità o compromissione.
    function revokeCertificate(bytes32 certHash, string calldata reason) external onlyRole(REVOKER_ROLE) {
        CertificateRecord storage record = _certificates[certHash];
        if (!record.exists) {
            revert CertificateNotFound(certHash);
        }
        if (record.revoked) {
            revert CertificateAlreadyRevoked(certHash);
        }

        record.revoked = true;
        emit CertificateRevoked(certHash, msg.sender, reason);
    }

    /// @notice Aggiorna il contratto verifier ZK (es. migrazione futura da zkTLS a zkVM).
    function setZKVerifier(address newVerifier) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (newVerifier == address(0)) revert ZeroAddress();
        address previous = address(zkVerifier);
        zkVerifier = IZKVerifier(newVerifier);
        emit ZKVerifierUpdated(previous, newVerifier);
    }

    function pause() external onlyRole(PAUSER_ROLE) {
        _pause();
    }

    function unpause() external onlyRole(PAUSER_ROLE) {
        _unpause();
    }

    /// @notice Controlla validità on-chain (MC-CLU-CERT-02): esistente, non revocato e non scaduto.
    function isValid(bytes32 certHash) external view returns (bool) {
        CertificateRecord storage record = _certificates[certHash];
        return record.exists && !record.revoked && block.timestamp < record.expiresAt;
    }

    /// @notice Restituisce tutti i metadati ancorati per la verifica indipendente lato client.
    function getCertificate(bytes32 certHash) external view returns (CertificateRecord memory) {
        CertificateRecord memory record = _certificates[certHash];
        if (!record.exists) {
            revert CertificateNotFound(certHash);
        }
        return record;
    }
}

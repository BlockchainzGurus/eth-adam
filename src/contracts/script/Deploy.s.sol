// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Script} from "forge-std/Script.sol";
import {CertificateRegistry} from "../src/CertificateRegistry.sol";
import {MockZKVerifier} from "../src/verifiers/MockZKVerifier.sol";
import {TLSNotaryZKTLSAdapter} from "../src/verifiers/TLSNotaryZKTLSAdapter.sol";

/// @title DeployScript
/// @author eth-adam
/// @notice Deploy deterministico su Hyperledger Besu QBFT:
///         esattamente 1 verifier a nonce=0 (`MockZKVerifier` o `TLSNotaryZKTLSAdapter`)
///         seguito da `CertificateRegistry` a nonce=1.
/// @dev Il broadcast usa `ADMIN_SIGNER_PRIVATE_KEY`: `admin` riceve `DEFAULT_ADMIN_ROLE` e `PAUSER_ROLE`,
///      `oracle` solo `ORACLE_ROLE`, `revoker` solo `REVOKER_ROLE`. I tre indirizzi devono essere distinti.
///      `ZKTLS_MODE` ammette solo `mock` o `tlsnotary`: qualunque altro valore (anche vuoto o assente)
///      interrompe lo script, senza ripiegare su `MockZKVerifier`.
contract DeployScript is Script {
    /// @notice `ZKTLS_MODE` diverso da `mock` e `tlsnotary` (incluso vuoto o assente).
    error UnsupportedZKTLSMode(string mode);
    /// @notice `ZKTLS_MODE=tlsnotary` senza `ZK_NOTARY_ADDRESS` valorizzato.
    error ZeroNotaryAddress();
    /// @notice `ADMIN_ADDRESS` impostato ma diverso dall'indirizzo derivato da `ADMIN_SIGNER_PRIVATE_KEY`.
    error AdminAddressMismatch(address expected, address derived);
    /// @notice `oracle` coincide con `admin`: un `monitor` compromesso potrebbe cambiare `zkVerifier`.
    error AdminCannotBeOracle();
    /// @notice `revoker` coincide con `admin`.
    error AdminCannotBeRevoker();
    /// @notice `revoker` coincide con `oracle`.
    error OracleCannotBeRevoker();
    /// @notice Manca l'indirizzo del ruolo e non e' derivabile dalla relativa chiave privata (o e' zero).
    error MissingRoleAddress(string role);
    /// @notice Il registro non ha bytecode all'indirizzo indicato.
    error RegistryNotDeployed(address registry);

    /// @notice Entry point `forge script`: legge la configurazione dall'ambiente.
    /// @dev `ADMIN_SIGNER_PRIVATE_KEY`, `ADMIN_ADDRESS` (opzionale), `ORACLE_ADDRESS` (o, in alternativa,
    ///      `ORACLE_SIGNER_PRIVATE_KEY`), `REVOKER_ADDRESS` (o `REVOKER_SIGNER_PRIVATE_KEY`), `ZKTLS_MODE`,
    ///      `ZK_NOTARY_ADDRESS`.
    /// @return registry Il `CertificateRegistry` deployato a nonce=1.
    /// @return verifierAddr Il verifier deployato a nonce=0.
    function run() external returns (CertificateRegistry registry, address verifierAddr) {
        (uint256 adminKey,) = _adminFromEnv();
        address oracle = _roleAddress("ORACLE_ADDRESS", "ORACLE_SIGNER_PRIVATE_KEY");
        address revoker = _roleAddress("REVOKER_ADDRESS", "REVOKER_SIGNER_PRIVATE_KEY");
        (string memory mode, address notary) = _modeFromEnv();
        return deploy(adminKey, oracle, revoker, mode, notary);
    }

    /// @notice Deploy con parametri espliciti (usato da `run` e dai test).
    /// @param adminKey Chiave del deployer: `vm.addr(adminKey)` e' l'admin del registro.
    /// @param oracle Indirizzo che riceve solo `ORACLE_ROLE`.
    /// @param revoker Indirizzo che riceve solo `REVOKER_ROLE`.
    /// @param mode `mock` oppure `tlsnotary`.
    /// @param notary Indirizzo del firmatario del Notary (obbligatorio per `tlsnotary`).
    /// @return registry Il `CertificateRegistry` deployato a nonce=1.
    /// @return verifierAddr Il verifier deployato a nonce=0.
    function deploy(uint256 adminKey, address oracle, address revoker, string memory mode, address notary)
        public
        returns (CertificateRegistry registry, address verifierAddr)
    {
        address admin = vm.addr(adminKey);
        if (oracle == address(0)) revert MissingRoleAddress("ORACLE");
        if (revoker == address(0)) revert MissingRoleAddress("REVOKER");
        if (admin == oracle) revert AdminCannotBeOracle();
        if (admin == revoker) revert AdminCannotBeRevoker();
        if (oracle == revoker) revert OracleCannotBeRevoker();
        _validateMode(mode, notary);

        vm.startBroadcast(adminKey);
        // Invariante nonce=0: esattamente un solo contratto verifier
        verifierAddr = _deployVerifier(mode, notary);
        // Invariante nonce=1: CertificateRegistry
        registry = new CertificateRegistry(admin, oracle, revoker, verifierAddr);
        vm.stopBroadcast();
    }

    /// @notice Allinea il verifier di un registro gia' deployato a `ZKTLS_MODE` / `ZK_NOTARY_ADDRESS`.
    /// @dev Entry point `forge script --sig 'syncVerifier(address)'`, chiamato da `entrypoint-deploy.sh` solo se
    ///      il verifier attivo non corrisponde alla configurazione. Richiede `ADMIN_SIGNER_PRIVATE_KEY`.
    /// @param registryAddr Indirizzo del `CertificateRegistry` esistente.
    /// @return verifierAddr Il nuovo verifier impostato nel registro.
    function syncVerifier(address registryAddr) external returns (address verifierAddr) {
        (uint256 adminKey,) = _adminFromEnv();
        (string memory mode, address notary) = _modeFromEnv();
        return sync(registryAddr, adminKey, mode, notary);
    }

    /// @notice Sostituzione del verifier con parametri espliciti (usato da `syncVerifier` e dai test).
    /// @dev Deploya il nuovo verifier e invoca `setZKVerifier`: `adminKey` deve avere `DEFAULT_ADMIN_ROLE`.
    /// @param registryAddr Indirizzo del `CertificateRegistry` esistente.
    /// @param adminKey Chiave di un account con `DEFAULT_ADMIN_ROLE` sul registro.
    /// @param mode `mock` oppure `tlsnotary`.
    /// @param notary Indirizzo del firmatario del Notary (obbligatorio per `tlsnotary`).
    /// @return verifierAddr Il nuovo verifier impostato nel registro.
    function sync(address registryAddr, uint256 adminKey, string memory mode, address notary)
        public
        returns (address verifierAddr)
    {
        if (registryAddr.code.length == 0) revert RegistryNotDeployed(registryAddr);
        _validateMode(mode, notary);

        vm.startBroadcast(adminKey);
        verifierAddr = _deployVerifier(mode, notary);
        CertificateRegistry(registryAddr).setZKVerifier(verifierAddr);
        vm.stopBroadcast();
    }

    /// @dev Legge `ADMIN_SIGNER_PRIVATE_KEY` e, se presente, verifica `ADMIN_ADDRESS`.
    function _adminFromEnv() internal view returns (uint256 adminKey, address admin) {
        adminKey = vm.envUint("ADMIN_SIGNER_PRIVATE_KEY");
        admin = vm.addr(adminKey);
        address expected = vm.envOr("ADMIN_ADDRESS", address(0));
        if (expected != address(0) && expected != admin) revert AdminAddressMismatch(expected, admin);
    }

    /// @dev Indirizzo da `addrVar` oppure derivato da `keyVar`; `address(0)` se mancano entrambi (rifiutato da `deploy`).
    function _roleAddress(string memory addrVar, string memory keyVar) internal view returns (address addr) {
        addr = vm.envOr(addrVar, address(0));
        if (addr == address(0)) {
            uint256 key = vm.envOr(keyVar, uint256(0));
            if (key != 0) addr = vm.addr(key);
        }
    }

    /// @dev Legge `ZKTLS_MODE` (default vuoto, quindi rifiutato) e `ZK_NOTARY_ADDRESS`.
    function _modeFromEnv() internal view returns (string memory mode, address notary) {
        mode = vm.envOr("ZKTLS_MODE", string(""));
        notary = vm.envOr("ZK_NOTARY_ADDRESS", address(0));
    }

    /// @dev Rifiuta ogni `mode` diverso da `mock` / `tlsnotary` (e `tlsnotary` senza Notary) prima di qualunque broadcast.
    function _validateMode(string memory mode, address notary) internal pure {
        bytes32 modeHash = keccak256(bytes(mode));
        if (modeHash == keccak256("tlsnotary")) {
            if (notary == address(0)) revert ZeroNotaryAddress();
        } else if (modeHash != keccak256("mock")) {
            revert UnsupportedZKTLSMode(mode);
        }
    }

    /// @dev Deploya il verifier di `mode` (gia' validato da `_validateMode`); da chiamare dentro un broadcast.
    function _deployVerifier(string memory mode, address notary) internal returns (address) {
        if (keccak256(bytes(mode)) == keccak256("tlsnotary")) {
            return address(new TLSNotaryZKTLSAdapter(notary));
        }
        return address(new MockZKVerifier());
    }
}

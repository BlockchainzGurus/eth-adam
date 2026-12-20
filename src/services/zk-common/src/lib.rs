//! Codice condiviso da zk-prover e zk-notary: mTLS TLS 1.3 con allowlist sul CN, tipi JSON
//! e hashing/firma EIP-191 (contratti in docs/piano_correzione_main.md, sezione 1.3).

use std::{
    convert::Infallible, fmt, future::Future, io, net::SocketAddr, path::Path, sync::Arc,
    time::Duration,
};

use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::{
    Request, Response, StatusCode,
    body::{Bytes, Incoming},
    header,
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::WebPkiClientVerifier,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha3::{Digest, Keccak256};
use tokio::{
    net::{TcpListener, TcpStream},
    signal::unix::{SignalKind, signal},
    sync::Semaphore,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

/// Preimmagine di `DOMAIN_TAG`.
pub const DOMAIN_TAG_PREIMAGE: &[u8] = b"eth-adam:tlsnotary:v1";
/// Identità TLS (SAN DNS) che il notary pretende dal server del bundle.
pub const ORACLE_SERVER_NAME: &str = "oracle";
/// Limiti anti-DoS del transcript MPC-TLS.
pub const MAX_SENT_DATA: usize = 4096;
pub const MAX_RECV_DATA: usize = 32768;
/// Protocollo negoziato con `Upgrade` su `GET /session`.
pub const SESSION_PROTOCOL: &str = "tlsn";
/// Dimensione massima del messaggio JSON finale del notary.
pub const MAX_NOTARY_MESSAGE: usize = 4096;

const MAX_CONNECTIONS: u32 = 64;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const BODY_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(90);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(8);

/// Errore di configurazione o di avvio. Non contiene mai il valore di un segreto.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct ConfigError(pub String);

// ---------------------------------------------------------------------------
// Tipi JSON
// ---------------------------------------------------------------------------

/// Corpo di `POST /prove`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofRequest {
    pub job_id: String,
    pub owner: String,
    pub repo: String,
    pub commit_sha: String,
    pub source_digest: String,
    pub cert_hash: String,
    pub sbom_hash: String,
}

impl ProofRequest {
    /// Restituisce il nome del primo campo non valido.
    pub fn validate(&self) -> Result<(), &'static str> {
        let checks = [
            ("job_id", is_job_id(&self.job_id)),
            ("owner", is_path_segment(&self.owner, 100)),
            ("repo", is_path_segment(&self.repo, 100)),
            ("commit_sha", is_lower_hex(&self.commit_sha, 40)),
            ("source_digest", is_lower_hex(&self.source_digest, 64)),
            ("cert_hash", is_lower_hex(&self.cert_hash, 64)),
            ("sbom_hash", is_lower_hex(&self.sbom_hash, 64)),
        ];
        match checks.into_iter().find(|(_, ok)| !ok) {
            Some((field, _)) => Err(field),
            None => Ok(()),
        }
    }
}

/// Risposta di `POST /prove`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofResponse {
    pub mode: String,
    pub attestation: serde_json::Map<String, serde_json::Value>,
    pub proof_hex: String,
    pub public_inputs_hex: String,
    pub data_hash_hex: String,
    pub valid_locally: bool,
}

/// `VerificationBundleResponse` di openapi-internal.yaml.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerificationBundle {
    pub job_id: String,
    pub canonical_repo_url: String,
    pub owner: String,
    pub repo: String,
    pub commit_sha: String,
    pub source_digest_sha256: String,
    pub cert_hash_sha256: String,
    pub sbom_hash_sha256: String,
    pub sbom_verdict: String,
    pub overall_verdict: String,
    pub attestations: Vec<AnalyzerAttestation>,
}

/// Attestazione firmata Ed25519 da un analizzatore. `issued_at` resta la stringa JSON originale.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AnalyzerAttestation {
    pub job_id: String,
    pub kind: String,
    pub engine_version: String,
    pub ruleset_hash: String,
    pub commit_sha: String,
    pub source_digest: String,
    pub verdict: String,
    pub report_hash_sha256: String,
    pub issued_at: String,
    pub signature: String,
}

impl AnalyzerAttestation {
    /// Payload firmato, identico a `canonicalAttestationPayload` in pkg/crypto/attestation.go.
    pub fn canonical_payload(&self) -> String {
        [
            self.job_id.as_str(),
            &self.kind,
            &self.engine_version,
            &self.ruleset_hash,
            &self.commit_sha,
            &self.source_digest,
            &self.verdict,
            &self.report_hash_sha256,
            &self.issued_at,
        ]
        .join("\n")
    }
}

/// Messaggio finale del notary sulla connessione della sessione.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotaryMessage {
    pub transcript_commitment: String,
    pub signature: String,
}

// ---------------------------------------------------------------------------
// Validazione
// ---------------------------------------------------------------------------

/// Esattamente `len` caratteri esadecimali minuscoli.
pub fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Segmento di path ASCII `[A-Za-z0-9][A-Za-z0-9._-]*` senza `..`.
pub fn is_path_segment(value: &str, max_len: usize) -> bool {
    value.len() <= max_len
        && value.starts_with(|c: char| c.is_ascii_alphanumeric())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && !value.contains("..")
}

/// `^[A-Za-z0-9_-]{8,64}$`, come `jobId` in openapi-internal.yaml.
pub fn is_job_id(value: &str) -> bool {
    (8..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Unica richiesta HTTP ammessa nel transcript: il prover la invia, il notary la confronta al byte.
pub fn bundle_request(job_id: &str) -> String {
    format!(
        "GET /v1/oracle/jobs/{job_id}/verification-bundle HTTP/1.1\r\n\
         Host: {ORACLE_SERVER_NAME}\r\n\
         Accept: application/json\r\n\
         Connection: close\r\n\r\n"
    )
}

// ---------------------------------------------------------------------------
// Keccak-256, ABI encoding e firma EIP-191
// ---------------------------------------------------------------------------

pub type Hash = [u8; 32];
pub type Address = [u8; 20];

pub fn keccak256(data: &[u8]) -> Hash {
    Keccak256::digest(data).into()
}

pub fn to_hex(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

/// `keccak256(keccak256(sent) || keccak256(recv))` sul transcript completo.
pub fn transcript_commitment(sent: &[u8], recv: &[u8]) -> Hash {
    keccak256(&[keccak256(sent), keccak256(recv)].concat())
}

/// Valori vincolati dalla firma del notary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    pub chain_id: u64,
    pub cert_hash: Hash,
    pub sbom_hash: Hash,
    pub commit_hash: Hash,
    pub source_digest: Hash,
    pub transcript_commitment: Hash,
}

impl Statement {
    /// Costruisce lo statement dai valori esadecimali minuscoli; `None` se uno non è valido.
    pub fn from_hex(
        chain_id: u64,
        cert_hash: &str,
        sbom_hash: &str,
        commit_sha: &str,
        source_digest: &str,
        transcript_commitment: Hash,
    ) -> Option<Self> {
        if !is_lower_hex(commit_sha, 40) {
            return None;
        }
        Some(Self {
            chain_id,
            cert_hash: decode_hash(cert_hash)?,
            sbom_hash: decode_hash(sbom_hash)?,
            // Come CommitSHAToBytes32Hex: zero-padding a sinistra.
            commit_hash: decode_hash(&format!("{commit_sha:0>64}"))?,
            source_digest: decode_hash(source_digest)?,
            transcript_commitment,
        })
    }

    /// `abi.encode(DOMAIN_TAG, chainId, certHash, sbomHash, commitHash, sourceDigest, commitment)`.
    pub fn preimage(&self) -> Vec<u8> {
        let mut chain_id = [0u8; 32];
        chain_id[24..].copy_from_slice(&self.chain_id.to_be_bytes());
        [
            keccak256(DOMAIN_TAG_PREIMAGE),
            chain_id,
            self.cert_hash,
            self.sbom_hash,
            self.commit_hash,
            self.source_digest,
            self.transcript_commitment,
        ]
        .concat()
    }

    pub fn digest(&self) -> Hash {
        keccak256(&self.preimage())
    }
}

fn decode_hash(value: &str) -> Option<Hash> {
    if !is_lower_hex(value, 64) {
        return None;
    }
    hex::decode(value).ok()?.try_into().ok()
}

/// Prefisso EIP-191 per un messaggio di 32 byte.
pub fn eth_signed_hash(digest: &Hash) -> Hash {
    keccak256(&[b"\x19Ethereum Signed Message:\n32".as_slice(), digest].concat())
}

/// Firma `r || s || v` (65 byte, `v` in {27, 28}, `s` basso).
pub fn sign_eip191(key: &SigningKey, digest: &Hash) -> Result<[u8; 65], k256::ecdsa::Error> {
    let (signature, recovery_id) = key.sign_prehash_recoverable(&eth_signed_hash(digest))?;
    let mut out = [0u8; 65];
    out[..64].copy_from_slice(&signature.to_bytes());
    out[64] = 27 + recovery_id.to_byte();
    Ok(out)
}

/// Recupera l'indirizzo del firmatario con le stesse regole di OpenZeppelin `ECDSA.tryRecover`.
pub fn recover_eip191(digest: &Hash, signature: &[u8]) -> Option<Address> {
    let (rs, v) = signature.split_at_checked(64)?;
    let recovery_id = match v {
        [27] => RecoveryId::new(false, false),
        [28] => RecoveryId::new(true, false),
        _ => return None,
    };
    let rs = Signature::from_slice(rs).ok()?;
    if rs.normalize_s().is_some() {
        return None;
    }
    let key = VerifyingKey::recover_from_prehash(&eth_signed_hash(digest), &rs, recovery_id);
    key.ok().map(|key| eth_address(&key))
}

pub fn eth_address(key: &VerifyingKey) -> Address {
    let point = key.to_encoded_point(false);
    let mut address = [0u8; 20];
    address.copy_from_slice(&keccak256(&point.as_bytes()[1..])[12..]);
    address
}

/// Indirizzo `0x` + 40 hex; `None` se malformato.
pub fn parse_address(value: &str) -> Option<Address> {
    hex::decode(value.strip_prefix("0x")?).ok()?.try_into().ok()
}

/// Decodifica `0x` + hex minuscolo.
pub fn parse_prefixed_hex(value: &str) -> Option<Vec<u8>> {
    let digits = value.strip_prefix("0x")?;
    is_lower_hex(digits, digits.len())
        .then(|| hex::decode(digits).ok())
        .flatten()
}

/// `abi.encode(bytes32 transcriptCommitment, bytes signature)`.
pub fn encode_proof(commitment: &Hash, signature: &[u8; 65]) -> Vec<u8> {
    let mut out = Vec::with_capacity(192);
    out.extend_from_slice(commitment);
    for word in [0x40u8, 65] {
        out.extend_from_slice(&[0; 31]);
        out.push(word);
    }
    out.extend_from_slice(signature);
    out.resize(192, 0);
    out
}

// ---------------------------------------------------------------------------
// mTLS TLS 1.3
// ---------------------------------------------------------------------------

/// Certificati di un servizio, letti da `TLS_CERT_DIR` (`ca.crt`, `<servizio>.crt`, `<servizio>.key`).
/// Non implementa `Debug`, così la chiave privata non può finire nei log.
pub struct Identity {
    pub ca: Vec<CertificateDer<'static>>,
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
}

impl Identity {
    pub fn load(cert_dir: &Path, service: &str) -> Result<Self, ConfigError> {
        let certs = |name: String| {
            let path = cert_dir.join(&name);
            let certs = CertificateDer::pem_file_iter(&path)
                .and_then(Iterator::collect::<Result<Vec<_>, _>>)
                .map_err(|e| ConfigError(format!("lettura di {name}: {e}")))?;
            if certs.is_empty() {
                return Err(ConfigError(format!("{name} non contiene certificati")));
            }
            Ok(certs)
        };
        let key_name = format!("{service}.key");
        Ok(Self {
            ca: certs("ca.crt".into())?,
            chain: certs(format!("{service}.crt"))?,
            key: PrivateKeyDer::from_pem_file(cert_dir.join(&key_name))
                .map_err(|_| ConfigError(format!("{key_name} mancante o non valido")))?,
        })
    }

    fn roots(&self) -> Result<Arc<RootCertStore>, ConfigError> {
        let mut roots = RootCertStore::empty();
        for cert in &self.ca {
            roots
                .add(cert.clone())
                .map_err(|e| ConfigError(format!("ca.crt non valido: {e}")))?;
        }
        Ok(Arc::new(roots))
    }

    /// Server solo TLS 1.3 con certificato client obbligatorio e verificato contro `ca.crt`.
    pub fn server_config(&self) -> Result<ServerConfig, ConfigError> {
        let provider = Arc::new(aws_lc_rs::default_provider());
        let verifier = WebPkiClientVerifier::builder_with_provider(self.roots()?, provider.clone())
            .build()
            .map_err(|e| ConfigError(format!("verifica client mTLS: {e}")))?;
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .and_then(|builder| {
                builder
                    .with_client_cert_verifier(verifier)
                    .with_single_cert(self.chain.clone(), self.key.clone_key())
            })
            .map_err(|e| ConfigError(format!("configurazione TLS server: {e}")))
    }

    /// Client solo TLS 1.3 che presenta il certificato del servizio.
    pub fn client_config(&self) -> Result<ClientConfig, ConfigError> {
        ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .and_then(|builder| {
                builder
                    .with_root_certificates(self.roots()?)
                    .with_client_auth_cert(self.chain.clone(), self.key.clone_key())
            })
            .map_err(|e| ConfigError(format!("configurazione TLS client: {e}")))
    }

    /// Client solo TLS 1.2 (per il listener del bundle `oracle:8444`) che presenta il certificato del servizio.
    pub fn client_config_tls12(&self) -> Result<ClientConfig, ConfigError> {
        ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .and_then(|builder| {
                builder
                    .with_root_certificates(self.roots()?)
                    .with_client_auth_cert(self.chain.clone(), self.key.clone_key())
            })
            .map_err(|e| ConfigError(format!("configurazione TLS 1.2 client: {e}")))
    }
}

impl From<ConfigError> for rustls::Error {
    fn from(e: ConfigError) -> Self {
        rustls::Error::General(e.0)
    }
}

/// CN del certificato, solo se è uno e uno solo.
fn common_name(cert: &CertificateDer<'_>) -> Option<String> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert).ok()?;
    let mut names = cert.subject().iter_common_name();
    match (names.next(), names.next()) {
        (Some(cn), None) => cn.as_str().ok().map(str::to_owned),
        _ => None,
    }
}

/// Identità del chiamante: il CN di un certificato già verificato contro `ca.crt`.
#[derive(Debug, Clone)]
pub struct Peer(Option<String>);

impl Peer {
    /// Fail-closed: un CN assente o multiplo non è mai autorizzato.
    pub fn require(&self, allowed: &str) -> Result<(), ApiError> {
        if self.0.as_deref() == Some(allowed) {
            return Ok(());
        }
        Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "FORBIDDEN",
            "Identità servizio non autorizzata.",
        ))
    }
}

// ---------------------------------------------------------------------------
// Server HTTP
// ---------------------------------------------------------------------------

pub type HttpResponse = Response<Full<Bytes>>;

/// Errore HTTP: al chiamante vanno solo codice e messaggio pubblico, il dettaglio resta nei log.
#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: &'static str,
    pub detail: Option<String>,
}

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, message: &'static str) -> Self {
        Self {
            status,
            code,
            message,
            detail: None,
        }
    }

    pub fn bad_request(message: &'static str) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "BAD_REQUEST", message)
    }

    pub fn unavailable(message: &'static str) -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_UNAVAILABLE",
            message,
        )
    }

    pub fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "NOT_FOUND", "Risorsa non trovata.")
    }

    pub fn with_detail(mut self, detail: impl fmt::Display) -> Self {
        self.detail = Some(detail.to_string());
        self
    }
}

pub fn json_response(status: StatusCode, body: &impl Serialize) -> HttpResponse {
    let (status, body) = match serde_json::to_vec(body) {
        Ok(body) => (status, body),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, Vec::new()),
    };
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    response
}

/// Legge un body JSON entro `limit` byte; campi ignoti, duplicati o dati in coda sono errori.
pub async fn read_json<T: DeserializeOwned>(body: Incoming, limit: usize) -> Result<T, ApiError> {
    let body = timeout(BODY_TIMEOUT, Limited::new(body, limit).collect())
        .await
        .map_err(|_| ApiError::bad_request("Corpo della richiesta non ricevuto in tempo."))?
        .map_err(|e| {
            if e.is::<LengthLimitError>() {
                ApiError::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "PAYLOAD_TOO_LARGE",
                    "Payload della richiesta supera il limite consentito.",
                )
            } else {
                ApiError::bad_request("Corpo della richiesta non valido.").with_detail(e)
            }
        })?
        .to_bytes();
    serde_json::from_slice(&body)
        .map_err(|e| ApiError::bad_request("Payload JSON non valido.").with_detail(e))
}

/// `SERVICE_ADDR` nel formato Go (`:8443`) o completo (`0.0.0.0:8443`).
pub fn parse_listen_addr(value: &str) -> Result<SocketAddr, ConfigError> {
    let full = if value.starts_with(':') {
        format!("0.0.0.0{value}")
    } else {
        value.to_owned()
    };
    full.parse()
        .map_err(|_| ConfigError(format!("SERVICE_ADDR non valido: {value}")))
}

/// Variabile d'ambiente senza spazi ai bordi; vuota equivale ad assente.
pub fn env_var(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

pub fn require_env(name: &str) -> Result<String, ConfigError> {
    env_var(name).ok_or_else(|| ConfigError(format!("{name} è obbligatoria")))
}

/// Valore di `CHAIN_ID`: intero decimale diverso da zero.
pub fn parse_chain_id(value: &str) -> Option<u64> {
    value.parse().ok().filter(|id| *id != 0)
}

/// Serve `handler` in mTLS fino a SIGTERM/SIGINT.
pub async fn serve<H, F>(
    service: &'static str,
    listener: TcpListener,
    tls: ServerConfig,
    handler: H,
) -> io::Result<()>
where
    H: Fn(Request<Incoming>, Peer) -> F + Clone + Send + Sync + 'static,
    F: Future<Output = Result<HttpResponse, ApiError>> + Send + 'static,
{
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS as usize));
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;
    eprintln!(
        "[{service}] in ascolto su {} (mTLS TLS 1.3)",
        listener.local_addr()?
    );

    loop {
        let accept = async {
            let permit = connections.clone().acquire_owned().await;
            (permit, listener.accept().await)
        };
        let (permit, stream) = tokio::select! {
            accepted = accept => accepted,
            _ = sigterm.recv() => break,
            _ = sigint.recv() => break,
        };
        let stream = match stream {
            Ok((stream, _)) => stream,
            Err(e) => {
                // Per esempio descrittori esauriti: attende prima di riprovare.
                eprintln!("[{service}] accept fallita: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let (acceptor, handler) = (acceptor.clone(), handler.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let connection = serve_connection(service, stream, acceptor, handler);
            match timeout(CONNECTION_TIMEOUT, connection).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => eprintln!("[{service}] connessione chiusa: {e}"),
                Err(_) => eprintln!("[{service}] connessione chiusa: timeout"),
            }
        });
    }

    let _ = timeout(SHUTDOWN_TIMEOUT, connections.acquire_many(MAX_CONNECTIONS)).await;
    Ok(())
}

async fn serve_connection<H, F>(
    service: &'static str,
    stream: TcpStream,
    acceptor: TlsAcceptor,
    handler: H,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    H: Fn(Request<Incoming>, Peer) -> F + Send + Sync,
    F: Future<Output = Result<HttpResponse, ApiError>> + Send,
{
    stream.set_nodelay(true)?;
    let stream = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await??;
    let peer = Peer(
        stream
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|chain| chain.first())
            .and_then(common_name),
    );
    let handler = &handler;
    let service_fn = service_fn(move |request| {
        let response = handler(request, peer.clone());
        async move {
            Ok::<_, Infallible>(response.await.unwrap_or_else(|e| {
                if let Some(detail) = &e.detail {
                    eprintln!(
                        "[{service}] code={} status={} err={detail:?}",
                        e.code,
                        e.status.as_u16()
                    );
                }
                json_response(
                    e.status,
                    &serde_json::json!({"error": e.message, "code": e.code}),
                )
            }))
        }
    });
    // Una richiesta per connessione: nessuna connessione inattiva occupa risorse.
    http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .keep_alive(false)
        .serve_connection(TokioIo::new(stream), service_fn)
        .with_upgrades()
        .await?;
    Ok(())
}

/// Supporto ai test dei servizi: PKI generata come in deploy/scripts/setup.sh e client mTLS.
#[cfg(any(test, feature = "test-util"))]
pub mod test_util {
    use super::*;
    use std::{
        path::PathBuf,
        process::Command,
        sync::atomic::{AtomicU32, Ordering},
    };

    /// CA e certificati RSA in una cartella temporanea, rimossa al termine.
    pub struct TestPki(PathBuf);

    impl TestPki {
        pub fn new(services: &[&str]) -> Self {
            static COUNTER: AtomicU32 = AtomicU32::new(0);
            let name = format!(
                "eth-adam-pki-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            );
            let pki = Self(std::env::temp_dir().join(name));
            std::fs::create_dir_all(&pki.0).unwrap();
            pki.openssl(
                "req -x509 -newkey rsa:2048 -nodes -days 1 -keyout ca.key -out ca.crt \
                 -subj /CN=eth-adam-test-ca",
            );
            for service in services {
                std::fs::write(
                    pki.0.join("ext"),
                    format!(
                        "subjectAltName=DNS:{service},DNS:localhost,IP:127.0.0.1\n\
                         extendedKeyUsage=serverAuth,clientAuth\n"
                    ),
                )
                .unwrap();
                pki.openssl(&format!(
                    "req -newkey rsa:2048 -nodes -keyout {service}.key -out {service}.csr \
                     -subj /CN={service}"
                ));
                pki.openssl(&format!(
                    "x509 -req -in {service}.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
                     -out {service}.crt -days 1 -extfile ext"
                ));
            }
            pki
        }

        fn openssl(&self, args: &str) {
            let output = Command::new("openssl")
                .args(args.split_whitespace())
                .current_dir(&self.0)
                .output()
                .expect("i test richiedono openssl nel PATH");
            assert!(output.status.success(), "openssl {args}: {output:?}");
        }

        pub fn identity(&self, service: &str) -> Identity {
            Identity::load(&self.0, service).unwrap()
        }
    }

    impl Drop for TestPki {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Esegue una richiesta HTTPS verso `addr` e restituisce stato e body.
    pub async fn request(
        tls: ClientConfig,
        addr: SocketAddr,
        request: Request<Full<Bytes>>,
    ) -> Result<(StatusCode, Bytes), Box<dyn std::error::Error + Send + Sync>> {
        let stream = tokio_rustls::TlsConnector::from(Arc::new(tls))
            .connect("localhost".try_into()?, TcpStream::connect(addr).await?)
            .await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(connection);
        let response = sender.send_request(request).await?;
        let status = response.status();
        Ok((status, response.into_body().collect().await?.to_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const BUNDLE: &str = include_str!("../../testdata/zktls/bundle.json");
    const EXPECTED: &str = include_str!("../../testdata/zktls/expected.json");

    fn expected() -> Value {
        serde_json::from_str(EXPECTED).unwrap()
    }

    fn text(value: &Value) -> &str {
        value.as_str().unwrap()
    }

    fn bytes(value: &Value) -> Vec<u8> {
        parse_prefixed_hex(text(value)).unwrap()
    }

    fn fixture_statement() -> Statement {
        let bundle: VerificationBundle = serde_json::from_str(BUNDLE).unwrap();
        let expected = expected();
        let commitment = transcript_commitment(
            &bytes(&expected["transcript"]["sentHex"]),
            &bytes(&expected["transcript"]["recvHex"]),
        );
        Statement::from_hex(
            expected["chainId"].as_u64().unwrap(),
            &bundle.cert_hash_sha256,
            &bundle.sbom_hash_sha256,
            &bundle.commit_sha,
            &bundle.source_digest_sha256,
            commitment,
        )
        .unwrap()
    }

    #[test]
    fn hashing_matches_fixture() {
        let expected = expected();
        let transcript = &expected["transcript"];
        let statement = fixture_statement();
        let digest = statement.digest();

        assert_eq!(
            to_hex(&keccak256(DOMAIN_TAG_PREIMAGE)),
            text(&expected["domainTag"])
        );
        assert_eq!(
            to_hex(&keccak256(&bytes(&transcript["sentHex"]))),
            text(&transcript["sentKeccak"])
        );
        assert_eq!(
            to_hex(&keccak256(&bytes(&transcript["recvHex"]))),
            text(&transcript["recvKeccak"])
        );
        assert_eq!(
            to_hex(&statement.transcript_commitment),
            text(&transcript["commitment"])
        );
        for (value, key) in [
            (statement.cert_hash, "certHash"),
            (statement.sbom_hash, "sbomHash"),
            (statement.commit_hash, "commitHash"),
            (statement.source_digest, "sourceDigest"),
            (digest, "digest"),
            (eth_signed_hash(&digest), "ethSignedHash"),
        ] {
            assert_eq!(to_hex(&value), text(&expected[key]), "{key}");
        }
        assert_eq!(
            to_hex(&statement.preimage()),
            text(&expected["digestPreimage"])
        );
    }

    #[test]
    fn signature_and_abi_match_fixture() {
        let expected = expected();
        let statement = fixture_statement();
        let signature: [u8; 65] = bytes(&expected["notarySignature"]).try_into().unwrap();

        assert_eq!(
            recover_eip191(&statement.digest(), &signature),
            parse_address(text(&expected["notaryAddress"]))
        );
        assert_eq!(
            to_hex(&encode_proof(&statement.transcript_commitment, &signature)),
            text(&expected["proofHex"])
        );
        assert_eq!(
            to_hex(&statement.transcript_commitment),
            text(&expected["publicInputsHex"])
        );
    }

    #[test]
    fn attestation_payloads_match_fixture() {
        let bundle: VerificationBundle = serde_json::from_str(BUNDLE).unwrap();
        let expected = expected();
        assert_eq!(bundle.attestations.len(), 3);
        for attestation in &bundle.attestations {
            assert_eq!(
                attestation.canonical_payload(),
                text(&expected["attestations"][&attestation.kind]["payloadUtf8"])
            );
        }
        assert_eq!(
            bundle_request(&bundle.job_id).as_bytes(),
            bytes(&expected["transcript"]["sentHex"])
        );
    }

    #[test]
    fn sign_and_recover_are_strict() {
        let digest = keccak256(b"digest");
        for seed in 1..=16u8 {
            let key = SigningKey::from_slice(&[seed; 32]).unwrap();
            let address = eth_address(key.verifying_key());
            let signature = sign_eip191(&key, &digest).unwrap();
            assert!(matches!(signature[64], 27 | 28));
            assert_eq!(recover_eip191(&digest, &signature), Some(address));
            assert_ne!(
                recover_eip191(&keccak256(b"altro"), &signature),
                Some(address)
            );

            // Variante malleabile (s alto): OpenZeppelin la rifiuta.
            let rs = Signature::from_slice(&signature[..64]).unwrap();
            let high = Signature::from_scalars(*rs.r(), -*rs.s()).unwrap();
            let mut malleable = signature;
            malleable[..64].copy_from_slice(&high.to_bytes());
            malleable[64] = 55 - signature[64];
            assert_eq!(recover_eip191(&digest, &malleable), None);

            assert_eq!(recover_eip191(&digest, &signature[..64]), None);
            let mut bad_v = signature;
            bad_v[64] -= 27;
            assert_eq!(recover_eip191(&digest, &bad_v), None);
        }
        // Indirizzo noto della chiave privata 1.
        let mut one = [0u8; 32];
        one[31] = 1;
        assert_eq!(
            eth_address(SigningKey::from_slice(&one).unwrap().verifying_key()),
            parse_address("0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf").unwrap()
        );
    }

    #[test]
    fn proof_request_validation() {
        let valid = json!({
            "job_id": "_job-123_abc-1", "owner": "eth-adam", "repo": "sample-repo.sol",
            "commit_sha": "a".repeat(40), "source_digest": "b".repeat(64),
            "cert_hash": "c".repeat(64), "sbom_hash": "d".repeat(64),
        });
        let parse = |value: &Value| serde_json::from_value::<ProofRequest>(value.clone()).unwrap();
        assert_eq!(parse(&valid).validate(), Ok(()));

        let cases = [
            ("commit_sha", "A".repeat(40)),
            ("commit_sha", "a".repeat(39)),
            ("source_digest", "short".into()),
            ("cert_hash", "z".repeat(64)),
            ("sbom_hash", "0".repeat(63)),
            ("job_id", String::new()),
            ("job_id", "job-123".into()),
            ("job_id", "job-123.abc".into()),
            ("job_id", "job/12345".into()),
            ("job_id", "jòb-12345".into()),
            ("job_id", "job 12345\r\n".into()),
            ("job_id", "j".repeat(65)),
            ("owner", "foo..bar".into()),
            ("owner", "foo\\bar".into()),
            ("owner", "foo\0bar".into()),
            ("repo", "..".into()),
            ("repo", ".git".into()),
            ("repo", "repo\n".into()),
            ("repo", "r".repeat(101)),
        ];
        for (field, value) in cases {
            let mut request = valid.clone();
            request[field] = json!(value);
            assert_eq!(parse(&request).validate(), Err(field), "{value:?}");
        }
    }

    #[test]
    fn bundle_json_is_strict() {
        let parse = |json: &str| serde_json::from_str::<VerificationBundle>(json);
        assert!(parse(BUNDLE).is_ok());
        let verdict = r#""sbomVerdict":"PASS""#;
        for replacement in [
            format!(r#"{verdict},"extra":1"#),
            format!(r#"{verdict},"sbomVerdict":"PASS""#),
            r#""sbomverdict":"PASS""#.into(),
            r#""sbomVerdict":null"#.into(),
        ] {
            let json = BUNDLE.replacen(verdict, &replacement, 1);
            assert_ne!(json, BUNDLE);
            assert!(parse(&json).is_err(), "{replacement}");
        }
        assert!(parse(&format!("{BUNDLE}{{}}")).is_err());
    }

    #[test]
    fn config_parsing() {
        assert_eq!(
            parse_listen_addr(":8443").unwrap(),
            "0.0.0.0:8443".parse().unwrap()
        );
        assert_eq!(
            parse_listen_addr("127.0.0.1:1").unwrap(),
            "127.0.0.1:1".parse().unwrap()
        );
        assert!(parse_listen_addr("8443").is_err());
        assert_eq!(parse_chain_id("13370"), Some(13370));
        for invalid in ["", "0", "-1", "0x343a", "mainnet"] {
            assert_eq!(parse_chain_id(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn peer_is_fail_closed() {
        assert!(Peer(Some("oracle".into())).require("oracle").is_ok());
        for peer in [None, Some(""), Some("gateway"), Some("oracle ")] {
            let error = Peer(peer.map(str::to_owned)).require("oracle").unwrap_err();
            assert_eq!(error.status, StatusCode::FORBIDDEN);
        }
    }

    #[tokio::test]
    async fn serve_enforces_mtls_tls13_and_cn() {
        use super::test_util::{TestPki, request};

        let pki = TestPki::new(&["zk-prover", "oracle", "gateway"]);
        let rogue = TestPki::new(&["oracle"]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let tls = pki.identity("zk-prover").server_config().unwrap();
        tokio::spawn(serve("test", listener, tls, |_, peer: Peer| async move {
            peer.require("oracle")?;
            Ok(json_response(StatusCode::OK, &json!({"ok": true})))
        }));
        let get = || Request::get("/").body(Full::default()).unwrap();
        let client = |pki: &TestPki, cn: &str| pki.identity(cn).client_config().unwrap();

        let (status, _) = request(client(&pki, "oracle"), addr, get()).await.unwrap();
        assert_eq!(status, StatusCode::OK);
        let (status, body) = request(client(&pki, "gateway"), addr, get()).await.unwrap();
        assert_eq!(status, StatusCode::FORBIDDEN);
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["code"], "FORBIDDEN");

        // Stesso CN ma certificato di un'altra CA, presentato a un server di cui ci si fida.
        let mut mixed = rogue.identity("oracle");
        mixed.ca = pki.identity("oracle").ca;
        let mixed = mixed.client_config().unwrap();
        assert!(request(mixed, addr, get()).await.is_err());

        // Nessun certificato client.
        let anonymous = ClientConfig::builder_with_provider(aws_lc_rs::default_provider().into())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(pki.identity("oracle").roots().unwrap())
            .with_no_client_auth();
        assert!(request(anonymous, addr, get()).await.is_err());

        // Offerta di solo TLS 1.2, anche con il certificato giusto.
        let output = tokio::process::Command::new("openssl")
            .args(["s_client", "-tls1_2", "-connect", &addr.to_string()])
            .stdin(std::process::Stdio::null())
            .output()
            .await
            .unwrap();
        let alert = String::from_utf8_lossy(&output.stderr).to_lowercase();
        assert!(!output.status.success());
        assert!(alert.contains("protocol version"), "{alert}");
    }
}

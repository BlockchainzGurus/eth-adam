//! Strategie di prova dietro `POST /prove`: `mock` deterministico, MPC-TLS reale con `tlsn`
//! e prove UltraHonk offline con `noir` (`noir-execute` + `bb`).

pub mod noir;

use std::{
    future::{Future, IntoFuture},
    io,
    sync::Arc,
    time::Duration,
};

use http_body_util::Empty;
use hyper::{Request, StatusCode, Uri, body::Bytes, client::conn::http1, header};
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, pki_types::ServerName as RustlsServerName};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tlsn::{
    Session,
    config::{
        prove::ProveConfig, prover::ProverConfig, tls::TlsClientConfig,
        tls_commit::mpc::MpcTlsConfig,
    },
    connection::ServerName,
    webpki::{CertificateDer, PrivateKeyDer, RootCertStore},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::Semaphore,
    time::timeout,
};
use tokio_rustls::TlsConnector;
use tokio_util::{
    compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt},
    task::AbortOnDropHandle,
};
use zk_common::{
    Address, ApiError, ConfigError, Identity, MAX_NOTARY_MESSAGE, MAX_RECV_DATA, MAX_SENT_DATA,
    NotaryMessage, ORACLE_SERVER_NAME, ProofRequest, ProofResponse, SESSION_PROTOCOL, Statement,
    bundle_request, encode_proof, parse_address, parse_chain_id, parse_prefixed_hex,
    recover_eip191, to_hex, transcript_commitment,
};

pub use noir::{Noir, NoirPaths};

const MAX_CONCURRENT_PROOFS: usize = 4;
const PROVE_TIMEOUT: Duration = Duration::from_secs(60);

/// Strategia scelta all'avvio da `ZKTLS_MODE`.
pub enum Prover {
    Mock,
    /// Con configurazione incompleta ogni prova risponde 503: nessun ripiego su `Mock`.
    TlsNotary(Result<Box<TlsNotary>, ConfigError>),
    /// Con configurazione incompleta ogni prova risponde 503: nessun ripiego su `Mock`.
    Noir(Result<Box<Noir>, ConfigError>),
}

impl Prover {
    /// Solo `mock`, `tlsnotary` o `noir`: qualsiasi altro valore, anche vuoto, impedisce l'avvio.
    pub fn from_mode(
        mode: &str,
        tlsnotary: impl FnOnce() -> Result<TlsNotary, ConfigError>,
    ) -> Result<Self, ConfigError> {
        Self::from_mode_with_noir(mode, tlsnotary, || {
            Err(ConfigError(
                "configurazione della modalità noir non fornita".into(),
            ))
        })
    }

    /// Come `from_mode`, con costruttore dedicato per la modalità `noir`.
    pub fn from_mode_with_noir(
        mode: &str,
        tlsnotary: impl FnOnce() -> Result<TlsNotary, ConfigError>,
        noir: impl FnOnce() -> Result<Noir, ConfigError>,
    ) -> Result<Self, ConfigError> {
        match mode {
            "mock" => Ok(Self::Mock),
            "tlsnotary" => Ok(Self::TlsNotary(tlsnotary().map(Box::new))),
            "noir" => Ok(Self::Noir(noir().map(Box::new))),
            other => Err(ConfigError(format!(
                "ZKTLS_MODE non supportato: {other:?} (atteso \"mock\", \"tlsnotary\" o \"noir\")"
            ))),
        }
    }

    pub fn mode(&self) -> &'static str {
        match self {
            Self::Mock => "mock",
            Self::TlsNotary(_) => "tlsnotary",
            Self::Noir(_) => "noir",
        }
    }

    pub async fn prove(&self, request: &ProofRequest) -> Result<ProofResponse, ApiError> {
        match self {
            Self::Mock => Ok(mock_proof(request)),
            Self::TlsNotary(Ok(prover)) => prover.prove(request).await,
            Self::TlsNotary(Err(e)) => Err(ApiError::unavailable(
                "Configurazione della modalità tlsnotary mancante o non valida.",
            )
            .with_detail(e)),
            Self::Noir(Ok(prover)) => prover.prove(request).await,
            Self::Noir(Err(e)) => Err(ApiError::unavailable(
                "Configurazione della modalità noir mancante o non valida.",
            )
            .with_detail(e)),
        }
    }
}

/// Digest SHA-256 deterministico accettato da `MockZKVerifier.sol`.
fn mock_proof(request: &ProofRequest) -> ProofResponse {
    let binding = format!(
        "{}/{}:{}:{}:{}:{}",
        request.owner,
        request.repo,
        request.commit_sha,
        request.source_digest,
        request.cert_hash,
        request.sbom_hash
    );
    let digest = hex::encode(Sha256::digest(binding));
    let prefixed = format!("0x{digest}");
    ProofResponse {
        mode: "mock".into(),
        attestation: object(json!({
            "mock": true,
            "job_id": request.job_id,
            "commit_sha": request.commit_sha,
            "source_digest": request.source_digest,
            "binding_digest": digest,
        })),
        proof_hex: prefixed.clone(),
        public_inputs_hex: prefixed.clone(),
        data_hash_hex: prefixed,
        valid_locally: true,
    }
}

fn object(value: Value) -> serde_json::Map<String, Value> {
    match value {
        Value::Object(map) => map,
        _ => serde_json::Map::new(),
    }
}

/// Host e porta di un URL `https://host[:porta]` senza path, query o credenziali.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    host: String,
    port: u16,
}

impl Endpoint {
    pub fn parse(name: &str, url: &str) -> Result<Self, ConfigError> {
        let invalid = || ConfigError(format!("{name} non valido: atteso https://host[:porta]"));
        let uri: Uri = url.parse().map_err(|_| invalid())?;
        let authority = uri.authority().ok_or_else(invalid)?;
        if uri.scheme_str() != Some("https")
            || uri.path() != "/"
            || uri.query().is_some()
            || authority.as_str().contains('@')
            || authority.host().is_empty()
        {
            return Err(invalid());
        }
        Ok(Self {
            host: authority.host().to_owned(),
            port: authority.port_u16().unwrap_or(443),
        })
    }

    pub async fn connect(&self) -> io::Result<TcpStream> {
        let stream = TcpStream::connect((self.host.as_str(), self.port)).await?;
        stream.set_nodelay(true)?;
        Ok(stream)
    }
}

/// Prover MPC-TLS collegato a zk-notary. Contiene la chiave client: niente `Debug`.
pub struct TlsNotary {
    notary: Endpoint,
    notary_address: Address,
    oracle: Endpoint,
    chain_id: u64,
    control_tls: Arc<ClientConfig>,
    oracle_tls: TlsClientConfig,
    slots: Semaphore,
}

impl TlsNotary {
    pub fn new(
        identity: &Identity,
        notary_url: &str,
        notary_address: &str,
        oracle_url: &str,
        chain_id: &str,
    ) -> Result<Self, ConfigError> {
        Ok(Self {
            notary: Endpoint::parse("ZK_NOTARY_URL", notary_url)?,
            notary_address: parse_address(notary_address)
                .filter(|address| *address != [0; 20])
                .ok_or_else(|| ConfigError("ZK_NOTARY_ADDRESS non valido o zero".into()))?,
            oracle: Endpoint::parse("ORACLE_BUNDLE_URL", oracle_url)?,
            chain_id: parse_chain_id(chain_id)
                .ok_or_else(|| ConfigError("CHAIN_ID non valido".into()))?,
            control_tls: Arc::new(identity.client_config()?),
            oracle_tls: oracle_tls_config(identity)?,
            slots: Semaphore::new(MAX_CONCURRENT_PROOFS),
        })
    }

    async fn prove(&self, request: &ProofRequest) -> Result<ProofResponse, ApiError> {
        let _slot = self
            .slots
            .try_acquire()
            .map_err(|_| ApiError::unavailable("Troppe prove in corso: riprovare più tardi."))?;
        let upstream = |detail: String| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "BAD_GATEWAY",
                "Sessione MPC-TLS con zk-notary non riuscita.",
            )
            .with_detail(detail)
        };
        let session = async {
            let notary = self.open_session().await?;
            notarize(
                notary,
                self.oracle.connect(),
                self.oracle_tls.clone(),
                &request.job_id,
            )
            .await
        };
        let notarization = timeout(PROVE_TIMEOUT, session)
            .await
            .map_err(|_| upstream("timeout".into()))?
            .map_err(|e| upstream(e.to_string()))?;
        build_response(request, &notarization, self.chain_id, &self.notary_address)
            .map_err(|e| upstream(e.to_string()))
    }

    /// Apre `GET /session` in mTLS 1.3 e restituisce la connessione dopo l'`Upgrade`.
    async fn open_session(
        &self,
    ) -> Result<impl AsyncRead + AsyncWrite + Send + Unpin + 'static, ProofError> {
        let name = RustlsServerName::try_from(self.notary.host.clone())
            .map_err(|_| ProofError::Notary("nome host non valido".into()))?;
        let stream = TlsConnector::from(self.control_tls.clone())
            .connect(name, self.notary.connect().await?)
            .await?;
        let (mut sender, connection) = http1::handshake(TokioIo::new(stream)).await?;
        let _connection = AbortOnDropHandle::new(tokio::spawn(connection.with_upgrades()));

        let request = Request::get("/session")
            .header(header::HOST, &self.notary.host)
            .header(header::CONNECTION, "Upgrade")
            .header(header::UPGRADE, SESSION_PROTOCOL)
            .body(Empty::<Bytes>::new())
            .map_err(|e| ProofError::Notary(e.to_string()))?;
        let response = sender.send_request(request).await?;
        if response.status() != StatusCode::SWITCHING_PROTOCOLS {
            return Err(ProofError::Notary(format!(
                "GET /session ha risposto {}",
                response.status()
            )));
        }
        Ok(TokioIo::new(hyper::upgrade::on(response).await?))
    }
}

/// Client TLS 1.2 verso `oracle:8444`: CA interna e certificato client `CN=zk-prover`.
pub fn oracle_tls_config(identity: &Identity) -> Result<TlsClientConfig, ConfigError> {
    let certs = |chain: &[rustls::pki_types::CertificateDer<'static>]| {
        chain
            .iter()
            .map(|cert| CertificateDer(cert.to_vec()))
            .collect::<Vec<_>>()
    };
    let server_name = ORACLE_SERVER_NAME
        .try_into()
        .map_err(|_| ConfigError("nome del server oracle non valido".into()))?;
    TlsClientConfig::builder()
        .server_name(ServerName::Dns(server_name))
        .root_store(RootCertStore {
            roots: certs(&identity.ca),
        })
        .client_auth((
            certs(&identity.chain),
            PrivateKeyDer(identity.key.secret_der().to_vec()),
        ))
        .build()
        .map_err(|e| ConfigError(format!("configurazione TLS verso oracle: {e}")))
}

#[derive(Debug, thiserror::Error)]
pub enum ProofError {
    #[error("I/O: {0}")]
    Io(#[from] io::Error),
    #[error("HTTP: {0}")]
    Http(#[from] hyper::Error),
    #[error("MPC-TLS: {0}")]
    Tlsn(#[from] tlsn::Error),
    #[error("task interrotto: {0}")]
    Task(#[from] tokio::task::JoinError),
    #[error("configurazione tlsn: {0}")]
    Config(String),
    #[error("zk-notary: {0}")]
    Notary(String),
}

/// Transcript locale e messaggio ricevuto dal notary, ancora da verificare.
#[derive(Debug)]
pub struct Notarization {
    pub sent: Vec<u8>,
    pub recv: Vec<u8>,
    pub message: NotaryMessage,
}

/// Esegue la sessione MPC-TLS: `oracle` è la connessione al server del bundle, aperta solo
/// dopo il preprocessing per non far scadere i timeout del server.
pub async fn notarize<N, O>(
    notary: N,
    oracle: impl Future<Output = io::Result<O>>,
    oracle_tls: TlsClientConfig,
    job_id: &str,
) -> Result<Notarization, ProofError>
where
    N: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    O: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let config_error = |e: &dyn std::error::Error| ProofError::Config(e.to_string());

    let (driver, mut session) = Session::new(notary.compat()).split();
    // I task si interrompono se la prova viene abbandonata (timeout o errore).
    let driver = AbortOnDropHandle::new(tokio::spawn(driver));

    let prover = session
        .new_prover(
            ProverConfig::builder()
                .build()
                .map_err(|e| config_error(&e))?,
        )?
        .commit(
            MpcTlsConfig::builder()
                .max_sent_data(MAX_SENT_DATA)
                .max_recv_data(MAX_RECV_DATA)
                .build()
                .map_err(|e| config_error(&e))?,
        )
        .await?;

    let (connection, prover) = prover.connect(oracle_tls, oracle.await?.compat())?;
    let prover = AbortOnDropHandle::new(tokio::spawn(prover.into_future()));

    let mut connection = connection.compat();
    let exchange = async {
        connection
            .write_all(bundle_request(job_id).as_bytes())
            .await?;
        // `Connection: close`: il server chiude dopo la risposta, limitata da MAX_RECV_DATA.
        let mut response = Vec::new();
        connection.read_to_end(&mut response).await?;
        connection.shutdown().await
    }
    .await;
    // Se la sessione è fallita, l'errore del prover è più preciso di quello della connessione.
    let mut prover = prover.await??;
    exchange?;

    let transcript = prover.transcript();
    let (sent, recv) = (transcript.sent().to_vec(), transcript.received().to_vec());
    let mut config = ProveConfig::builder(transcript);
    config.server_identity();
    config.reveal_sent_all().map_err(|e| config_error(&e))?;
    config.reveal_recv_all().map_err(|e| config_error(&e))?;
    let config = config.build().map_err(|e| config_error(&e))?;

    prover.prove(&config).await?;
    prover.close().await?;
    session.close();
    let notary = driver.await??.into_inner();

    Ok(Notarization {
        sent,
        recv,
        message: read_notary_message(notary).await?,
    })
}

async fn read_notary_message(
    mut notary: impl AsyncRead + Unpin,
) -> Result<NotaryMessage, ProofError> {
    let len = match notary.read_u32().await {
        Ok(len) => len as usize,
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
            return Err(ProofError::Notary("bundle rifiutato, nessuna firma".into()));
        }
        Err(e) => return Err(e.into()),
    };
    if len > MAX_NOTARY_MESSAGE {
        return Err(ProofError::Notary(format!("messaggio di {len} byte")));
    }
    let mut message = vec![0; len];
    notary.read_exact(&mut message).await?;
    serde_json::from_slice(&message)
        .map_err(|e| ProofError::Notary(format!("messaggio non valido: {e}")))
}

/// Accetta la firma solo se copre i valori richiesti, la chain e il transcript locale.
pub fn build_response(
    request: &ProofRequest,
    notarization: &Notarization,
    chain_id: u64,
    notary_address: &Address,
) -> Result<ProofResponse, ProofError> {
    let invalid = |reason: &str| ProofError::Notary(reason.into());

    let commitment = transcript_commitment(&notarization.sent, &notarization.recv);
    if notarization.message.transcript_commitment != to_hex(&commitment) {
        return Err(invalid("transcript_commitment diverso da quello locale"));
    }
    let statement = Statement::from_hex(
        chain_id,
        &request.cert_hash,
        &request.sbom_hash,
        &request.commit_sha,
        &request.source_digest,
        commitment,
    )
    .ok_or_else(|| invalid("valori della richiesta non validi"))?;
    let signature: [u8; 65] = parse_prefixed_hex(&notarization.message.signature)
        .and_then(|signature| signature.try_into().ok())
        .ok_or_else(|| invalid("firma malformata"))?;
    let digest = statement.digest();
    if recover_eip191(&digest, &signature).as_ref() != Some(notary_address) {
        return Err(invalid(
            "firma non valida per i valori richiesti e ZK_NOTARY_ADDRESS",
        ));
    }

    Ok(ProofResponse {
        mode: "tlsnotary".into(),
        attestation: object(json!({
            "job_id": request.job_id,
            "commit_sha": request.commit_sha,
            "source_digest": request.source_digest,
            "chain_id": chain_id,
            "notary_address": to_hex(notary_address),
            "transcript_commitment": to_hex(&commitment),
        })),
        proof_hex: to_hex(&encode_proof(&commitment, &signature)),
        public_inputs_hex: to_hex(&commitment),
        data_hash_hex: to_hex(&digest),
        valid_locally: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BUNDLE: &str = include_str!("../../testdata/zktls/bundle.json");
    const EXPECTED: &str = include_str!("../../testdata/zktls/expected.json");

    fn fixture() -> (ProofRequest, Notarization, Address, Value) {
        let bundle: zk_common::VerificationBundle = serde_json::from_str(BUNDLE).unwrap();
        let expected: Value = serde_json::from_str(EXPECTED).unwrap();
        let text = |value: &Value| value.as_str().unwrap().to_owned();
        let transcript = &expected["transcript"];
        let request = ProofRequest {
            job_id: bundle.job_id,
            owner: bundle.owner,
            repo: bundle.repo,
            commit_sha: bundle.commit_sha,
            source_digest: bundle.source_digest_sha256,
            cert_hash: bundle.cert_hash_sha256,
            sbom_hash: bundle.sbom_hash_sha256,
        };
        let notarization = Notarization {
            sent: parse_prefixed_hex(&text(&transcript["sentHex"])).unwrap(),
            recv: parse_prefixed_hex(&text(&transcript["recvHex"])).unwrap(),
            message: NotaryMessage {
                transcript_commitment: text(&transcript["commitment"]),
                signature: text(&expected["notarySignature"]),
            },
        };
        let address = parse_address(&text(&expected["notaryAddress"])).unwrap();
        (request, notarization, address, expected)
    }

    #[test]
    fn response_matches_fixture() {
        let (request, notarization, address, expected) = fixture();
        let response = build_response(&request, &notarization, 13370, &address).unwrap();
        assert_eq!(response.mode, "tlsnotary");
        assert!(response.valid_locally);
        assert_eq!(response.proof_hex, expected["proofHex"]);
        assert_eq!(response.public_inputs_hex, expected["publicInputsHex"]);
        assert_eq!(response.data_hash_hex, expected["digest"]);
    }

    #[test]
    fn response_rejects_mismatched_signature() {
        let rejected = |change: &dyn Fn(&mut ProofRequest, &mut Notarization, &mut Address)| {
            let (mut request, mut notarization, mut address, _) = fixture();
            change(&mut request, &mut notarization, &mut address);
            build_response(&request, &notarization, 13370, &address).is_err()
        };
        assert!(!rejected(&|_, _, _| {}));
        assert!(rejected(&|r, _, _| r.cert_hash = "0".repeat(64)));
        assert!(rejected(&|r, _, _| r.sbom_hash = "0".repeat(64)));
        assert!(rejected(&|r, _, _| r.commit_sha = "0".repeat(40)));
        assert!(rejected(&|r, _, _| r.source_digest = "0".repeat(64)));
        assert!(rejected(&|_, n, _| n.recv.push(b' ')));
        assert!(rejected(&|_, n, _| n.message.signature.truncate(130)));
        assert!(rejected(&|_, _, a| a[0] ^= 1));

        let (request, notarization, address, _) = fixture();
        assert!(build_response(&request, &notarization, 1, &address).is_err());
    }

    #[tokio::test]
    async fn mock_is_deterministic_and_bound_to_inputs() {
        let (mut request, ..) = fixture();
        let prover = Prover::from_mode("mock", || unreachable!()).unwrap();
        let response = prover.prove(&request).await.unwrap();
        let binding = format!(
            "eth-adam/demo-app:{}:{}:{}:{}",
            request.commit_sha, request.source_digest, request.cert_hash, request.sbom_hash
        );
        let digest = to_hex(&Sha256::digest(binding));
        assert_eq!((prover.mode(), response.mode.as_str()), ("mock", "mock"));
        assert_eq!(response.proof_hex, digest);
        assert_eq!(response.public_inputs_hex, digest);
        assert_eq!(response.data_hash_hex, digest);
        assert_eq!(response.attestation["mock"], true);
        assert!(response.valid_locally);

        request.cert_hash = "0".repeat(64);
        assert_ne!(prover.prove(&request).await.unwrap().proof_hex, digest);
    }

    #[test]
    fn unknown_mode_is_rejected() {
        for mode in ["", "MOCK", "tlsnotary ", "groth16"] {
            let prover = Prover::from_mode(mode, || Err(ConfigError("non usato".into())));
            assert!(prover.is_err(), "{mode:?}");
        }
    }

    #[tokio::test]
    async fn incomplete_tlsnotary_returns_503_without_mock_fallback() {
        let prover = Prover::from_mode("tlsnotary", || {
            Err(ConfigError("ZK_NOTARY_ADDRESS non valido o zero".into()))
        })
        .unwrap();
        assert_eq!(prover.mode(), "tlsnotary");
        let error = prover.prove(&fixture().0).await.unwrap_err();
        assert_eq!(error.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(error.code, "SERVICE_UNAVAILABLE");
    }

    #[test]
    fn endpoint_parsing() {
        let endpoint = Endpoint::parse("URL", "https://oracle:8444").unwrap();
        assert_eq!((endpoint.host.as_str(), endpoint.port), ("oracle", 8444));
        assert_eq!(Endpoint::parse("URL", "https://oracle/").unwrap().port, 443);
        for url in [
            "",
            "oracle:8444",
            "http://oracle:8444",
            "https://user@oracle:8444",
            "https://oracle:8444/path",
            "https://oracle:8444/?q=1",
        ] {
            assert!(Endpoint::parse("URL", url).is_err(), "{url}");
        }
    }

    #[tokio::test]
    async fn notary_message_is_bounded() {
        let valid = br#"{"transcript_commitment":"0x00","signature":"0x01"}"#;
        let frame = |len: usize, body: &[u8]| [&(len as u32).to_be_bytes(), body].concat();
        let read = |data: Vec<u8>| async move { read_notary_message(data.as_slice()).await };
        assert!(read(frame(valid.len(), valid)).await.is_ok());
        assert!(read(Vec::new()).await.is_err());
        assert!(read(frame(valid.len() + 1, valid)).await.is_err());
        let huge = vec![b' '; MAX_NOTARY_MESSAGE + 1];
        assert!(read(frame(huge.len(), &huge)).await.is_err());
    }
}

//! zk-notary: `GET /session` (solo `CN=zk-prover`) e `GET /healthz` su mTLS TLS 1.3.

use std::{path::Path, process::ExitCode, sync::Arc, time::Duration};

use hyper::{HeaderMap, Method, Request, StatusCode, body::Incoming, header};
use hyper_util::rt::TokioIo;
use serde_json::json;
use tokio::{net::TcpListener, sync::Semaphore, time::timeout};
use zk_common::{
    ApiError, ConfigError, HttpResponse, Identity, Peer, SESSION_PROTOCOL, env_var, json_response,
    parse_chain_id, parse_listen_addr, require_env, serve, to_hex,
};
use zk_notary::Notary;

const SERVICE: &str = "zk-notary";
const MAX_SESSIONS: usize = 4;
const SESSION_TIMEOUT: Duration = Duration::from_secs(60);

struct App {
    notary: Notary,
    sessions: Arc<Semaphore>,
}

impl App {
    fn new(notary: Notary) -> Arc<Self> {
        Arc::new(Self {
            notary,
            sessions: Arc::new(Semaphore::new(MAX_SESSIONS)),
        })
    }
}

async fn handle(
    request: Request<Incoming>,
    peer: Peer,
    app: Arc<App>,
) -> Result<HttpResponse, ApiError> {
    match (request.method(), request.uri().path()) {
        (&Method::GET, "/healthz") => Ok(json_response(
            StatusCode::OK,
            &json!({
                "status": "ok",
                "service": SERVICE,
                "mode": "tlsnotary",
                "notary_address": to_hex(&app.notary.address()),
            }),
        )),
        (&Method::GET, "/session") => {
            peer.require("zk-prover")?;
            start_session(request, app)
        }
        _ => Err(ApiError::not_found()),
    }
}

fn start_session(mut request: Request<Incoming>, app: Arc<App>) -> Result<HttpResponse, ApiError> {
    if !is_session_upgrade(request.headers()) {
        return Err(ApiError::bad_request("Richiesto l'header Upgrade: tlsn."));
    }
    let permit = app
        .sessions
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::unavailable("Troppe sessioni in corso: riprovare più tardi."))?;

    let upgrade = hyper::upgrade::on(&mut request);
    tokio::spawn(async move {
        let _permit = permit;
        let session = async {
            let io = upgrade.await.map_err(|e| e.to_string())?;
            let session = app.notary.run_session(TokioIo::new(io));
            session.await.map_err(|e| e.to_string())
        };
        match timeout(SESSION_TIMEOUT, session).await {
            Ok(Ok(statement)) => eprintln!(
                "[{SERVICE}] firma emessa: cert_hash={} transcript_commitment={}",
                to_hex(&statement.cert_hash),
                to_hex(&statement.transcript_commitment)
            ),
            Ok(Err(e)) => eprintln!("[{SERVICE}] nessuna firma: {e:?}"),
            Err(_) => eprintln!("[{SERVICE}] nessuna firma: timeout della sessione"),
        }
    });

    let mut response = HttpResponse::default();
    *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let headers = response.headers_mut();
    headers.insert(
        header::CONNECTION,
        header::HeaderValue::from_static("Upgrade"),
    );
    headers.insert(
        header::UPGRADE,
        header::HeaderValue::from_static(SESSION_PROTOCOL),
    );
    Ok(response)
}

fn is_session_upgrade(headers: &HeaderMap) -> bool {
    let is = |name, expected: &str| {
        headers
            .get(name)
            .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(expected.as_bytes()))
    };
    is(header::CONNECTION, "Upgrade") && is(header::UPGRADE, SESSION_PROTOCOL)
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let identity = Identity::load(Path::new(&require_env("TLS_CERT_DIR")?), SERVICE)?;
    let chain_id = parse_chain_id(&require_env("CHAIN_ID")?)
        .ok_or_else(|| ConfigError("CHAIN_ID non valido".into()))?;
    let notary = Notary::new(
        &require_env("ZK_NOTARY_PRIVATE_KEY")?,
        env_var("ZK_NOTARY_ADDRESS").as_deref(),
        chain_id,
        Path::new(&require_env("KEYS_DIR")?),
        &identity,
    )?;
    eprintln!("[{SERVICE}] notary_address={}", to_hex(&notary.address()));
    let app = App::new(notary);

    let addr = env_var("SERVICE_ADDR").unwrap_or_else(|| ":8443".into());
    let listener = TcpListener::bind(parse_listen_addr(&addr)?).await?;
    serve(
        SERVICE,
        listener,
        identity.server_config()?,
        move |request, peer| handle(request, peer, app.clone()),
    )
    .await?;
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("[{SERVICE}] terminato: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Sessioni MPC-TLS reali tra zk-prover e zk-notary contro un server TLS 1.2 con mTLS.
#[cfg(test)]
mod tests {
    use super::*;
    use std::{future::IntoFuture, io, net::SocketAddr, path::PathBuf};

    use http_body_util::Full;
    use rustls::{
        ServerConfig,
        crypto::aws_lc_rs::{self, cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
        server::WebPkiClientVerifier,
        version::TLS12,
    };
    use tlsn::{
        Session,
        config::{
            prove::ProveConfig, prover::ProverConfig, tls::TlsClientConfig,
            tls_commit::mpc::MpcTlsConfig,
        },
        connection::ServerName,
    };
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, duplex};
    use tokio_rustls::TlsAcceptor;
    use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
    use zk_common::{
        MAX_RECV_DATA, MAX_SENT_DATA, ProofRequest, Statement, VerificationBundle, bundle_request,
        encode_proof, parse_prefixed_hex, recover_eip191,
        test_util::{TestPki, request},
    };
    use zk_notary::NotaryError;
    use zk_prover::{Notarization, ProofError, Prover, TlsNotary, notarize, oracle_tls_config};

    const BUNDLE: &str = include_str!("../../testdata/zktls/bundle.json");
    const CHAIN_ID: u64 = 13370;
    const PRIVATE_KEY: &str = "0x0101010101010101010101010101010101010101010101010101010101010101";
    const TEST_TIMEOUT: Duration = Duration::from_secs(60);

    fn pki() -> TestPki {
        TestPki::new(&["oracle", "zk-prover", "zk-notary", "gateway"])
    }

    fn notary(pki: &TestPki) -> Notary {
        let keys = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../testdata/zktls/keys");
        let identity = pki.identity(SERVICE);
        Notary::new(PRIVATE_KEY, None, CHAIN_ID, &keys, &identity).unwrap()
    }

    fn fixture() -> VerificationBundle {
        serde_json::from_str(BUNDLE).unwrap()
    }

    fn response(body: &str) -> Vec<u8> {
        let length = body.len();
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
             Content-Length: {length}\r\nConnection: close\r\n\r\n{body}"
        )
        .into_bytes()
    }

    fn altered(change: impl Fn(&mut VerificationBundle)) -> Vec<u8> {
        let mut bundle = fixture();
        change(&mut bundle);
        response(&serde_json::to_string(&bundle).unwrap())
    }

    /// Server del bundle come `oracle:8444`: solo TLS 1.2 e certificato client obbligatorio.
    async fn serve_bundle(
        stream: impl AsyncRead + AsyncWrite + Unpin,
        identity: Identity,
        response: &[u8],
    ) -> io::Result<()> {
        let mut provider = aws_lc_rs::default_provider();
        provider.cipher_suites = vec![TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256];
        let provider = Arc::new(provider);
        let mut roots = rustls::RootCertStore::empty();
        for cert in &identity.ca {
            roots.add(cert.clone()).unwrap();
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(roots.into(), provider.clone())
            .build()
            .unwrap();
        let config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS12])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(identity.chain, identity.key)
            .unwrap();

        let mut stream = TlsAcceptor::from(Arc::new(config)).accept(stream).await?;
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(stream.read_u8().await?);
        }
        assert_eq!(request, bundle_request(&fixture().job_id).as_bytes());
        stream.write_all(response).await?;
        stream.shutdown().await
    }

    /// Avvia notary e server, esegue `prover` e restituisce l'esito di entrambe le parti.
    async fn run<T, F>(
        notary: Notary,
        server: Identity,
        response: Vec<u8>,
        prover: impl FnOnce(DuplexStream, DuplexStream) -> F,
    ) -> (Result<Statement, NotaryError>, T)
    where
        F: Future<Output = T>,
    {
        let (prover_io, notary_io) = duplex(1 << 20);
        let (client_io, server_io) = duplex(1 << 20);
        let session = async {
            tokio::join!(
                notary.run_session(notary_io),
                prover(prover_io, client_io),
                serve_bundle(server_io, server, &response)
            )
        };
        let (signed, proved, _) = timeout(TEST_TIMEOUT, session)
            .await
            .expect("nessuna delle parti deve restare bloccata");
        (signed, proved)
    }

    async fn run_honest(
        pki: &TestPki,
        notary: Notary,
        response: Vec<u8>,
    ) -> (
        Result<Statement, NotaryError>,
        Result<Notarization, ProofError>,
    ) {
        let tls = oracle_tls_config(&pki.identity("zk-prover")).unwrap();
        run(
            notary,
            pki.identity("oracle"),
            response,
            |notary, oracle| async move {
                notarize(notary, async { Ok(oracle) }, tls, &fixture().job_id).await
            },
        )
        .await
    }

    #[tokio::test]
    async fn valid_bundle_is_signed() {
        let pki = pki();
        // La seconda risposta è vicina a MAX_RECV_DATA e occupa più record TLS.
        let padding = format!("Connection: close\r\nX-Padding: {}", "x".repeat(28_000));
        let large = String::from_utf8(response(BUNDLE))
            .unwrap()
            .replace("Connection: close", &padding)
            .into_bytes();
        for response in [response(BUNDLE), large] {
            let notary = notary(&pki);
            let address = notary.address();
            let (signed, proved) = run_honest(&pki, notary, response.clone()).await;
            let (statement, proof) = (signed.unwrap(), proved.unwrap());

            assert_eq!(proof.sent, bundle_request(&fixture().job_id).as_bytes());
            assert_eq!(proof.recv, response);
            let bundle = fixture();
            let expected = Statement::from_hex(
                CHAIN_ID,
                &bundle.cert_hash_sha256,
                &bundle.sbom_hash_sha256,
                &bundle.commit_sha,
                &bundle.source_digest_sha256,
                zk_common::transcript_commitment(&proof.sent, &response),
            )
            .unwrap();
            assert_eq!(statement, expected);
            let signature = parse_prefixed_hex(&proof.message.signature).unwrap();
            assert_eq!(
                recover_eip191(&expected.digest(), &signature),
                Some(address)
            );
        }
    }

    #[tokio::test]
    async fn non_compliant_responses_are_never_signed() {
        let pki = pki();
        let length = BUNDLE.len();
        let chunked = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
             {length:x}\r\n{BUNDLE}\r\n0\r\n\r\n"
        );
        let not_implemented = String::from_utf8(response(BUNDLE))
            .unwrap()
            .replace("200 OK", "501 Not Implemented");

        type Expected = fn(&NotaryError) -> bool;
        let http: Expected = |e| matches!(e, NotaryError::Http(_));
        let bundle: Expected = |e| matches!(e, NotaryError::Bundle(_));
        let signature: Expected = |e| matches!(e, NotaryError::Attestation(_));
        let cases: Vec<(&str, Vec<u8>, Expected)> = vec![
            (
                "firma Ed25519 alterata",
                altered(|b| b.attestations[0].signature.replace_range(..1, "a")),
                signature,
            ),
            (
                "attestazione FAIL",
                altered(|b| b.attestations[2].verdict = "FAIL".into()),
                bundle,
            ),
            (
                "overallVerdict FAIL",
                altered(|b| b.overall_verdict = "FAIL".into()),
                bundle,
            ),
            (
                "attestazione mancante",
                altered(|b| {
                    b.attestations.pop();
                }),
                bundle,
            ),
            (
                "attestazione duplicata",
                altered(|b| b.attestations[1] = b.attestations[0].clone()),
                bundle,
            ),
            (
                "sourceDigest diverso",
                altered(|b| b.source_digest_sha256 = "0".repeat(64)),
                bundle,
            ),
            (
                "jobId diverso dal path",
                altered(|b| b.job_id = "job_fixture-0002".into()),
                http,
            ),
            ("risposta chunked", chunked.into_bytes(), http),
            ("stato 501", not_implemented.into_bytes(), http),
        ];
        for (name, response, expected) in cases {
            let (signed, proved) = run_honest(&pki, notary(&pki), response).await;
            let error = signed.expect_err(name);
            assert!(expected(&error), "{name}: {error}");
            assert!(
                matches!(proved, Err(ProofError::Notary(_))),
                "{name}: {proved:?}"
            );
        }
    }

    #[tokio::test]
    async fn oversized_response_fails() {
        let pki = pki();
        let response = response(&" ".repeat(MAX_RECV_DATA));
        let (signed, proved) = run_honest(&pki, notary(&pki), response).await;
        assert!(signed.is_err());
        assert!(proved.is_err());
    }

    #[tokio::test]
    async fn wrong_ca_is_rejected() {
        let (pki, rogue) = (pki(), pki());

        // Il prover accetta la CA estranea, il notary no.
        let (signed, proved) = run_honest(&rogue, notary(&pki), response(BUNDLE)).await;
        assert!(matches!(signed, Err(NotaryError::Tlsn(_))), "{signed:?}");
        assert!(proved.is_err());

        // Anche il prover rifiuta un server con certificato di un'altra CA.
        let tls = oracle_tls_config(&pki.identity("zk-prover")).unwrap();
        let (signed, proved) = run(
            notary(&pki),
            rogue.identity("oracle"),
            response(BUNDLE),
            |notary, oracle| async move {
                notarize(notary, async { Ok(oracle) }, tls, &fixture().job_id).await
            },
        )
        .await;
        assert!(signed.is_err());
        assert!(matches!(proved, Err(ProofError::Tlsn(_))), "{proved:?}");
    }

    /// Prover compromesso: sceglie il server e cosa rivelare.
    async fn dishonest_prover(
        notary: DuplexStream,
        oracle: DuplexStream,
        identity: Identity,
        server: &str,
        reveal_identity: bool,
        hidden: usize,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let honest = oracle_tls_config(&identity)?;
        let tls = TlsClientConfig::builder()
            .server_name(ServerName::Dns(server.try_into()?))
            .root_store(honest.root_store().clone())
            .client_auth(honest.client_auth().unwrap().clone())
            .build()?;
        let (driver, mut session) = Session::new(notary.compat()).split();
        tokio::spawn(driver);
        let limits = MpcTlsConfig::builder()
            .max_sent_data(MAX_SENT_DATA)
            .max_recv_data(MAX_RECV_DATA)
            .build()?;
        let prover = session
            .new_prover(ProverConfig::builder().build()?)?
            .commit(limits)
            .await?;
        let (connection, prover) = prover.connect(tls, oracle.compat())?;
        let prover = tokio::spawn(prover.into_future());
        let mut connection = connection.compat();
        connection
            .write_all(bundle_request(&fixture().job_id).as_bytes())
            .await?;
        connection.read_to_end(&mut Vec::new()).await?;
        connection.shutdown().await?;
        let mut prover = prover.await??;

        let received = prover.transcript().received().len();
        let mut config = ProveConfig::builder(prover.transcript());
        if reveal_identity {
            config.server_identity();
        }
        config.reveal_sent_all()?;
        config.reveal_recv(&(hidden..received))?;
        let config = config.build()?;
        prover.prove(&config).await?;
        prover.close().await?;
        session.close();
        Ok(())
    }

    #[tokio::test]
    async fn dishonest_disclosure_is_rejected() {
        let pki = pki();
        for (name, server, reveal_identity, hidden, reason) in [
            ("identità nascosta", "oracle", false, 0, "non rivelata"),
            ("transcript oscurato", "oracle", true, 1, "per intero"),
            ("server interno diverso", "gateway", true, 0, "non è oracle"),
        ] {
            let identity = pki.identity("zk-prover");
            let (signed, _) = run(
                notary(&pki),
                pki.identity(server),
                response(BUNDLE),
                |notary, oracle| {
                    dishonest_prover(notary, oracle, identity, server, reveal_identity, hidden)
                },
            )
            .await;
            let error = signed.expect_err(name);
            assert!(
                matches!(error, NotaryError::Proposal(text) if text.contains(reason)),
                "{name}: {error}"
            );
        }
    }

    async fn listen() -> (TcpListener, SocketAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        (listener, addr)
    }

    async fn start_notary(pki: &TestPki) -> (SocketAddr, Arc<App>) {
        let app = App::new(notary(pki));
        let (listener, addr) = listen().await;
        let tls = pki.identity(SERVICE).server_config().unwrap();
        let state = app.clone();
        tokio::spawn(serve(SERVICE, listener, tls, move |request, peer| {
            handle(request, peer, state.clone())
        }));
        (addr, app)
    }

    #[tokio::test]
    async fn prove_over_mtls_and_upgrade() {
        let pki = pki();
        let (notary_addr, app) = start_notary(&pki).await;
        let (oracle, oracle_addr) = listen().await;
        let server = pki.identity("oracle");
        let oracle_task = tokio::spawn(async move {
            let (stream, _) = oracle.accept().await?;
            serve_bundle(stream, server, &response(BUNDLE)).await
        });

        let address = to_hex(&app.notary.address());
        let prover = Prover::from_mode("tlsnotary", || {
            TlsNotary::new(
                &pki.identity("zk-prover"),
                &format!("https://localhost:{}", notary_addr.port()),
                &address,
                &format!("https://127.0.0.1:{}", oracle_addr.port()),
                &CHAIN_ID.to_string(),
            )
        })
        .unwrap();
        let bundle = fixture();
        let request = ProofRequest {
            job_id: bundle.job_id,
            owner: bundle.owner,
            repo: bundle.repo,
            commit_sha: bundle.commit_sha,
            source_digest: bundle.source_digest_sha256,
            cert_hash: bundle.cert_hash_sha256,
            sbom_hash: bundle.sbom_hash_sha256,
        };
        let proof = timeout(TEST_TIMEOUT, prover.prove(&request))
            .await
            .unwrap()
            .unwrap();
        oracle_task.await.unwrap().unwrap();

        assert_eq!(proof.mode, "tlsnotary");
        assert!(proof.valid_locally);
        let encoded = parse_prefixed_hex(&proof.proof_hex).unwrap();
        let commitment: [u8; 32] = encoded[..32].try_into().unwrap();
        let signature: [u8; 65] = encoded[96..161].try_into().unwrap();
        assert_eq!(encoded, encode_proof(&commitment, &signature));
        assert_eq!(proof.public_inputs_hex, to_hex(&commitment));
        let digest = parse_prefixed_hex(&proof.data_hash_hex).unwrap();
        assert_eq!(
            recover_eip191(&digest.try_into().unwrap(), &signature),
            Some(app.notary.address())
        );
    }

    #[tokio::test]
    async fn session_endpoint_is_restricted() {
        let pki = pki();
        let (addr, app) = start_notary(&pki).await;
        let call = async |cn: &str, path: &str, upgrade: bool| {
            let mut http = Request::get(path);
            if upgrade {
                http = http
                    .header(header::CONNECTION, "Upgrade")
                    .header(header::UPGRADE, SESSION_PROTOCOL);
            }
            let tls = pki.identity(cn).client_config().unwrap();
            let http = http.body(Full::default()).unwrap();
            let (status, body) = request(tls, addr, http).await.unwrap();
            (status.as_u16(), body)
        };

        let (status, body) = call("gateway", "/healthz", false).await;
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(status, 200);
        assert_eq!(
            body,
            json!({
                "status": "ok", "service": "zk-notary", "mode": "tlsnotary",
                "notary_address": to_hex(&app.notary.address()),
            })
        );
        assert_eq!(call("oracle", "/session", true).await.0, 403);
        assert_eq!(call("zk-prover", "/session", false).await.0, 400);
        assert_eq!(call("zk-prover", "/altro", false).await.0, 404);

        let _slots = app.sessions.try_acquire_many(MAX_SESSIONS as u32).unwrap();
        assert_eq!(call("zk-prover", "/session", true).await.0, 503);
    }

    #[test]
    fn startup_is_fail_closed() {
        let pki = TestPki::new(&[SERVICE]);
        let identity = pki.identity(SERVICE);
        let keys = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../testdata/zktls/keys");
        let start = |key: &str, address: Option<&str>, keys: &Path| {
            Notary::new(key, address, CHAIN_ID, keys, &identity).map(|notary| notary.address())
        };
        let address = to_hex(&start(PRIVATE_KEY, None, &keys).unwrap());
        let zero = to_hex(&[0; 20]);

        assert!(start(PRIVATE_KEY, Some(&address), &keys).is_ok());
        assert!(start(PRIVATE_KEY, Some(&zero), &keys).is_ok());
        assert!(start(PRIVATE_KEY, Some("0x1234"), &keys).is_err());
        assert!(
            start(
                PRIVATE_KEY,
                Some(&address.replace("0x", "0x0")[..42]),
                &keys
            )
            .is_err()
        );
        assert!(start(PRIVATE_KEY, None, &keys.join("..")).is_err());

        let secret = "0xsegreto";
        let error = start(secret, None, &keys).unwrap_err().to_string();
        assert!(!error.contains(secret));
    }
}

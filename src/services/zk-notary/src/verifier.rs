//! Verifier MPC-TLS: firma solo valori letti da un transcript verificato, completo e conforme.
//! Ogni errore chiude la sessione senza firma.

use std::{io, path::Path};

use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, VerifyingKey, pkcs8::DecodePublicKey};
use k256::ecdsa::SigningKey;
use tlsn::{
    Session,
    config::{tls_commit::mpc::MpcTlsConfig, verifier::VerifierConfig},
    connection::ServerName,
    verifier::{VerifierCommitStart, VerifierOutput},
    webpki::{CertificateDer, RootCertStore},
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio_util::{compat::TokioAsyncReadCompatExt, task::AbortOnDropHandle};
use zk_common::{
    Address, AnalyzerAttestation, ConfigError, Identity, MAX_NOTARY_MESSAGE, MAX_RECV_DATA,
    MAX_SENT_DATA, NotaryMessage, ORACLE_SERVER_NAME, Statement, VerificationBundle,
    bundle_request, eth_address, is_job_id, is_lower_hex, parse_address, parse_prefixed_hex,
    sign_eip191, to_hex, transcript_commitment,
};

const PASS: &str = "PASS";
const SBOM: &str = "SBOM";

/// Motivo per cui una sessione termina senza firma.
#[derive(Debug, thiserror::Error)]
pub enum NotaryError {
    #[error("I/O: {0}")]
    Io(#[from] io::Error),
    #[error("MPC-TLS: {0}")]
    Tlsn(#[from] tlsn::Error),
    #[error("task interrotto: {0}")]
    Task(#[from] tokio::task::JoinError),
    #[error("proposta del prover rifiutata: {0}")]
    Proposal(&'static str),
    #[error("transcript HTTP non conforme: {0}")]
    Http(&'static str),
    #[error("JSON del bundle non valido: {0}")]
    Json(#[from] serde_json::Error),
    #[error("bundle non certificabile: {0}")]
    Bundle(&'static str),
    #[error("firma Ed25519 non valida: {0}")]
    Attestation(&'static str),
    #[error("firma del digest non riuscita")]
    Signing(#[from] k256::ecdsa::Error),
}

/// Chiave di firma, chiavi degli analizzatori e CA interna. Niente `Debug`: contiene un segreto.
pub struct Notary {
    key: SigningKey,
    chain_id: u64,
    analyzers: [(&'static str, VerifyingKey); 4],
    config: VerifierConfig,
}

impl Notary {
    pub fn new(
        private_key: &str,
        expected_address: Option<&str>,
        chain_id: u64,
        keys_dir: &Path,
        identity: &Identity,
    ) -> Result<Self, ConfigError> {
        let key = parse_private_key(private_key)
            .ok_or_else(|| ConfigError("ZK_NOTARY_PRIVATE_KEY non valida".into()))?;
        if let Some(expected) = expected_address {
            let expected = parse_address(expected)
                .ok_or_else(|| ConfigError("ZK_NOTARY_ADDRESS non valido".into()))?;
            if expected != [0; 20] && expected != eth_address(key.verifying_key()) {
                return Err(ConfigError(
                    "ZK_NOTARY_ADDRESS non corrisponde a ZK_NOTARY_PRIVATE_KEY".into(),
                ));
            }
        }
        let config = VerifierConfig::builder()
            .root_store(RootCertStore {
                roots: identity
                    .ca
                    .iter()
                    .map(|cert| CertificateDer(cert.to_vec()))
                    .collect(),
            })
            .build()
            .map_err(|e| ConfigError(format!("configurazione del verifier: {e}")))?;
        Ok(Self {
            key,
            chain_id,
            analyzers: [
                ("SAST", load_public_key(keys_dir, "sast.pub")?),
                ("DAST", load_public_key(keys_dir, "dast.pub")?),
                ("LLM", load_public_key(keys_dir, "llm.pub")?),
                (SBOM, load_public_key(keys_dir, "sbom.pub")?),
            ],
            config,
        })
    }

    pub fn address(&self) -> Address {
        eth_address(self.key.verifying_key())
    }

    /// Esegue una sessione con il prover e, solo se ogni controllo passa, gli invia la firma.
    pub async fn run_session<T>(&self, io: T) -> Result<Statement, NotaryError>
    where
        T: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let (driver, mut session) = Session::new(io.compat()).split();
        let driver = AbortOnDropHandle::new(tokio::spawn(driver));

        let verifier = session.new_verifier(self.config.clone())?;
        let verifier = match verifier.commit().await? {
            VerifierCommitStart::Mpc(verifier) => {
                if let Err(reason) = check_proposal(verifier.config()) {
                    verifier.reject(Some(reason)).await?;
                    return Err(NotaryError::Proposal(reason));
                }
                verifier.accept().await?.run().await?
            }
            VerifierCommitStart::Proxy(verifier) => {
                let reason = "è ammesso solo MPC-TLS";
                verifier.reject(Some(reason)).await?;
                return Err(NotaryError::Proposal(reason));
            }
        };

        let verifier = verifier.verify().await?;
        if !verifier.request().server_identity() {
            let reason = "identità del server non rivelata";
            verifier.reject(Some(reason)).await?;
            return Err(NotaryError::Proposal(reason));
        }
        // Verifica la catena del certificato contro ca.crt e autentica il transcript rivelato.
        let (output, verifier) = verifier.accept().await?;
        verifier.close().await?;
        session.close();
        let mut io = driver.await??.into_inner();

        let signed = self.check_output(output).and_then(|statement| {
            let message = NotaryMessage {
                transcript_commitment: to_hex(&statement.transcript_commitment),
                signature: to_hex(&sign_eip191(&self.key, &statement.digest())?),
            };
            Ok((statement, serde_json::to_vec(&message)?))
        });
        if let Ok((_, message)) = &signed {
            debug_assert!(message.len() <= MAX_NOTARY_MESSAGE);
            io.write_u32(message.len() as u32).await?;
            io.write_all(message).await?;
        }
        io.shutdown().await?;
        signed.map(|(statement, _)| statement)
    }

    fn check_output(&self, output: VerifierOutput) -> Result<Statement, NotaryError> {
        match output.server_name {
            Some(ServerName::Dns(name)) if name.as_str() == ORACLE_SERVER_NAME => {}
            _ => return Err(NotaryError::Proposal("il server non è oracle")),
        }
        let transcript = output
            .transcript
            .filter(|transcript| transcript.is_complete())
            .ok_or(NotaryError::Proposal("transcript non rivelato per intero"))?;
        let mismatch = |_| NotaryError::Proposal("lunghezza del transcript incoerente");
        let sent = transcript
            .sent_unsafe(transcript.len_sent())
            .map_err(mismatch)?;
        let recv = transcript
            .received_unsafe(transcript.len_received())
            .map_err(mismatch)?;
        self.check_transcript(&sent, &recv)
    }

    /// Controlla richiesta, risposta e bundle; lo statement deriva solo da questi byte.
    fn check_transcript(&self, sent: &[u8], recv: &[u8]) -> Result<Statement, NotaryError> {
        let bundle: VerificationBundle = serde_json::from_slice(response_body(recv)?)?;
        if !is_job_id(&bundle.job_id) {
            return Err(NotaryError::Bundle("jobId non valido"));
        }
        // Confronto al byte: esclude altri path, header aggiuntivi e richieste multiple.
        if sent != bundle_request(&bundle.job_id).as_bytes() {
            return Err(NotaryError::Http("richiesta diversa da quella attesa"));
        }
        self.check_bundle(&bundle)?;
        Statement::from_hex(
            self.chain_id,
            &bundle.cert_hash_sha256,
            &bundle.sbom_hash_sha256,
            &bundle.commit_sha,
            &bundle.source_digest_sha256,
            transcript_commitment(sent, recv),
        )
        .ok_or(NotaryError::Bundle("hash o commit non validi"))
    }

    fn check_bundle(&self, bundle: &VerificationBundle) -> Result<(), NotaryError> {
        if bundle.sbom_verdict != PASS || bundle.overall_verdict != PASS {
            return Err(NotaryError::Bundle("verdetto diverso da PASS"));
        }
        // Quattro elementi e ogni tipo presente: esattamente un SAST, un DAST, un LLM e una SBOM.
        if bundle.attestations.len() != self.analyzers.len() {
            return Err(NotaryError::Bundle("servono esattamente 4 attestazioni"));
        }
        for (kind, key) in &self.analyzers {
            let attestation = bundle
                .attestations
                .iter()
                .find(|attestation| attestation.kind == *kind)
                .ok_or(NotaryError::Bundle("attestazione mancante o duplicata"))?;
            check_attestation(bundle, attestation)?;
            if *kind == SBOM && attestation.report_hash_sha256 != bundle.sbom_hash_sha256 {
                return Err(NotaryError::Bundle("SBOM diversa da quella firmata"));
            }
            if !verify_signature(attestation, key) {
                return Err(NotaryError::Attestation(kind));
            }
        }
        Ok(())
    }
}

/// Limiti anti-DoS; i campi opzionali sul numero di record non sono usati dal nostro prover.
fn check_proposal(config: &MpcTlsConfig) -> Result<(), &'static str> {
    if config.max_sent_data() > MAX_SENT_DATA || config.max_recv_data() > MAX_RECV_DATA {
        return Err("limiti del transcript superati");
    }
    if config.max_sent_records().is_some() || config.max_recv_records_online().is_some() {
        return Err("limiti sui record non ammessi");
    }
    Ok(())
}

fn check_attestation(
    bundle: &VerificationBundle,
    attestation: &AnalyzerAttestation,
) -> Result<(), NotaryError> {
    if attestation.verdict != PASS {
        return Err(NotaryError::Bundle("attestazione diversa da PASS"));
    }
    if attestation.job_id != bundle.job_id
        || attestation.commit_sha != bundle.commit_sha
        || attestation.source_digest != bundle.source_digest_sha256
    {
        return Err(NotaryError::Bundle(
            "attestazione di un altro job o sorgente",
        ));
    }
    // I campi del payload firmato sono separati da '\n': nessuno può contenerlo.
    if attestation.engine_version.is_empty()
        || attestation.engine_version.chars().any(char::is_control)
        || !is_lower_hex(&attestation.ruleset_hash, 64)
        || !is_lower_hex(&attestation.report_hash_sha256, 64)
        || !is_utc_timestamp(&attestation.issued_at)
    {
        return Err(NotaryError::Bundle("campi dell'attestazione non validi"));
    }
    Ok(())
}

/// Forma canonica di Go (`RFC3339Nano` in UTC). Il valore è autenticato dalla firma Ed25519.
fn is_utc_timestamp(value: &str) -> bool {
    value.strip_suffix('Z').is_some_and(|rest| {
        !rest.is_empty()
            && rest
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'-' | b':' | b'.' | b'T'))
    })
}

fn verify_signature(attestation: &AnalyzerAttestation, key: &VerifyingKey) -> bool {
    STANDARD
        .decode(&attestation.signature)
        .ok()
        .and_then(|bytes| Signature::from_slice(&bytes).ok())
        .is_some_and(|signature| {
            key.verify_strict(attestation.canonical_payload().as_bytes(), &signature)
                .is_ok()
        })
}

/// Body di un'unica risposta `HTTP/1.1 200` delimitata da un solo `Content-Length` esatto.
fn response_body(recv: &[u8]) -> Result<&[u8], NotaryError> {
    let end = recv
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or(NotaryError::Http("header della risposta incompleti"))?;
    let body = &recv[end + 4..];
    let head = std::str::from_utf8(&recv[..end])
        .ok()
        .filter(|head| head.is_ascii())
        .ok_or(NotaryError::Http("header non ASCII"))?;

    let mut lines = head.split("\r\n");
    if !lines
        .next()
        .is_some_and(|status| status.starts_with("HTTP/1.1 200 "))
    {
        return Err(NotaryError::Http("stato diverso da 200"));
    }

    let mut content_length = None;
    for line in lines {
        // CR o LF isolati e righe continuate sono interpretati diversamente dai vari parser.
        if line.contains(['\r', '\n']) {
            return Err(NotaryError::Http("terminatore di riga non valido"));
        }
        let (name, value) = line
            .split_once(':')
            .filter(|(name, _)| is_header_name(name))
            .ok_or(NotaryError::Http("header malformato"))?;
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(NotaryError::Http("Transfer-Encoding non ammesso"));
        }
        if name.eq_ignore_ascii_case("content-length")
            && content_length.replace(value.trim_matches(' ')).is_some()
        {
            return Err(NotaryError::Http("Content-Length duplicato"));
        }
    }
    let content_length = content_length
        .filter(|value| !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|value| value.parse::<usize>().ok())
        .ok_or(NotaryError::Http("Content-Length mancante o non valido"))?;
    if content_length != body.len() {
        return Err(NotaryError::Http("Content-Length diverso dal body"));
    }
    Ok(body)
}

/// `token` di RFC 9110: esclude spazi prima dei due punti.
fn is_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// 32 byte esadecimali con prefisso `0x` facoltativo.
fn parse_private_key(value: &str) -> Option<SigningKey> {
    let digits = value.strip_prefix("0x").unwrap_or(value);
    let bytes = parse_prefixed_hex(&format!("0x{}", digits.to_ascii_lowercase()))?;
    // `from_slice` accetterebbe anche chiavi più corte, completandole con zeri.
    (bytes.len() == 32).then(|| SigningKey::from_slice(&bytes).ok())?
}

fn load_public_key(dir: &Path, name: &str) -> Result<VerifyingKey, ConfigError> {
    let pem = std::fs::read_to_string(dir.join(name))
        .map_err(|e| ConfigError(format!("lettura di {name} da KEYS_DIR: {e}")))?;
    VerifyingKey::from_public_key_pem(&pem)
        .map_err(|e| ConfigError(format!("{name} non è una chiave Ed25519 PEM: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    type Change<'a> = (&'a str, &'a dyn Fn(&mut VerificationBundle));

    const BUNDLE: &str = include_str!("../../testdata/zktls/bundle.json");
    const EXPECTED: &str = include_str!("../../testdata/zktls/expected.json");
    const SAST: &str = include_str!("../../testdata/zktls/keys/sast.pub");
    const DAST: &str = include_str!("../../testdata/zktls/keys/dast.pub");
    const LLM: &str = include_str!("../../testdata/zktls/keys/llm.pub");
    const SBOM_PUB: &str = include_str!("../../testdata/zktls/keys/sbom.pub");
    const PRIVATE_KEY: &str = "0x0101010101010101010101010101010101010101010101010101010101010101";

    /// Notary con le chiavi pubbliche della fixture.
    fn notary() -> Notary {
        let key = |pem| VerifyingKey::from_public_key_pem(pem).unwrap();
        Notary {
            key: parse_private_key(PRIVATE_KEY).unwrap(),
            chain_id: 13370,
            analyzers: [
                ("SAST", key(SAST)),
                ("DAST", key(DAST)),
                ("LLM", key(LLM)),
                (SBOM, key(SBOM_PUB)),
            ],
            config: VerifierConfig::builder()
                .root_store(RootCertStore::empty())
                .build()
                .unwrap(),
        }
    }

    fn fixture() -> (serde_json::Value, Vec<u8>, Vec<u8>) {
        let expected: serde_json::Value = serde_json::from_str(EXPECTED).unwrap();
        let bytes = |key: &str| {
            let value = expected["transcript"][key].as_str().unwrap();
            parse_prefixed_hex(value).unwrap()
        };
        let (sent, recv) = (bytes("sentHex"), bytes("recvHex"));
        (expected, sent, recv)
    }

    fn check_body(body: &str) -> Result<Statement, NotaryError> {
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        notary().check_transcript(&fixture().1, response.as_bytes())
    }

    fn edit(change: impl Fn(&mut VerificationBundle)) -> Result<Statement, NotaryError> {
        let mut bundle = serde_json::from_str(BUNDLE).unwrap();
        change(&mut bundle);
        check_body(&serde_json::to_string(&bundle).unwrap())
    }

    #[test]
    fn fixture_transcript_is_accepted() {
        let (expected, sent, recv) = fixture();
        let statement = notary().check_transcript(&sent, &recv).unwrap();
        assert_eq!(to_hex(&statement.digest()), expected["digest"]);
        assert_eq!(
            to_hex(&statement.transcript_commitment),
            expected["transcript"]["commitment"]
        );
    }

    #[test]
    fn request_must_match_exactly() {
        let (_, sent, recv) = fixture();
        let sent = String::from_utf8(sent).unwrap();
        for altered in [
            sent.replace("job_fixture-0001", "job_fixture-0002"),
            sent.replace("GET ", "POST "),
            sent.replace("/verification-bundle", "/verification-bundle?x=1"),
            sent.replace("Accept:", "X-Extra: 1\r\nAccept:"),
            sent.replace("Host: oracle", "Host: altro"),
            sent.repeat(2),
            String::new(),
        ] {
            let result = notary().check_transcript(altered.as_bytes(), &recv);
            assert!(matches!(result, Err(NotaryError::Http(_))), "{altered}");
        }
    }

    #[test]
    fn response_framing_is_strict() {
        let len = BUNDLE.len();
        let ok = "HTTP/1.1 200 OK";
        let valid = format!("{ok}\r\nContent-Length: {len}\r\n\r\n{BUNDLE}");
        assert_eq!(response_body(valid.as_bytes()).unwrap(), BUNDLE.as_bytes());

        for (name, head) in [
            ("senza lunghezza", ok.to_owned()),
            (
                "stato 501",
                format!("HTTP/1.1 501 Not Implemented\r\nContent-Length: {len}"),
            ),
            (
                "stato 2000",
                format!("HTTP/1.1 2000 OK\r\nContent-Length: {len}"),
            ),
            (
                "HTTP/1.0",
                format!("HTTP/1.0 200 OK\r\nContent-Length: {len}"),
            ),
            (
                "risposta interinale",
                format!("HTTP/1.1 100 Continue\r\n\r\n{ok}\r\nContent-Length: {len}"),
            ),
            (
                "lunghezza duplicata",
                format!("{ok}\r\nContent-Length: {len}\r\ncontent-length: {len}"),
            ),
            (
                "lunghezza in lista",
                format!("{ok}\r\nContent-Length: {len}, {len}"),
            ),
            (
                "lunghezza con segno",
                format!("{ok}\r\nContent-Length: +{len}"),
            ),
            ("lunghezza vuota", format!("{ok}\r\nContent-Length:")),
            (
                "lunghezza minore",
                format!("{ok}\r\nContent-Length: {}", len - 1),
            ),
            (
                "lunghezza maggiore",
                format!("{ok}\r\nContent-Length: {}", len + 1),
            ),
            (
                "lunghezza enorme",
                format!("{ok}\r\nContent-Length: 99999999999999999999999"),
            ),
            (
                "spazio prima dei due punti",
                format!("{ok}\r\nContent-Length : {len}"),
            ),
            (
                "riga continuata",
                format!("{ok}\r\nContent-Length: {len}\r\n Transfer-Encoding: chunked"),
            ),
            (
                "LF isolato",
                format!("{ok}\r\nX: 1\nTransfer-Encoding: chunked\r\nContent-Length: {len}"),
            ),
            (
                "CR isolato",
                format!("{ok}\r\nX: 1\rY: 2\r\nContent-Length: {len}"),
            ),
            (
                "chunked",
                format!("{ok}\r\nTransfer-Encoding: chunked\r\nContent-Length: {len}"),
            ),
            (
                "chunked maiuscolo",
                format!("{ok}\r\nContent-Length: {len}\r\nTRANSFER-ENCODING: Chunked"),
            ),
            (
                "transfer identity",
                format!("{ok}\r\ntransfer-Encoding: identity\r\nContent-Length: {len}"),
            ),
        ] {
            let response = format!("{head}\r\n\r\n{BUNDLE}");
            let result = response_body(response.as_bytes());
            assert!(matches!(result, Err(NotaryError::Http(_))), "{name}");
        }
        assert!(response_body(format!("{valid} ").as_bytes()).is_err());
        assert!(response_body(format!("{ok}\r\nContent-Length: 0\r\n").as_bytes()).is_err());
        assert!(response_body(b"").is_err());
    }

    #[test]
    fn bundle_json_is_strict() {
        assert!(check_body(BUNDLE).is_ok());
        let verdict = r#""overallVerdict":"PASS""#;
        for body in [
            BUNDLE.replacen(verdict, &format!(r#""overallVerdict":"FAIL",{verdict}"#), 1),
            BUNDLE.replacen(verdict, &format!(r#"{verdict},"extra":true"#), 1),
            BUNDLE.replacen(r#""kind":"SAST""#, r#""kind":"SAST","kind":"SAST""#, 1),
            BUNDLE.replacen(r#""kind":"SAST""#, r#""kind":"SAST","note":"""#, 1),
            BUNDLE.replacen(verdict, r#""overallverdict":"PASS""#, 1),
            format!("{BUNDLE}{BUNDLE}"),
        ] {
            assert_ne!(body, BUNDLE);
            assert!(
                matches!(check_body(&body), Err(NotaryError::Json(_))),
                "{body}"
            );
        }
    }

    #[test]
    fn bundle_rules() {
        assert!(edit(|_| {}).is_ok());
        assert!(edit(|b| b.attestations.reverse()).is_ok());

        let rejected: [Change; 20] = [
            ("sbom FAIL", &|b| b.sbom_verdict = "FAIL".into()),
            ("overall ERROR", &|b| b.overall_verdict = "ERROR".into()),
            ("verdetto minuscolo", &|b| b.overall_verdict = "pass".into()),
            ("attestazione FAIL", &|b| {
                b.attestations[1].verdict = "FAIL".into()
            }),
            ("attestazione mancante", &|b| {
                b.attestations.pop();
            }),
            ("nessuna attestazione", &|b| b.attestations.clear()),
            ("attestazione in più", &|b| {
                b.attestations.push(b.attestations[0].clone())
            }),
            ("attestazione duplicata", &|b| {
                b.attestations[2] = b.attestations[0].clone()
            }),
            ("tipo sconosciuto", &|b| {
                b.attestations[0].kind = "ALTRO".into()
            }),
            ("SBOM diversa da quella firmata", &|b| {
                b.sbom_hash_sha256 = "0".repeat(64)
            }),
            ("SBOM FAIL", &|b| b.attestations[3].verdict = "FAIL".into()),
            ("altro job", &|b| b.attestations[0].job_id = "altro".into()),
            ("altro commit", &|b| {
                b.attestations[0].commit_sha = "0".repeat(40)
            }),
            ("altro sorgente", &|b| {
                b.attestations[0].source_digest = "0".repeat(64)
            }),
            ("sorgente del bundle", &|b| {
                b.source_digest_sha256 = "0".repeat(64)
            }),
            ("newline in engineVersion", &|b| {
                b.attestations[0].engine_version.push('\n')
            }),
            ("rulesetHash", &|b| b.attestations[0].ruleset_hash.clear()),
            ("issuedAt non UTC", &|b| {
                b.attestations[0].issued_at = "2026-12-20T10:00:00+01:00".into()
            }),
            ("certHash", &|b| b.cert_hash_sha256 = "A".repeat(64)),
            ("sbomHash", &|b| b.sbom_hash_sha256 = "0x00".into()),
        ];
        for (name, change) in rejected {
            let result = edit(change);
            assert!(matches!(result, Err(NotaryError::Bundle(_))), "{name}");
        }
    }

    #[test]
    fn every_signed_field_is_authenticated() {
        let altered: [Change; 9] = [
            ("engineVersion", &|b| {
                b.attestations[0].engine_version = "altro".into()
            }),
            ("rulesetHash", &|b| {
                b.attestations[1].ruleset_hash = "0".repeat(64)
            }),
            ("reportHash", &|b| {
                b.attestations[2].report_hash_sha256 = "0".repeat(64)
            }),
            ("SBOM e report sostituiti insieme", &|b| {
                b.sbom_hash_sha256 = "0".repeat(64);
                b.attestations[3].report_hash_sha256 = "0".repeat(64);
            }),
            ("issuedAt", &|b| {
                b.attestations[0].issued_at = "2026-12-20T10:00:00Z".into()
            }),
            ("firma di un altro analizzatore", &|b| {
                b.attestations[0].signature = b.attestations[1].signature.clone()
            }),
            ("firma vuota", &|b| b.attestations[0].signature.clear()),
            ("firma non base64", &|b| {
                b.attestations[0].signature = "*".repeat(88)
            }),
            ("sorgente coerente ma non firmato", &|b| {
                let digest = "0".repeat(64);
                b.source_digest_sha256 = digest.clone();
                for attestation in &mut b.attestations {
                    attestation.source_digest = digest.clone();
                }
            }),
        ];
        for (name, change) in altered {
            let result = edit(change);
            assert!(matches!(result, Err(NotaryError::Attestation(_))), "{name}");
        }
    }

    #[test]
    fn proposal_limits() {
        let config = |sent, recv| {
            MpcTlsConfig::builder()
                .max_sent_data(sent)
                .max_recv_data(recv)
        };
        let check = |config: tlsn::config::tls_commit::mpc::MpcTlsConfigBuilder| {
            check_proposal(&config.build().unwrap()).is_ok()
        };
        assert!(check(config(MAX_SENT_DATA, MAX_RECV_DATA)));
        assert!(!check(config(MAX_SENT_DATA + 1, MAX_RECV_DATA)));
        assert!(!check(config(MAX_SENT_DATA, MAX_RECV_DATA + 1)));
        assert!(!check(config(1, 64).max_sent_records(1)));
        assert!(!check(config(1, 64).max_recv_records_online(1)));
    }

    #[test]
    fn private_key_parsing() {
        assert!(parse_private_key(PRIVATE_KEY).is_some());
        assert!(parse_private_key(PRIVATE_KEY.trim_start_matches("0x")).is_some());
        for invalid in [
            "",
            "0x",
            "CHANGE_ME_ZK_NOTARY",
            &"1".repeat(62),
            &"0".repeat(64),
            &"f".repeat(64),
        ] {
            assert!(parse_private_key(invalid).is_none(), "{invalid}");
        }
    }
}

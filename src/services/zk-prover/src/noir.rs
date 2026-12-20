//! Modalità `noir`: scarica il bundle da `oracle:8444` (mTLS TLS 1.2), verifica regole e firme
//! Ed25519, esegue `noir-execute` e `bb prove --verify` offline in directory temporanea `0700`
//! (rimossa sempre via `Drop`), confronta `public_inputs` byte-per-byte e restituisce `ProofResponse`.

use std::{
    fs::{self, DirBuilder},
    io,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, VerifyingKey, pkcs8::DecodePublicKey};
use hyper::StatusCode;
use rustls::{ClientConfig, pki_types::ServerName as RustlsServerName};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
    sync::Semaphore,
    time::timeout,
};
use tokio_rustls::TlsConnector;
use zk_common::{
    AnalyzerAttestation, ApiError, ConfigError, Identity, ORACLE_SERVER_NAME, ProofRequest,
    ProofResponse, VerificationBundle, bundle_request, is_job_id, is_lower_hex, keccak256,
    parse_chain_id, to_hex,
};

use crate::Endpoint;

const DEFAULT_NOIR_DIR: &str = "/opt/noir";
const DEFAULT_WORK_ROOT: &str = "/tmp";
const CRS_FILE_NAME: &str = "bn254_g1.dat";
const MAX_BUNDLE_RESPONSE: usize = 30 * 1024;
const MAX_CONCURRENT_NOIR_PROOFS: usize = 1;
const PROVE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_CHILD_LOG_BYTES: usize = 2048;
const PUBLIC_INPUTS_BYTES: usize = 16 * 32;
const MAX_FIELD_LEN: usize = 64;
const MAX_ISSUED_LEN: usize = 30;
const PASS: &str = "PASS";
const KINDS: [&str; 3] = ["SAST", "DAST", "LLM"];

/// Percorsi degli artefatti e dei binari Noir usati in modalità `noir`.
#[derive(Debug, Clone)]
pub struct NoirPaths {
    pub noir_execute: PathBuf,
    pub bb: PathBuf,
    pub artifact: PathBuf,
    pub vk: PathBuf,
    pub vk_hash: PathBuf,
    pub crs_dir: PathBuf,
    pub work_root: PathBuf,
}

impl NoirPaths {
    pub fn production() -> Self {
        let base = Path::new(DEFAULT_NOIR_DIR);
        Self {
            noir_execute: base.join("noir-execute"),
            bb: base.join("bb"),
            artifact: base.join("attestation.json"),
            vk: base.join("vk"),
            vk_hash: base.join("vk_hash"),
            crs_dir: base.join("crs"),
            work_root: PathBuf::from(DEFAULT_WORK_ROOT),
        }
    }
}

/// Errore interno della pipeline `noir`; il messaggio non contiene mai il contenuto del bundle.
#[derive(Debug, thiserror::Error)]
enum NoirError {
    #[error("I/O: {0}")]
    Io(#[from] io::Error),
    #[error("HTTP bundle non conforme: {0}")]
    Http(&'static str),
    #[error("JSON del bundle non valido: {0}")]
    Json(#[from] serde_json::Error),
    #[error("bundle non conforme: {0}")]
    Bundle(&'static str),
    #[error("firma Ed25519 non valida: {0}")]
    Attestation(&'static str),
    #[error("decodifica punto Ed25519 fallita: {0}")]
    Curve(&'static str),
    #[error("esecuzione {0}")]
    Child(String),
    #[error("timeout")]
    Timeout,
    #[error("public_inputs non coincidono con la richiesta")]
    PublicInputsMismatch,
}

/// Directory temporanea privata (`0700`) rimossa garantitamente al `Drop`.
struct TempRequestDir {
    path: PathBuf,
}

impl TempRequestDir {
    fn create(work_root: &Path) -> io::Result<Self> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        for _ in 0..16 {
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let path = work_root.join(format!("noir-req-{}-{seq}-{nanos}", std::process::id()));
            let mut builder = DirBuilder::new();
            builder.mode(0o700);
            match builder.create(&path) {
                Ok(()) => return Ok(Self { path }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "impossibile creare una directory temporanea univoca",
        ))
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempRequestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Prover UltraHonk offline. Contiene la chiave TLS client: niente `Debug`.
pub struct Noir {
    oracle: Endpoint,
    oracle_tls: Arc<ClientConfig>,
    chain_id: u64,
    analyzers: [(&'static str, VerifyingKey); 3],
    circuit_vk_hash: String,
    paths: NoirPaths,
    slots: Semaphore,
    #[cfg(test)]
    timeout: Duration,
}

impl Noir {
    pub fn new(
        identity: &Identity,
        oracle_url: &str,
        chain_id: &str,
        keys_dir: &Path,
        paths: NoirPaths,
    ) -> Result<Self, ConfigError> {
        let oracle = Endpoint::parse("ORACLE_BUNDLE_URL", oracle_url)?;
        let chain_id =
            parse_chain_id(chain_id).ok_or_else(|| ConfigError("CHAIN_ID non valido".into()))?;
        let analyzers = [
            ("SAST", load_ed25519_pubkey(keys_dir, "sast.pub")?),
            ("DAST", load_ed25519_pubkey(keys_dir, "dast.pub")?),
            ("LLM", load_ed25519_pubkey(keys_dir, "llm.pub")?),
        ];
        require_file(&paths.noir_execute, "noir-execute")?;
        require_file(&paths.bb, "bb")?;
        require_file(&paths.artifact, "attestation.json")?;
        require_file(&paths.vk, "vk")?;
        require_file(&paths.crs_dir.join(CRS_FILE_NAME), CRS_FILE_NAME)?;
        let circuit_vk_hash = load_vk_hash(&paths.vk_hash)?;
        let oracle_tls = Arc::new(identity.client_config_tls12()?);

        Ok(Self {
            oracle,
            oracle_tls,
            chain_id,
            analyzers,
            circuit_vk_hash,
            paths,
            slots: Semaphore::new(MAX_CONCURRENT_NOIR_PROOFS),
            #[cfg(test)]
            timeout: PROVE_TIMEOUT,
        })
    }

    fn effective_timeout(&self) -> Duration {
        #[cfg(test)]
        {
            self.timeout
        }
        #[cfg(not(test))]
        {
            PROVE_TIMEOUT
        }
    }

    pub async fn prove(&self, request: &ProofRequest) -> Result<ProofResponse, ApiError> {
        let _slot = self
            .slots
            .try_acquire()
            .map_err(|_| ApiError::unavailable("Una prova noir è già in corso: riprovare."))?;
        let upstream = |detail: String| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "BAD_GATEWAY",
                "Generazione della prova Noir non riuscita.",
            )
            .with_detail(detail)
        };

        let result = timeout(self.effective_timeout(), self.prove_inner(request))
            .await
            .map_err(|_| NoirError::Timeout)
            .and_then(|res| res);
        result.map_err(|e| upstream(e.to_string()))
    }

    async fn prove_inner(&self, request: &ProofRequest) -> Result<ProofResponse, NoirError> {
        let bundle = self.fetch_bundle(&request.job_id).await?;
        let verified = self.verify_bundle(request, &bundle)?;

        // La directory privata viene creata solo dopo aver superato tutti i controlli sul bundle
        // e viene sempre eliminata al Drop (successo, errore, timeout o cancellazione).
        let req_dir = TempRequestDir::create(&self.paths.work_root)?;
        let prover_json = req_dir.path().join("Prover.json");
        let payload = serde_json::to_vec(&verified.prover_input)?;
        fs::write(&prover_json, payload)?;

        let witness_gz = req_dir.path().join("witness.gz");
        let artifact_s = self.paths.artifact.as_os_str();
        let req_dir_s = req_dir.path().as_os_str();
        let prover_json_s = prover_json.as_os_str();
        let crs_dir_s = self.paths.crs_dir.as_os_str();
        let witness_gz_s = witness_gz.as_os_str();
        let vk_s = self.paths.vk.as_os_str();

        run_child(
            "noir-execute",
            &self.paths.noir_execute,
            &[
                "-a".as_ref(),
                artifact_s,
                "-p".as_ref(),
                prover_json_s,
                "-o".as_ref(),
                req_dir_s,
                "-w".as_ref(),
                "witness".as_ref(),
            ],
        )
        .await?;

        run_child(
            "bb",
            &self.paths.bb,
            &[
                "-c".as_ref(),
                crs_dir_s,
                "prove".as_ref(),
                "-b".as_ref(),
                artifact_s,
                "-w".as_ref(),
                witness_gz_s,
                "-k".as_ref(),
                vk_s,
                "-t".as_ref(),
                "evm".as_ref(),
                "-o".as_ref(),
                req_dir_s,
                "--verify".as_ref(),
            ],
        )
        .await?;

        let raw_keys = [
            self.analyzers[0].1.to_bytes(),
            self.analyzers[1].1.to_bytes(),
            self.analyzers[2].1.to_bytes(),
        ];
        let expected_pi = compute_expected_public_inputs(
            self.chain_id,
            request,
            &raw_keys,
            verified.oldest,
            verified.newest,
        )?;
        let actual_pi = fs::read(req_dir.path().join("public_inputs"))?;
        if actual_pi.len() != PUBLIC_INPUTS_BYTES || actual_pi.as_slice() != expected_pi.as_slice()
        {
            return Err(NoirError::PublicInputsMismatch);
        }

        let proof = fs::read(req_dir.path().join("proof"))?;
        if proof.is_empty() {
            return Err(NoirError::Child("bb ha prodotto una prova vuota".into()));
        }

        let mut window = [0u8; 64];
        window[24..32].copy_from_slice(&verified.oldest.to_be_bytes());
        window[56..64].copy_from_slice(&verified.newest.to_be_bytes());
        let data_hash = keccak256(&actual_pi);

        let mut attestation = serde_json::Map::new();
        attestation.insert("circuit_vk_hash".into(), json!(self.circuit_vk_hash));
        attestation.insert("oldest".into(), json!(verified.oldest));
        attestation.insert("newest".into(), json!(verified.newest));
        attestation.insert("job_id".into(), json!(request.job_id));
        attestation.insert("commit_sha".into(), json!(request.commit_sha));
        attestation.insert("source_digest".into(), json!(request.source_digest));
        attestation.insert("chain_id".into(), json!(self.chain_id));

        Ok(ProofResponse {
            mode: "noir".into(),
            attestation,
            proof_hex: to_hex(&proof),
            public_inputs_hex: to_hex(&window),
            data_hash_hex: to_hex(&data_hash),
            valid_locally: true,
        })
    }

    /// Richiede il bundle via mTLS TLS 1.2 imponendo `ServerName::Dns("oracle")` e limite 30 KiB.
    async fn fetch_bundle(&self, job_id: &str) -> Result<VerificationBundle, NoirError> {
        let tcp = self.oracle.connect().await?;
        let server_name = RustlsServerName::try_from(ORACLE_SERVER_NAME)
            .map_err(|_| NoirError::Http("nome server oracle non valido"))?;
        let mut tls = TlsConnector::from(self.oracle_tls.clone())
            .connect(server_name, tcp)
            .await?;

        tls.write_all(bundle_request(job_id).as_bytes()).await?;
        tls.flush().await?;

        let mut raw = Vec::new();
        tls.take((MAX_BUNDLE_RESPONSE + 1) as u64)
            .read_to_end(&mut raw)
            .await?;
        if raw.len() > MAX_BUNDLE_RESPONSE {
            return Err(NoirError::Http("risposta oltre 30 KiB"));
        }

        let body = parse_bundle_response(&raw)?;
        Ok(serde_json::from_slice(body)?)
    }

    /// Controlla SEC-09 (`owner`/`repo`), corrispondenza di tutti gli hash, regole e firme Ed25519.
    fn verify_bundle(
        &self,
        request: &ProofRequest,
        bundle: &VerificationBundle,
    ) -> Result<VerifiedBundle, NoirError> {
        if !is_job_id(&bundle.job_id) {
            return Err(NoirError::Bundle("jobId non valido"));
        }
        // SEC-09: solo in modalità noir confrontiamo anche owner e repo oltre a job_id e hash.
        if bundle.job_id != request.job_id
            || bundle.owner != request.owner
            || bundle.repo != request.repo
            || bundle.commit_sha != request.commit_sha
            || bundle.source_digest_sha256 != request.source_digest
            || bundle.cert_hash_sha256 != request.cert_hash
            || bundle.sbom_hash_sha256 != request.sbom_hash
        {
            return Err(NoirError::Bundle(
                "bundle non corrisponde alla richiesta di prova",
            ));
        }
        if !is_lower_hex(&bundle.commit_sha, 40)
            || !is_lower_hex(&bundle.source_digest_sha256, 64)
            || !is_lower_hex(&bundle.cert_hash_sha256, 64)
            || !is_lower_hex(&bundle.sbom_hash_sha256, 64)
        {
            return Err(NoirError::Bundle("hash o commit non validi"));
        }
        if bundle.sbom_verdict != PASS || bundle.overall_verdict != PASS {
            return Err(NoirError::Bundle("verdetto diverso da PASS"));
        }
        if bundle.attestations.len() != KINDS.len() {
            return Err(NoirError::Bundle("servono esattamente 3 attestazioni"));
        }

        let mut key_points = Vec::with_capacity(3);
        let mut keys_json = Vec::with_capacity(3);
        let mut atts_json = Vec::with_capacity(3);
        let mut sigs_json = Vec::with_capacity(3);
        let mut oldest = u64::MAX;
        let mut newest = 0u64;

        for (kind, key) in &self.analyzers {
            let att = bundle
                .attestations
                .iter()
                .find(|a| a.kind == *kind)
                .ok_or(NoirError::Bundle("attestazione mancante o duplicata"))?;
            let unix_ts = check_attestation(bundle, att)?;
            let raw_sig = verify_ed25519_signature(att, key, kind)?;

            let key_raw = key.to_bytes();
            let (kx, ky) = ed25519_decode_point(&key_raw).ok_or(NoirError::Curve("chiave"))?;
            let sig_r: [u8; 32] = raw_sig[..32]
                .try_into()
                .map_err(|_| NoirError::Curve("punto R"))?;
            let sig_s: [u8; 32] = raw_sig[32..]
                .try_into()
                .map_err(|_| NoirError::Curve("scalare s"))?;
            let (rx, ry) = ed25519_decode_point(&sig_r).ok_or(NoirError::Curve("punto R"))?;

            oldest = oldest.min(unix_ts);
            newest = newest.max(unix_ts);

            keys_json.push(split_bytes32_json(&key_raw));
            key_points.push(json!({ "x": kx.to_vec(), "y": ky.to_vec() }));
            atts_json.push(json!({
                "ruleset": att.ruleset_hash.as_bytes(),
                "report": att.report_hash_sha256.as_bytes(),
                "engine": pad_bytes(att.engine_version.as_bytes(), MAX_FIELD_LEN)?,
                "engine_len": att.engine_version.len(),
                "issued": pad_bytes(att.issued_at.as_bytes(), MAX_ISSUED_LEN)?,
                "issued_len": att.issued_at.len(),
            }));
            sigs_json.push(json!({
                "rx": rx.to_vec(),
                "ry": ry.to_vec(),
                "s": le_bytes_to_decimal(&sig_s),
            }));
        }

        let prover_input = json!({
            "chain_id": self.chain_id.to_string(),
            "cert": split_hex32_json(&bundle.cert_hash_sha256),
            "sbom": split_hex32_json(&bundle.sbom_hash_sha256),
            "commit": format!("0x{}", bundle.commit_sha),
            "source": split_hex32_json(&bundle.source_digest_sha256),
            "keys": keys_json,
            "oldest": oldest,
            "newest": newest,
            "job": pad_bytes(bundle.job_id.as_bytes(), MAX_FIELD_LEN)?,
            "job_len": bundle.job_id.len(),
            "key_points": key_points,
            "atts": atts_json,
            "sigs": sigs_json,
        });

        Ok(VerifiedBundle {
            oldest,
            newest,
            prover_input,
        })
    }
}

struct VerifiedBundle {
    oldest: u64,
    newest: u64,
    prover_input: Value,
}

fn require_file(path: &Path, label: &str) -> Result<(), ConfigError> {
    if path.is_file() {
        Ok(())
    } else {
        Err(ConfigError(format!("file Noir mancante: {label}")))
    }
}

fn load_ed25519_pubkey(dir: &Path, name: &str) -> Result<VerifyingKey, ConfigError> {
    let pem = fs::read_to_string(dir.join(name))
        .map_err(|e| ConfigError(format!("lettura di {name} da KEYS_DIR: {e}")))?;
    VerifyingKey::from_public_key_pem(&pem)
        .map_err(|e| ConfigError(format!("{name} non è una chiave Ed25519 PEM: {e}")))
}

/// Legge `vk_hash` sia in formato binario grezzo (32 byte da `bb write_vk`) sia come testo `0x...`.
fn load_vk_hash(path: &Path) -> Result<String, ConfigError> {
    let data = fs::read(path).map_err(|e| ConfigError(format!("lettura di vk_hash: {e}")))?;
    if data.len() == 32 {
        return Ok(to_hex(&data));
    }
    let text = std::str::from_utf8(&data)
        .map_err(|_| ConfigError("vk_hash non valido".into()))?
        .trim();
    let digits = text
        .strip_prefix("0x")
        .filter(|d| is_lower_hex(d, 64))
        .ok_or_else(|| ConfigError("vk_hash non valido".into()))?;
    Ok(format!("0x{digits}"))
}

async fn run_child(name: &str, bin: &Path, args: &[&std::ffi::OsStr]) -> Result<(), NoirError> {
    let output = Command::new(bin)
        .args(args)
        .env_clear()
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?
        .wait_with_output()
        .await?;
    if output.status.success() {
        return Ok(());
    }
    let code = output
        .status
        .code()
        .map_or_else(|| "segnale".into(), |c| c.to_string());
    let stderr = truncate_log(&output.stderr);
    let stdout = truncate_log(&output.stdout);
    Err(NoirError::Child(format!(
        "{name} fallito (exit={code}): stderr={stderr:?} stdout={stdout:?}"
    )))
}

fn truncate_log(bytes: &[u8]) -> String {
    let slice = &bytes[..bytes.len().min(MAX_CHILD_LOG_BYTES)];
    String::from_utf8_lossy(slice).into_owned()
}

/// Framing HTTP/1.1 strict: stato 200, un solo `Content-Length` esatto, nessun `Transfer-Encoding`.
fn parse_bundle_response(recv: &[u8]) -> Result<&[u8], NoirError> {
    let end = recv
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(NoirError::Http("header della risposta incompleti"))?;
    let body = &recv[end + 4..];
    let head = std::str::from_utf8(&recv[..end])
        .ok()
        .filter(|h| h.is_ascii())
        .ok_or(NoirError::Http("header non ASCII"))?;

    let mut lines = head.split("\r\n");
    if !lines
        .next()
        .is_some_and(|status| status.starts_with("HTTP/1.1 200 "))
    {
        return Err(NoirError::Http("stato diverso da 200"));
    }

    let mut content_length = None;
    for line in lines {
        if line.contains(['\r', '\n']) {
            return Err(NoirError::Http("terminatore di riga non valido"));
        }
        let (name, value) = line
            .split_once(':')
            .filter(|(n, _)| is_header_name(n))
            .ok_or(NoirError::Http("header malformato"))?;
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(NoirError::Http("Transfer-Encoding non ammesso"));
        }
        if name.eq_ignore_ascii_case("content-length")
            && content_length.replace(value.trim_matches(' ')).is_some()
        {
            return Err(NoirError::Http("Content-Length duplicato"));
        }
    }
    let content_length = content_length
        .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|v| v.parse::<usize>().ok())
        .ok_or(NoirError::Http("Content-Length mancante o non valido"))?;
    if content_length != body.len() {
        return Err(NoirError::Http("Content-Length diverso dal body"));
    }
    Ok(body)
}

fn is_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn check_attestation(
    bundle: &VerificationBundle,
    att: &AnalyzerAttestation,
) -> Result<u64, NoirError> {
    if att.verdict != PASS {
        return Err(NoirError::Bundle("attestazione diversa da PASS"));
    }
    if att.job_id != bundle.job_id
        || att.commit_sha != bundle.commit_sha
        || att.source_digest != bundle.source_digest_sha256
    {
        return Err(NoirError::Bundle("attestazione di un altro job o sorgente"));
    }
    if att.engine_version.is_empty()
        || att.engine_version.len() > MAX_FIELD_LEN
        || att.engine_version.bytes().any(|b| b < 0x20 || b == 0x7f)
        || !is_lower_hex(&att.ruleset_hash, 64)
        || !is_lower_hex(&att.report_hash_sha256, 64)
    {
        return Err(NoirError::Bundle("campi dell'attestazione non validi"));
    }
    parse_rfc3339_utc(&att.issued_at).ok_or(NoirError::Bundle("issuedAt non valido"))
}

fn verify_ed25519_signature(
    att: &AnalyzerAttestation,
    key: &VerifyingKey,
    kind: &'static str,
) -> Result<[u8; 64], NoirError> {
    let bytes = STANDARD
        .decode(&att.signature)
        .map_err(|_| NoirError::Attestation(kind))?;
    let raw: [u8; 64] = bytes.try_into().map_err(|_| NoirError::Attestation(kind))?;
    let sig = Signature::from_bytes(&raw);
    key.verify_strict(att.canonical_payload().as_bytes(), &sig)
        .map_err(|_| NoirError::Attestation(kind))?;
    Ok(raw)
}

/// Parsea `YYYY-MM-DDTHH:MM:SS[.frazione]Z` (calendario gregoriano `y >= 1970`, frazione troncata).
fn parse_rfc3339_utc(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    let len = b.len();
    if !((len == 20) || (22..=30).contains(&len)) {
        return None;
    }
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    if b[len - 1] != b'Z' {
        return None;
    }
    if len != 20 && (b[19] != b'.' || !b[20..len - 1].iter().all(u8::is_ascii_digit)) {
        return None;
    }
    let y = parse_digits(&b[0..4])?;
    let m = parse_digits(&b[5..7])?;
    let d = parse_digits(&b[8..10])?;
    let h = parse_digits(&b[11..13])?;
    let mi = parse_digits(&b[14..16])?;
    let sec = parse_digits(&b[17..19])?;
    if y < 1970 || !(1..=12).contains(&m) || h >= 24 || mi >= 60 || sec >= 60 {
        return None;
    }
    let leap = (y % 4 == 0) && ((y % 100 != 0) || (y % 400 == 0));
    let days = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if d < 1 || d > days[(m - 1) as usize] {
        return None;
    }
    // Algoritmo di Howard Hinnant, identico a `rules/src/lib.nr`.
    let yy = if m <= 2 { y - 1 } else { y };
    let era = yy / 400;
    let yoe = yy - era * 400;
    let mp = (m + 9) % 12;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + (153 * mp + 2) / 5 + d - 1;
    Some((era * 146097 + doe - 719468) * 86400 + h * 3600 + mi * 60 + sec)
}

fn parse_digits(bytes: &[u8]) -> Option<u64> {
    let mut v = 0u64;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v * 10 + (b - b'0') as u64;
    }
    Some(v)
}

fn pad_bytes(bytes: &[u8], max_len: usize) -> Result<Vec<u8>, NoirError> {
    if bytes.len() > max_len {
        return Err(NoirError::Bundle("campo oltre lunghezza massima"));
    }
    let mut out = vec![0u8; max_len];
    out[..bytes.len()].copy_from_slice(bytes);
    Ok(out)
}

fn split_hex32_json(hex64: &str) -> [String; 2] {
    [format!("0x{}", &hex64[..32]), format!("0x{}", &hex64[32..])]
}

fn split_bytes32_json(bytes: &[u8; 32]) -> [String; 2] {
    [
        format!("0x{}", hex::encode(&bytes[..16])),
        format!("0x{}", hex::encode(&bytes[16..])),
    ]
}

fn le_bytes_to_decimal(bytes: &[u8; 32]) -> String {
    let mut buf = *bytes;
    buf.reverse();
    let mut digits = Vec::new();
    loop {
        let mut rem = 0u16;
        let mut any = false;
        for byte in &mut buf {
            let cur = (rem << 8) | (*byte as u16);
            *byte = (cur / 10) as u8;
            rem = cur % 10;
            if *byte != 0 {
                any = true;
            }
        }
        digits.push(b'0' + rem as u8);
        if !any {
            break;
        }
    }
    digits.reverse();
    String::from_utf8(digits).unwrap_or_else(|_| "0".into())
}

/// Calcola i 16 valori pubblici (512 byte big-endian) nell'ordine esatto di `NoirVerifierAdapter`.
fn compute_expected_public_inputs(
    chain_id: u64,
    request: &ProofRequest,
    keys: &[[u8; 32]; 3],
    oldest: u64,
    newest: u64,
) -> Result<[u8; PUBLIC_INPUTS_BYTES], NoirError> {
    let decode32 = |s: &str| -> Result<[u8; 32], NoirError> {
        let raw = hex::decode(s).map_err(|_| NoirError::Bundle("hash non valido"))?;
        raw.try_into()
            .map_err(|_| NoirError::Bundle("hash non valido"))
    };
    let commit =
        hex::decode(&request.commit_sha).map_err(|_| NoirError::Bundle("commit non valido"))?;
    if commit.len() != 20 {
        return Err(NoirError::Bundle("commit non valido"));
    }
    let cert = decode32(&request.cert_hash)?;
    let sbom = decode32(&request.sbom_hash)?;
    let source = decode32(&request.source_digest)?;

    let mut out = [0u8; PUBLIC_INPUTS_BYTES];
    let write_u64 = |buf: &mut [u8; PUBLIC_INPUTS_BYTES], i: usize, v: u64| {
        buf[i * 32 + 24..(i + 1) * 32].copy_from_slice(&v.to_be_bytes());
    };
    let write_split = |buf: &mut [u8; PUBLIC_INPUTS_BYTES], i: usize, bytes: &[u8; 32]| {
        buf[i * 32 + 16..(i + 1) * 32].copy_from_slice(&bytes[..16]);
        buf[(i + 1) * 32 + 16..(i + 2) * 32].copy_from_slice(&bytes[16..]);
    };

    write_u64(&mut out, 0, chain_id);
    write_split(&mut out, 1, &cert);
    write_split(&mut out, 3, &sbom);
    out[5 * 32 + 12..6 * 32].copy_from_slice(&commit);
    write_split(&mut out, 6, &source);
    write_split(&mut out, 8, &keys[0]);
    write_split(&mut out, 10, &keys[1]);
    write_split(&mut out, 12, &keys[2]);
    write_u64(&mut out, 14, oldest);
    write_u64(&mut out, 15, newest);
    Ok(out)
}

// ---------------------------------------------------------------------------
// Decodifica punti Ed25519 su GF(2^255 - 19) senza dipendenze esterne
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
struct U256([u64; 4]);

/// p = 2^255 - 19
const P: U256 = U256([
    0xffff_ffff_ffff_ffed,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x7fff_ffff_ffff_ffff,
]);
/// p - 2 = 2^255 - 21
const P_MINUS_2: U256 = U256([
    0xffff_ffff_ffff_ffeb,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x7fff_ffff_ffff_ffff,
]);
/// (p + 3) / 8 = 2^252 - 2
const P_PLUS_3_DIV_8: U256 = U256([
    0xffff_ffff_ffff_fffe,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x0fff_ffff_ffff_ffff,
]);
/// (p - 1) / 4 = 2^253 - 5
const P_MINUS_1_DIV_4: U256 = U256([
    0xffff_ffff_ffff_fffb,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x1fff_ffff_ffff_ffff,
]);

impl U256 {
    const ZERO: Self = Self([0; 4]);
    const ONE: Self = Self([1, 0, 0, 0]);

    fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0])
    }

    fn from_le_bytes(b: [u8; 32]) -> Self {
        Self([
            u64::from_le_bytes(b[0..8].try_into().unwrap()),
            u64::from_le_bytes(b[8..16].try_into().unwrap()),
            u64::from_le_bytes(b[16..24].try_into().unwrap()),
            u64::from_le_bytes(b[24..32].try_into().unwrap()),
        ])
    }

    fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&self.0[3].to_be_bytes());
        out[8..16].copy_from_slice(&self.0[2].to_be_bytes());
        out[16..24].copy_from_slice(&self.0[1].to_be_bytes());
        out[24..32].copy_from_slice(&self.0[0].to_be_bytes());
        out
    }

    fn is_zero(self) -> bool {
        self.0 == [0; 4]
    }

    fn ge(self, other: Self) -> bool {
        for i in (0..4).rev() {
            if self.0[i] != other.0[i] {
                return self.0[i] > other.0[i];
            }
        }
        true
    }
}

fn fp_sub_raw(a: U256, b: U256) -> U256 {
    let mut out = [0u64; 4];
    let mut borrow = 0u64;
    for (i, slot) in out.iter_mut().enumerate() {
        let (d1, b1) = a.0[i].overflowing_sub(b.0[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        *slot = d2;
        borrow = (b1 || b2) as u64;
    }
    U256(out)
}

fn fp_reduce_once(x: U256) -> U256 {
    if x.ge(P) { fp_sub_raw(x, P) } else { x }
}

fn fp_add(a: U256, b: U256) -> U256 {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for (i, slot) in out.iter_mut().enumerate() {
        let sum = a.0[i] as u128 + b.0[i] as u128 + carry;
        *slot = sum as u64;
        carry = sum >> 64;
    }
    let mut r = U256(out);
    if carry != 0 {
        r = fp_sub_raw(r, P);
    }
    fp_reduce_once(r)
}

fn fp_sub(a: U256, b: U256) -> U256 {
    if a.ge(b) {
        fp_sub_raw(a, b)
    } else {
        fp_sub_raw(P, fp_sub_raw(b, a))
    }
}

fn fp_neg(a: U256) -> U256 {
    if a.is_zero() {
        U256::ZERO
    } else {
        fp_sub_raw(P, a)
    }
}

fn fp_mul(a: U256, b: U256) -> U256 {
    let mut t = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let prod = a.0[i] as u128 * b.0[j] as u128 + t[i + j] as u128 + carry;
            t[i + j] = prod as u64;
            carry = prod >> 64;
        }
        t[i + 4] = carry as u64;
    }
    // Riduzione mod 2^255 - 19: lo + 19 * hi
    let lo = [t[0], t[1], t[2], t[3] & 0x7fff_ffff_ffff_ffff];
    let hi = [
        (t[3] >> 63) | (t[4] << 1),
        (t[4] >> 63) | (t[5] << 1),
        (t[5] >> 63) | (t[6] << 1),
        (t[6] >> 63) | (t[7] << 1),
    ];
    let top = t[7] >> 63;

    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let sum = lo[i] as u128 + hi[i] as u128 * 19 + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
    }
    let extra = (out[3] >> 63) as u128 + ((carry + top as u128 * 19) << 1);
    out[3] &= 0x7fff_ffff_ffff_ffff;

    let mut c = extra * 19;
    for limb in &mut out {
        let sum = *limb as u128 + c;
        *limb = sum as u64;
        c = sum >> 64;
    }
    let mut r = U256(out);
    while r.ge(P) {
        r = fp_sub_raw(r, P);
    }
    r
}

fn fp_pow(mut base: U256, exp: U256) -> U256 {
    let mut res = U256::ONE;
    for limb in exp.0 {
        for bit in 0..64 {
            if (limb >> bit) & 1 == 1 {
                res = fp_mul(res, base);
            }
            base = fp_mul(base, base);
        }
    }
    res
}

fn fp_inv(a: U256) -> U256 {
    fp_pow(a, P_MINUS_2)
}

/// Decodifica un punto Ed25519 compresso (32 byte RFC 8032) in coordinate `(x, y)` big-endian.
fn ed25519_decode_point(encoded: &[u8; 32]) -> Option<([u8; 32], [u8; 32])> {
    let sign = ((encoded[31] >> 7) & 1) as u64;
    let mut y_bytes = *encoded;
    y_bytes[31] &= 0x7f;
    let y = U256::from_le_bytes(y_bytes);
    if y.ge(P) {
        return None;
    }
    let d = fp_mul(
        fp_neg(U256::from_u64(121665)),
        fp_inv(U256::from_u64(121666)),
    );
    let sqrt_m1 = fp_pow(U256::from_u64(2), P_MINUS_1_DIV_4);

    let y2 = fp_mul(y, y);
    let num = fp_sub(y2, U256::ONE);
    let den = fp_add(fp_mul(d, y2), U256::ONE);
    let xx = fp_mul(num, fp_inv(den));
    let mut x = fp_pow(xx, P_PLUS_3_DIV_8);
    if fp_mul(x, x) != xx {
        x = fp_mul(x, sqrt_m1);
    }
    if fp_mul(x, x) != xx {
        return None;
    }
    if x.is_zero() && sign == 1 {
        return None;
    }
    if (x.0[0] & 1) != sign {
        x = fp_neg(x);
    }
    Some((x.to_be_bytes(), y.to_be_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Prover;
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
        process::Command as StdCommand,
        sync::atomic::{AtomicU32, Ordering},
    };

    use rustls::{ServerConfig, crypto::aws_lc_rs, server::WebPkiClientVerifier};
    use serde_json::json;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    use tokio_rustls::TlsAcceptor;
    use zk_common::{
        Identity, VerificationBundle, keccak256, parse_prefixed_hex, test_util::TestPki, to_hex,
    };

    const BUNDLE: &str = include_str!("../../testdata/zktls/bundle.json");
    const SAST_PUB: &str = include_str!("../../testdata/zktls/keys/sast.pub");
    const DAST_PUB: &str = include_str!("../../testdata/zktls/keys/dast.pub");
    const LLM_PUB: &str = include_str!("../../testdata/zktls/keys/llm.pub");
    const EXPECTED_VK_HASH: &str =
        "0x0208f5d9931ca5a51a3e83b877074668d08d2ae3324d346f440d1aaeb4992bfa";
    const CHAIN_ID: u64 = 13370;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(prefix: &str) -> Self {
            static COUNTER: AtomicU32 = AtomicU32::new(0);
            let path = std::env::temp_dir().join(format!(
                "eth-adam-noir-test-{prefix}-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn assert_dir_empty(dir: &Path) {
        let entries: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert!(entries.is_empty(), "work_root non vuoto: {entries:?}");
    }

    fn fixture_bundle() -> VerificationBundle {
        serde_json::from_str(BUNDLE).unwrap()
    }

    fn fixture_request() -> ProofRequest {
        let bundle = fixture_bundle();
        ProofRequest {
            job_id: bundle.job_id,
            owner: bundle.owner,
            repo: bundle.repo,
            commit_sha: bundle.commit_sha,
            source_digest: bundle.source_digest_sha256,
            cert_hash: bundle.cert_hash_sha256,
            sbom_hash: bundle.sbom_hash_sha256,
        }
    }

    fn write_keys(dir: &Path) -> PathBuf {
        let keys = dir.join("keys");
        fs::create_dir_all(&keys).unwrap();
        fs::write(keys.join("sast.pub"), SAST_PUB).unwrap();
        fs::write(keys.join("dast.pub"), DAST_PUB).unwrap();
        fs::write(keys.join("llm.pub"), LLM_PUB).unwrap();
        keys
    }

    fn write_exec_script(path: &Path, body: &str) {
        fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
        let mut perms = fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms).unwrap();
    }

    fn make_dummy_paths(root: &Path, work_root: &Path) -> NoirPaths {
        let crs_dir = root.join("crs");
        fs::create_dir_all(&crs_dir).unwrap();
        let noir_execute = root.join("noir-execute");
        let bb = root.join("bb");
        let artifact = root.join("attestation.json");
        let vk = root.join("vk");
        let vk_hash = root.join("vk_hash");
        let crs = crs_dir.join("bn254_g1.dat");
        write_exec_script(&noir_execute, "exit 99");
        write_exec_script(&bb, "exit 99");
        fs::write(&artifact, "{}").unwrap();
        fs::write(&vk, b"vk").unwrap();
        fs::write(&vk_hash, format!("{EXPECTED_VK_HASH}\n")).unwrap();
        fs::write(&crs, b"crs").unwrap();
        NoirPaths {
            noir_execute,
            bb,
            artifact,
            vk,
            vk_hash,
            crs_dir,
            work_root: work_root.to_path_buf(),
        }
    }

    fn oracle_tls12_server_config(oracle: &Identity) -> ServerConfig {
        let provider = Arc::new(aws_lc_rs::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        for cert in &oracle.ca {
            roots.add(cert.clone()).unwrap();
        }
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .unwrap();
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(oracle.chain.clone(), oracle.key.clone_key())
            .unwrap()
    }

    fn http_ok(body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    async fn spawn_bundle_server(
        oracle: Identity,
        responses: Vec<Vec<u8>>,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(oracle_tls12_server_config(&oracle)));
        let handle = tokio::spawn(async move {
            for raw in responses {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acceptor.accept(tcp).await {
                        let mut req = [0u8; 2048];
                        let _ = tls.read(&mut req).await;
                        let _ = tls.write_all(&raw).await;
                        let _ = tls.shutdown().await;
                    }
                });
            }
        });
        (addr, handle)
    }

    fn prepare_real_noir_paths(dir: &Path, work_root: &Path) -> NoirPaths {
        if let Ok(prebuilt) = std::env::var("NOIR_TEST_ARTIFACT_DIR") {
            let base = PathBuf::from(prebuilt);
            return NoirPaths {
                noir_execute: base.join("noir-execute"),
                bb: base.join("bb"),
                artifact: base.join("attestation.json"),
                vk: base.join("vk"),
                vk_hash: base.join("vk_hash"),
                crs_dir: base.join("crs"),
                work_root: work_root.to_path_buf(),
            };
        }
        let trial = PathBuf::from("/var/tmp/noir-trial");
        let nargo = trial.join("bin/nargo");
        let bb = trial.join("bin/bb");
        let noir_execute = trial.join("bin/noir-execute");
        let crs_dir = trial.join("home/.bb-crs");
        let nargo_home = trial.join("home/nargo");
        assert!(
            nargo.exists()
                && bb.exists()
                && noir_execute.exists()
                && crs_dir.join("bn254_g1.dat").exists(),
            "NOIR_TEST_ARTIFACT_DIR non impostata e /var/tmp/noir-trial incompleto"
        );
        let ws = dir.join("ws");
        let out = dir.join("out");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&out).unwrap();
        let circuit_src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../zk-circuit");
        for item in ["Nargo.toml", "rules", "attestation"] {
            let status = StdCommand::new("cp")
                .args(["-a"])
                .arg(circuit_src.join(item))
                .arg(ws.join(item))
                .status()
                .unwrap();
            assert!(status.success(), "cp {item}");
        }
        let compile = StdCommand::new(&nargo)
            .args(["compile", "--workspace"])
            .current_dir(&ws)
            .env("HOME", trial.join("home"))
            .env("NARGO_HOME", &nargo_home)
            .output()
            .unwrap();
        assert!(
            compile.status.success(),
            "nargo compile fallito: {}",
            String::from_utf8_lossy(&compile.stderr)
        );
        let artifact = ws.join("target/attestation.json");
        let write_vk = StdCommand::new(&bb)
            .arg("-c")
            .arg(&crs_dir)
            .args(["write_vk", "-b"])
            .arg(&artifact)
            .args(["-t", "evm", "-o"])
            .arg(&out)
            .output()
            .unwrap();
        assert!(
            write_vk.status.success(),
            "bb write_vk fallito: {}",
            String::from_utf8_lossy(&write_vk.stderr)
        );
        NoirPaths {
            noir_execute,
            bb,
            artifact,
            vk: out.join("vk"),
            vk_hash: out.join("vk_hash"),
            crs_dir,
            work_root: work_root.to_path_buf(),
        }
    }

    #[tokio::test]
    #[ignore = "richiede gli artefatti Noir precompilati (NOIR_TEST_ARTIFACT_DIR o /var/tmp/noir-trial)"]
    async fn real_fixture_proof_succeeds_and_matches_request() {
        let dir = TestDir::new("real");
        let work_root = dir.path().join("work");
        fs::create_dir_all(&work_root).unwrap();
        let keys_dir = write_keys(dir.path());
        let paths = prepare_real_noir_paths(dir.path(), &work_root);
        let pki = TestPki::new(&["zk-prover", "oracle"]);
        let (addr, _srv) = spawn_bundle_server(pki.identity("oracle"), vec![http_ok(BUNDLE)]).await;

        let prover = Noir::new(
            &pki.identity("zk-prover"),
            &format!("https://127.0.0.1:{}", addr.port()),
            &CHAIN_ID.to_string(),
            &keys_dir,
            paths,
        )
        .unwrap();

        let req = fixture_request();
        let resp = prover.prove(&req).await.unwrap();
        assert_eq!(resp.mode, "noir");
        assert!(resp.valid_locally);
        let proof_bytes = parse_prefixed_hex(&resp.proof_hex).unwrap();
        assert!(proof_bytes.len() > 1000, "proof troppo corta");

        let oldest = resp.attestation["oldest"].as_u64().unwrap();
        let newest = resp.attestation["newest"].as_u64().unwrap();
        assert_eq!(oldest, 1797760800);
        assert_eq!(newest, 1797760920);
        let mut expected_window = [0u8; 64];
        expected_window[24..32].copy_from_slice(&oldest.to_be_bytes());
        expected_window[56..64].copy_from_slice(&newest.to_be_bytes());
        assert_eq!(resp.public_inputs_hex, to_hex(&expected_window));
        assert_eq!(resp.attestation["circuit_vk_hash"], json!(EXPECTED_VK_HASH));
        assert_eq!(resp.attestation["job_id"], json!(req.job_id));
        assert_eq!(resp.attestation["commit_sha"], json!(req.commit_sha));
        assert_eq!(resp.attestation["source_digest"], json!(req.source_digest));
        assert_eq!(resp.attestation["chain_id"], json!(CHAIN_ID));

        let sast_key = load_ed25519_pubkey(&keys_dir, "sast.pub")
            .unwrap()
            .to_bytes();
        let dast_key = load_ed25519_pubkey(&keys_dir, "dast.pub")
            .unwrap()
            .to_bytes();
        let llm_key = load_ed25519_pubkey(&keys_dir, "llm.pub")
            .unwrap()
            .to_bytes();
        let expected_pi = compute_expected_public_inputs(
            CHAIN_ID,
            &req,
            &[sast_key, dast_key, llm_key],
            oldest,
            newest,
        )
        .unwrap();
        assert_eq!(resp.data_hash_hex, to_hex(&keccak256(&expected_pi)));

        assert_dir_empty(&work_root);
    }

    #[tokio::test]
    async fn mismatched_bundle_fields_return_502_without_spawning_child() {
        let dir = TestDir::new("mismatch");
        let work_root = dir.path().join("work");
        fs::create_dir_all(&work_root).unwrap();
        let keys_dir = write_keys(dir.path());
        let sentinel = dir.path().join("child-ran");
        let paths = make_dummy_paths(dir.path(), &work_root);
        let script = format!("touch '{}' && exit 0", sentinel.display());
        write_exec_script(&paths.noir_execute, &script);
        write_exec_script(&paths.bb, &script);

        type ReqMut = (&'static str, Box<dyn Fn(&mut ProofRequest)>);
        let cases: Vec<ReqMut> = vec![
            ("job_id", Box::new(|r| r.job_id = "job_fixture-0002".into())),
            ("owner", Box::new(|r| r.owner = "other-owner".into())),
            ("repo", Box::new(|r| r.repo = "other-repo".into())),
            ("commit_sha", Box::new(|r| r.commit_sha = "0".repeat(40))),
            (
                "source_digest",
                Box::new(|r| r.source_digest = "0".repeat(64)),
            ),
            ("cert_hash", Box::new(|r| r.cert_hash = "0".repeat(64))),
            ("sbom_hash", Box::new(|r| r.sbom_hash = "0".repeat(64))),
        ];
        let pki = TestPki::new(&["zk-prover", "oracle"]);
        let responses = vec![http_ok(BUNDLE); cases.len()];
        let (addr, _srv) = spawn_bundle_server(pki.identity("oracle"), responses).await;
        let prover = Noir::new(
            &pki.identity("zk-prover"),
            &format!("https://127.0.0.1:{}", addr.port()),
            &CHAIN_ID.to_string(),
            &keys_dir,
            paths,
        )
        .unwrap();

        for (label, mutate) in cases {
            let mut req = fixture_request();
            mutate(&mut req);
            let err = prover.prove(&req).await.unwrap_err();
            assert_eq!(err.status, StatusCode::BAD_GATEWAY, "{label}");
            assert_eq!(err.code, "BAD_GATEWAY", "{label}");
            assert!(!sentinel.exists(), "processo figlio avviato per {label}");
            assert_dir_empty(&work_root);
        }
    }

    #[tokio::test]
    async fn tampered_signature_returns_502_without_leaking_reason() {
        let dir = TestDir::new("tampered");
        let work_root = dir.path().join("work");
        fs::create_dir_all(&work_root).unwrap();
        let keys_dir = write_keys(dir.path());
        let sentinel = dir.path().join("child-ran");
        let paths = make_dummy_paths(dir.path(), &work_root);
        write_exec_script(
            &paths.noir_execute,
            &format!("touch '{}'", sentinel.display()),
        );
        write_exec_script(&paths.bb, &format!("touch '{}'", sentinel.display()));

        let mut bad = fixture_bundle();
        let mut sig = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            &bad.attestations[0].signature,
        )
        .unwrap();
        sig[10] ^= 0x01;
        bad.attestations[0].signature =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &sig);
        let body = serde_json::to_string(&bad).unwrap();

        let pki = TestPki::new(&["zk-prover", "oracle"]);
        let (addr, _srv) = spawn_bundle_server(pki.identity("oracle"), vec![http_ok(&body)]).await;
        let prover = Noir::new(
            &pki.identity("zk-prover"),
            &format!("https://127.0.0.1:{}", addr.port()),
            &CHAIN_ID.to_string(),
            &keys_dir,
            paths,
        )
        .unwrap();

        let err = prover.prove(&fixture_request()).await.unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_GATEWAY);
        assert_eq!(err.code, "BAD_GATEWAY");
        assert!(err.detail.is_some(), "dettaglio mancante per i log");
        let lower_msg = err.message.to_lowercase();
        for leaked in [
            "ed25519",
            "sast",
            "dast",
            "llm",
            "firma",
            "signature",
            "job_fixture",
        ] {
            assert!(
                !lower_msg.contains(leaked),
                "messaggio pubblico espone '{leaked}': {}",
                err.message
            );
        }
        assert!(
            !sentinel.exists(),
            "processo figlio avviato con firma alterata"
        );
        assert_dir_empty(&work_root);
    }

    #[tokio::test]
    async fn invalid_http_responses_return_502() {
        let dir = TestDir::new("http");
        let work_root = dir.path().join("work");
        fs::create_dir_all(&work_root).unwrap();
        let keys_dir = write_keys(dir.path());
        let sentinel = dir.path().join("child-ran");
        let paths = make_dummy_paths(dir.path(), &work_root);
        write_exec_script(
            &paths.noir_execute,
            &format!("touch '{}'", sentinel.display()),
        );
        write_exec_script(&paths.bb, &format!("touch '{}'", sentinel.display()));

        let oversized_body = " ".repeat(MAX_BUNDLE_RESPONSE + 1);
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "oltre 30 KiB",
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{oversized_body}",
                    oversized_body.len()
                )
                .into_bytes(),
            ),
            (
                "stato 501",
                format!(
                    "HTTP/1.1 501 Not Implemented\r\nContent-Length: {}\r\n\r\n{BUNDLE}",
                    BUNDLE.len()
                )
                .into_bytes(),
            ),
            (
                "senza Content-Length",
                format!("HTTP/1.1 200 OK\r\n\r\n{BUNDLE}").into_bytes(),
            ),
            (
                "Content-Length errato",
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{BUNDLE}",
                    BUNDLE.len() + 1
                )
                .into_bytes(),
            ),
            (
                "Content-Length duplicato",
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\ncontent-length: {}\r\n\r\n{BUNDLE}",
                    BUNDLE.len(),
                    BUNDLE.len()
                )
                .into_bytes(),
            ),
            (
                "Transfer-Encoding chunked",
                format!(
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{BUNDLE}\r\n0\r\n\r\n",
                    BUNDLE.len()
                )
                .into_bytes(),
            ),
        ];

        let pki = TestPki::new(&["zk-prover", "oracle"]);
        let responses: Vec<_> = cases.iter().map(|(_, r)| r.clone()).collect();
        let (addr, _srv) = spawn_bundle_server(pki.identity("oracle"), responses).await;
        let prover = Noir::new(
            &pki.identity("zk-prover"),
            &format!("https://127.0.0.1:{}", addr.port()),
            &CHAIN_ID.to_string(),
            &keys_dir,
            paths,
        )
        .unwrap();

        for (label, _) in cases {
            let err = prover.prove(&fixture_request()).await.unwrap_err();
            assert_eq!(err.status, StatusCode::BAD_GATEWAY, "{label}");
            assert!(!sentinel.exists(), "processo figlio avviato per {label}");
            assert_dir_empty(&work_root);
        }
    }

    #[tokio::test]
    async fn concurrent_second_request_returns_503() {
        let dir = TestDir::new("concurrency");
        let work_root = dir.path().join("work");
        fs::create_dir_all(&work_root).unwrap();
        let keys_dir = write_keys(dir.path());
        let started = dir.path().join("started");
        let paths = make_dummy_paths(dir.path(), &work_root);
        write_exec_script(
            &paths.noir_execute,
            &format!("touch '{}' && sleep 1 && exit 1", started.display()),
        );
        let pki = TestPki::new(&["zk-prover", "oracle"]);
        let (addr, _srv) = spawn_bundle_server(
            pki.identity("oracle"),
            vec![http_ok(BUNDLE), http_ok(BUNDLE)],
        )
        .await;
        let prover = Arc::new(
            Noir::new(
                &pki.identity("zk-prover"),
                &format!("https://127.0.0.1:{}", addr.port()),
                &CHAIN_ID.to_string(),
                &keys_dir,
                paths,
            )
            .unwrap(),
        );

        let p1 = prover.clone();
        let first = tokio::spawn(async move { p1.prove(&fixture_request()).await });
        for _ in 0..100 {
            if started.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            started.exists(),
            "la prima richiesta non ha avviato il figlio"
        );

        let second = prover.prove(&fixture_request()).await.unwrap_err();
        assert_eq!(second.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(second.code, "SERVICE_UNAVAILABLE");

        let first_err = first.await.unwrap().unwrap_err();
        assert_eq!(first_err.status, StatusCode::BAD_GATEWAY);
        assert_dir_empty(&work_root);
    }

    #[tokio::test]
    async fn child_timeout_returns_502_and_kills_process() {
        let dir = TestDir::new("timeout");
        let work_root = dir.path().join("work");
        fs::create_dir_all(&work_root).unwrap();
        let keys_dir = write_keys(dir.path());
        let pidfile = dir.path().join("child.pid");
        let paths = make_dummy_paths(dir.path(), &work_root);
        write_exec_script(
            &paths.noir_execute,
            &format!("echo $$ > '{}' && exec /bin/sleep 30", pidfile.display()),
        );
        let pki = TestPki::new(&["zk-prover", "oracle"]);
        let (addr, _srv) = spawn_bundle_server(pki.identity("oracle"), vec![http_ok(BUNDLE)]).await;
        let mut prover = Noir::new(
            &pki.identity("zk-prover"),
            &format!("https://127.0.0.1:{}", addr.port()),
            &CHAIN_ID.to_string(),
            &keys_dir,
            paths,
        )
        .unwrap();
        prover.timeout = Duration::from_millis(500);

        let start = std::time::Instant::now();
        let err = prover.prove(&fixture_request()).await.unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_GATEWAY);
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "timeout non rispettato"
        );

        let pid: i32 = fs::read_to_string(&pidfile)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        // Attende brevemente la chiusura dal kernel dopo SIGKILL.
        let mut alive = true;
        for _ in 0..20 {
            let status = StdCommand::new("sh")
                .args(["-c", &format!("kill -0 {pid} 2>/dev/null")])
                .status()
                .unwrap();
            if !status.success() {
                alive = false;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(!alive, "processo figlio {pid} ancora vivo dopo timeout");
        assert_dir_empty(&work_root);
    }

    #[tokio::test]
    async fn missing_config_or_files_return_503_without_mock_fallback() {
        let dir = TestDir::new("missing");
        let work_root = dir.path().join("work");
        fs::create_dir_all(&work_root).unwrap();
        let keys_dir = write_keys(dir.path());
        let base_paths = make_dummy_paths(dir.path(), &work_root);
        let pki = TestPki::new(&["zk-prover"]);
        let id = pki.identity("zk-prover");

        // Chiave mancante / URL non valido / CHAIN_ID non valido.
        let bad_configs = vec![
            Noir::new(
                &id,
                "http://oracle:8444",
                "13370",
                &keys_dir,
                base_paths.clone(),
            ),
            Noir::new(
                &id,
                "https://oracle:8444",
                "0",
                &keys_dir,
                base_paths.clone(),
            ),
            Noir::new(
                &id,
                "https://oracle:8444",
                "13370",
                dir.path(),
                base_paths.clone(),
            ),
        ];
        for (i, cfg) in bad_configs.into_iter().enumerate() {
            assert!(cfg.is_err(), "config {i} avrebbe dovuto fallire");
            let prover = Prover::from_mode_with_noir("noir", || unreachable!(), || cfg).unwrap();
            assert_eq!(prover.mode(), "noir");
            let err = prover.prove(&fixture_request()).await.unwrap_err();
            assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(err.code, "SERVICE_UNAVAILABLE");
        }

        // Ognuno dei file obbligatori mancante -> 503.
        for field in ["noir_execute", "bb", "artifact", "vk", "crs"] {
            let mut p = base_paths.clone();
            let missing = dir.path().join(format!("nonexistent-{field}"));
            match field {
                "noir_execute" => p.noir_execute = missing,
                "bb" => p.bb = missing,
                "artifact" => p.artifact = missing,
                "vk" => p.vk = missing,
                "crs" => p.crs_dir = missing,
                _ => unreachable!(),
            }
            let cfg = Noir::new(&id, "https://oracle:8444", "13370", &keys_dir, p);
            assert!(cfg.is_err(), "file mancante {field} avrebbe dovuto fallire");
            let prover = Prover::from_mode_with_noir("noir", || unreachable!(), || cfg).unwrap();
            assert_eq!(prover.mode(), "noir");
            let err = prover.prove(&fixture_request()).await.unwrap_err();
            assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
        }

        assert_dir_empty(&work_root);
    }

    #[test]
    fn rfc3339_utc_matches_circuit_rules() {
        assert_eq!(parse_rfc3339_utc("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_rfc3339_utc("2000-02-29T23:59:59Z"), Some(951868799));
        assert_eq!(
            parse_rfc3339_utc("2026-12-20T10:00:00.123456789Z"),
            Some(1797760800)
        );
        assert_eq!(
            parse_rfc3339_utc("2026-12-20T10:01:00.5Z"),
            Some(1797760860)
        );
        assert_eq!(parse_rfc3339_utc("2100-03-01T00:00:00Z"), Some(4107542400));
        for bad in [
            "1969-12-31T23:59:59Z",
            "2026-02-29T00:00:00Z",
            "2100-02-29T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-01-01T24:00:00Z",
            "2026-01-01T00:60:00Z",
            "2026-01-01T00:00:60Z",
            "2026-01-01 00:00:00Z",
            "2026-01-01T00:00:00+01:00",
            "2026-01-01T00:00:00.Z",
            "2026-01-01T00:00:00.1234567890Z",
            "2026-01-01T00:00:00.1aZ",
        ] {
            assert_eq!(parse_rfc3339_utc(bad), None, "{bad}");
        }
    }

    #[test]
    fn ed25519_decode_handles_fixture_and_rejects_invalid() {
        let dir = TestDir::new("ed25519");
        let keys_dir = write_keys(dir.path());
        for name in ["sast.pub", "dast.pub", "llm.pub"] {
            let key = load_ed25519_pubkey(&keys_dir, name).unwrap();
            let raw = key.to_bytes();
            let decoded = ed25519_decode_point(&raw);
            assert!(decoded.is_some(), "decode fallito per {name}");
        }
        // y = p (non canonico) -> None
        let mut p_le = [0xffu8; 32];
        p_le[0] = 0xed;
        p_le[31] = 0x7f;
        assert!(ed25519_decode_point(&p_le).is_none());
        // (0, 1) con bit di segno 1 -> non canonico -> None
        let mut neg_zero = [0u8; 32];
        neg_zero[0] = 1;
        neg_zero[31] = 0x80;
        assert!(ed25519_decode_point(&neg_zero).is_none());
        // (0, 1) valido -> x = 0, y = 1
        let mut id = [0u8; 32];
        id[0] = 1;
        let (x, y) = ed25519_decode_point(&id).unwrap();
        assert_eq!(x, [0u8; 32]);
        let mut expected_y = [0u8; 32];
        expected_y[31] = 1;
        assert_eq!(y, expected_y);
    }
}

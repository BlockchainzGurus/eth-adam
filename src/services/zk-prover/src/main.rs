//! zk-prover: `POST /prove` (solo `CN=oracle`) e `GET /healthz` su mTLS TLS 1.3.

use std::{path::Path, process::ExitCode, sync::Arc};

use hyper::{Method, Request, StatusCode, body::Incoming};
use serde_json::json;
use tokio::net::TcpListener;
use zk_common::{
    ApiError, ConfigError, HttpResponse, Identity, Peer, ProofRequest, env_var, json_response,
    parse_listen_addr, read_json, require_env, serve,
};
use zk_prover::{Noir, NoirPaths, Prover, TlsNotary};

const SERVICE: &str = "zk-prover";
const MAX_PROOF_BODY: usize = 32 << 10;

async fn handle(
    request: Request<Incoming>,
    peer: Peer,
    prover: Arc<Prover>,
) -> Result<HttpResponse, ApiError> {
    match (request.method(), request.uri().path()) {
        (&Method::GET, "/healthz") => Ok(json_response(
            StatusCode::OK,
            &json!({"status": "ok", "service": SERVICE, "mode": prover.mode()}),
        )),
        (&Method::POST, "/prove") => {
            peer.require("oracle")?;
            let request: ProofRequest = read_json(request.into_body(), MAX_PROOF_BODY).await?;
            request.validate().map_err(|field| {
                ApiError::bad_request("Campi della richiesta di prova non validi.")
                    .with_detail(field)
            })?;
            let response = prover.prove(&request).await?;
            Ok(json_response(StatusCode::OK, &response))
        }
        _ => Err(ApiError::not_found()),
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let identity = Identity::load(Path::new(&require_env("TLS_CERT_DIR")?), SERVICE)?;
    let prover = Prover::from_mode_with_noir(
        &require_env("ZKTLS_MODE")?,
        || {
            TlsNotary::new(
                &identity,
                &require_env("ZK_NOTARY_URL")?,
                &require_env("ZK_NOTARY_ADDRESS")?,
                &require_env("ORACLE_BUNDLE_URL")?,
                &require_env("CHAIN_ID")?,
            )
        },
        || {
            Noir::new(
                &identity,
                &require_env("ORACLE_BUNDLE_URL")?,
                &require_env("CHAIN_ID")?,
                Path::new(&require_env("KEYS_DIR")?),
                NoirPaths::production(),
            )
        },
    )?;
    match &prover {
        Prover::TlsNotary(Err(ConfigError(reason))) | Prover::Noir(Err(ConfigError(reason))) => {
            eprintln!("[{SERVICE}] /prove risponderà 503: {reason}");
        }
        _ => {}
    }
    let prover = Arc::new(prover);

    let addr = env_var("SERVICE_ADDR").unwrap_or_else(|| ":8443".into());
    let listener = TcpListener::bind(parse_listen_addr(&addr)?).await?;
    serve(
        SERVICE,
        listener,
        identity.server_config()?,
        move |request, peer| handle(request, peer, prover.clone()),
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

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::Full;
    use hyper::body::Bytes;
    use serde_json::Value;
    use zk_common::test_util::{TestPki, request};

    fn proof_request() -> Value {
        json!({
            "job_id": "job-0001", "owner": "eth-adam", "repo": "demo",
            "commit_sha": "a".repeat(40), "source_digest": "b".repeat(64),
            "cert_hash": "c".repeat(64), "sbom_hash": "d".repeat(64),
        })
    }

    #[tokio::test]
    async fn http_contract() {
        let pki = TestPki::new(&[SERVICE, "oracle", "gateway"]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let tls = pki.identity(SERVICE).server_config().unwrap();
        tokio::spawn(serve(SERVICE, listener, tls, |request, peer| {
            handle(request, peer, Arc::new(Prover::Mock))
        }));
        let call = async |cn: &str, method: &str, path: &str, body: String| {
            let http = Request::builder()
                .method(method)
                .uri(path)
                .body(Full::new(Bytes::from(body)))
                .unwrap();
            let tls = pki.identity(cn).client_config().unwrap();
            let (status, body) = request(tls, addr, http).await.unwrap();
            (
                status.as_u16(),
                serde_json::from_slice::<Value>(&body).unwrap(),
            )
        };
        let valid = proof_request().to_string();

        let (status, body) = call("gateway", "GET", "/healthz", String::new()).await;
        assert_eq!(status, 200);
        assert_eq!(
            body,
            json!({"status": "ok", "service": "zk-prover", "mode": "mock"})
        );

        let (status, body) = call("oracle", "POST", "/prove", valid.clone()).await;
        assert_eq!((status, &body["mode"]), (200, &json!("mock")));

        let (status, body) = call("gateway", "POST", "/prove", valid.clone()).await;
        assert_eq!((status, &body["code"]), (403, &json!("FORBIDDEN")));

        let mut unknown = proof_request();
        unknown["extra"] = json!(true);
        let mut traversal = proof_request();
        traversal["owner"] = json!("foo..bar");
        for body in [
            String::new(),
            unknown.to_string(),
            traversal.to_string(),
            format!("{valid} {{}}"),
            valid.replacen('{', r#"{"repo":"altro","#, 1),
        ] {
            let (status, response) = call("oracle", "POST", "/prove", body).await;
            assert_eq!((status, &response["code"]), (400, &json!("BAD_REQUEST")));
        }

        let oversized = format!("{valid}{}", " ".repeat(MAX_PROOF_BODY));
        let (status, body) = call("oracle", "POST", "/prove", oversized).await;
        assert_eq!((status, &body["code"]), (413, &json!("PAYLOAD_TOO_LARGE")));

        let (status, _) = call("oracle", "GET", "/prove", String::new()).await;
        assert_eq!(status, 404);
    }
}

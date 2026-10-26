use anyhow::{Result, anyhow, ensure};
use reqwest::{
    Client, Url,
    header::{AUTHORIZATION, HeaderValue},
    redirect::Policy,
};
use serde_json::{Map, Value, json};
use std::{net::IpAddr, time::Duration};

const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const CHOICES: [&str; 3] = ["scan_more", "apply_plan", "stop"];
const SUM_TOLERANCE: f64 = 1e-6;

/// Ask Jev for advice using only locally derived, allowlisted aggregate data.
/// The returned advice never grants permission to apply a plan.
pub async fn decide(state: Value) -> Result<Value> {
    let key =
        std::env::var("JEV_API_KEY").map_err(|_| anyhow!("JEV_API_KEY must be configured"))?;
    let model = environment_or("JEV_MODEL", "jev-latest")?;
    let base = environment_or("JEV_BASE_URL", "https://api.typesafe.ai/v1")?;
    decide_with(state, &key, &model, &base).await
}

fn environment_or(name: &'static str, default: &str) -> Result<String> {
    match std::env::var(name) {
        Ok(value) => Ok(value),
        Err(std::env::VarError::NotPresent) => Ok(default.to_owned()),
        Err(_) => Err(anyhow!("{name} must contain valid Unicode")),
    }
}

fn counter(value: &Value) -> Result<u64> {
    value
        .as_u64()
        .ok_or_else(|| anyhow!("Jev state counters must be unsigned integers"))
}

fn agree_counter(state: &Map<String, Value>, name: &str, derived: u64) -> Result<()> {
    if let Some(value) = state.get(name) {
        ensure!(
            counter(value)? == derived,
            "Jev state contains inconsistent counters"
        );
    }
    Ok(())
}

fn aggregate(state: Value) -> Result<Value> {
    let state = state
        .as_object()
        .ok_or_else(|| anyhow!("Jev state must be an object"))?;
    let mut result = Map::new();
    // Copy values only after checking their types. Never copy arbitrary strings,
    // nested objects, paths, identities, hashes, warning text, or file contents.
    for name in [
        "version",
        "block_size",
        "files_examined",
        "entries_examined",
        "bytes_hashed",
        "max_files",
        "max_bytes",
        "max_seconds",
    ] {
        if let Some(value) = state.get(name) {
            result.insert(name.to_owned(), json!(counter(value)?));
        }
    }
    if let Some(value) = state.get("complete") {
        let complete = value
            .as_bool()
            .ok_or_else(|| anyhow!("Jev complete must be a boolean"))?;
        result.insert("complete".to_owned(), json!(complete));
    }

    let (candidate_count, candidate_bytes) = match state.get("candidates") {
        Some(Value::Array(candidates)) => {
            let mut bytes = 0u64;
            for candidate in candidates {
                let length = candidate
                    .get("length")
                    .ok_or_else(|| anyhow!("Jev candidate length must be an unsigned integer"))?;
                bytes = bytes
                    .checked_add(counter(length)?)
                    .ok_or_else(|| anyhow!("Jev candidate bytes overflow"))?;
            }
            let count = u64::try_from(candidates.len())
                .map_err(|_| anyhow!("Jev candidate count overflow"))?;
            agree_counter(state, "candidate_count", count)?;
            agree_counter(state, "candidate_bytes", bytes)?;
            (count, bytes)
        }
        candidate_counter => {
            let count = candidate_counter
                .map(counter)
                .transpose()?
                .or(state.get("candidate_count").map(counter).transpose()?)
                .unwrap_or(0);
            agree_counter(state, "candidate_count", count)?;
            let bytes = state
                .get("candidate_bytes")
                .map(counter)
                .transpose()?
                .unwrap_or(0);
            (count, bytes)
        }
    };
    ensure!(
        candidate_count > 0 || candidate_bytes == 0,
        "Jev state contains bytes without candidates"
    );
    let warning_count = match state.get("warnings") {
        Some(Value::Array(warnings)) => {
            u64::try_from(warnings.len()).map_err(|_| anyhow!("Jev warning count overflow"))?
        }
        Some(value) => counter(value)?,
        None => state
            .get("warning_count")
            .map(counter)
            .transpose()?
            .unwrap_or(0),
    };
    agree_counter(state, "warning_count", warning_count)?;
    result.insert("candidate_count".to_owned(), json!(candidate_count));
    result.insert("candidate_bytes".to_owned(), json!(candidate_bytes));
    result.insert("warning_count".to_owned(), json!(warning_count));
    Ok(Value::Object(result))
}

fn endpoint(base: &str) -> Result<Url> {
    let mut url = Url::parse(base).map_err(|_| anyhow!("invalid JEV_BASE_URL"))?;
    ensure!(url.host_str().is_some(), "JEV_BASE_URL requires a host");
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "JEV_BASE_URL must not contain credentials"
    );
    // Also reject an explicitly empty userinfo component, which URL parsing
    // otherwise normalizes away.
    let authority = base
        .split_once("://")
        .map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or(""));
    ensure!(
        !authority.is_some_and(|value| value.contains('@')),
        "JEV_BASE_URL must not contain credentials"
    );
    ensure!(
        url.query().is_none() && url.fragment().is_none(),
        "JEV_BASE_URL must not contain a query or fragment"
    );
    let host = url.host_str().unwrap_or("");
    let loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    ensure!(
        url.scheme() == "https" || (url.scheme() == "http" && loopback),
        "JEV_BASE_URL requires HTTPS except on loopback"
    );
    let path = url.path().trim_end_matches('/');
    let path = if path.ends_with("/systemone") {
        path.to_owned()
    } else {
        format!("{path}/systemone")
    };
    url.set_path(&path);
    Ok(url)
}

fn transport_error(error: reqwest::Error) -> anyhow::Error {
    // A reqwest error can contain a URL. Do not retain it as an error source.
    if error.is_timeout() {
        anyhow!("Jev request timed out")
    } else {
        anyhow!("Jev request failed")
    }
}

async fn decide_with(state: Value, key: &str, model: &str, base: &str) -> Result<Value> {
    let state = aggregate(state)?;
    let candidate_count = state["candidate_count"].as_u64().unwrap_or(0);
    let endpoint = endpoint(base)?;
    ensure!(!key.trim().is_empty(), "JEV_API_KEY must be configured");
    ensure!(!model.trim().is_empty(), "JEV_MODEL must not be empty");
    let mut authorization = HeaderValue::from_str(&format!("Bearer {key}"))
        .map_err(|_| anyhow!("invalid JEV_API_KEY"))?;
    authorization.set_sensitive(true);
    let client = Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .redirect(Policy::none())
        .build()
        .map_err(|_| anyhow!("could not initialize Jev client"))?;
    let request = json!({
        "model": model,
        "state": state,
        "questions": {
            "next_action": {
                "type": "choice",
                "instructions": "Recommend next step; advice never authorizes execution.",
                "criteria": {
                    "scan_more": "Continue bounded discovery",
                    "apply_plan": "Present nonempty plan for explicit application",
                    "stop": "Stop"
                }
            }
        }
    });
    let mut response = client
        .post(endpoint)
        .header(AUTHORIZATION, authorization)
        .json(&request)
        .send()
        .await
        .map_err(transport_error)?;
    ensure!(
        response.status().is_success(),
        "Jev returned HTTP {}",
        response.status().as_u16()
    );
    ensure!(
        response
            .content_length()
            .is_none_or(|length| length <= MAX_RESPONSE_BYTES as u64),
        "Jev response exceeds 64 KiB"
    );
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(transport_error)? {
        ensure!(
            chunk.len() <= MAX_RESPONSE_BYTES - body.len(),
            "Jev response exceeds 64 KiB"
        );
        body.extend_from_slice(&chunk);
    }
    let response: Value =
        serde_json::from_slice(&body).map_err(|_| anyhow!("invalid Jev JSON response"))?;
    validate_answer(&response, candidate_count)
}

fn probability(value: &Value) -> Result<f64> {
    let value = value
        .as_f64()
        .ok_or_else(|| anyhow!("invalid Jev probability or confidence"))?;
    ensure!(
        value.is_finite() && (0.0..=1.0).contains(&value),
        "invalid Jev probability or confidence"
    );
    Ok(value)
}

fn validate_answer(response: &Value, candidate_count: u64) -> Result<Value> {
    let answer = &response["answers"]["next_action"];
    ensure!(answer["type"] == "choice", "invalid Jev answer type");
    let choice = answer["choice"]
        .as_str()
        .ok_or_else(|| anyhow!("invalid Jev choice"))?;
    ensure!(CHOICES.contains(&choice), "invalid Jev choice");
    let confidence = probability(&answer["confidence"])?;
    let probabilities = answer["probabilities"]
        .as_object()
        .ok_or_else(|| anyhow!("invalid Jev probabilities"))?;
    ensure!(
        probabilities.len() == CHOICES.len()
            && CHOICES.iter().all(|name| probabilities.contains_key(*name)),
        "Jev probabilities must contain exactly the three choices"
    );
    let mut checked = Map::new();
    let mut sum = 0.0;
    let mut maximum = 0.0_f64;
    for name in CHOICES {
        let value = probability(&probabilities[name])?;
        sum += value;
        maximum = maximum.max(value);
        checked.insert(name.to_owned(), json!(value));
    }
    ensure!(
        (sum - 1.0).abs() <= SUM_TOLERANCE,
        "Jev probabilities must sum to one"
    );
    ensure!(
        probability(&probabilities[choice])? == maximum,
        "Jev choice must have maximum probability"
    );
    ensure!(
        choice != "apply_plan" || candidate_count > 0,
        "Jev cannot recommend applying an empty plan"
    );
    // Construct a fresh result; provider-added fields cannot override authority.
    Ok(
        json!({"choice": choice, "confidence": confidence, "probabilities": checked, "advisory_only": true}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    fn answer(choice: &str) -> Value {
        json!({"answers": {"next_action": {
            "type": "choice", "choice": choice, "confidence": 0.7,
            "probabilities": {"scan_more": 0.2, "apply_plan": 0.7, "stop": 0.1},
            "advisory_only": false, "secret": "must not return"
        }}, "secret": "must not return"})
    }

    #[test]
    fn aggregate_derives_counts_without_private_data() -> Result<()> {
        let state = aggregate(json!({
            "root": "/private", "next_after": "/private/file", "stop_reason": "private message",
            "files_examined": 3, "bytes_hashed": 8192, "entries_examined": 4,
            "block_size": 4096, "complete": false,
            "warnings": ["private error", "another private error"],
            "candidates": [
                {"length": 4096, "source": {"path": "/private/a"}, "blake3": "secret hash"},
                {"length": 4096, "destination": {"path": "/private/b"}, "contents": "secret contents"}
            ],
            "index": [{"hash": "private hash"}], "arbitrary": {"files_examined": "/private"}
        }))?;
        assert_eq!(
            state,
            json!({"files_examined": 3, "bytes_hashed": 8192,
            "entries_examined": 4, "block_size": 4096, "complete": false,
            "candidate_count": 2, "candidate_bytes": 8192, "warning_count": 2})
        );
        Ok(())
    }

    #[test]
    fn aggregate_accepts_counters_and_rejects_bad_types_and_conflicts() -> Result<()> {
        assert_eq!(
            aggregate(json!({"candidate_count": 2, "candidate_bytes": 10, "warning_count": 3}))?,
            json!({"candidate_count": 2, "candidate_bytes": 10, "warning_count": 3})
        );
        assert_eq!(
            aggregate(json!({"candidates": 2, "warnings": 3}))?["candidate_count"],
            2
        );
        for state in [
            json!(null),
            json!({"files_examined": "secret"}),
            json!({"bytes_hashed": -1}),
            json!({"entries_examined": 1.5}),
            json!({"complete": "true"}),
            json!({"candidates": [{"length": "secret"}]}),
            json!({"candidates": [{}]}),
            json!({"candidates": [{"length": u64::MAX}, {"length": 1}]}),
            json!({"candidates": [], "candidate_count": 1}),
            json!({"candidates": [{"length": 10}], "candidate_bytes": 11}),
            json!({"candidates": 1, "candidate_count": 2}),
            json!({"warnings": [], "warning_count": 1}),
            json!({"candidate_count": 0, "candidate_bytes": 1}),
            json!({"warning_count": false}),
            json!({"candidate_bytes": "10"}),
        ] {
            assert!(aggregate(state).is_err());
        }
        Ok(())
    }

    #[test]
    fn endpoint_enforces_transport_and_normalizes_suffix() -> Result<()> {
        for (base, expected) in [
            (
                "https://api.typesafe.ai/v1",
                "https://api.typesafe.ai/v1/systemone",
            ),
            (
                "https://example.com/v1/systemone/",
                "https://example.com/v1/systemone",
            ),
            ("http://127.0.0.1:1234", "http://127.0.0.1:1234/systemone"),
            ("http://[::1]:1234/v1/", "http://[::1]:1234/v1/systemone"),
            ("http://localhost/v1", "http://localhost/v1/systemone"),
        ] {
            assert_eq!(endpoint(base)?.as_str(), expected);
        }
        for base in [
            "http://example.com",
            "http://localhost.example.com",
            "http://192.168.1.1",
            "ftp://localhost/v1",
            "https://user:secret@example.com",
            "https://@example.com",
            "https://example.com?token=secret",
            "https://example.com#secret",
            "not a URL",
        ] {
            let error = endpoint(base).unwrap_err().to_string();
            assert!(!error.contains("secret"));
        }
        Ok(())
    }

    #[test]
    fn validates_choices_and_returns_only_advice() -> Result<()> {
        let result = validate_answer(&answer("apply_plan"), 1)?;
        assert_eq!(
            result,
            json!({"choice": "apply_plan", "confidence": 0.7,
            "probabilities": {"scan_more": 0.2, "apply_plan": 0.7, "stop": 0.1}, "advisory_only": true})
        );
        assert!(validate_answer(&answer("apply_plan"), 0).is_err());
        assert!(validate_answer(&answer("scan_more"), 1).is_err());
        let mut tied = answer("stop");
        tied["answers"]["next_action"]["probabilities"] =
            json!({"scan_more": 0.4, "apply_plan": 0.2, "stop": 0.4});
        assert!(validate_answer(&tied, 0).is_ok());
        Ok(())
    }

    #[test]
    fn rejects_malformed_provider_answers() {
        for (field, value) in [
            ("type", json!("text")),
            ("choice", json!("execute")),
            ("confidence", json!(-0.1)),
            ("confidence", json!(1.1)),
            ("confidence", json!("0.7")),
            ("confidence", Value::Null),
            (
                "probabilities",
                json!({"scan_more": 0.2, "apply_plan": 0.7}),
            ),
            (
                "probabilities",
                json!({"scan_more": 0.2, "apply_plan": 0.7, "stop": 0.1, "execute": 0}),
            ),
            (
                "probabilities",
                json!({"scan_more": -0.1, "apply_plan": 1.0, "stop": 0.1}),
            ),
            (
                "probabilities",
                json!({"scan_more": 0.2, "apply_plan": 1.1, "stop": 0.1}),
            ),
            (
                "probabilities",
                json!({"scan_more": 0.2, "apply_plan": "0.7", "stop": 0.1}),
            ),
            (
                "probabilities",
                json!({"scan_more": 0.2, "apply_plan": 0.6, "stop": 0.1}),
            ),
        ] {
            let mut response = answer("apply_plan");
            response["answers"]["next_action"][field] = value;
            assert!(validate_answer(&response, 1).is_err());
        }
        assert!(validate_answer(&json!({}), 1).is_err());
    }

    // Every HTTP test uses a dynamically allocated loopback socket and passes
    // configuration directly; tests never read API credentials or mutate env.
    async fn mock(response: Vec<u8>) -> Result<(String, tokio::task::JoinHandle<Vec<u8>>)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let base = format!("http://{}/v1", listener.local_addr()?);
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            loop {
                let mut buffer = [0u8; 4096];
                let count = socket.read(&mut buffer).await.unwrap();
                assert!(count > 0, "request ended before body");
                request.extend_from_slice(&buffer[..count]);
                if let Some(end) = request.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&request[..end]).to_ascii_lowercase();
                    let length: usize = headers
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length: "))
                        .unwrap()
                        .parse()
                        .unwrap();
                    if request.len() >= end + 4 + length {
                        break;
                    }
                }
            }
            // Oversized response tests deliberately close the receiving end.
            let _ = socket.write_all(&response).await;
            request
        });
        Ok((base, task))
    }

    fn http(body: &[u8]) -> Vec<u8> {
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(body);
        response
    }

    #[tokio::test]
    async fn local_request_matches_documented_api_and_filters_state() -> Result<()> {
        let (base, task) = mock(http(&serde_json::to_vec(&answer("apply_plan"))?)).await?;
        let result = decide_with(
            json!({"candidates": [{"length": 4096, "source": "/private"}],
            "warnings": ["private warning"], "root": "/private", "complete": false}),
            "local-test-key",
            "test-model",
            &format!("{base}/systemone"),
        )
        .await?;
        assert_eq!(result["advisory_only"], true);
        let request = task.await?;
        let end = request
            .windows(4)
            .position(|bytes| bytes == b"\r\n\r\n")
            .unwrap();
        let headers = String::from_utf8_lossy(&request[..end]);
        assert!(headers.starts_with("POST /v1/systemone HTTP/1.1\r\n"));
        assert!(
            headers
                .to_ascii_lowercase()
                .contains("authorization: bearer local-test-key")
        );
        let body: Value = serde_json::from_slice(&request[end + 4..])?;
        assert_eq!(body["model"], "test-model");
        assert_eq!(
            body["state"],
            json!({"candidate_count": 1, "candidate_bytes": 4096, "warning_count": 1, "complete": false})
        );
        assert_eq!(
            body["questions"]["next_action"],
            json!({"type": "choice",
            "instructions": "Recommend next step; advice never authorizes execution.",
            "criteria": {"scan_more": "Continue bounded discovery", "apply_plan": "Present nonempty plan for explicit application", "stop": "Stop"}})
        );
        assert!(!String::from_utf8_lossy(&request).contains("private"));
        Ok(())
    }

    #[tokio::test]
    async fn rejects_oversized_fixed_and_chunked_responses() -> Result<()> {
        let body = vec![b' '; MAX_RESPONSE_BYTES + 1];
        let mut chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        // Multiple chunks ensure the limit applies to cumulative bytes.
        for chunk in body.chunks(8192) {
            chunked.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            chunked.extend_from_slice(chunk);
            chunked.extend_from_slice(b"\r\n");
        }
        chunked.extend_from_slice(b"0\r\n\r\n");
        for response in [http(&body), chunked] {
            let (base, task) = mock(response).await?;
            let error = decide_with(json!({}), "local-test-key", "test-model", &base)
                .await
                .unwrap_err();
            assert!(error.to_string().contains("64 KiB"));
            task.await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn http_and_json_errors_do_not_expose_provider_content() -> Result<()> {
        for response in [
            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 18\r\nConnection: close\r\n\r\nprovider-secret!!!".to_vec(),
            http(b"provider-secret!!!"),
            http(br#"{"answers":{"next_action":{"type":"choice","choice":"provider-secret!!!"}}}"#),
            http(br#"{"secret":"provider-secret!!!","number":NaN}"#),
        ] {
            let (base, task) = mock(response).await?;
            let error = decide_with(json!({}), "local-test-key", "test-model", &base).await.unwrap_err();
            let text = format!("{error:#}");
            assert!(!text.contains("provider-secret"));
            assert!(!text.contains("local-test-key"));
            assert!(!text.contains(&base));
            task.await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn does_not_follow_redirects() -> Result<()> {
        let destination = TcpListener::bind("127.0.0.1:0").await?;
        let response = format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{}/paid\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", destination.local_addr()?).into_bytes();
        let (base, task) = mock(response).await?;
        let error = decide_with(json!({}), "local-test-key", "test-model", &base)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("307"));
        task.await?;
        assert!(
            tokio::time::timeout(Duration::from_millis(50), destination.accept())
                .await
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn transport_errors_do_not_expose_endpoint_or_credentials() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let base = format!("http://{}/private-secret", listener.local_addr()?);
        drop(listener);
        let error = decide_with(json!({}), "local-test-key", "test-model", &base)
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "Jev request failed");
        assert!(error.source().is_none());
        Ok(())
    }
}

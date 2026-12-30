//! Manual HTTP-01 checks. A local probe never leaves this installation. The
//! external service receives only a DNS name and a disposable challenge, after
//! explicit consent. Ignore remote text, URLs, traces and echoed material.
use crate::{
    Result, certificates,
    dns::{domain, http::Https},
    store::managed::{now, random_hex},
};
use serde_json::{Value, json};
use std::{
    io::Read,
    time::{Duration, Instant},
};
const LIMIT: u64 = 256 * 1024;
const WAIT: Duration = Duration::from_secs(40);
const UNVERIFIED: &str = "Could not verify the Let’s Debug response.";
const NETWORK: &str = "Connection failed or timed out.";
type Checked<T> = std::result::Result<T, &'static str>;

fn depth(v: &Value, remaining: u8) -> bool {
    if remaining == 0 {
        return false;
    }
    match v {
        Value::Array(values) => values.iter().all(|e| depth(e, remaining - 1)),
        Value::Object(fields) => fields.values().all(|e| depth(e, remaining - 1)),
        _ => true,
    }
}
fn exchange(
    agent: &ureq::Agent,
    path: &str,
    payload: Option<&Value>,
    deadline: Instant,
) -> Checked<Value> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or(NETWORK)?;
    let method = if payload.is_some() { "POST" } else { "GET" };
    let request = ureq::http::Request::builder()
        .method(method)
        .uri(format!("https://letsdebug.net{path}"))
        .header("Accept", "application/json")
        .header("Accept-Encoding", "identity")
        .header("Content-Type", "application/json")
        .body(
            payload
                .map(|v| v.to_string().into_bytes())
                .unwrap_or_default(),
        )
        .map_err(|_| UNVERIFIED)?;
    let request = agent
        .configure_request(request)
        .timeout_global(Some(remaining.min(Duration::from_secs(5))))
        .build();
    let mut response = agent.run(request).map_err(|_| NETWORK)?;
    if response.status() == 429 {
        return Err("Let’s Debug rate limit reached. Try again later.");
    }
    if response.status() != 200
        || response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(';').next())
            .is_none_or(|v| !v.trim().eq_ignore_ascii_case("application/json"))
    {
        return Err(UNVERIFIED);
    }
    let mut bytes = Vec::new();
    response
        .body_mut()
        .as_reader()
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| NETWORK)?;
    if bytes.len() as u64 > LIMIT {
        return Err(UNVERIFIED);
    }
    let data: Value = serde_json::from_slice(&bytes).map_err(|_| UNVERIFIED)?;
    if !data.is_object() || !depth(&data, 13) {
        return Err(UNVERIFIED);
    }
    Ok(data)
}
fn summary(value: &Value) -> Checked<Value> {
    if !value.is_object() {
        return Err(UNVERIFIED);
    }
    if !value["error"].is_null() && value["error"] != "" {
        return Err("Let’s Debug could not finish the checks.");
    }
    let mut errors = false;
    let mut warnings = false;
    let mut findings = vec![];
    if let Some(problems) = value.get("problems") {
        for p in problems.as_array().ok_or(UNVERIFIED)? {
            let level = p["severity"].as_str().ok_or(UNVERIFIED)?;
            match level {
                "Debug" => continue,
                "Warning" => warnings = true,
                "Error" | "Fatal" => errors = true,
                "Info" => (),
                _ => return Err(UNVERIFIED),
            }
            let name = p["name"].as_str().ok_or(UNVERIFIED)?;
            let label = if name.len() <= 60
                && name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                name
            } else {
                "See report"
            };
            let item = format!("{level} · {label}");
            if findings.len() < 12 && !findings.contains(&item) {
                findings.push(item)
            }
        }
    }
    let (outcome, message) = if errors {
        (
            "failed",
            "Let’s Debug reported errors. Check the public report before requesting a certificate.",
        )
    } else if warnings {
        ("warning", "Let’s Debug reported warnings.")
    } else if value["ok"] == true {
        ("passed", "Let’s Debug reported no errors or warnings.")
    } else {
        ("failed", "Let’s Debug could not confirm a successful test.")
    };
    Ok(json!({"outcome":outcome,"message":message,"findings":findings}))
}
fn external(name: &str) -> Checked<Value> {
    let token = random_hex::<32>().map_err(|_| NETWORK)?;
    let value = random_hex::<32>().map_err(|_| NETWORK)?;
    let _hold =
        certificates::proof(name, &token, &value).map_err(|_| "Challenge service is busy.")?;
    let deadline = Instant::now() + WAIT;
    let agent = Https::default().0;
    let payload = json!({"domain":name,"method":"http-01","options":{"http_request_path":token,"http_expect_response":value}});
    let accepted = exchange(&agent, "/", Some(&payload), deadline)?;
    let id = accepted["ID"]
        .as_u64()
        .filter(|n| *n > 0)
        .ok_or(UNVERIFIED)?;
    if accepted["Domain"] != name {
        return Err(UNVERIFIED);
    }
    let path = format!("/{name}/{id}");
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(NETWORK)?;
        std::thread::sleep(remaining.min(Duration::from_secs(3)));
        let reply = exchange(&agent, &path, None, deadline)?;
        if reply["id"] != id || reply["domain"] != name || reply["method"] != "http-01" {
            return Err(UNVERIFIED);
        }
        match reply["status"].as_str() {
            Some("Queued" | "Processing") => continue,
            Some("Cancelled") => return Err("Let’s Debug cancelled this test."),
            Some("Complete") => {
                let mut result = summary(&reply["result"])?;
                result["url"] = json!(format!("https://letsdebug.net{path}"));
                return Ok(result);
            }
            _ => return Err(UNVERIFIED),
        }
    }
}
pub(super) fn validate(name: &str, remote: bool, consent: bool) -> Result<()> {
    if !domain(name)
        || remote
            && (!consent
                || matches!(
                    name.rsplit('.').next(),
                    Some(
                        "localhost"
                            | "local"
                            | "internal"
                            | "test"
                            | "invalid"
                            | "example"
                            | "home"
                            | "lan"
                            | "arpa"
                            | "onion"
                    )
                ))
    {
        return Err("select one DNS name and confirm external disclosure".into());
    }
    Ok(())
}
pub(super) fn run(name: &str, remote: bool) -> Value {
    let mut result = if remote {
        external(name).unwrap_or_else(|message| json!({"outcome":"failed","message":message}))
    } else if certificates::local_probe(name).is_ok_and(|s| s == "ok") {
        json!({"outcome":"passed","message":"Local proof matched."})
    } else {
        json!({"outcome":"failed","message":"Local proof did not match."})
    };
    result["at"] = json!(now());
    result["domain"] = json!(name);
    result["external"] = json!(remote);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn external_consent_and_report_projection() {
        assert!(validate("site.example.org", true, false).is_err());
        assert!(validate("site.internal", true, true).is_err());
        assert!(validate("site.internal", false, false).is_ok());
        let v=summary(&json!({"ok":true,"problems":[{"name":"Checked","severity":"Info"},{"name":"DNS","severity":"Warning"},{"name":"unsafe echoed proof","severity":"Error"},{"name":"trace","severity":"Debug"}]})).unwrap();
        assert_eq!(v["outcome"], "failed");
        assert!(!v.to_string().contains("proof"));
        assert!(!v.to_string().contains("trace"));
        assert!(summary(&json!({"problems":[{"severity":"unknown"}]})).is_err());
    }
}

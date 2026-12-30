//! Declarative DNS-01 adapters. The endpoint and HTTP steps are configuration.
//! Credentials are supplied separately and never serialized in a definition.
//! There is no expression evaluator, dynamic module, shell or file lookup.
pub mod catalog;
mod failure;
pub(crate) use failure::StepFailure;
pub mod http;
mod native;
mod routing;
mod sessions;
mod signing;
mod tsig;
mod xml;
use crate::Result;
use base64::{Engine, engine::general_purpose::STANDARD};
pub use routing::Account;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub type Fields = BTreeMap<String, String>;
pub const MAX_DEFINITION: usize = 24576;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provider {
    pub slug: String,
    pub label: String,
    pub host: String,
    pub fields: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    basic: Option<[String; 2]>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    headers: Fields,
    create: Vec<Step>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    verify: Vec<Step>,
    delete: Vec<Step>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    method: String,
    path: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    query: Fields,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    form: Fields,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    headers: Fields,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    json: Value,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    capture: Fields,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    expect: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unique: Option<Selection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    poll: Option<Poll>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    absent: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    present: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    every: Option<Selection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    text: Option<Text>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    missing: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Poll {
    pointer: String,
    success: String,
    failure: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    pointer: String,
    matching: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    total: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Text {
    Equals(String),
    Contains(String),
    Prefix(String),
}

pub struct Call {
    pub method: String,
    pub url: String,
    pub headers: Fields,
    pub body: Vec<u8>,
}
pub struct Reply {
    pub status: u16,
    pub headers: ureq::http::HeaderMap,
    pub body: Vec<u8>,
}
impl Reply {
    fn accepted(self) -> Result<Self> {
        if !(200..300).contains(&self.status) {
            return Err(http::Failure::Status(self.status).into());
        }
        Ok(self)
    }
    fn json(&self) -> Result<Value> {
        if self.body.is_empty() {
            return Ok(json!({}));
        }
        serde_json::from_slice(&self.body).map_err(|_| "invalid provider response".into())
    }
    fn header(&self, name: &str) -> Result<&str> {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing DNS response header".into())
    }
}
pub trait Transport {
    fn send(&mut self, call: Call) -> Result<Reply>;
}

pub fn slug(s: &str) -> bool {
    (1..=60).contains(&s.len())
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}
fn identifier(s: &str) -> bool {
    (1..=48).contains(&s.len())
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}
pub fn domain(s: &str) -> bool {
    s.len() <= 253
        && s.contains('.')
        && s.rsplit('.')
            .next()
            .is_some_and(|t| t.bytes().any(|c| c.is_ascii_lowercase()))
        && s.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
}
fn code(s: &str) -> bool {
    (1..=255).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}
fn pointer(s: &str) -> bool {
    s.len() <= 256
        && (s.is_empty() || s.starts_with('/'))
        && s.bytes().all(|c| c.is_ascii_graphic())
}
fn encode(value: &str) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
            out.push(byte as char);
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

// Single pass. Substitution data can never trigger a second substitution.
fn expand(template: &str, values: &Fields, segment: bool) -> Result<String> {
    let mut rest = template;
    let mut out = String::new();
    while let Some((before, after)) = rest.split_once('{') {
        if before.contains('}') {
            return Err("unmatched placeholder".into());
        }
        out.push_str(before);
        let (key, tail) = after.split_once('}').ok_or("unfinished placeholder")?;
        let txt = values.get(key).ok_or("unknown placeholder")?;
        if segment {
            if txt == "." || txt == ".." || txt.contains(['/', '\\', '%', '?', '#']) {
                return Err("invalid path argument".into());
            }
            out.push_str(&encode(txt));
        } else {
            out.push_str(txt);
        }
        if out.len() > 8192 {
            return Err("template too long".into());
        }
        rest = tail;
    }
    if rest.contains('}') || out.len() + rest.len() > 8192 {
        return Err("invalid template".into());
    }
    out.push_str(rest);
    Ok(out)
}

fn render(value: &Value, env: &Fields, depth: u8, budget: &mut usize) -> Result<Value> {
    if depth > 12 || *budget == 0 {
        return Err("DNS template too large".into());
    }
    *budget -= 1;
    match value {
        Value::String(s) => {
            let text = expand(s, env, false)?;
            *budget = budget
                .checked_sub(text.len())
                .ok_or("DNS template too large")?;
            Ok(json!(text))
        }
        Value::Object(map) => {
            if map.len() == 1
                && let Some(s) = map.get("$integer").and_then(Value::as_str)
            {
                return Ok(json!(expand(s, env, false)?.parse::<u64>()?));
            }
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                if k.contains(['{', '}']) || k.len() > 128 {
                    return Err("invalid DNS template key".into());
                }
                if sensitive(k) && !v.as_str().is_some_and(|s| s.contains("{credential.")) {
                    return Err("keep secrets outside the definition".into());
                }
                out.insert(k.clone(), render(v, env, depth + 1, budget)?);
            }
            Ok(Value::Object(out))
        }
        Value::Array(a) => Ok(Value::Array(
            a.iter()
                .map(|v| render(v, env, depth + 1, budget))
                .collect::<Result<_>>()?,
        )),
        _ => Ok(value.clone()),
    }
}

fn sensitive(k: &str) -> bool {
    let key = k.to_ascii_lowercase().replace(['-', '_'], "");
    [
        "apikey",
        "password",
        "secret",
        "token",
        "authorization",
        "authkey",
    ]
    .iter()
    .any(|s| key.contains(s))
}

fn encoded_pairs(map: &Fields, env: &Fields) -> Result<String> {
    let mut output = String::new();
    for (key, t) in map {
        if key.is_empty()
            || key.len() > 128
            || key.contains(['{', '}'])
            || (sensitive(key) && !t.contains("{credential."))
        {
            return Err("invalid form or query field".into());
        }
        if !output.is_empty() {
            output.push('&');
        }
        output.push_str(&encode(key));
        output.push('=');
        output.push_str(&encode(&expand(t, env, false)?));
        if output.len() > 65536 {
            return Err("form or query too large".into());
        }
    }
    Ok(output)
}

impl Step {
    fn request(&self, p: &Provider, env: &Fields) -> Result<Call> {
        if !matches!(
            self.method.as_str(),
            "GET" | "POST" | "PUT" | "PATCH" | "DELETE"
        ) || !self.path.starts_with('/')
            || self.path.starts_with("//")
            || self.path.contains(['\\', '?', '#', '%'])
            || !self.path.bytes().all(|c| c.is_ascii_graphic())
            || (!self.json.is_null() && !self.form.is_empty())
            || (self.method == "GET" && (!self.json.is_null() || !self.form.is_empty()))
        {
            return Err("invalid DNS request".into());
        }
        let path = expand(&self.path, env, true)?;
        if path.contains("//") || path.split('/').any(|p| matches!(p, "." | "..")) {
            return Err("invalid DNS path".into());
        }
        let host = env.get("api_origin").unwrap_or(&p.host);
        let mut url = format!("https://{host}{path}");
        if !self.query.is_empty() {
            url.push('?');
            url.push_str(&encoded_pairs(&self.query, env)?);
        }
        if url.len() > 8192
            || url
                .parse::<ureq::http::Uri>()
                .ok()
                .and_then(|u| u.host().map(String::from))
                .as_deref()
                != Some(host.as_str())
        {
            return Err("invalid DNS endpoint".into());
        }
        let mut headers = Fields::new();
        if let Some([user, pass]) = &p.basic {
            let login = env
                .get(&format!("credential.{user}"))
                .ok_or("missing Basic login")?;
            let password = env
                .get(&format!("credential.{pass}"))
                .ok_or("missing Basic password")?;
            if login.contains(':') {
                return Err("invalid Basic login".into());
            }
            headers.insert(
                "authorization".into(),
                format!("Basic {}", STANDARD.encode(format!("{login}:{password}"))),
            );
        }
        for (k, v) in p.headers.iter().chain(&self.headers) {
            let name = k.to_ascii_lowercase();
            if name.is_empty()
                || name.len() > 80
                || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                || matches!(
                    name.as_str(),
                    "host"
                        | "content-length"
                        | "transfer-encoding"
                        | "connection"
                        | "accept"
                        | "content-type"
                        | "expect"
                        | "upgrade"
                        | "te"
                        | "trailer"
                        | "cookie"
                        | "forwarded"
                )
                || (name == "user-agent" && !matches!(v.as_str(), "DNS-01" | "DNS01/1.0"))
                || name.starts_with("proxy-")
                || name.starts_with("x-forwarded-")
                || (sensitive(&name) && !v.contains("{credential.") && !v.contains("{result."))
            {
                return Err("invalid DNS header".into());
            }
            let value = expand(v, env, false)?;
            if !value.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
                || headers.insert(name, value).is_some()
            {
                return Err("unsafe or duplicate header".into());
            }
        }
        let body = if !self.json.is_null() {
            headers.insert("content-type".into(), "application/json".into());
            serde_json::to_vec(&render(&self.json, env, 0, &mut 65536)?)?
        } else if !self.form.is_empty() {
            headers.insert(
                "content-type".into(),
                "application/x-www-form-urlencoded".into(),
            );
            encoded_pairs(&self.form, env)?.into_bytes()
        } else {
            Vec::new()
        };
        Ok(Call {
            method: self.method.clone(),
            url,
            headers,
            body,
        })
    }

    fn result(&self, bytes: &[u8], env: &mut Fields) -> Result<bool> {
        if let Some(check) = &self.text {
            let answer = std::str::from_utf8(bytes)?.trim();
            let valid = match check {
                Text::Equals(s) => answer == s,
                Text::Prefix(s) => answer.starts_with(s),
                Text::Contains(s) => answer.contains(s),
            };
            if !valid {
                return Err("unexpected DNS text".into());
            }
        }
        if self.capture.is_empty()
            && self.expect.is_empty()
            && self.unique.is_none()
            && self.poll.is_none()
            && self.present.is_empty()
            && self.absent.is_empty()
            && self.every.is_none()
        {
            return Ok(true);
        }
        let reply: Value =
            serde_json::from_slice(bytes).map_err(|_| "invalid provider response")?;
        for (ptr, v) in &self.expect {
            let expected = render(v, env, 0, &mut 8192)?;
            let found = reply.pointer(ptr);
            if found != Some(&expected)
                && !(ptr == "/status/code"
                    && found.is_some_and(Value::is_u64)
                    && found.unwrap().to_string() == expected)
            {
                return Err(if found.is_none() {
                    "missing expected field"
                } else {
                    "unexpected DNS response"
                }
                .into());
            }
        }
        if self.absent.iter().any(|key| {
            reply
                .pointer(key)
                .is_some_and(|v| !v.is_null() && v != false)
        }) {
            return Err("unexpected present field".into());
        }
        if self
            .present
            .iter()
            .any(|key| reply.pointer(key).is_none_or(Value::is_null))
        {
            return Err("missing required field".into());
        }
        let mut selected = &reply;
        for (selection, all) in self
            .every
            .iter()
            .map(|s| (s, true))
            .chain(self.unique.iter().map(|s| (s, false)))
        {
            let rows = reply
                .pointer(&selection.pointer)
                .and_then(Value::as_array)
                .ok_or("list expected")?;
            if let Some(total) = &selection.total
                && reply.pointer(total).and_then(Value::as_u64) != Some(rows.len() as u64)
            {
                return Err("incomplete DNS result".into());
            }
            let mut match_row = None;
            let conditions = selection
                .matching
                .iter()
                .map(|(key, v)| Ok((key, render(v, env, 0, &mut 8192)?)))
                .collect::<Result<Vec<_>>>()?;
            for row in rows {
                let matches = conditions.iter().all(|(k, v)| row.pointer(k) == Some(v));
                if all && !matches {
                    return Err("unmatched DNS result".into());
                }
                if !all && matches && match_row.replace(row).is_some() {
                    return Err("ambiguous DNS result".into());
                }
            }
            if !all {
                selected = match_row.ok_or("no matching DNS record")?;
            }
        }
        if let Some(poll) = &self.poll {
            let status = selected
                .pointer(&poll.pointer)
                .and_then(Value::as_str)
                .ok_or("missing DNS status")?;
            if status == poll.failure {
                return Err("DNS action failed".into());
            }
            if status != poll.success {
                return Ok(false);
            }
        }
        for (key, ptr) in &self.capture {
            let val = selected
                .pointer(ptr)
                .ok_or("provider omitted record identifier")?;
            let text = if val.is_u64() {
                val.to_string()
            } else {
                val.as_str().unwrap_or("").into()
            };
            if !code(&text) {
                return Err("invalid provider identifier".into());
            }
            env.insert(format!("result.{key}"), text);
        }
        Ok(true)
    }
}

impl Provider {
    pub fn parse(raw: &str) -> Result<Self> {
        if raw.len() > MAX_DEFINITION {
            return Err("provider JSON too large".into());
        }
        let p: Self = serde_json::from_str(raw).map_err(|_| "invalid provider JSON")?;
        if !p.protocol.is_empty() || p.host.is_empty() {
            return Err("only a shipped adapter may use a native protocol".into());
        }
        p.validate()?;
        Ok(p)
    }
    pub fn fingerprint(&self) -> Result<String> {
        Ok(format!("{:x}", Sha256::digest(serde_json::to_vec(self)?)))
    }
    pub fn validate(&self) -> Result<()> {
        if !slug(&self.slug)
            || self.label.trim() != self.label
            || self.label.is_empty()
            || self.label.len() > 100
            || self.label.chars().any(|c| c.is_control())
            || (!domain(&self.host) && !(self.host.is_empty() && !self.protocol.is_empty()))
            || self.host.ends_with(".localhost")
            || self.host.ends_with(".local")
            || self.fields.len() > 16
            || (self.protocol.is_empty() && (self.create.is_empty() || self.delete.is_empty()))
            || self.create.len() + self.delete.len() + self.verify.len() > 16
        {
            return Err("invalid provider settings".into());
        }
        let mut credentials = Fields::new();
        for field in &self.fields {
            if !identifier(field)
                || credentials
                    .insert(field.to_owned(), "123".to_owned())
                    .is_some()
            {
                return Err("invalid credential name".into());
            }
        }
        if credentials.contains_key("exclusive") {
            credentials.insert("exclusive".into(), "yes".into());
        }
        let mut env = self.variables(
            &credentials,
            "example.org",
            "_acme-challenge.example.org",
            "EXAMPLE",
        )?;
        if self.host.is_empty() {
            env.insert("api_origin".into(), "api.example.org".into());
        }
        if self.create.is_empty() && !self.protocol.is_empty() && self.delete.is_empty() {
            return Ok(());
        }
        if self.verify.iter().any(|s| !s.capture.is_empty()) {
            return Err("verification cannot modify a cleanup receipt".into());
        }
        let mut names = BTreeSet::new();
        for step in self.create.iter().chain(&self.verify).chain(&self.delete) {
            step.request(self, &env)?;
            if step.capture.len() > 12 || step.expect.len() > 16 {
                return Err("too many field bindings".into());
            }
            if let Some(poll) = &step.poll
                && (step.method != "GET" || !pointer(&poll.pointer) || poll.failure == poll.success)
            {
                return Err("only a GET can be polled".into());
            }
            if step.absent.iter().chain(&step.present).any(|p| !pointer(p))
                || (step.missing && step.method != "GET")
            {
                return Err("invalid result condition".into());
            }
            for selection in step.unique.iter().chain(&step.every) {
                if selection.matching.is_empty()
                    || !pointer(&selection.pointer)
                    || selection.total.as_ref().is_some_and(|p| !pointer(p))
                {
                    return Err("filter must identify one row".into());
                }
                for (k, v) in &selection.matching {
                    if !pointer(k) {
                        return Err("invalid filter pointer".into());
                    }
                    render(v, &env, 0, &mut 8192)?;
                }
            }
            for (k, v) in &step.expect {
                if !pointer(k) {
                    return Err("invalid result pointer".into());
                }
                render(v, &env, 0, &mut 8192)?;
            }
            for (name, ptr) in &step.capture {
                if !identifier(name) || !pointer(ptr) || !names.insert(name) {
                    return Err("invalid or duplicate result variable".into());
                }
                env.insert(format!("result.{name}"), "123".into());
            }
        }
        let create = serde_json::to_string(&self.create)?;
        let delete = serde_json::to_string(&self.delete)?;
        if !create.contains("{value}") && !create.contains("{quoted}") {
            return Err("missing challenge value".into());
        }
        if !credentials.contains_key("exclusive")
            && !delete.contains("{result.")
            && !delete.contains("{value}")
            && !delete.contains("{quoted}")
        {
            return Err("cleanup must reference the captured record or value".into());
        }
        Ok(())
    }

    fn variables(
        &self,
        credentials: &Fields,
        zone: &str,
        name: &str,
        value: &str,
    ) -> Result<Fields> {
        let domain_name = name
            .strip_prefix("_acme-challenge.")
            .ok_or("not a challenge record")?;
        if !domain(zone) || !domain(domain_name) || !code(value) || name.len() > 253 {
            return Err("invalid DNS challenge".into());
        }
        let relative = name
            .strip_suffix(&format!(".{zone}"))
            .ok_or("challenge outside zone")?;
        if credentials.len() != self.fields.len() {
            return Err("unexpected credential fields".into());
        }
        let mut fields = Fields::new();
        for key in &self.fields {
            let item = credentials.get(key).ok_or("missing DNS credential")?;
            if item.trim().is_empty()
                || item.len()
                    > if key == "private_key_base64" || key == "routes_json" {
                        65536
                    } else {
                        8192
                    }
                || item.chars().any(char::is_control)
                || (key == "exclusive" && item != "yes")
            {
                return Err("invalid DNS credential".into());
            }
            fields.insert(format!("credential.{key}"), item.clone());
        }
        for (k, v) in [
            ("domain", domain_name),
            ("relative", relative),
            ("zone", zone),
            ("name", name),
            ("value", value),
        ] {
            fields.insert(k.into(), v.into());
        }
        fields.insert(
            "zone_label".into(),
            zone.split('.').next().unwrap_or("").into(),
        );
        fields.insert("quoted".into(), serde_json::to_string(value)?);
        Ok(fields)
    }

    fn execute(
        &self,
        phase: &'static str,
        steps: &[Step],
        env: &mut Fields,
        transport: &mut impl Transport,
    ) -> Result<()> {
        let mut previous: Option<Reply> = None;
        for (index, step) in steps.iter().enumerate() {
            let fail = |status| {
                move |err: Box<dyn std::error::Error>| {
                    StepFailure::from_error(
                        phase,
                        Some((index, &step.method)),
                        status,
                        err.as_ref(),
                    )
                }
            };
            if step.poll.is_some()
                && let Some(data) = previous.take()
                && step
                    .result(&data.body, env)
                    .map_err(fail(Some(data.status)))?
            {
                continue;
            }
            let mut attempts = if step.poll.is_some() { 30 } else { 1 };
            loop {
                let mut call = step.request(self, env).map_err(fail(None))?;
                signing::sign(&self.protocol, &mut call, env).map_err(fail(None))?;
                let response = transport.send(call).map_err(fail(None))?;
                let status = Some(response.status);
                if step.missing {
                    if response.status != 404 {
                        return Err(fail(status)(
                            "record already exists or could not be checked".into(),
                        )
                        .into());
                    }
                    break;
                }
                let response = response.accepted().map_err(fail(status))?;
                if step.result(&response.body, env).map_err(fail(status))? {
                    if steps.get(index + 1).is_some_and(|s| s.poll.is_some()) {
                        previous = Some(response);
                    }
                    break;
                }
                attempts -= 1;
                if attempts == 0 {
                    return Err(fail(status)("DNS action timed out".into()).into());
                }
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
        }
        Ok(())
    }

    /// The receipt is local to this exact operation. Cleanup uses the captured
    /// record even if provider verification or the ACME challenge fails.
    pub fn with_txt<T>(
        &self,
        transport: &mut impl Transport,
        credentials: &Fields,
        zone: &str,
        name: &str,
        value: &str,
        challenge: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        self.validate()?;
        let mut env = self.variables(credentials, zone, name, value)?;
        if self.host.is_empty() {
            env.insert("api_origin".into(), self.endpoint()?);
        }
        if self.create.is_empty() {
            return native::run(self, transport, &env, challenge);
        }
        if self.protocol == "duckdns" && zone.split_once('.').map(|x| x.1) != Some("duckdns.org") {
            return Err("expected a Duck DNS zone".into());
        }
        if self.protocol == "cloudflare" {
            native::cloudflare_zone(&mut env, transport).map_err(|e| {
                StepFailure::from_error("Cloudflare zone lookup", None, None, e.as_ref())
            })?;
        }
        self.execute("create", &self.create, &mut env, transport)?;
        let verification = self
            .execute("verify", &self.verify, &mut env, transport)
            .and_then(|_| challenge());
        self.execute("delete", &self.delete, &mut env, transport)?;
        verification
    }
}

#[cfg(test)]
mod tests;

/// Operator-controlled endpoints. The service launcher clears all other
/// environment variables before entering the administrative worker.
pub fn endpoints() -> Fields {
    let mut vars = Fields::new();
    for key in [
        "NRG_POWERDNS_HOST",
        "YSNP_DNS_RFC2136_SERVER",
        "YSNP_DNS_ACMEDNS_HOST",
        "YSNP_DNS_CLOUDXNS_HOST",
        "YSNP_DNS_CPANEL_HOST",
        "YSNP_DNS_DIRECTADMIN_HOST",
        "YSNP_DNS_EDGEDNS_HOST",
        "YSNP_DNS_ISPCONFIG_HOST",
        "YSNP_DNS_PLESK_HOST",
    ] {
        if let Ok(value) = std::env::var(key)
            && !value.is_empty()
        {
            vars.insert(key.to_owned(), value);
        }
    }
    vars
}

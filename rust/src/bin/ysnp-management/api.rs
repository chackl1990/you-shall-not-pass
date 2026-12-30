//! Require a complete Public browser session, then validate the API token
//! separately. URL parameters and forwarded identities never authenticate.
use super::*;
use std::net::IpAddr;
use ysnp::api::{Request as ApiRequest, error};

fn media_type(input: &str) -> &str {
    input.split(';').next().unwrap_or("").trim()
}
fn multipart(content_type: &str, body: &[u8]) -> Result<Value> {
    let boundary = content_type
        .split(';')
        .skip(1)
        .map(str::trim)
        .find_map(|s| s.strip_prefix("boundary="))
        .ok_or("boundary required")?;
    let boundary = boundary
        .strip_prefix('"')
        .and_then(|b| b.strip_suffix('"'))
        .unwrap_or(boundary);
    if !(1..=70).contains(&boundary.len())
        || !boundary
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"'()+_,-./:=?".contains(&c))
    {
        return Err("invalid form boundary".into());
    }
    let marker = format!("--{boundary}");
    let mut remaining = std::str::from_utf8(body)?
        .strip_prefix(&marker)
        .ok_or("missing delimiter")?;
    let mut files = json!({});
    while !matches!(remaining, "--\r\n" | "--") {
        let part = remaining.strip_prefix("\r\n").ok_or("bad delimiter")?;
        let (headers, tail) = part.split_once("\r\n\r\n").ok_or("truncated headers")?;
        let (value, next) = tail
            .split_once(&format!("\r\n{marker}"))
            .ok_or("no next part")?;
        remaining = next;
        if headers.len() > 2048 || value.is_empty() {
            return Err("invalid part".into());
        }
        let mut name = None;
        for line in headers.split("\r\n") {
            let (field, val) = line.split_once(':').ok_or("invalid part header")?;
            if field.eq_ignore_ascii_case("content-type") {
                continue;
            }
            if !field.eq_ignore_ascii_case("content-disposition") || name.is_some() {
                return Err("unexpected part header".into());
            }
            let mut fields = val.split(';').map(str::trim);
            if fields.next() != Some("form-data") {
                return Err("invalid form disposition".into());
            }
            for param in fields {
                let (key, raw) = param.split_once('=').ok_or("bad form parameter")?;
                if key == "filename" {
                    continue;
                }
                let raw = raw
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .ok_or("unquoted parameter")?;
                if key != "name" || name.replace(raw).is_some() {
                    return Err("invalid part name".into());
                }
            }
        }
        let name = name.ok_or("missing part name")?;
        if !matches!(
            name,
            "certificate" | "certificate_key" | "intermediate_certificate"
        ) || files.get(name).is_some()
        {
            return Err("duplicate or unknown file".into());
        }
        files[name] = json!(value);
    }
    Ok(files)
}

pub(super) fn path(raw: &str) -> bool {
    let path = raw.split('?').next().unwrap_or("");
    (path == "/api" || path.starts_with("/api/")) && path != "/api/monitoring"
}
pub(super) fn parse(
    raw: &str,
    method: &str,
    h: &BTreeMap<String, &str>,
    body: &[u8],
) -> Result<ApiRequest> {
    let (path, params) = raw.split_once('?').unwrap_or((raw, ""));
    let path = path.strip_suffix('/').unwrap_or(path);
    if path.contains("//")
        || !path
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"/-_".contains(&c))
        || raw.contains('#')
    {
        return Err("invalid API path".into());
    }
    let mut query = BTreeMap::new();
    if !params.is_empty() {
        for pair in params.split('&') {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            if query.insert(decode(k, false)?, textarea(v)?).is_some() {
                return Err("duplicate query field".into());
            }
        }
    }
    let header = |key: &str| h.get(key).copied().unwrap_or_default();
    let content_type = header("content-type");
    let payload = if body.is_empty() {
        None
    } else if media_type(content_type).eq_ignore_ascii_case("application/json") {
        Some(serde_json::from_slice(body).unwrap_or(Value::Null))
    } else if media_type(content_type).eq_ignore_ascii_case("multipart/form-data")
        && (path.contains("/certificates/")
            && (path.ends_with("/upload") || path.ends_with("/validate")))
    {
        Some(multipart(content_type, body).unwrap_or(Value::Null))
    } else {
        Some(Value::Null)
    };
    let bearer = header("authorization")
        .split_once(' ')
        .filter(|(k, t)| k.eq_ignore_ascii_case("bearer") && t.len() == 43)
        .map(|(_, v)| v)
        .unwrap_or("");
    Ok(ApiRequest {
        method: method.into(),
        path: path.into(),
        query,
        payload,
        ip: std::net::Ipv4Addr::UNSPECIFIED.into(),
        bearer: bearer.into(),
        password: h.get("x-confirm-password").map(|v| v.to_string()),
        code: header("x-confirm-code").into(),
        soft: true,
        limited: true,
    })
}
fn json_response(reply: &Value) -> Result<String> {
    let status = match reply["status"].as_u64() {
        Some(200) => "200 OK",
        Some(201) => "201 Created",
        Some(401) => "401 Unauthorized",
        Some(403) => "403 Forbidden",
        Some(404) => "404 Not Found",
        Some(405) => "405 Method Not Allowed",
        Some(422) => "422 Unprocessable Content",
        Some(429) => "429 Too Many Requests",
        Some(503) => "503 Service Unavailable",
        _ => return json_response(&error(503)),
    };
    let body = serde_json::to_string(&reply["body"])?;
    Ok(response(status, "", &body).replacen("text/html;", "application/json;", 1))
}
impl Console {
    pub(super) fn api(
        &self,
        hostname: &str,
        cookies: &BTreeMap<String, String>,
        mut req: ApiRequest,
        peer: IpAddr,
        attachment: &mut Vec<u8>,
    ) -> Result<String> {
        let mut state = self.access.lock().map_err(|_| "session unavailable")?;
        let Some(profile) = &state.admin else {
            return Ok(response("404 Not Found", "", ""));
        };
        let cookie = |key: &str| cookies.get(key).map(String::as_str).unwrap_or_default();
        let Some(browser) = profile
            .browser(cookie(COOKIE), cookie(CSRF), peer, false)
            .map(str::to_owned)
        else {
            return Ok(response("404 Not Found", "", ""));
        };
        let now = ysnp::store::managed::now();
        let Some((_white, allowed, delay)) = profile.api_access(hostname, peer, now)? else {
            return json_response(&error(403));
        };
        if !allowed || state.setup.is_some() {
            return Ok(response("404 Not Found", "", ""));
        }
        req.ip = peer;
        req.soft = !allowed;
        let name = req.name().filter(|v| v.len() <= 512).map(str::to_owned);
        let stage = if req.path.ends_with("/2fa") || req.path.contains("/2fa/") {
            Stage::Otp
        } else if req.login() {
            Stage::Password
        } else {
            Stage::Confirmation
        };
        req.limited = state
            .limits
            .wait("admin", peer, name.as_deref(), stage)
            .is_some();
        let reply = match self.perform(&browser, Operation::Api { request: req }) {
            Ok(reply) => reply,
            Err(_) => return json_response(&error(503)),
        };
        if reply["refresh"] == true {
            PROFILE_DIRTY.store(true, Ordering::Release);
        }
        if let Some(ok) = reply["attempt"].as_bool() {
            let accepted = self.managed_attempt(peer, ok, false)?;
            if !accepted {
                state
                    .limits
                    .record_failure("admin", peer, name.as_deref(), stage, delay);
                if ok {
                    return json_response(&error(403));
                }
            } else if let Some(name) = name {
                state.limits.remember_success("admin", peer, &name);
            }
        }
        if let Some(archive) = reply["archive"].as_str() {
            return editor::download(
                attachment,
                reply["name"].as_str().ok_or("no filename")?,
                "application/zip",
                archive,
            );
        }
        json_response(&reply)
    }
}

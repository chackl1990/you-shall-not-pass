use super::*;
use argon2::password_hash::rand_core::{OsRng, RngCore};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use std::net::IpAddr;

const LIMIT: usize = 32768;
pub type Fields = BTreeMap<String, String>;
pub struct Request {
    pub data: Fields,
    pub asset: Option<&'static str>,
    pub prefix: &'static str,
    pub csrf_cookie: Option<String>,
    pub head: bool,
    pub blocks: bool,
}

fn hex(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|c| matches!(c,b'0'..=b'9'|b'a'..=b'f'))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    id: String,
    key: String,
    iv: String,
    data: String,
}
fn sealed(raw: &str) -> bool {
    let Ok(v) = serde_json::from_str::<Envelope>(raw) else {
        return false;
    };
    hex(&v.id, 64)
        && STANDARD.decode(v.key).is_ok_and(|v| v.len() == 44)
        && STANDARD.decode(v.iv).is_ok_and(|v| v.len() == 12)
        && STANDARD
            .decode(v.data)
            .is_ok_and(|v| (17..=LIMIT).contains(&v.len()))
}
fn decode(s: &str) -> Option<String> {
    let mut bytes = s.bytes();
    let mut raw = Vec::with_capacity(s.len());
    while let Some(c) = bytes.next() {
        raw.push(match c {
            b'+' => b' ',
            b'%' => {
                ((bytes.next()? as char).to_digit(16)? * 16
                    + (bytes.next()? as char).to_digit(16)?) as u8
            }
            _ => c,
        });
    }
    let decoded = String::from_utf8(raw).ok()?;
    (!decoded.chars().any(char::is_control)).then_some(decoded)
}

fn form(body: &str) -> Option<Fields> {
    let mut map = Fields::new();
    if body.is_empty() {
        return Some(map);
    }
    for field in body.split('&') {
        let (key, value) = field.split_once('=')?;
        if map.len() >= 11
            || !(1..=32).contains(&key.len())
            || !key.bytes().all(|c| c == b'_' || c.is_ascii_lowercase())
            || map.insert(key.into(), decode(value)?).is_some()
        {
            return None;
        }
    }
    Some(map)
}

fn post(op: &str, values: &mut Fields, prefix: &str, stream: bool) -> Option<()> {
    if values.values().any(String::is_empty) {
        return None;
    }
    let v = |name: &str| values.get(name).map(String::as_str).unwrap_or("");
    let valid = match op {
        "login" | "change" | "verify" => {
            let remember = values.contains_key("remember");
            values
                .keys()
                .all(|k| matches!(k.as_str(), "_form" | "_sealed" | "remember" | "username"))
                && hex(v("_form"), 104)
                && sealed(v("_sealed"))
                && v("username").len() <= 512
                && (op != "verify" || v("username").is_empty())
                && (!remember
                    || op == "login"
                        && !stream
                        && !v("username").is_empty()
                        && v("remember") == "1")
        }
        "challenge" => {
            let stage = v("operation").strip_prefix(prefix)?;
            if values.len() != 2
                || !hex(v("_form"), 104)
                || !matches!(stage, "login" | "verify" | "change")
            {
                return None;
            }
            values.insert("operation".into(), format!("/_gate/{stage}"));
            true
        }
        "logout" => values.is_empty(),
        "account" => values.len() == 1 && v("action") == "signout",
        "stream" => {
            stream
                && match v("action") {
                    "confirm" => values.len() == 1,
                    "start" | "pulse" | "renew" | "pause" | "resume" | "stop" => {
                        values.len() == 2 && hex(v("token"), 64)
                    }
                    _ => false,
                }
        }
        _ => false,
    };
    valid.then_some(())
}

pub enum Incoming {
    Form(Request, String),
    Reply(String),
}

pub fn parse(input: &mut impl Read) -> Option<Incoming> {
    let mut n = 0usize;
    for _ in 0..6 {
        let mut b = [0];
        input.read_exact(&mut b).ok()?;
        if b[0] == b':' {
            break;
        }
        if !b[0].is_ascii_digit() {
            return None;
        }
        n = n * 10 + usize::from(b[0] - b'0');
        if !(1..=LIMIT).contains(&n) {
            return None;
        }
    }
    let mut header = vec![0; n + 1];
    input.read_exact(&mut header).ok()?;
    let raw = std::str::from_utf8(&header).ok()?.strip_suffix("\0,")?;
    let mut fields = BTreeMap::new();
    let mut parts = raw.split('\0');
    while let Some(key) = parts.next() {
        let value = parts.next()?;
        if (fields.is_empty() && key != "CONTENT_LENGTH")
            || fields.len() >= 20
            || value.contains(['\n', '\r'])
            || fields.insert(key, value).is_some()
        {
            return None;
        }
    }
    let f = |name: &str| fields.get(name).copied().unwrap_or("");
    // Only the internal reply location supplies this parameter. Angie
    // retains the original CONTENT_LENGTH even with request bodies off.
    if let Some(id) = fields.get("GATE_REPLY") {
        return (fields.len() == 3 && f("SCGI") == "1" && hex(id, 32))
            .then(|| Incoming::Reply((*id).into()));
    }
    let len = f("CONTENT_LENGTH");
    if len.len() > 19 || !len.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let size = len.parse::<usize>().ok()?;
    let method = f("METHOD");
    let submit = method == "POST";
    if size > LIMIT
        || !matches!(method, "POST" | "HEAD" | "GET")
        || (!submit && size != 0)
        || f("SCGI") != "1"
        || f("GATE_CHECK") != "0"
        || f("SCHEME") != "https"
    {
        return None;
    }
    let (kind, id) = f("GATE_SCOPE").split_once(':')?;
    if !matches!(kind, "hosts" | "streams")
        || id.starts_with('0')
        || id.len() > 19
        || !id.bytes().all(|b| b.is_ascii_digit())
        || id.is_empty()
    {
        return None;
    }
    let scope = f("GATE_SCOPE");
    let stream = kind == "streams";
    let mut data = Fields::from([("scope".into(), scope.into())]);
    for (field, key) in [("GATE_IP", "peer"), ("REAL_IP", "real"), ("CF_IP", "cf")] {
        let ip = f(field);
        if key != "peer" && ip.is_empty() {
            continue;
        }
        ip.parse::<IpAddr>().ok()?;
        data.insert(key.into(), ip.into());
    }
    let xff = f("XFF");
    if !xff.is_empty() {
        if xff.len() > 2048
            || xff
                .split(',')
                .any(|ip| ip.trim_matches([' ', '\t']).parse::<IpAddr>().is_err())
        {
            return None;
        }
        data.insert("xff".into(), xff.into());
    }
    let path = f("PATH_INFO");
    let outer = path.starts_with("/_access/");
    let prefix = if outer { "/_access/" } else { "/_gate/" };
    let op = path.strip_prefix(prefix)?;
    let csrf_name = if outer {
        "__Host-nrg_access"
    } else {
        "__Host-csrf"
    };
    let session_name = session_name(scope);
    let mut csrf = None;
    for part in f("COOKIE").split([';', ',']) {
        let Some((key, value)) = part.trim().split_once('=') else {
            continue;
        };
        if key == csrf_name && csrf.replace(value).is_some() {
            return None;
        }
        if key == session_name
            && (value.len() != 43
                || !value
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
                || data.insert("session".into(), value.into()).is_some())
        {
            return None;
        }
    }
    let asset = match op {
        "form.css" => Some("form.css"),
        "form.js" => Some("form.js"),
        "auth.js" => Some("auth.js"),
        "stream.js" if stream => Some("stream.js"),
        "login" | "change" | "verify" | "account" => None,
        "stream" if stream => None,
        "challenge" | "logout" if submit => None,
        _ => return None,
    };
    let mut csrf_cookie = None;
    if let Some(name) = asset {
        if submit {
            return None;
        }
        data.insert(
            "op".into(),
            if name == "stream.js" {
                "stream_asset"
            } else {
                "asset"
            }
            .into(),
        );
    } else {
        data.insert("op".into(), op.into());
        data.insert("submit".into(), if submit { "1" } else { "0" }.into());
        let csrf = match csrf.filter(|s| hex(s, 64)) {
            Some(csrf) => csrf.to_owned(),
            None if submit => return None,
            None => {
                let mut nonce = [0u8; 32];
                OsRng.try_fill_bytes(&mut nonce).ok()?;
                let csrf = nonce.iter().map(|b| format!("{b:02x}")).collect::<String>();
                csrf_cookie = Some(format!(
                    "{csrf_name}={csrf}; path=/; secure; httponly; samesite=strict"
                ));
                csrf
            }
        };
        if submit {
            let origin = f("ORIGIN").to_ascii_lowercase();
            let host = f("HOST").to_ascii_lowercase();
            let endpoint = host.strip_suffix(":443").unwrap_or(&host);
            if endpoint.is_empty()
                || !endpoint
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b".-_:[]".contains(&c))
                || (!origin.is_empty()
                    && origin.strip_suffix(":443").unwrap_or(&origin)
                        != format!("https://{endpoint}"))
                || !f("HAS_QUERY").is_empty()
                || !f("CONTENT_TYPE")
                    .split(';')
                    .next()?
                    .trim()
                    .eq_ignore_ascii_case("application/x-www-form-urlencoded")
            {
                return None;
            }
            let mut raw = vec![0; size];
            input.read_exact(&mut raw).ok()?;
            let mut values = form(std::str::from_utf8(&raw).ok()?)?;
            let token = values.remove("_csrf");
            if token.as_ref().is_some_and(|s| s != &csrf)
                || (if f("CSRF").is_empty() {
                    token.as_deref()?
                } else {
                    f("CSRF")
                }) != csrf
            {
                return None;
            }
            post(op, &mut values, prefix, stream)?;
            data.extend(values);
        }
        data.insert("csrf".into(), csrf);
    }
    Some(Incoming::Form(
        Request {
            data,
            asset,
            prefix,
            csrf_cookie,
            head: method == "HEAD",
            blocks: f("GATE_BLOCKS") == "1",
        },
        f("GATE_REQUEST_ID").into(),
    ))
}

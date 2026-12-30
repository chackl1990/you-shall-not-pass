// Local preview console. No general HTTP router, forwarded identities, remote
// sessions or filesystem access outside the private console lock database.
#[path = "admin.rs"]
pub(crate) mod admin;
#[path = "api.rs"]
mod api;
#[path = "backups.rs"]
mod backups;
#[path = "certificate.rs"]
mod certificate;
#[path = "diagnostics.rs"]
mod diagnostics;
#[path = "editor.rs"]
mod editor;
#[path = "logs.rs"]
mod logs;
#[path = "records.rs"]
mod records;
#[path = "report.rs"]
mod report;
use super::{
    migration,
    operations::{self, Operation},
    ui,
};
use serde_json::{Value, json};
#[path = "setup.rs"]
mod setup;
#[path = "updates.rs"]
mod updates;
use argon2::password_hash::rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::TcpListener,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::net::{UnixListener, UnixStream},
    },
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use ysnp::{
    Result,
    throttle::{FailureReplies, FormLimits, Stage},
};

const SOCKET: &str = "/run/ysnp-management/token.sock";
const COOKIE: &str = "__Host-ysnp_updates";
const CSRF: &str = "__Host-ysnp_csrf";
const CODE_TTL: Duration = Duration::from_secs(600);
const SESSION_TTL: Duration = Duration::from_secs(900);
fn random() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    format!("{:x}", Sha256::digest(bytes))
}
fn valid(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit())
}
fn equal(a: &str, b: &str) -> bool {
    valid(a) && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

#[derive(Default)]
struct Access {
    admin: Option<admin::Profile>,
    setup: Option<ysnp::envelopes::Forms>,
    limits: FormLimits,
    code: Option<([u8; 32], Instant)>,
    session: Option<(String, String, Instant)>,
}
impl Access {
    fn issue(&mut self) -> String {
        let token = if self.setup.is_some() {
            use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
            let mut secret = [0u8; 32];
            OsRng.fill_bytes(&mut secret);
            URL_SAFE_NO_PAD.encode(secret)
        } else {
            random()
        };
        self.code = Some((Sha256::digest(token.as_bytes()).into(), Instant::now()));
        token
    }
    fn consume(&mut self, value: &str) -> bool {
        if !valid(value) && !(self.setup.is_some() && setup_value(value)) {
            return false;
        }
        let hash: [u8; 32] = Sha256::digest(value.as_bytes()).into();
        let ok = self
            .code
            .as_ref()
            .is_some_and(|(key, start)| start.elapsed() < CODE_TTL && bool::from(key.ct_eq(&hash)));
        if ok {
            self.code = None;
        }
        ok
    }
    fn signed_in(&self, cookie: &str, csrf: &str) -> bool {
        self.session.as_ref().is_some_and(|(id, nonce, start)| {
            start.elapsed() < SESSION_TTL && equal(cookie, id) && equal(nonce, csrf)
        })
    }
}
fn setup_value(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}
pub(super) fn token(setup: bool) -> Result<()> {
    // The operator CLI defaults to root in Docker, but the management tmpfs
    // is private to UID 110. Join that identity instead of granting DAC override.
    if unsafe { libc::geteuid() } == 0
        && unsafe {
            libc::setgroups(0, std::ptr::null()) != 0
                || libc::setresgid(110, 110, 110) != 0
                || libc::setresuid(110, 110, 110) != 0
        }
    {
        return Err("cannot select console identity".into());
    }
    // This CLI only needs its terminal and the existing Unix socket.
    ysnp::isolation::landlock(&[])?;
    let mut s = UnixStream::connect(SOCKET)?;
    s.write_all(if setup { b"S" } else { b"T" })?;
    s.shutdown(std::net::Shutdown::Write)?;
    s.set_read_timeout(Some(Duration::from_secs(3)))?;
    let mut buf = String::new();
    s.take(65).read_to_string(&mut buf)?;
    if !(setup_value(&buf) || !setup && valid(&buf)) {
        return Err(
            "Token unavailable. Check that the service is running and setup is pending.".into(),
        );
    }
    if setup_value(&buf) {
        eprintln!("Setup token valid for 10 minutes. Any previous token is now invalid.");
    }
    println!("{buf}");
    Ok(())
}
fn tokens(listener: UnixListener, state: Arc<Mutex<Access>>) {
    for mut stream in listener.incoming().flatten() {
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of_val(&cred) as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        } == 0
            && matches!(cred.uid, 0 | 110)
        {
            let mut mode = [0u8; 1];
            if stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .is_err()
                || stream.read_exact(&mut mode).is_err()
            {
                continue;
            }
            let Ok(mut auth) = state.lock() else { continue };
            if auth.setup.is_none()
                && (mode == *b"S" || auth.admin.as_ref().is_some_and(|p| p.managed))
                || !matches!(mode[0], b'S' | b'T')
            {
                continue;
            }
            let code = auth.issue();
            drop(auth);
            let _ = stream.write_all(code.as_bytes());
        }
    }
}

struct Request {
    head: bool,
    visitor: Option<std::net::IpAddr>,
    forwarded: Option<String>,
    real_ip: Option<String>,
    api: Option<ysnp::api::Request>,
    hostname: String,
    parent: Option<i64>,
    path: String,
    before: i64,
    post: bool,
    unchanged: bool,
    cookies: BTreeMap<String, String>,
    form: BTreeMap<String, String>,
}
fn textarea(s: &str) -> Result<String> {
    let mut bytes = Vec::with_capacity(s.len());
    let mut seq = s.bytes();
    while let Some(c) = seq.next() {
        let c = match c {
            b'%' => {
                let b = [
                    seq.next().ok_or("short escape")?,
                    seq.next().ok_or("short escape")?,
                ];
                if !b.iter().all(u8::is_ascii_hexdigit) {
                    return Err("invalid escape".into());
                }
                u8::from_str_radix(std::str::from_utf8(&b)?, 16)?
            }
            b'+' => b' ',
            n => n,
        };
        if c.is_ascii_control() && !matches!(c, b'\r' | b'\n' | b'\t') {
            return Err("invalid text".into());
        }
        bytes.push(c);
    }
    Ok(String::from_utf8(bytes)?.replace("\r\n", "\n"))
}
fn decode(s: &str, credential: bool) -> Result<String> {
    let mut out = Vec::with_capacity(s.len());
    let mut b = s.bytes();
    while let Some(c) = b.next() {
        let c = if c == b'%' {
            let pair = [
                b.next().ok_or("short escape")?,
                b.next().ok_or("short escape")?,
            ];
            if !pair.iter().all(u8::is_ascii_hexdigit) {
                return Err("invalid escape".into());
            }
            u8::from_str_radix(std::str::from_utf8(&pair)?, 16)?
        } else {
            if c == b'+' {
                return Err("unexpected space".into());
            }
            c
        };
        if c.is_ascii_control()
            || (!credential && !c.is_ascii_alphanumeric() && !b"-_.+".contains(&c))
        {
            return Err("invalid form value".into());
        }
        out.push(c);
    }
    Ok(String::from_utf8(out)?)
}
fn record_id(value: &str) -> Result<i64> {
    let n: i64 = value.parse()?;
    if n < 1 || n.to_string() != value {
        return Err("invalid id".into());
    }
    Ok(n)
}

#[cfg(test)]
fn request(input: &mut impl Read) -> Result<Request> {
    request_for(input, false)
}
fn request_for(input: &mut impl Read, managed: bool) -> Result<Request> {
    let mut bytes = [0u8; 8192];
    let mut used = 0;
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let header_end = loop {
        let n = input.read(&mut bytes[used..])?;
        if n == 0 {
            return Err("missing headers".into());
        }
        used += n;
        if let Some(i) = bytes[..used].windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let mut req = httparse::Request::new(&mut headers);
    if !req.parse(&bytes[..header_end])?.is_complete() || req.version != Some(1) {
        return Err("invalid request".into());
    }
    let head = req.method == Some("HEAD");
    if head {
        req.method = Some("GET");
    }
    let raw_path = req.path.ok_or("path")?;
    let raw_path = match raw_path {
        "/_gate/account" | "/_gate/change" => "/account",
        "/_gate/logout" => "/logout",
        p => p,
    };
    // Preserve bookmarks emitted by the management dashboard and the import review.
    let raw_path = if managed && req.method == Some("GET") {
        raw_path
            .strip_suffix("?saved=1")
            .or_else(|| {
                raw_path
                    .strip_suffix("?log=1")
                    .filter(|p| *p != "/certificates")
            })
            .filter(|p| {
                matches!(
                    *p,
                    "/certificates" | "/monitoring" | "/backups" | "/settings"
                ) || raw_path.ends_with("?saved=1") && records::parse(p).is_ok_and(|v| v.is_some())
                    || p.strip_prefix("/certificates/")
                        .is_some_and(|id| record_id(id).is_ok())
            })
            .unwrap_or(raw_path)
    } else {
        raw_path
    };
    let is_api = managed && api::path(raw_path);
    let mut filters = BTreeMap::new();
    let mut parent = None;
    let (path, before) = if is_api || managed && diagnostics::path(raw_path) {
        (raw_path.to_owned(), i64::MAX)
    } else if managed
        && req.method == Some("GET")
        && let Some((base @ ("/" | "/monitoring/history"), period @ ("day" | "week"))) =
            raw_path.split_once("?period=")
    {
        filters.insert("period".into(), period.into());
        (base.to_owned(), i64::MAX)
    } else if managed && req.method == Some("GET") && raw_path == "/certificates?log=1" {
        filters.insert("log".into(), "1".into());
        ("/certificates".into(), i64::MAX)
    } else if managed && req.method == Some("GET") && raw_path == "/certificates?diagnostics=1" {
        ("/certificates".into(), i64::MAX)
    } else if managed
        && req.method == Some("GET")
        && let Some(s) = raw_path
            .strip_prefix("/certificates/")
            .filter(|s| !s.starts_with("new?plan="))
    {
        match s {
            "new" => {
                filters.insert("action".into(), "new".into());
            }
            "ca.pem" => {
                filters.insert("action".into(), "ca".into());
            }
            _ => {
                filters.insert("id".into(), record_id(s)?.to_string());
            }
        }
        ("/certificates".into(), i64::MAX)
    } else if managed
        && req.method == Some("POST")
        && let Some(action) = match raw_path {
            "/certificates/requests" => Some("requests"),
            "/certificates/check" => Some("check"),
            "/certificates/threshold" => Some("divisor"),
            _ => None,
        }
    {
        filters.insert("action".into(), action.into());
        ("/certificates".into(), i64::MAX)
    } else if managed
        && req.method == Some("POST")
        && matches!(raw_path, "/monitoring/allow" | "/monitoring/collection")
    {
        filters.insert(
            "action".into(),
            if raw_path.ends_with("/allow") {
                "access"
            } else {
                "collection"
            }
            .into(),
        );
        ("/monitoring".into(), i64::MAX)
    } else if managed
        && req.method == Some("GET")
        && let Some(plan) = raw_path
            .strip_prefix("/certificates?plan=")
            .or_else(|| raw_path.strip_prefix("/certificates/new?plan="))
    {
        let key = record_id(plan)?;
        filters.insert("plan".into(), key.to_string());
        filters.insert("action".into(), "new".into());
        ("/certificates".into(), i64::MAX)
    } else if managed && req.method == Some("GET") && raw_path.starts_with("/backups?restore=") {
        let key = raw_path.trim_start_matches("/backups?restore=");
        if key.is_empty()
            || key.len() > 80
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
        {
            return Err("invalid snapshot".into());
        }
        filters.insert("restore".into(), key.into());
        ("/backups".into(), i64::MAX)
    } else if managed
        && req.method == Some("GET")
        && raw_path.starts_with("/logs?")
        && !raw_path.starts_with("/logs?before=")
    {
        filters = logs::query(&raw_path[6..])?;
        ("/logs".into(), i64::MAX)
    } else if req.method == Some("GET")
        && let Some((base, id, list)) = records::parse(raw_path)?
    {
        parent = list;
        (base, id)
    } else {
        match raw_path.split_once("?before=") {
            Some((base @ ("/locks" | "/logs"), cursor)) if req.method == Some("GET") => {
                (base.to_owned(), record_id(cursor)?)
            }
            _ if req.method == Some("GET") && raw_path.starts_with("/migration?report=") => (
                "/migration".into(),
                record_id(
                    raw_path
                        .strip_prefix("/migration?report=")
                        .ok_or("report")?,
                )?,
            ),
            _ => (raw_path.to_owned(), i64::MAX),
        }
    };
    let post = match (req.method, path.as_str()) {
        (Some(method @ ("GET" | "POST" | "PUT" | "DELETE")), _) if is_api => method != "GET",
        (
            Some("GET"),
            "/monitoring"
            | "/monitoring/live"
            | "/monitoring/history"
            | "/monitoring/history?days=7",
        ) if managed => false,
        (Some(m @ ("GET" | "POST")), route) if managed && diagnostics::path(route) => m == "POST",
        (Some("GET"), "/backups" | "/updates/status" | "/metrics") if managed => false,
        (Some("POST"), "/monitoring" | "/backups" | "/resource-confirmation") if managed => true,
        (Some("GET"), "/account") => false,
        (Some("POST"), "/account") => true,
        (
            Some("GET"),
            "/" | "/hosts" | "/streams" | "/certificates" | "/logs" | "/locks" | "/updates"
            | "/inventory" | "/compatibility" | "/dns-providers" | "/migration" | "/_gate/setup"
            | "/login" | "/_gate/login" | "/_gate/verify" | "/api/monitoring",
        ) => false,
        (Some("GET"), asset)
            if static_content(asset).is_some() || records::kind(asset).is_some() =>
        {
            false
        }
        (Some("POST"), route) if records::kind(route).is_some() => true,
        (
            Some("POST"),
            "/login" | "/login/challenge" | "/_gate/verify" | "/_gate/setup" | "/migration"
            | "/logout" | "/locks" | "/updates" | "/dns-providers" | "/certificates",
        ) => true,
        _ => return Err("unknown request".into()),
    };
    let mut h = BTreeMap::new();
    for field in req.headers.iter() {
        let key = field.name.to_ascii_lowercase();
        if key == "transfer-encoding" || h.insert(key, std::str::from_utf8(field.value)?).is_some()
        {
            return Err("unsupported framing".into());
        }
    }
    let host = *h.get("host").ok_or("host")?;
    let authority = host.parse::<ureq::http::uri::Authority>()?;
    let hostname = authority
        .host()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if host.contains('@')
        || !ysnp::management::valid_host(&hostname, false)
        || (authority.port().is_some() && authority.port_u16().is_none_or(|n| n == 0))
        || !managed && !matches!(host, "127.0.0.1:8181" | "localhost:8181")
    {
        return Err("untrusted host".into());
    }
    let length = h.get("content-length").copied().unwrap_or("0");
    if !length.bytes().all(|c| c.is_ascii_digit()) {
        return Err("invalid length".into());
    }
    let length = length.parse::<usize>()?;
    let credentials = matches!(
        path.as_str(),
        "/login" | "/login/challenge" | "/_gate/verify" | "/_gate/setup" | "/account"
    );
    let content_type = h.get("content-type").copied().unwrap_or_default();
    let form_type = content_type.eq_ignore_ascii_case("application/x-www-form-urlencoded")
        || content_type.eq_ignore_ascii_case("application/x-www-form-urlencoded;charset=UTF-8")
        || content_type.eq_ignore_ascii_case("application/x-www-form-urlencoded; charset=UTF-8");
    if length
        > (if is_api {
            1048576
        } else if path == "/dns-providers" {
            3 * ysnp::dns::MAX_DEFINITION + 8192
        } else if ysnp::envelopes::editor(&path) && managed
            || managed && (diagnostics::path(&path) || path == "/resource-confirmation")
            || path == "/certificates"
            || records::kind(&path).is_some()
        {
            ysnp::OPERATION_LIMIT
        } else if credentials {
            32768
        } else {
            1024
        })
        || used - header_end > length
        || (!post && length != 0)
        || (is_api
            && h.get("origin")
                .is_some_and(|s| *s != format!("https://{host}")))
        || (post
            && !is_api
            && (h.get("origin").copied() != Some(format!("https://{host}").as_str()) || !form_type))
    {
        return Err("invalid request origin or length".into());
    }
    let visitor = h
        .get("x-gate-visitor")
        .and_then(|v| ysnp::access::address(v).ok());
    let forwarded = h.get("x-forwarded-for").map(|v| v.to_string());
    let real_ip = h.get("x-real-ip").map(|v| v.to_string());
    let mut cookies = BTreeMap::new();
    if !is_api && let Some(cookie) = h.get("cookie") {
        for pair in cookie.split(';') {
            let (name, value) = pair.trim().split_once('=').ok_or("cookie")?;
            if matches!(name, COOKIE | CSRF)
                && (!valid(value) || cookies.insert(name.into(), value.into()).is_some())
            {
                return Err("invalid cookie".into());
            }
        }
    }
    let mut body = vec![0; length];
    body[..used - header_end].copy_from_slice(&bytes[header_end..used]);
    input.read_exact(&mut body[used - header_end..])?;
    let mut form = filters;
    if is_api {
        let api = api::parse(raw_path, req.method.ok_or("missing method")?, &h, &body)?;
        body.fill(0);
        return Ok(Request {
            head,
            unchanged: false,
            visitor,
            forwarded,
            real_ip,
            api: Some(api),
            hostname,
            parent,
            post,
            path,
            before,
            cookies,
            form,
        });
    }
    if post {
        for field in std::str::from_utf8(&body)?.split('&') {
            let (k, v) = field.split_once('=').ok_or("malformed form")?;
            let k = match (raw_path, k) {
                ("/certificates/threshold", "renewal_divisor") => "fraction",
                ("/monitoring/allow", "metrics_allow_ids[]" | "metrics_allow_ids%5B%5D") => {
                    "metrics_allow_ids"
                }
                _ => k,
            };
            if managed && diagnostics::path(&path) && k != "_csrf" {
                if !diagnostics::allowed(&path, k) || form.insert(k.into(), textarea(v)?).is_some()
                {
                    return Err("unexpected diagnostic field".into());
                }
                continue;
            }
            if path == "/monitoring" && k == "metrics_allow_ids" {
                records::insert(&mut form, k, decode(v, false)?)?;
                continue;
            }
            if (records::kind(&path).is_some() || path == "/resource-confirmation") && k != "_csrf"
            {
                if !records::allowed(&path, k) {
                    return Err("unknown input".into());
                }
                records::insert(&mut form, k, textarea(v)?)?;
                continue;
            }
            let allowed = k == "_csrf"
                || match path.as_str() {
                    "/login" => {
                        matches!(k, "token" | "_sealed" | "_form" | "username" | "remember")
                    }
                    "/login/challenge" => matches!(k, "operation" | "_form"),
                    "/account" => matches!(k, "action" | "_form" | "_sealed"),
                    "/_gate/verify" => matches!(k, "_sealed" | "_form"),
                    "/_gate/setup" => {
                        matches!(k, "username" | "timezone" | "_sealed" | "_form" | "totp")
                    }
                    "/dns-providers" => {
                        matches!(
                            k,
                            "action" | "slug" | "revision" | "definition" | "_form" | "_sealed"
                        )
                    }
                    "/certificates" => certificate::allowed(k),
                    "/monitoring" => report::allowed(k),
                    "/backups" => backups::allowed(k),
                    "/migration" => matches!(
                        k,
                        "action"
                            | "snapshot"
                            | "confirm"
                            | "_form"
                            | "_sealed"
                            | "report"
                            | "plan"
                            | "certificate"
                    ),
                    "/locks" => matches!(k, "lock_id" | "confirm"),
                    "/updates" if managed => matches!(
                        k,
                        "action"
                            | "source"
                            | "tag"
                            | "sha"
                            | "version"
                            | "interval_hours"
                            | "_sealed"
                            | "_form"
                    ),
                    "/updates" => matches!(k, "action" | "channel" | "tag" | "confirm"),
                    _ => false,
                };
            if !allowed
                || form
                    .insert(
                        k.into(),
                        if matches!(
                            path.as_str(),
                            "/certificates"
                                | "/dns-providers"
                                | "/monitoring"
                                | "/backups"
                                | "/migration"
                                | "/updates"
                        ) {
                            textarea(v)?
                        } else {
                            decode(v, credentials)?
                        },
                    )
                    .is_some()
            {
                return Err("unknown or duplicate field".into());
            }
        }
    }
    if let Some(token) = h.get("x-csrf-token") {
        if path != "/login/challenge"
            || !post
            || !valid(token)
            || form.insert("_csrf".into(), token.to_string()).is_some()
        {
            return Err("unexpected CSRF header".into());
        }
    }
    let unchanged = !post
        && h.get("if-none-match")
            .is_some_and(|tag| static_content(&path).is_some_and(|(_, _, digest)| *tag == digest));
    Ok(Request {
        head,
        unchanged,
        visitor,
        forwarded,
        real_ip,
        api: None,
        hostname,
        parent,
        post,
        path,
        before,
        cookies,
        form,
    })
}

struct Console {
    last_probe: Mutex<Option<Value>>,
    locks: Mutex<super::locks::Locks>,
    access: Arc<Mutex<Access>>,
    control: Mutex<UnixStream>,
    batch: Mutex<UnixStream>,
}
// Embedded, allowlisted assets only. No path is constructed from a request.
fn static_content(path: &str) -> Option<(&'static str, &'static str, &'static str)> {
    macro_rules! public {
        ($file:literal) => {
            include_str!(concat!("../../../../app/public/", $file))
        };
    }
    macro_rules! asset {
        ($kind:literal, $text:expr) => {{
            static TAG: std::sync::OnceLock<String> = std::sync::OnceLock::new();
            let text: &'static str = $text;
            let tag = TAG.get_or_init(|| format!(r#""{:x}""#, Sha256::digest(text.as_bytes())));
            Some(($kind, text, tag.as_str()))
        }};
    }
    match path {
        "/login/form.css" => asset!("text/css", public!("form.css")),
        "/_gate/access.js" => asset!("text/javascript", public!("access.js")),
        "/_gate/locations.js" => asset!("text/javascript", public!("locations.js")),
        "/_gate/locations.css" => asset!("text/css", public!("locations.css")),
        "/_gate/certificates.js" => asset!("text/javascript", public!("certificates.js")),
        "/login/auth.js" => asset!("text/javascript", public!("auth.js")),
        "/_gate/tabler.min.css" => asset!("text/css", public!("tabler.min.css")),
        "/_gate/gate.css" => asset!("text/css", public!("gate.css")),
        "/_gate/tabler.min.js" => asset!("text/javascript", public!("tabler.min.js")),
        "/_gate/diagnostics.js" => asset!("text/javascript", include_str!("diagnostics.js")),
        "/_gate/monitoring.js" => asset!("text/javascript", public!("monitoring.js")),
        "/_gate/monitoring.css" => asset!("text/css", public!("monitoring.css")),
        "/_gate/choices.css" => asset!("text/css", include_str!("choices.css")),
        "/_gate/choices.js" => asset!("text/javascript", include_str!("choices.js")),
        "/_gate/forms.js" => asset!("text/javascript", include_str!("forms.js")),
        "/_gate/gate.js" => asset!("text/javascript", include_str!("workspace.js")),
        "/_gate/mark.svg" => asset!("image/svg+xml", public!("mark.svg")),
        "/_gate/icon.svg" => asset!("image/svg+xml", public!("icon.svg")),
        _ => None,
    }
}
fn response(status: &str, headers: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nConnection: close\r\nCache-Control: no-store\r\nContent-Type: text/html; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: same-origin\r\nContent-Security-Policy: default-src 'none'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'\r\n{headers}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
}
fn cookie(name: &str, value: &str) -> String {
    let ttl = if value.is_empty() {
        0
    } else {
        SESSION_TTL.as_secs()
    };
    format!(
        "Set-Cookie: {name}={value}; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age={ttl}\r\n"
    )
}
impl Console {
    fn managed_attempt(&self, ip: std::net::IpAddr, verified: bool, setup: bool) -> Result<bool> {
        let result = self.perform(
            "",
            Operation::Attempt {
                ip,
                verified,
                setup,
            },
        )?;
        if result["locked"] == true {
            PROFILE_DIRTY.store(true, Ordering::Release);
        }
        result["ok"]
            .as_bool()
            .ok_or_else(|| "credential decision unavailable".into())
    }
    fn call(&self, args: &[&str]) -> Result<String> {
        let msg = serde_json::to_vec(args)?;
        if msg.len() > 512 {
            return Err("invalid message".into());
        }
        let limit = if args == ["compatibility"] {
            192 * 1024
        } else if args == ["details"] {
            16384
        } else if args == ["inventory"] {
            96 * 1024
        } else {
            2048
        };
        self.exchange(
            msg,
            limit,
            matches!(
                args,
                [
                    "stage"
                        | "check"
                        | "inventory"
                        | "compatibility"
                        | "configure"
                        | "angie"
                        | "restart",
                    ..
                ]
            ),
        )
    }

    fn perform(&self, actor: &str, operation: Operation) -> Result<Value> {
        let batch = matches!(
            &operation,
            Operation::Diagnostic {
                command: ysnp::diagnostics::Command::Upstream { .. }
                    | ysnp::diagnostics::Command::Http01 { .. }
            } | Operation::Backup { .. }
                | Operation::Preview
                | Operation::Import { .. }
        );
        let msg = serde_json::to_vec(&operations::Request {
            actor: actor.into(),
            operation,
        })?;
        if msg.len() > ysnp::OPERATION_LIMIT {
            return Err("operation too large".into());
        }
        let result = self.exchange(msg, ysnp::REPLY_LIMIT, batch)?;
        Ok(serde_json::from_str(&result)?)
    }

    fn exchange(&self, mut msg: Vec<u8>, limit: usize, batch: bool) -> Result<String> {
        let mut s = if batch {
            self.batch.try_lock().map_err(|_| "busy")?
        } else {
            self.control.lock().map_err(|_| "busy")?
        };
        let frame = (|| -> Result<String> {
            s.write_all(&(msg.len() as u32).to_be_bytes())?;
            s.write_all(&msg)?;
            let mut size = [0; 4];
            s.read_exact(&mut size)?;
            let n = u32::from_be_bytes(size) as usize;
            if !(1..=limit).contains(&n) {
                return Err("control reply too large".into());
            }
            let mut out = vec![0; n];
            s.read_exact(&mut out)?;
            Ok(String::from_utf8(out)?)
        })();
        msg.fill(0);
        // Never allow a partial or late reply to become the next user's
        // reply. Closing this private link lets PID 1 retire the broker.
        if frame.is_err() {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
        frame
    }
    #[cfg(test)]
    fn handle(&self, r: Request, peer: std::net::IpAddr) -> Result<String> {
        self.respond(r, peer, &mut Vec::new())
    }
    fn respond(
        &self,
        r: Request,
        peer: std::net::IpAddr,
        attachment: &mut Vec<u8>,
    ) -> Result<String> {
        let head = r.head;
        let mut reply = match self.dispatch(r, peer, attachment) {
            Err(error) => {
                let denial = error.downcast::<editor::Denied>()?;
                attachment.fill(0);
                attachment.clear();
                denial.reply()
            }
            Ok(result) => result,
        };
        if head && !reply.is_empty() {
            let end = reply.find("\r\n\r\n").ok_or("missing response headers")? + 4;
            reply.truncate(end);
            attachment.fill(0);
            attachment.clear();
        }
        Ok(reply)
    }

    fn dispatch(
        &self,
        r: Request,
        peer: std::net::IpAddr,
        attachment: &mut Vec<u8>,
    ) -> Result<String> {
        if PROFILE_DIRTY.load(Ordering::Acquire) {
            return Err("profile changed".into());
        }
        // The dashboard listener is never an alternate metrics endpoint.
        if r.path == "/metrics" {
            return Ok(response("404 Not Found", "", ""));
        }
        let connected = peer.to_canonical();
        let mut peer = connected;
        if let Some(profile) = &self.access.lock().map_err(|_| "session unavailable")?.admin {
            if r.forwarded.is_some() || r.real_ip.is_some() {
                peer = profile.client_ip(peer, r.forwarded.as_deref(), r.real_ip.as_deref())?;
            }
            if let Some(reply) = profile.network_response(peer)? {
                return Ok(reply);
            }
        }
        if let Some(req) = r.api {
            return self.api(&r.hostname, req, peer, attachment);
        }
        let get = |name: &str| r.form.get(name).map(String::as_str).unwrap_or("");
        let id = r.cookies.get(COOKIE).map(String::as_str).unwrap_or("");
        let csrf = r.cookies.get(CSRF).map(String::as_str).unwrap_or("");
        if r.post && !equal(csrf, get("_csrf")) {
            return Err("csrf".into());
        }
        let mut state = self.access.lock().map_err(|_| "session unavailable")?;
        let public_asset = matches!(r.path.as_str(), "/login/form.css" | "/login/auth.js")
            || state.setup.is_some()
                && matches!(r.path.as_str(), "/_gate/choices.css" | "/_gate/choices.js");
        if state.setup.is_some() && r.path == "/monitoring/live" {
            return Ok(response("403 Forbidden", "", ""));
        }
        if state.setup.is_some() && !public_asset {
            return self.initial_setup(&mut state, &r, peer);
        }
        let preview = state.admin.is_none();
        let Access { admin, limits, .. } = &mut *state;
        let administrator = if !public_asset && let Some(profile) = admin {
            let mut store = self.locks.lock().map_err(|_| "lock database unavailable")?;
            match profile.route(&r, peer, limits, &mut store, self)? {
                admin::Outcome::Reply(text) => return Ok(text),
                admin::Outcome::Signed(user) => Some(user),
            }
        } else {
            None
        };
        let signed = administrator.is_some() || (preview && state.signed_in(id, csrf));
        if let Some((kind, content, tag)) = static_content(&r.path) {
            if !public_asset && !signed {
                return Ok(response("404 Not Found", "", ""));
            }
            // The console and its embedded editors must be from the same
            // revision immediately after a service or container update.
            if !public_asset && r.unchanged {
                return Ok(format!(
                    "HTTP/1.1 304 Not Modified\r\nConnection: close\r\nCache-Control: private, no-cache\r\nETag: {tag}\r\n\r\n"
                ));
            }
            let cache = if public_asset {
                "no-store".to_string()
            } else {
                format!("private, no-cache\r\nETag: {tag}")
            };
            return Ok(format!(
                "HTTP/1.1 200 OK\r\nConnection: close\r\nCache-Control: {cache}\r\nContent-Type: {kind}; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\nContent-Length: {}\r\n\r\n{content}",
                content.len()
            ));
        }
        if preview && matches!(r.path.as_str(), "/login/challenge" | "/_gate/verify") {
            return Ok(response("403 Forbidden", "", ""));
        }
        if let Some(actor) = administrator.as_ref() {
            let manager = !actor.admin;
            if manager
                && !matches!(
                    r.path.as_str(),
                    "/" | "/hosts"
                        | "/streams"
                        | "/locks"
                        | "/security"
                        | "/resource-confirmation"
                        | "/logs"
                        | "/account"
                        | "/monitoring/live"
                        | "/monitoring/history"
                        | "/monitoring/history?days=7"
                )
            {
                return Ok(response("403 Forbidden", "", ""));
            }
            if actor.managed {
                if r.path == "/monitoring/live" {
                    drop(state);
                    let access = self.perform(&actor.name, Operation::Live)?;
                    if access["disabled"] == true {
                        return Ok(response("404 Not Found", "", ""));
                    }
                    if access.get("error").is_some() || access["admin"] != actor.admin {
                        return Ok(response("403 Forbidden", "", ""));
                    }
                    let sample: Value = serde_json::from_str(&super::monitoring::dashboard())?;
                    if !sample["at"].is_number() {
                        return Ok(response("503 Service Unavailable", "", ""));
                    }
                    let mut body = super::monitoring::window::project(
                        &access,
                        &sample,
                        ysnp::store::managed::now(),
                    );
                    if actor.admin {
                        body["http_notice_id"] = json!(self.current_notice_id());
                    }
                    return Ok(response("200 OK", "", &body.to_string()).replacen(
                        "text/html;",
                        "application/json;",
                        1,
                    ));
                }
                if matches!(r.path.as_str(), "/compatibility" | "/inventory") {
                    return Ok(response("404 Not Found", "", ""));
                }
                if r.path == "/resource-confirmation" {
                    drop(state);
                    return self.resource_confirmation(&actor.name, &r);
                }
                if r.path == "/updates/status" {
                    drop(state);
                    return self.update_status();
                }
                if !matches!(r.path.as_str(), "/monitoring/history" | "/updates/status")
                    && !diagnostics::path(&r.path)
                    && !(r.path == "/logs" && r.form.contains_key("format"))
                {
                    ui::software(
                        serde_json::from_str(&self.call(&["display"])?).unwrap_or_default(),
                        state
                            .admin
                            .as_ref()
                            .map(|p| p.timezone)
                            .unwrap_or("Europe/Vienna"),
                        connected,
                        peer,
                    );
                }
                if r.path == "/updates" {
                    let e = self.editor(
                        &mut state,
                        &r,
                        actor,
                        peer,
                        r.post && get("action") != "check",
                    )?;
                    drop(state);
                    return self.updates(&e, r.post);
                }
                if r.path == "/config" {
                    let e = self.editor(&mut state, &r, actor, peer, r.post)?;
                    drop(state);
                    return self.config(&e, r.post);
                }
                if diagnostics::path(&r.path) {
                    drop(state);
                    return self.diagnose(&actor.name, &r);
                }
                if matches!(
                    r.path.as_str(),
                    "/" | "/monitoring/history" | "/monitoring/history?days=7"
                ) && !r.post
                {
                    drop(state);
                    return self.overview(
                        actor,
                        csrf,
                        &r.path,
                        r.form.get("period").map(String::as_str),
                    );
                }
                if r.path == "/backups" {
                    let e = self.editor(
                        &mut state,
                        &r,
                        actor,
                        peer,
                        r.post && get("action") == "restore",
                    )?;
                    drop(state);
                    return self.backups(&e, r.post);
                }
                if r.path == "/monitoring" {
                    let e = self.editor(
                        &mut state,
                        &r,
                        actor,
                        peer,
                        r.post && matches!(get("action"), "save" | "access" | "key"),
                    )?;
                    drop(state);
                    return self.monitoring_settings(&e, r.post);
                }
                if r.path == "/logs" && !r.post {
                    drop(state);
                    return self.logs(&r, actor, csrf);
                }
                let target = match r.path.as_str() {
                    "/" if manager => Some("hosts"),
                    "/locks" => Some("locks"),
                    _ => records::kind(&r.path),
                };
                if let Some(kind) = target {
                    if r.path == "/" || r.path == "/locks" {
                        if r.post {
                            return Ok(response("403 Forbidden", "", ""));
                        }
                        return Ok(response(
                            "303 See Other",
                            if r.path == "/" {
                                "Location: /hosts\r\n"
                            } else {
                                "Location: /security\r\n"
                            },
                            "",
                        ));
                    }
                    let editor = self.editor(
                        &mut state,
                        &r,
                        actor,
                        peer,
                        r.post
                            && records::confirm(get("action"))
                            && !(manager && kind == "locks" && get("action") == "delete"),
                    )?;
                    drop(state);
                    return self.records(&editor, &r, kind);
                }
            }
            if manager {
                return Ok(response("403 Forbidden", "", ""));
            }
        }
        let login = preview && r.post && r.path == "/login";
        let unlocking = r.post && r.path == "/locks";
        let lock_id = if unlocking {
            if r.form.len() != 3 || !r.form.contains_key("confirm") {
                return Err("unexpected lock fields".into());
            }
            Some(record_id(get("lock_id"))?)
        } else {
            None
        };
        let importing = preview && r.post && r.path == "/migration" && get("action") == "import";
        let confirmation = unlocking
            || importing
            || (r.post && r.path == "/updates" && matches!(get("action"), "stage" | "channel"));
        if login || (confirmation && signed) {
            let stage = if login {
                Stage::Otp
            } else {
                Stage::Confirmation
            };
            let name = administrator.as_ref().map(|user| user.name.as_str());
            let white = administrator.as_ref().is_some_and(|user| user.white);
            let delay = administrator.as_ref().map_or(5, |user| user.delay);
            let wait = state.limits.wait("admin", peer, name, stage);
            let accepted = if wait.is_some() {
                false
            } else {
                let verified = if login {
                    r.form.len() == 2 && state.consume(get("token"))
                } else {
                    state.consume(get("confirm"))
                };
                self.locks
                    .lock()
                    .map_err(|_| "lock database unavailable")?
                    .admin_attempt(peer, verified, white)?
            };
            if !accepted {
                let seconds = wait.unwrap_or_else(|| {
                    state
                        .limits
                        .record_failure("admin", peer, name, stage, delay)
                });
                drop(state);
                let mut headers = ysnp::throttle::remaining(Some(seconds), login && wait.is_none())
                    .map(|left| format!("Retry-After: {left}\r\n"))
                    .unwrap_or_default();
                let status = if wait.is_some() {
                    "429 Too Many Requests"
                } else {
                    "403 Forbidden"
                };
                let message = if login {
                    String::from("Access denied. Check your credentials.")
                } else {
                    format!("Confirmation failed. Wait {seconds} seconds before retrying.")
                };
                let body = if login {
                    let nonce = random();
                    headers.push_str(&cookie(CSRF, &nonce));
                    ui::login(&nonce, &message)
                } else if importing {
                    migration::page(csrf, &json!({"error":"confirmation"}))
                } else if unlocking {
                    ui::activity(
                        csrf,
                        true,
                        peer,
                        &self
                            .locks
                            .lock()
                            .map_err(|_| "lock database unavailable")?
                            .activity(true, i64::MAX)?,
                        &message,
                    )
                } else {
                    ui::page(csrf, &self.call(&["status"])?, &message)
                };
                return Ok(response(status, &headers, &body));
            }
        }
        if login {
            let (id, nonce) = (random(), random());
            let headers = format!(
                "Location: /\r\n{}{}",
                cookie(COOKIE, &id),
                cookie(CSRF, &nonce)
            );
            state.session = Some((id, nonce, Instant::now()));
            return Ok(response("303 See Other", &headers, ""));
        }
        if !signed {
            if matches!(r.path.as_str(), "/api/monitoring" | "/monitoring/live") {
                return Ok(response("403 Forbidden", "", ""));
            }
            let nonce = random();
            let message = if r.post {
                "Sign-in failed or expired."
            } else {
                ""
            };
            return Ok(response(
                if r.post { "403 Forbidden" } else { "200 OK" },
                &cookie(CSRF, &nonce),
                &ui::login(&nonce, message),
            ));
        }
        if r.path == "/api/monitoring" {
            drop(state);
            let body = super::monitoring::dashboard();
            return Ok(response("200 OK", "", &body).replacen(
                "Content-Type: text/html;",
                "Content-Type: application/json;",
                1,
            ));
        }
        if matches!(r.path.as_str(), "/locks" | "/logs") {
            let locks = r.path == "/locks";
            let mut store = self.locks.lock().map_err(|_| "lock database unavailable")?;
            if let Some(lock_id) = lock_id {
                if !store.unlock_id(lock_id)? {
                    return Ok(response(
                        "409 Conflict",
                        "",
                        &ui::activity(
                            csrf,
                            true,
                            peer,
                            &store.activity(true, i64::MAX)?,
                            "The selected lock is no longer available.",
                        ),
                    ));
                }
                return Ok(response("303 See Other", "Location: /locks\r\n", ""));
            }
            drop(state);
            let rows = store.activity(locks, r.before)?;
            drop(store);
            return Ok(response(
                "200 OK",
                "",
                &ui::activity(csrf, locks, peer, &rows, ""),
            ));
        }
        if r.path == "/certificates" {
            if let Some(actor) = administrator.as_ref() {
                let editor = self.editor(
                    &mut state,
                    &r,
                    actor,
                    peer,
                    r.post && certificate::confirm(get("action")),
                )?;
                drop(state);
                return self.certificates(&editor, r.post, attachment);
            }
            if r.post {
                return Ok(response("403 Forbidden", "", ""));
            }
        }
        if r.path == "/dns-providers" {
            let Some(actor) = administrator else {
                return Ok(response("403 Forbidden", "", ""));
            };
            let editor = self.editor(
                &mut state,
                &r,
                &actor,
                peer,
                r.post && matches!(get("action"), "save" | "delete"),
            )?;
            drop(state);
            let slug = get("slug").to_string();
            let revision = get("revision").to_string();
            let operation = match (r.post, get("action")) {
                (false, _) => Operation::Providers {
                    slug: String::new(),
                },
                (true, "new") if r.form.len() == 2 => Operation::Providers {
                    slug: String::new(),
                },
                (true, "edit") if r.form.len() == 3 && ysnp::dns::slug(&slug) => {
                    Operation::Providers { slug }
                }
                (true, "save")
                    if r.form.len() == 7
                        && get("definition").len() <= ysnp::dns::MAX_DEFINITION =>
                {
                    Operation::SaveProvider {
                        slug,
                        revision,
                        definition: get("definition").into(),
                    }
                }
                (true, "delete")
                    if r.form.len() == 6
                        && migration::digest(&revision)
                        && ysnp::dns::slug(&slug) =>
                {
                    Operation::DeleteProvider { slug, revision }
                }
                _ => return Err("invalid provider form".into()),
            };
            let view = self.perform(&actor.name, operation)?;
            if view["saved"] == true || view["deleted"] == true {
                return Ok(response(
                    "303 See Other",
                    "Location: /dns-providers\r\n",
                    "",
                ));
            }
            let status = if view.get("error").is_some() {
                "409 Conflict"
            } else {
                "200 OK"
            };
            return Ok(response(
                status,
                "",
                &super::providers::page(
                    csrf,
                    &view,
                    get("action") == "new",
                    &editor.form,
                    editor.factor,
                    editor.name,
                ),
            ));
        }
        if r.path == "/migration" {
            let Some(actor) = administrator else {
                return Ok(response(
                    "403 Forbidden",
                    "",
                    &migration::page(csrf, &json!({"error":"administrator"})),
                ));
            };
            use ysnp::npm::review::Change;
            let protection = if actor.managed {
                let editor = self.editor(&mut state, &r, &actor, peer, r.post)?;
                Some((editor.form, editor.factor))
            } else {
                None
            };
            let op = match (r.post, get("action")) {
                (false, _) if r.before != i64::MAX => Operation::Report { id: r.before },
                (false, _) => Operation::Migrations,
                (true, "preview") => Operation::Preview,
                (true, "import") if actor.managed && ysnp::npm::token(get("snapshot")) => {
                    Operation::Import {
                        snapshot: get("snapshot").into(),
                    }
                }
                (true, "default") if actor.managed => Operation::Review {
                    command: Change::Default {
                        report: record_id(get("report"))?,
                    },
                },
                (true, "assign") if actor.managed => Operation::Review {
                    command: Change::Assign {
                        report: record_id(get("report"))?,
                        plan: record_id(get("plan"))?,
                        certificate: record_id(get("certificate"))?,
                    },
                },
                _ => return Err("invalid import action".into()),
            };
            drop(state);
            let result = self.perform(&actor.name, op)?;
            if let Some(id) = result["report"].as_i64() {
                return Ok(response(
                    "303 See Other",
                    &format!("Location: /migration?report={id}\r\n"),
                    "",
                ));
            }
            let status = if result.get("error").is_some() {
                "409 Conflict"
            } else {
                "200 OK"
            };
            return Ok(response(
                status,
                "",
                &migration::build(
                    csrf,
                    &result,
                    protection.as_ref().map(|(f, b)| (f.as_str(), *b)),
                    &actor.name,
                ),
            ));
        }
        if r.path == "/compatibility" {
            drop(state);
            let report = self.call(&["compatibility"]).unwrap_or_default();
            return Ok(response("200 OK", "", &ui::compatibility(csrf, &report)));
        }
        if matches!(
            r.path.as_str(),
            "/" | "/hosts" | "/streams" | "/certificates"
        ) {
            drop(state);
            let inventory = self.call(&["inventory"]).unwrap_or_default();
            return Ok(response(
                "200 OK",
                "",
                &ui::overview(csrf, &r.path, &inventory),
            ));
        }
        if r.path == "/inventory" {
            drop(state);
            let inventory = self.call(&["inventory"]).unwrap_or_default();
            return Ok(response("200 OK", "", &ui::inventory(csrf, &inventory)));
        }
        if r.path == "/logout" {
            state.session = None;
            return Ok(response(
                "303 See Other",
                &format!("Location: /\r\n{}{}", cookie(COOKIE, ""), cookie(CSRF, "")),
                "",
            ));
        }
        let mut args = vec![];
        if r.post {
            if r.path != "/updates" {
                return Err("route".into());
            }
            let op = get("action");
            match op {
                "channel" => {
                    let channel = get("channel");
                    args.extend(["channel", channel]);
                    match channel {
                        "release" | "prerelease" | "main" => (),
                        "custom" if ysnp::valid_tag(get("tag")) => args.push(get("tag")),
                        _ => {
                            drop(state);
                            return Ok(response(
                                "400 Bad Request",
                                "",
                                &ui::page(
                                    csrf,
                                    &self.call(&["status"])?,
                                    "Enter a valid release tag, such as v1.2.3, and generate a fresh code.",
                                ),
                            ));
                        }
                    }
                }
                "stage" | "check" => args.push(op),
                _ => return Err("unknown action".into()),
            }
        }
        drop(state);
        let message = if args.is_empty() {
            String::new()
        } else {
            self.call(&args)?
        };
        let status = self.call(&["status"])?;
        Ok(response("200 OK", "", &ui::page(csrf, &status, &message)))
    }
}

use std::sync::atomic::{AtomicBool, Ordering};
static PROFILE_DIRTY: AtomicBool = AtomicBool::new(false);
extern "C" fn refresh_signal(_: i32) {
    PROFILE_DIRTY.store(true, Ordering::Release);
}

fn tls_config(profile: &mut Value) -> Result<Arc<rustls::ServerConfig>> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, pem::PemObject};
    let (chain, key) = if profile["managed"] == true {
        let mut info = profile["tls"].take();
        let chain = CertificateDer::pem_slice_iter(
            info["certificate"]
                .as_str()
                .ok_or("missing management certificate")?
                .as_bytes(),
        )
        .collect::<std::result::Result<Vec<_>, _>>()?;
        let Value::String(pem) = info["key"].take() else {
            return Err("missing management key".into());
        };
        let mut raw = pem.into_bytes();
        let key = PrivateKeyDer::from_pem_slice(&raw);
        raw.fill(0);
        (chain, key?)
    } else {
        let identity = rcgen::generate_simple_self_signed(vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
        ])?;
        (
            vec![identity.cert.der().clone()],
            PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der()).into(),
        )
    };
    let cert = chain.first().ok_or("empty management certificate")?.clone();
    let config = rustls::ServerConfig::builder_with_provider(ysnp::tls_provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    std::fs::write("/run/ysnp-management/local.der", &cert)?;
    eprintln!("Local TLS certificate SHA-256 {:x}", Sha256::digest(&cert));
    Ok(Arc::new(config))
}

// Update all connections under one lock, before accepting another login.
// A failed refresh never falls back to the previous access policy.
impl Console {
    fn tls(&self, cache: &Mutex<Arc<rustls::ServerConfig>>) -> Result<Arc<rustls::ServerConfig>> {
        let mut tls = cache.lock().map_err(|_| "TLS unavailable")?;
        if PROFILE_DIRTY.swap(false, Ordering::AcqRel) {
            let result = (|| -> Result<()> {
                let mut state = self.access.lock().map_err(|_| "sessions unavailable")?;
                let mut value = self.perform("", Operation::Profile)?;
                if value["managed"] != true {
                    return Err("profile unavailable".into());
                }
                let fresh = tls_config(&mut value)?;
                let mut locks = self.locks.lock().map_err(|_| "lock database unavailable")?;
                if let Some(admin) = &mut state.admin {
                    admin.reload(value, &mut locks)?;
                } else {
                    state.admin = admin::Profile::load(value, &mut locks)?;
                }
                *tls = fresh;
                Ok(())
            })();
            if let Err(e) = result {
                PROFILE_DIRTY.store(true, Ordering::Release);
                return Err(e);
            }
        }
        Ok(tls.clone())
    }
}

// Only the jailed Angie worker can deliver verified console requests. A
// visitor header from a direct TLS connection never selects its client IP.
fn console_socket() -> Result<UnixListener> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let root = "/opt/angie/run/console";
    ysnp::isolation::gateway_dir(root, 110)?;
    let path = std::path::Path::new(root).join("http.sock");
    let listener = UnixListener::bind(&path)?;
    if std::fs::symlink_metadata(&path)?.gid() != 101 {
        return Err("unexpected console group".into());
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    Ok(listener)
}
fn sign_in(request: &Request) -> bool {
    request.post
        && (matches!(
            request.path.as_str(),
            "/login" | "/_gate/verify" | "/_gate/setup"
        ) || request.api.as_ref().is_some_and(|api| api.login()))
}

// Use the same write boundary for the TLS listener and the socket behind
// an internal management host. Dispatch has released every lock by now.
fn send_reply<S: Write + Send + 'static>(
    failures: &FailureReplies,
    login: bool,
    reply: String,
    mut attachment: Vec<u8>,
    mut socket: S,
    finish: impl FnOnce(&mut S) + Send + 'static,
) {
    let delayed =
        login && (reply.starts_with("HTTP/1.1 403 ") || reply.starts_with("HTTP/1.1 401 "));
    let write = move || {
        if socket.write_all(reply.as_bytes()).is_ok() {
            let _ = socket.write_all(&attachment);
        }
        attachment.fill(0);
        finish(&mut socket);
    };
    if delayed {
        failures.defer(write);
    } else {
        write();
    }
}

fn forwarded_console(
    listener: UnixListener,
    console: Arc<Console>,
    tls: Arc<Mutex<Arc<rustls::ServerConfig>>>,
    failures: FailureReplies,
) {
    for mut socket in listener.incoming().flatten() {
        let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
        let mut length = size_of::<libc::ucred>() as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut peer as *mut libc::ucred).cast(),
                &mut length,
            )
        } != 0
            || peer.uid != 100
            || peer.gid != 101
            || length as usize != size_of::<libc::ucred>()
        {
            continue;
        }
        let timeout = Some(Duration::from_secs(8));
        if socket.set_read_timeout(timeout).is_err()
            || socket.set_write_timeout(timeout).is_err()
            || console.tls(&tls).is_err()
        {
            continue;
        }
        let mut attachment = Vec::new();
        let mut login = false;
        let reply = request_for(&mut socket, true)
            .and_then(|mut request| {
                if request.api.is_some()
                    || request.path.starts_with("/api/")
                    || request.path == "/_gate/setup"
                {
                    return Ok(response("404 Not Found", "", ""));
                }
                let ip = request.visitor.ok_or("verified peer required")?;
                login = sign_in(&request);
                request.forwarded = None;
                request.real_ip = None;
                console.respond(request, ip, &mut attachment)
            })
            .unwrap_or_else(|_| {
                attachment.fill(0);
                attachment.clear();
                response("403 Forbidden", "", "")
            });
        send_reply(&failures, login, reply, attachment, socket, |_| {});
    }
}
pub(super) fn serve() -> Result<()> {
    if unsafe { libc::geteuid() } != 110 || unsafe { libc::fcntl(3, libc::F_GETFD) } < 0 {
        return Err("unprivileged service and private channel required".into());
    }
    let mut snapshot = admin::inherited()?;
    let managed = snapshot["managed"] == true;
    if managed {
        ui::managed();
    }
    if snapshot["managed"] == true
        && unsafe {
            libc::signal(
                libc::SIGUSR1,
                refresh_signal as *const () as libc::sighandler_t,
            )
        } == libc::SIG_ERR
    {
        return Err("cannot monitor management profile".into());
    }
    let control = unsafe { UnixStream::from_raw_fd(3) };
    control.peer_addr()?;
    control.set_read_timeout(Some(Duration::from_secs(1250)))?;
    if unsafe { libc::fcntl(5, libc::F_GETFD) } < 0 {
        return Err("missing background worker channel".into());
    }
    let batch = unsafe { UnixStream::from_raw_fd(5) };
    batch.peer_addr()?;
    batch.set_read_timeout(Some(Duration::from_secs(1250)))?;
    let tcp = match std::env::args().nth(2).as_deref() {
        Some("81") if managed && unsafe { libc::fcntl(6, libc::F_GETFD) } >= 0 => {
            if unsafe { libc::fcntl(7, libc::F_GETFD) } < 0 {
                return Err("missing listener event channel".into());
            }
            ysnp::logbook::report_denials(unsafe {
                std::os::unix::net::UnixDatagram::from_raw_fd(7)
            })?;
            let listener = unsafe { TcpListener::from_raw_fd(6) };
            if listener.local_addr()?.port() != 81 {
                return Err("invalid management listener".into());
            }
            listener
        }
        None => TcpListener::bind("0.0.0.0:8181")?,
        _ => return Err("unexpected management listener".into()),
    };
    let proxy = managed.then(console_socket).transpose()?;
    let tls = Arc::new(Mutex::new(tls_config(&mut snapshot)?));
    let listener = UnixListener::bind(SOCKET)?;
    let mut store = super::console_store()?;
    let setup = (snapshot["setup"] == true)
        .then(ysnp::envelopes::Forms::new)
        .transpose()?;
    let admin = admin::Profile::load(snapshot, &mut store)?;
    let state = Arc::new(Mutex::new(Access {
        admin,
        setup,
        ..Access::default()
    }));
    let console = Arc::new(Console {
        last_probe: Mutex::new(None),
        access: state.clone(),
        batch: Mutex::new(batch),
        locks: Mutex::new(store),
        control: Mutex::new(control),
    });
    std::thread::Builder::new()
        .name("console-tokens".into())
        .spawn(move || tokens(listener, state))?;
    let failures = FailureReplies::start()?;
    if let Some(listener) = proxy {
        for socket in [listener.try_clone()?, listener] {
            let proxy = console.clone();
            let cache = tls.clone();
            let failures = failures.clone();
            std::thread::Builder::new()
                .name("console-host".into())
                .spawn(move || forwarded_console(socket, proxy, cache, failures))?;
        }
    }
    let work = move |listener: TcpListener| {
        for socket in listener.incoming().flatten() {
            let timeout = Some(Duration::from_secs(6));
            if socket.set_read_timeout(timeout).is_err()
                || socket.set_write_timeout(timeout).is_err()
            {
                continue;
            }
            let Ok(config) = console.tls(&tls) else {
                continue;
            };
            let Ok(tls) = rustls::ServerConnection::new(config) else {
                continue;
            };
            let Ok(peer) = socket.peer_addr() else {
                continue;
            };
            let mut stream = rustls::StreamOwned::new(tls, socket);
            let mut attachment = Vec::new();
            let mut login = false;
            let output = request_for(&mut stream, managed)
                .and_then(|r| {
                    login = sign_in(&r);
                    console.respond(r, peer.ip(), &mut attachment)
                })
                .unwrap_or_else(|_| {
                    attachment.fill(0);
                    attachment.clear();
                    response("403 Forbidden", "", "")
                });
            send_reply(&failures, login, output, attachment, stream, |stream| {
                stream.conn.send_close_notify();
                let _ = stream.flush();
            });
        }
    };
    for _ in 0..3 {
        let w = work.clone();
        let listener = tcp.try_clone()?;
        std::thread::Builder::new().spawn(move || w(listener))?;
    }
    // The supervisor releases a restore trial only after TLS, storage and
    // the management request workers are ready.
    let mut startup = unsafe { UnixStream::from_raw_fd(0) };
    startup.write_all(b"M")?;
    drop(startup);
    work(tcp);
    Err("console stopped".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn one_use_and_expiry() {
        let mut a = Access::default();
        let code = a.issue();
        assert!(a.consume(&code));
        assert!(!a.consume(&code));
        let code = a.issue();
        a.code.as_mut().unwrap().1 -= CODE_TTL;
        assert!(!a.consume(&code));
        let (id, csrf) = (random(), random());
        a.session = Some((id.clone(), csrf.clone(), Instant::now()));
        assert!(a.signed_in(&id, &csrf));
        assert!(!a.signed_in(&id, &random()));
        a.session.as_mut().unwrap().2 -= SESSION_TTL;
        assert!(!a.signed_in(&id, &csrf));
    }
    #[test]
    fn management_interactions_match_the_shared_browser_code() {
        let js = include_str!("workspace.js");
        let shared = include_str!("../../../../app/public/gate.js");
        let tables = shared.split_once("// The select stays").unwrap().0.trim();
        // The sealed row dialog is shared by the table. Submit events must
        // remember the table even when its form sits outside that table.
        let (state, events) = tables.split_once("// Only confirmed row actions").unwrap();
        let (_, events) = events
            .split_once("document.addEventListener('click',")
            .unwrap();
        let theme = &shared[shared
            .find("  const root = document.documentElement;")
            .unwrap()
            ..shared
                .find("  const hostType = document.querySelector('#f-type');")
                .unwrap()];
        let channel = shared
            .split_once("  const source = document.querySelector('#update-source');")
            .unwrap()
            .1
            .split_once("})();")
            .unwrap()
            .0;
        assert!(
            js.contains(state)
                && js.contains(events)
                && js.contains(theme.trim())
                && js.contains(channel)
        );
        assert!(js.contains("event.target.closest('#credential-dialog')"));
        assert!(
            !js.replace("fetch('/api/monitoring', {", "")
                .contains("fetch(")
        );
        assert!(!js.contains("sealAction") && !js.contains("innerHTML"));
    }

    #[test]
    fn unlock_requires_session_csrf_and_a_fresh_confirmation() -> Result<()> {
        let db = rusqlite::Connection::open_in_memory()?;
        db.execute_batch("CREATE TABLE records(id INTEGER PRIMARY KEY,kind TEXT,payload TEXT,updated INTEGER);
            CREATE TABLE failed_attempts(scope TEXT, ip TEXT, attempts INTEGER,PRIMARY KEY(scope,ip));")?;
        let mut locks = super::super::locks::Locks(db);
        for address in ["192.0.2.1", "192.0.2.2"] {
            for _ in 0..5 {
                assert!(!locks.attempt(address.parse()?, false)?);
            }
        }
        let rows = locks.activity(true, i64::MAX)?;
        let (id, csrf) = (random(), random());
        let mut state = Access::default();
        state.session = Some((id.clone(), csrf.clone(), Instant::now()));
        let code = state.issue();
        let (control, _peer) = UnixStream::pair()?;
        let console = Console {
            last_probe: Mutex::new(None),
            batch: Mutex::new(control.try_clone()?),
            locks: Mutex::new(locks),
            access: Arc::new(Mutex::new(state)),
            control: Mutex::new(control),
        };
        let peer = "198.51.100.10".parse()?;
        let submit = |session: &str, token: &str, key: i64| {
            let body = format!("_csrf={token}&confirm={code}&lock_id={key}");
            let msg = format!(
                "POST /locks HTTP/1.1\r\nHost: localhost:8181\r\nOrigin: https://localhost:8181\r\nCookie: {COOKIE}={session}; {CSRF}={csrf}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            console.handle(request(&mut msg.as_bytes())?, peer)
        };
        assert!(submit(&random(), &csrf, rows[0].id)?.starts_with("HTTP/1.1 403"));
        assert!(submit(&id, &random(), rows[0].id).is_err());
        assert_eq!(console.locks.lock().unwrap().blocked()?.len(), 2);
        assert!(submit(&id, &csrf, rows[0].id)?.starts_with("HTTP/1.1 303"));
        assert!(submit(&id, &csrf, rows[1].id)?.starts_with("HTTP/1.1 403"));
        assert_eq!(console.locks.lock().unwrap().blocked()?, ["192.0.2.1"]);
        Ok(())
    }

    #[test]
    fn certificate_inventory_has_only_an_exact_get_route() {
        let raw = "GET /certificates HTTP/1.1\r\nHost: localhost:8181\r\n\r\n";
        assert_eq!(request(&mut raw.as_bytes()).unwrap().path, "/certificates");
        for other in [
            "POST /certificates",
            "GET /certificates?before=1",
            "GET /certificates/1",
            "GET /certificates/ca.pem",
        ] {
            assert!(request(&mut raw.replace("GET /certificates", other).as_bytes()).is_err());
        }
    }

    #[test]
    fn activity_cursors_are_strict_and_read_only() {
        for path in ["/logs", "/locks"] {
            let raw = format!("GET {path}?before=42 HTTP/1.1\r\nHost: localhost:8181\r\n\r\n");
            let r = request(&mut raw.as_bytes()).unwrap();
            assert_eq!(r.before, 42);
            assert_eq!(r.path, path);
            for wrong in ["0", "-1", "+1", "01", "123&before=4", "9223372036854775808"] {
                assert!(request(&mut raw.replace("42", wrong).as_bytes()).is_err());
            }
            assert!(request(&mut raw.replace(path, "/updates").as_bytes()).is_err());
        }
    }

    #[test]
    fn exact_origin_and_framing() {
        let msg = "POST /updates HTTP/1.1\r\nHost: localhost:8181\r\nOrigin: https://localhost:8181\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 12\r\n\r\naction=check";
        assert!(request(&mut msg.as_bytes()).is_ok());
        for bad in [
            msg.replace("https://", "http://"),
            msg.replace("Origin:", "X-Origin:"),
            msg.replace("localhost", "localhost.invalid"),
            msg.replace(
                "Content-Length: 12",
                "Content-Length: 12\r\nContent-Length: 12",
            ),
            msg.replace(
                "Content-Length",
                "Transfer-Encoding: chunked\r\nContent-Length",
            ),
            msg.replace("12\r\n\r\naction=check", "21\r\n\r\naction=check&action=x"),
        ] {
            assert!(request(&mut bad.as_bytes()).is_err())
        }
    }
}

#[test]
fn management_assets_are_fixed_and_read_only() {
    for uri in [
        "/login/form.css",
        "/_gate/mark.svg",
        "/_gate/icon.svg",
        "/_gate/tabler.min.css",
        "/_gate/tabler.min.js",
        "/_gate/gate.css",
        "/_gate/gate.js",
        "/_gate/choices.js",
        "/_gate/choices.css",
    ] {
        assert!(!static_content(uri).unwrap().1.is_empty());
        let msg = format!("POST {uri} HTTP/1.1\r\nHost: localhost:8181\r\n\r\n");
        assert!(request(&mut msg.as_bytes()).is_err());
    }
    for uri in [
        "/_gate/../gate.css",
        "/login/mark.svg",
        "/_gate/gate.css?x",
        "/data/master.key",
    ] {
        assert!(static_content(uri).is_none());
    }
}

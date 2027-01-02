//! Parse only the local syslog frames produced by Angie. Labels come from
//! trusted diagnostic prefixes. Rebuild context fields independently so a
//! request line, credential or quoted header cannot become a metric or log.
use super::receiver::url;
use serde_json::{Value, json};
use std::{collections::BTreeMap, net::IpAddr};
const HIDDEN: &str = "[redacted]";
const FIELDS: &[&str] = &[
    "client",
    "server",
    "request_line",
    "request",
    "upstream",
    "host",
    "referrer",
    "subrequest",
];

pub(super) fn payload(raw: &[u8]) -> Option<(&str, &str)> {
    let s = std::str::from_utf8(raw).ok()?;
    let (pri, body) = s.strip_prefix('<')?.split_once('>')?;
    if !(1..=3).contains(&pri.len()) || pri.parse::<u8>().ok()? > 191 {
        return None;
    }
    // RFC 3164 timestamp without hostname, e.g. "Dec  9 21:00:00".
    let timestamp = body.get(..15)?.as_bytes();
    if timestamp[3] != b' ' || timestamp[6] != b' ' || timestamp[9] != b':' || timestamp[12] != b':'
    {
        return None;
    }
    let (tag, text) = body.get(15..)?.strip_prefix(' ')?.split_once(": ")?;
    Some((tag, text.trim_end()))
}

pub(super) fn hello(raw: &str) -> Option<(u64, u64, String)> {
    let v: Value = serde_json::from_str(raw).ok()?;
    if v["level"] != "debug" || v["src"] != "ngx_http_request.c" {
        return None;
    }
    let candidate = v["message"]
        .as_str()?
        .strip_prefix("SSL server name: \"")?
        .strip_suffix('"')?;
    let name = candidate
        .strip_suffix('.')
        .unwrap_or(candidate)
        .to_ascii_lowercase();
    if !super::receiver::visible_name(&name) {
        return None;
    }
    Some((v["pid"].as_u64()?, v["connection"].as_u64()?, name))
}
pub(super) struct Diagnostic<'a> {
    pub pid: u64,
    tid: u64,
    pub connection: Option<u64>,
    pub severity: &'static str,
    pub message: &'a str,
    fields: BTreeMap<&'a str, &'a str>,
}
pub(super) fn parse(text: &str) -> Option<Diagnostic<'_>> {
    if text.contains(['\r', '\n', '\0']) {
        return None;
    }
    let stamp = text.get(..19)?.as_bytes();
    if stamp[4] != b'/'
        || stamp[7] != b'/'
        || stamp[10] != b' '
        || stamp[13] != b':'
        || stamp[16] != b':'
    {
        return None;
    }
    let (level, raw) = text.get(19..)?.strip_prefix(" [")?.split_once("] ")?;
    let severity = *["info", "error", "warn", "crit", "alert", "emerg"]
        .iter()
        .find(|v| **v == level)?;
    let (worker, raw) = raw.split_once(": ")?;
    let (pid, tid) = worker.split_once('#')?;
    let pid = pid.parse::<u64>().ok()?;
    let tid = tid.parse::<u64>().ok()?;
    let (connection, body) = if let Some(s) = raw.strip_prefix('*') {
        let (id, body) = s.split_once(' ')?;
        (Some(id.parse::<u64>().ok()?), body)
    } else {
        (None, raw)
    };
    let offset = body
        .match_indices(", ")
        .find_map(|(offset, _)| {
            let rest = &body[offset + 2..];
            FIELDS
                .iter()
                .any(|key| rest.strip_prefix(key).is_some_and(|s| s.starts_with(": ")))
                .then_some(offset)
        })
        .unwrap_or(body.len());
    let (message, mut more) = body.split_at(offset);
    let mut fields = BTreeMap::new();
    while let Some(tail) = more.strip_prefix(", ") {
        let Some((key, value)) = tail.split_once(": ") else {
            break;
        };
        if !FIELDS.contains(&key) {
            break;
        }
        let key = if key == "request_line" {
            "request"
        } else {
            key
        };
        if fields.contains_key(key) {
            break;
        }
        let (val, next) = if let Some(q) = value.strip_prefix('"') {
            let Some((val, next)) = q.split_once('"') else {
                break;
            };
            (val, next)
        } else {
            value.split_at(value.find(',').unwrap_or(value.len()))
        };
        if !next.is_empty() && !next.starts_with(", ") || val.contains('"') {
            break;
        }
        fields.insert(key, val);
        more = next;
    }
    Some(Diagnostic {
        pid,
        tid,
        connection,
        severity,
        message,
        fields,
    })
}
const DETAILS: &[(&str, &str)] = &[
    (
        "could not build optimal proxy_headers_hash",
        "Proxy headers do not fit the configured hash limits",
    ),
    (
        "empty uri in redirect to named location",
        "The error handler had no request URI",
    ),
    ("connection refused", "Connection refused"),
    ("connection reset by peer", "Connection reset by peer"),
    ("no route to host", "No route to host"),
    ("network is unreachable", "Network unreachable"),
    ("no live upstreams", "No healthy upstream"),
    ("upstream sent too big header", "Response headers too large"),
    (
        "upstream prematurely closed",
        "Upstream closed the connection early",
    ),
    (
        "certificate verify failed",
        "Certificate verification failed",
    ),
    (
        "client intended to send too large",
        "Body larger than client_max_body_size",
    ),
    ("too many open files", "File descriptor limit reached"),
    (
        "worker_connections exceed open file resource limit",
        "Configured connection count exceeds open-file limit",
    ),
    (
        "worker_connections are not enough",
        "Worker connection limit reached",
    ),
    ("no space left", "Storage full"),
    ("address already in use", "Port already in use"),
    ("permission denied", "Permission denied"),
    ("no such file or directory", "Missing file or socket"),
    ("conflicting server name", "Duplicate server name"),
    (
        "buffered to a temporary file",
        "Buffer spilled to a temporary file",
    ),
];
const PHASES: &[(&str, &str)] = &[
    ("while connecting to upstream", "Connecting to upstream"),
    (
        "while reading response header from upstream",
        "Waiting for response headers",
    ),
    ("while reading upstream", "Reading response body"),
    ("while sending request to upstream", "Sending request"),
    ("while ssl handshaking", "TLS handshake"),
    ("while reading client request", "Reading client request"),
];
const HINTS: &[(&str, &str)] = &[
    (
        "Upstream timeout",
        "Check backend latency, reachability and proxy timeouts.",
    ),
    (
        "Upstream unavailable",
        "Check the destination address, port and backend listener from the container.",
    ),
    (
        "Upstream response error",
        "Check backend logs, response headers and the upstream protocol.",
    ),
    (
        "TLS error",
        "Check the certificate chain, hostname, SNI and TLS settings.",
    ),
    (
        "DNS resolution failed",
        "Check the configured hostname and container resolver.",
    ),
    (
        "Access denied by rule",
        "Review the matching network and location rules.",
    ),
    (
        "Request exceeds size limit",
        "Compare the upload size with client_max_body_size.",
    ),
    (
        "Resource limit",
        "Check storage, open files and worker_connections.",
    ),
    (
        "Listener unavailable",
        "Check for conflicting listener addresses and ports.",
    ),
    (
        "Configuration error",
        "Review hostnames and custom Angie directives.",
    ),
    (
        "Proxy header hash",
        "Check proxy_headers_hash_max_size and proxy_headers_hash_bucket_size in the HTTP configuration.",
    ),
    (
        "Empty request URI",
        "Check the error_page handler for requests that failed before URI parsing.",
    ),
    (
        "File or socket permission error",
        "Check directory ownership, mount permissions and socket access.",
    ),
    (
        "File or socket missing",
        "Check mounted files and running upstream processes.",
    ),
    (
        "Management unavailable",
        "Check Management startup and restart times. If this continues, check the console socket.",
    ),
    (
        "Public unavailable",
        "Check Public startup and restart times and its Unix socket.",
    ),
    (
        "Upstream socket unavailable",
        "Check the upstream service and its Unix socket inside the container.",
    ),
    (
        "Open-file configuration",
        "Check the container nofile limit against worker_connections and recreate the container after changing Compose.",
    ),
    (
        "Connection capacity",
        "A worker ran out of connection slots. Check concurrent clients and upstream connections.",
    ),
    (
        "Buffering",
        "Angie used a temporary buffer. This alone does not mean the request failed. Check free space in the Angie cache.",
    ),
];

fn category(head: &str) -> &'static str {
    if head.starts_with("connect() to unix:") && head.contains("while connecting to upstream") {
        if head.starts_with("connect() to unix:/run/config/public.sock ")
            || head.starts_with("connect() to unix:/run/console/auth.sock ")
        {
            return "Public unavailable";
        }
        if ["/run/gateway/checks.sock", "/run/console/http.sock"]
            .iter()
            .any(|sock| head.starts_with(&format!("connect() to unix:{sock} ")))
        {
            return "Management unavailable";
        }
        return "Upstream socket unavailable";
    }
    let has = |parts: &[&str]| parts.iter().any(|s| head.contains(s));
    if has(&["could not build optimal proxy_headers_hash"]) {
        "Proxy header hash"
    } else if has(&["empty uri in redirect to named location"]) {
        "Empty request URI"
    } else if has(&[
        "could not be resolved",
        "host not found",
        "no resolver defined",
    ]) {
        "DNS resolution failed"
    } else if has(&["conflicting server name"]) {
        "Configuration error"
    } else if has(&["buffered to a temporary file"]) {
        "Buffering"
    } else if has(&["no such file or directory"]) {
        "File or socket missing"
    } else if has(&["upstream timed out"]) {
        "Upstream timeout"
    } else if has(&["no live upstreams"])
        || head.contains("connect()")
            && head.contains("failed")
            && head.contains("connecting to upstream")
    {
        "Upstream unavailable"
    } else if has(&[
        "upstream prematurely closed",
        "upstream sent",
        "upstream response",
        "reading response header from upstream",
    ]) {
        "Upstream response error"
    } else if has(&["ssl", "certificate", "handshake"]) {
        "TLS error"
    } else if has(&["access forbidden by rule"]) {
        "Access denied by rule"
    } else if has(&["client intended to send too large"]) {
        "Request exceeds size limit"
    } else if has(&["client sent invalid", "client closed"]) {
        "Client request error"
    } else if has(&["worker_connections exceed open file resource limit"]) {
        "Open-file configuration"
    } else if has(&["worker_connections are not enough"]) {
        "Connection capacity"
    } else if has(&["too many open files", "worker_connections", "no space left"]) {
        "Resource limit"
    } else if has(&["bind() ", "address already in use"]) {
        "Listener unavailable"
    } else if has(&["configuration file", "directive", "syntax"]) {
        "Configuration error"
    } else if has(&["permission denied"]) {
        "File or socket permission error"
    } else {
        "Other Angie diagnostic"
    }
}
fn upstream(head: &str) -> Option<&'static str> {
    for (prefix, reason) in [
        (
            "upstream ssl certificate does not match",
            "upstream_certificate_name_mismatch",
        ),
        (
            "upstream ssl certificate verify error: (10:",
            "upstream_certificate_expired",
        ),
        (
            "upstream ssl certificate verify error: (9:",
            "upstream_certificate_not_yet_valid",
        ),
        (
            "upstream ssl certificate verify error",
            "upstream_certificate_untrusted",
        ),
        ("upstream timed out", "upstream_timeout"),
        ("no live upstreams", "upstream_connection_failed"),
        ("upstream prematurely closed", "upstream_closed"),
    ] {
        if head.starts_with(prefix) {
            return Some(reason);
        }
    }
    if head.starts_with("connect() failed ") && head.contains("while connecting to upstream") {
        return Some(if head.starts_with("connect() failed (111:") {
            "upstream_connection_refused"
        } else {
            "upstream_connection_failed"
        });
    }
    if (head.starts_with("ssl_do_handshake") || head.starts_with("peer closed connection"))
        && head.contains("handshaking to upstream")
    {
        return Some("upstream_tls_error");
    }
    None
}

// Never retain arbitrary quoted fragments, credentials, query strings,
// certificate paths, SCGI addresses or raw request text.
fn cleaned(message: &str) -> String {
    let mut safe = String::new();
    let mut quote = None;
    for ch in message.chars().take(3072) {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
        } else if matches!(ch, '\'' | '"') {
            quote = Some(ch);
            safe.push_str(HIDDEN);
        } else if ch == '?' {
            safe.push_str("?[redacted]");
            break;
        } else if ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}') {
            safe.push(' ');
        } else {
            safe.push(ch);
        }
    }
    let mut out = String::new();
    for token in safe.split_whitespace() {
        let word = token.to_ascii_lowercase();
        let bare = word.trim_start_matches(['[', '(', '<']);
        if !out.is_empty() {
            out.push(' ')
        }
        if [
            "basic",
            "bearer",
            "cookie",
            "authorization",
            "password",
            "secret",
            "session",
            "token",
            "challenge",
            "_sealed",
            "_csrf",
            "_form",
            "apikey",
            "api_key",
            "api-key",
            "passcode",
            "code",
            "totp",
            "otp",
        ]
        .iter()
        .any(|k| bare.split([':', '=']).next() == Some(*k))
            || [
                "request",
                "request_line",
                "body",
                "line",
                "header",
                "headers",
            ]
            .iter()
            .any(|k| bare.starts_with(&format!("{k}:")) || bare.starts_with(&format!("{k}=")))
        {
            out.push_str(HIDDEN);
            break;
        }
        if let Some((filename, lineno)) = token.rsplit('/').next().and_then(|v| v.split_once(':'))
            && matches!(filename, "angie.conf" | "nginx.conf" | "mime.conf")
            && lineno.parse::<u32>().is_ok()
        {
            out.push_str(filename);
            out.push(':');
            out.push_str(lineno);
            continue;
        }
        if bare.contains('/')
            || bare.contains("unix:")
            || bare.contains('@')
            || bare.contains("://")
            || bare.contains('=')
            || bare
                .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_')))
                .any(|s| s.len() >= 32)
        {
            out.push_str(HIDDEN);
        } else {
            out.push_str(token);
        }
    }
    out
}
fn authority(s: &str) -> bool {
    if s.len() > 260 || s.is_empty() {
        return false;
    }
    if s.parse::<IpAddr>().is_ok() || s.parse::<std::net::SocketAddr>().is_ok() {
        return true;
    }
    let mut parts = s.split(':');
    let host = parts.next().unwrap();
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_*".contains(&b))
        && parts.next().is_none_or(|p| p.parse::<u16>().is_ok())
        && parts.next().is_none()
}
fn path(raw: &str, policy: &Value, markers: &[String]) -> Option<String> {
    let s = raw.split('?').next()?;
    let lower = s.to_ascii_lowercase();
    if !s.starts_with('/')
        || [
            "/_gate/",
            "/_access/",
            "/login",
            "/metrics",
            "/api/",
            "/code/",
            "/key/",
            "acme-challenge",
        ]
        .iter()
        .any(|k| lower.contains(k))
        || s.split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
            .any(|v| v.len() >= 32)
    {
        return None;
    }
    let safe = url(&format!("https://unknown{s}"), policy, markers)?;
    Some(safe.strip_prefix("https://unknown")?.to_owned()).filter(|v| !v.is_empty())
}
fn safe_field(key: &str, raw: &str, policy: Option<&Value>, markers: &[String]) -> Option<String> {
    let permitted = policy.filter(|p| p["access_log_url"] != "disabled");
    match key {
        "server" if authority(raw) => Some(raw.into()),
        "host" if permitted.is_some() && authority(raw) => Some(raw.into()),
        "client" if policy.is_some() => peer(raw).map(|p| p.to_string()),
        "upstream" | "referrer" if key == "upstream" || permitted.is_some() => {
            let (scheme, endpoint) = raw.split_once("://")?;
            if !matches!(scheme, "http" | "https" | "scgi" | "fastcgi" | "uwsgi") {
                return None;
            }
            let (host, suffix) = endpoint.split_at(endpoint.find('/').unwrap_or(endpoint.len()));
            if !authority(host) {
                return None;
            }
            let mut clean = format!("{scheme}://{host}");
            if key == "upstream"
                && let Some(p) = permitted.and_then(|v| path(suffix, v, markers))
            {
                clean += &p
            }
            Some(clean)
        }
        "request" => {
            let mut parts = raw.split(' ');
            let method = parts.next()?;
            let uri = parts.next()?;
            let proto = parts.next()?;
            if !matches!(
                method,
                "GET"
                    | "HEAD"
                    | "POST"
                    | "PUT"
                    | "DELETE"
                    | "OPTIONS"
                    | "CONNECT"
                    | "TRACE"
                    | "PATCH"
                    | "COPY"
                    | "LOCK"
                    | "MKCOL"
                    | "MOVE"
                    | "PROPFIND"
                    | "PROPPATCH"
                    | "UNLOCK"
            ) || parts.next().is_some()
                || !proto.strip_prefix("HTTP/").is_some_and(|s| {
                    (1..=8).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit() || b == b'.')
                })
            {
                return None;
            }
            let uri = permitted.and_then(|v| path(uri, v, markers));
            Some(format!(
                "{method} {} {proto}",
                uri.as_deref().unwrap_or(HIDDEN)
            ))
        }
        "subrequest" => path(raw, permitted?, markers),
        _ => None,
    }
}
fn peer(raw: &str) -> Option<IpAddr> {
    raw.strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .unwrap_or(raw)
        .parse::<IpAddr>()
        .ok()
        .map(|ip| ip.to_canonical())
}

impl Diagnostic<'_> {
    pub(super) fn rejected(&self) -> Option<IpAddr> {
        (self.severity == "info"
            && self.connection.is_some()
            && self.message == "handshake rejected while SSL handshaking")
            .then(|| self.fields.get("client").and_then(|v| peer(v)))
            .flatten()
    }
    pub(super) fn server(&self) -> &str {
        self.fields.get("server").copied().unwrap_or("")
    }
    pub(super) fn category(&self) -> &'static str {
        category(&self.message.to_ascii_lowercase())
    }
    pub(super) fn render(
        &self,
        at: i64,
        service: &str,
        policy: Option<&Value>,
        markers: &[String],
    ) -> (&'static str, Value) {
        use std::fmt::Write as _;
        let lower = self.message.to_ascii_lowercase();
        let kind = category(&lower);
        let label = |table: &[(&str, &'static str)]| {
            table
                .iter()
                .find_map(|(k, v)| lower.contains(k).then_some(*v))
        };
        let hint = HINTS.iter().find_map(|(k, v)| (*k == kind).then_some(*v));
        let mut line = format!("[{}] {}#{}:", self.severity, self.pid, self.tid);
        if let Some(id) = self.connection {
            let _ = write!(line, " *{id}");
        }
        line.push(' ');
        line.push_str(&cleaned(self.message));
        for (key, value) in &self.fields {
            let val = safe_field(key, value, policy, markers);
            let _ = write!(line, ", {key}: {}", val.as_deref().unwrap_or(HIDDEN));
        }
        if let Some(reason) = upstream(&lower) {
            let _ = write!(line, " reason={reason}");
        }
        (
            kind,
            json!({"scope":"errors","at":at,"severity":self.severity,"category":kind,
            "service":service,"detail":label(DETAILS),"phase":label(PHASES),"hint":hint,"message":line}),
        )
    }
}

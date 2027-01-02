//! Loopback-only preview routes. Callers must reserve TCP and QUIC with
//! a rejecting default_server, reject duplicate host assignments and check
//! the whole candidate with Angie before use. TLS material is inherited.
use crate::{Result, access::Policy};
use serde_json::Value;
use std::{collections::BTreeSet, fmt::Write, net::IpAddr};

mod directives;
pub(crate) use directives::{BUFFER_FLAGS, buffering, importable};
pub mod live;
mod network;
pub mod protocol;
mod responses;
pub use directives::validate as validate_directives;
mod wildcards;
pub use responses::pages;
pub use wildcards::check_overlap;

pub fn check_pool_limit(config: &str) -> Result<()> {
    if config
        .lines()
        .filter(|line| line.starts_with("upstream ysnp_pool_"))
        .count()
        > 64
    {
        return Err("upstream keepalive pool limit exceeded".into());
    }
    Ok(())
}

// Match the original request URI, not a decoded or internally rewritten
// location. The named device fallback must apply the same checks again.
macro_rules! proof_guard {
    () => {
        r#"    error_log stderr emerg;
    access_log off;
    if ($scheme != http) { return 404 'Request failed'; }
    if ($request_method !~ ^(GET|HEAD)$) { return 404 'Request failed'; }
    if ($request_uri !~ "^/[.]well-known/acme-challenge/[A-Za-z0-9_-]{1,256}$") { return 404 'Request failed'; }
    proxy_http_version 1.1;
    proxy_pass_request_headers off;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header Transfer-Encoding "";
    proxy_set_header Host $host;
    proxy_set_header Connection close;
    proxy_ignore_headers X-Accel-Redirect;
    proxy_hide_header Set-Cookie;
    proxy_hide_header X-Gate-Block;
    proxy_hide_header Alt-Svc;
    proxy_cache off;
    proxy_redirect off;
    proxy_next_upstream off;
"#
    };
}

macro_rules! local_proof {
    () => {
        concat!(
            "location ^~ /.well-known/acme-challenge/ {\n",
            proof_guard!(),
            "    proxy_set_header X-Gate-Scope acme;\n",
            "    proxy_pass http://unix:/run/certificates/http01.sock;\n"
        )
    };
}

/// Shared port-80 include for the default site and all hosts without a
/// passthrough destination. A local miss must not reach a backend here.
pub const HTTP01: &str = concat!(
    local_proof!(),
    "    proxy_set_header X-Gate-Passthrough 0;\n}\n"
);

pub fn link_local(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v) => v.is_link_local(),
        IpAddr::V6(v) => v.is_unicast_link_local(),
    }
}

/// External links and HTTP/3 advertisements can differ from the
/// container's fixed listeners, e.g. with the development port mappings.
pub fn published_port(listener: u16) -> u16 {
    let name = match listener {
        80 => "YSNP_HTTP_PUBLIC_PORT",
        443 => "YSNP_HTTPS_PUBLIC_PORT",
        82 => "YSNP_METRICS_PUBLIC_PORT",
        _ => return listener,
    };
    std::env::var(name)
        .ok()
        .and_then(|v| v.rsplit(':').next()?.parse::<u16>().ok())
        .filter(|p| *p != 0)
        .unwrap_or(listener)
}
pub fn published_suffix(listener: u16) -> String {
    let port = published_port(listener);
    if port == listener {
        String::new()
    } else {
        format!(":{port}")
    }
}

/// Protect the public, management, metrics and Angie status listeners.
/// A live gateway has no preview listeners on 8181, 8182, 19080 or 19443.
pub fn live_port(port: u16) -> bool {
    matches!(port, 80 | 81 | 82 | 443 | 19081)
}
/// Snapshot the current network namespace once per configuration pass.
/// Re-read it on reload: container addresses can change during a deployment.
pub struct LocalAddresses(BTreeSet<IpAddr>);
impl LocalAddresses {
    pub fn read() -> Result<Self> {
        let addresses = nix::ifaddrs::getifaddrs()?
            .filter_map(|interface| interface.address)
            .filter_map(|addr| {
                addr.as_sockaddr_in()
                    .map(|v| IpAddr::V4(v.ip()))
                    .or_else(|| {
                        addr.as_sockaddr_in6()
                            .map(|v| IpAddr::V6(v.ip()).to_canonical())
                    })
            })
            .collect();
        Ok(Self(addresses))
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        ip.is_loopback() || self.0.contains(&ip)
    }

    fn listener(&self, ip: IpAddr, port: u16, live: bool) -> bool {
        self.contains(ip)
            && (live_port(port) || !live && matches!(port, 8181 | 8182 | 19080 | 19443))
    }
}

fn challenge(host: &Value, live: bool, local: &LocalAddresses) -> Result<String> {
    if !flag(host, "acme_passthrough", false)? {
        return Ok("include /run/config/http01.conf;\n".into());
    }
    if host["type"] != "proxy" || !matches!(field(host, "scheme", "http")?, "http" | "https") {
        return Err("HTTP-01 passthrough requires a proxy destination".into());
    }
    // A device proof always uses plain HTTP and the original challenge URI.
    // Only the pinned IP is shared with the application, never its scheme,
    // port or folder. The application route separately validates the folder.
    let target = field(host, "target", "")?;
    let address = target.split_once('/').map_or(target, |(ip, _)| ip);
    let ip = address.parse::<IpAddr>()?.to_canonical();
    let port = host.get("acme_port").map(number).transpose()?.unwrap_or(80);
    if link_local(ip)
        || ip.is_unspecified()
        || ip.is_multicast()
        || (live || port != 80) && local.listener(ip, port, live)
    {
        return Err("invalid or recursive HTTP-01 destination".into());
    }
    let destination = std::net::SocketAddr::new(ip, port);
    let guard = proof_guard!();
    let local = local_proof!();
    Ok(format!(
        "{local}    proxy_set_header X-Gate-Passthrough 1;
    proxy_intercept_errors on;
    error_page 461 = @ysnp_device_proof;
}}
location @ysnp_device_proof {{
{guard}    proxy_pass http://{destination};
}}
"
    ))
}
fn flag(row: &Value, key: &str, default: bool) -> Result<bool> {
    match row.get(key) {
        None => Ok(default),
        Some(Value::Bool(v)) => Ok(*v),
        _ => Err("invalid host switch".into()),
    }
}
fn field<'a>(row: &'a Value, key: &str, default: &'a str) -> Result<&'a str> {
    match row.get(key) {
        None => Ok(default),
        Some(Value::String(v)) => Ok(v),
        _ => Err("invalid host field".into()),
    }
}
fn num(raw: &str) -> Result<u16> {
    if raw.is_empty() || raw.len() > 5 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid port or status".into());
    }
    let n = raw.parse::<u16>()?;
    if n == 0 {
        return Err("positive number required".into());
    }
    Ok(n)
}
fn number(v: &Value) -> Result<u16> {
    match v {
        Value::String(s) => num(s),
        Value::Number(n) => num(&n.to_string()),
        _ => Err("invalid number".into()),
    }
}

fn name(raw: &str, wild: bool) -> Result<String> {
    let bare = if wild {
        raw.strip_prefix("*.").unwrap_or(raw)
    } else {
        raw
    };
    if raw.len() > 253
        || !bare.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        })
    {
        return Err("invalid hostname or unsupported source folder".into());
    }
    Ok(raw.to_ascii_lowercase())
}

fn authority(raw: &str) -> Result<String> {
    if let Ok(ip) = raw.parse::<std::net::Ipv6Addr>() {
        return Ok(format!("[{ip}]"));
    }
    name(raw, false)
}

fn redirect(host: &Value) -> Result<String> {
    let code = host
        .get("redirect_code")
        .map(number)
        .transpose()?
        .unwrap_or(301);
    let url = field(host, "redirect_url", "")?;
    if !matches!(code, 301 | 302 | 303 | 307 | 308) || url.len() > 2048 {
        return Err("unsupported redirect".into());
    }
    let (scheme, rest) = url.split_once("://").ok_or("missing redirect scheme")?;
    if !matches!(scheme, "http" | "https" | "$scheme") {
        return Err("invalid redirect scheme".into());
    }
    let (dest, tail) = rest.split_once('/').unwrap_or((rest, ""));
    let (addr, port) = if let Some(ip) = dest.strip_prefix('[') {
        let (ip, suffix) = ip.split_once(']').ok_or("invalid redirect address")?;
        ip.parse::<std::net::Ipv6Addr>()?;
        (
            ip,
            if suffix.is_empty() {
                None
            } else {
                Some(suffix.strip_prefix(':').ok_or("invalid redirect port")?)
            },
        )
    } else if let Some((addr, p)) = dest.split_once(':') {
        (addr, Some(p))
    } else {
        (dest, None)
    };
    authority(addr)?;
    if let Some(p) = port {
        num(p)?;
    }
    if !tail
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || b"_./~+%?&=@:-".contains(&c))
    {
        return Err("invalid redirect path".into());
    }
    let suffix = if flag(host, "preserve_path", false)? {
        "$request_uri"
    } else {
        ""
    };
    Ok(format!("return {code} {url}{suffix};"))
}

pub(crate) const DEFAULT_BODY_BUFFER: &str = "128k";

pub(crate) fn validate_tuning(row: &Value, old: &Value) -> Result<()> {
    tuning(row, &mut String::new(), false)?;
    // Reject new immediate timeouts on writes only. Existing routes must
    // still load and unrelated changes must remain possible.
    if let Some(options) = row["tuning"].as_object() {
        for (key, item) in options {
            if key.ends_with("_timeout")
                && item["enabled"] == true
                && item != &old["tuning"][key]
                && item["value"]
                    .as_str()
                    .is_some_and(|s| !s.contains(|c: char| matches!(c, '1'..='9')))
            {
                return Err("zero proxy timeout".into());
            }
        }
    }
    Ok(())
}

#[test]
fn prevent_new_zero_timeouts_without_breaking_saved_routes() -> Result<()> {
    let mut row =
        serde_json::json!({"tuning":{"client_max_body_size":{"enabled":true,"value":"0"}}});
    validate_tuning(&row, &Value::Null)?;
    for key in [
        "proxy_connect_timeout",
        "proxy_read_timeout",
        "proxy_send_timeout",
        "send_timeout",
    ] {
        for zero in ["0", "00ms", "0s", "0m", "0h", "0d"] {
            row["tuning"][key] = serde_json::json!({"enabled":true,"value":zero});
            assert!(validate_tuning(&row, &Value::Null).is_err());
            validate_tuning(&row, &row)?;
            row["tuning"][key]["enabled"] = Value::Bool(false);
            validate_tuning(&row, &Value::Null)?;
        }
        row["tuning"][key] = serde_json::json!({"enabled":true,"value":"1ms"});
        validate_tuning(&row, &Value::Null)?;
    }
    Ok(())
}
fn tuning(host: &Value, out: &mut String, ws: bool) -> Result<()> {
    let request = flag(host, "proxy_request_buffering", false)?;
    // Older and imported hosts can opt in without a saved size.
    if request && host["tuning"]["client_body_buffer_size"]["enabled"] != true {
        writeln!(out, "client_body_buffer_size {DEFAULT_BODY_BUFFER};")?;
    }
    let Some(tuning) = host.get("tuning") else {
        writeln!(out, "proxy_read_timeout {}s;", if ws { 3600 } else { 60 })?;
        return Ok(());
    };
    for (key, item) in tuning.as_object().ok_or("invalid host tuning")? {
        let text = field(item, "value", "")?;
        let digits = text.bytes().take_while(u8::is_ascii_digit).count();
        let unit = &text[digits..];
        if !(1..=9).contains(&digits)
            || !match key.as_str() {
                "proxy_connect_timeout"
                | "proxy_read_timeout"
                | "proxy_send_timeout"
                | "send_timeout" => matches!(unit, "" | "ms" | "s" | "m" | "h" | "d"),
                "client_max_body_size" => matches!(unit, "" | "k" | "K" | "m" | "M" | "g" | "G"),
                "client_body_buffer_size" => matches!(unit, "" | "k" | "K" | "m" | "M"),
                _ => false,
            }
        {
            return Err("unsupported proxy tuning".into());
        }
        if item["enabled"].as_bool().ok_or("invalid tuning switch")?
            && (key != "client_body_buffer_size" || request)
        {
            writeln!(out, "{key} {text};")?;
        }
    }
    Ok(())
}

pub(crate) fn upstream_verification(host: &Value) -> Result<bool> {
    let insecure = flag(host, "upstream_insecure", false)?;
    let verify = flag(host, "upstream_verify", false)?;
    if insecure == verify || (insecure && host["upstream_verify"] != false) {
        return Err("explicit upstream TLS policy required".into());
    }
    Ok(verify)
}

fn upstream_tls(host: &Value, out: &mut String) -> Result<()> {
    let verify = upstream_verification(host)?;
    let raw = field(host, "upstream_ca_pem", "")?;
    let ca = if raw.is_empty() {
        "/etc/ssl/certs/ca-certificates.crt"
    } else {
        raw.strip_prefix("/run/config/ca-")
            .and_then(|s| s.strip_suffix(".pem"))
            .filter(|s| {
                s.len() == 64
                    && s.bytes()
                        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            })
            .ok_or("invalid upstream CA file")?;
        raw
    };
    let expected = field(host, "upstream_tls_name", "")?;
    if verify && expected.is_empty() && host["ysnp_verify_address"] == true {
        let ip = field(host, "target", "")?
            .split('/')
            .next()
            .ok_or("missing address")?
            .parse::<IpAddr>()?;
        writeln!(out, "proxy_ssl_name {ip};")?;
    } else if verify || !expected.is_empty() {
        let expected = name(expected, false).map_err(|_| "expected DNS name required")?;
        if expected.parse::<IpAddr>().is_ok() {
            return Err("expected DNS name required".into());
        }
        writeln!(out, "proxy_ssl_server_name on;\nproxy_ssl_name {expected};")?;
    }
    out.push_str("proxy_ssl_session_reuse off;\n");
    if verify {
        writeln!(
            out,
            "proxy_ssl_verify on;\nproxy_ssl_trusted_certificate {ca};\nproxy_ssl_verify_depth 4;"
        )?;
    } else {
        out.push_str("proxy_ssl_verify off;\n");
    }
    Ok(())
}

fn proxy_location(
    host: &Value,
    out: &mut String,
    pool: &mut String,
    (id, index): (i64, usize),
    uri: Option<&str>,
    local: &LocalAddresses,
    protocols: Option<&mut protocol::Targets>,
) -> Result<()> {
    let live = protocols.is_some();
    let scheme = field(host, "scheme", "http")?;
    let raw = field(host, "target", "")?;
    let (ip, folder) = raw.split_once('/').unwrap_or((raw, ""));
    let ip = ip.parse::<IpAddr>()?.to_canonical();
    let port = number(&host["port"])?;
    if link_local(ip) || ip.is_unspecified() || ip.is_multicast() || local.listener(ip, port, live)
    {
        return Err("invalid or recursive destination".into());
    }
    let mut target = std::net::SocketAddr::new(ip, port).to_string();
    if flag(host, "upstream_keepalive", false)? {
        writeln!(
            pool,
            "upstream ysnp_pool_{id}_{index} {{ server {target}; keepalive 2; keepalive_timeout 15s; keepalive_requests 100; }}"
        )?;
        target = format!("ysnp_pool_{id}_{index}");
    }
    if let Some(uri) = uri {
        if !uri.is_empty() && !crate::management::allowed_path(uri) {
            return Err("invalid upstream path".into());
        }
        target.push_str(uri);
    } else if raw.contains('/') {
        let path = folder.strip_suffix('/').unwrap_or(folder);
        if folder.len() > 2048
            || folder.starts_with('/')
            || (!path.is_empty() && path.split('/').any(|p| matches!(p, "" | "." | "..")))
            || !folder
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_./~+@=-".contains(&c))
        {
            return Err("unsupported upstream path".into());
        }
        target.push('/');
        if !path.is_empty() {
            target.push_str(path);
            target.push('/');
        }
    }
    let version = field(host, "upstream_http_version", "1.1")?;
    if !matches!(version, "1.1" | "2" | "3")
        || !matches!(scheme, "http" | "https")
        || (scheme == "http" && version != "1.1")
    {
        return Err("unsupported upstream protocol".into());
    }
    if scheme == "https" {
        upstream_tls(host, out)?;
    }
    let backend = match field(host, "upstream_host", "")? {
        "" => "$host".to_owned(),
        raw => authority(raw)?,
    };
    writeln!(
        out,
        "proxy_pass {scheme}://{target};
proxy_set_header Host {backend};"
    )?;
    if let Some(targets) = protocols {
        targets.configure(host, std::net::SocketAddr::new(ip, port), version, out)?;
    } else {
        writeln!(out, "proxy_http_version {version};")?;
    }
    let ws = flag(host, "websockets", false)?;
    if ws {
        out.push_str(
            r#"set $ysnp_upgrade "";
set $ysnp_connection "";
set $ysnp_request "$request_method:$server_protocol:$http_upgrade:$http_connection";
if ($ysnp_request ~* "^GET:HTTP/1[.]1:websocket:(?:[^,]*,)*[ \x09]*upgrade[ \x09]*(?:,|$)") {
    set $ysnp_upgrade websocket;
    set $ysnp_connection upgrade;
}
proxy_set_header Upgrade $ysnp_upgrade;
proxy_set_header Connection $ysnp_connection;
"#,
        );
        if version != "1.1" {
            if live {
                out.push_str("if ($ysnp_upgrade) { proxy_http_version 1.1; set $gate_proxy_suffix \"-http1.1\"; }\n");
            } else {
                out.push_str("if ($ysnp_upgrade) { proxy_http_version 1.1; }\n");
            }
        }
    } else {
        out.push_str("proxy_set_header Upgrade '';\nproxy_set_header Connection '';\n");
    }
    // Pure application cookies stay in Angie. Mixed headers come from the
    // successful private check, with gateway cookies removed.
    out.push_str(
        r#"auth_request_set $ysnp_cookie $ysnp_clean_cookie;
proxy_set_header Cookie $ysnp_cookie;
proxy_set_header X-Gate-Cookie "";
proxy_hide_header X-Gate-Cookie;
proxy_set_header X-Forwarded-Host $host;
proxy_set_header X-Forwarded-Proto $scheme;
proxy_set_header X-Forwarded-Scheme $scheme;
proxy_set_header X-Forwarded-For $remote_addr;
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Client-IP "";
proxy_set_header CF-Connecting-IP "";
proxy_set_header Forwarded "";
proxy_set_header X-Gate-Scope "";
proxy_set_header X-Gate-IP "";
proxy_set_header X-Gate-Original "";
proxy_set_header X-Gate-Check "";
proxy_set_header X-Gate-Location "";
proxy_set_header X-Gate-Visitor "";
proxy_set_header X-Gate-Block "";
proxy_set_header X-Gate-Blocks "";
proxy_hide_header X-Gate-Block;
proxy_hide_header Alt-Svc;
proxy_ignore_headers X-Accel-Redirect;
"#,
    );
    let auth = if flag(host, "forward_auth", false)? {
        "$http_authorization"
    } else {
        "\"\""
    };
    writeln!(out, "proxy_set_header Authorization {auth};")?;
    for key in BUFFER_FLAGS {
        let value = if flag(host, key, false)? { "on" } else { "off" };
        writeln!(out, "{key} {value};")?;
    }
    if !flag(host, "proxy_redirect", true)? {
        out.push_str("proxy_redirect off;\n");
    }
    tuning(host, out, ws)
}

fn inactive(row: &Value, key: &str) -> bool {
    match row.get(key) {
        None | Some(Value::Null) => true,
        Some(Value::Array(a)) => a.is_empty(),
        Some(Value::String(s)) => s.trim().is_empty(),
        _ => false,
    }
}

fn eligible(host: &Value, settings: &Value) -> Result<()> {
    if !flag(host, "enabled", false)? || flag(host, "migration_blocked", false)? {
        return Err("inactive or pending host".into());
    }
    if !inactive(settings, "advanced_http")
        || !inactive(settings, "trusted_proxies")
        || (host["login"] != "totp" && !inactive(host, "totp_keys"))
        || [
            "advanced",
            "locations",
            "filter_ids",
            "certificate_id",
            "access",
            "user_ids",
            "group_ids",
            "totp_user_ids",
            "basic_credentials",
        ]
        .iter()
        .any(|k| !inactive(host, k))
    {
        return Err("unsupported host or policy configuration".into());
    }
    for key in ["cloudflare_only", "cache"] {
        if flag(host, key, false)? {
            return Err("unsupported host feature".into());
        }
    }
    if flag(host, "upstream_keepalive", false)?
        && (host["type"] != "proxy"
            || host["scheme"] != "http"
            || field(host, "upstream_http_version", "1.1")? != "1.1"
            || host["proxy_redirect"] != false
            || flag(host, "forward_auth", false)?)
    {
        return Err("invalid upstream keepalive settings".into());
    }
    let ids = host.get("user_list_ids");
    match field(host, "login", "none")? {
        "none" if inactive(host, "user_list_ids") => (),
        // The gateway authenticates the configured host keys separately.
        // No key data or membership assignment belongs in Angie.
        "totp"
            if host["totp_keys"]
                .as_array()
                .is_some_and(|keys| !keys.is_empty()) =>
        {
            ()
        }
        "basic" | "gui" | "gui_totp"
            if ids.and_then(Value::as_array).is_some_and(|ids| {
                !ids.is_empty() && ids.iter().all(|n| n.as_i64().is_some_and(|id| id > 0))
            }) =>
        {
            ()
        }
        _ => return Err("unsupported sign-in or invalid membership assignment".into()),
    }
    Ok(())
}

// Angie may select a virtual server from an absolute request target before
// it sees Host. Require a host and reject a second authority on every route.
// Location selection and filters use $uri, while proxy_pass can preserve
// the original request target. Check the original path before any rewrite.
// Stop at the first literal '?' and keep dots inside ordinary names valid.
// Servlet backends may strip path parameters before resolving dot segments.
// Backends can read a leading '//' as an authority and '\' as a separator.
// A name ending in '..' can become a dot segment behind a target folder, and
// an encoded slash ends a path parameter in $uri but not on the backend.
// Double backslashes survive Angie's quoted-string parser as PCRE escapes.
const REQUEST_GUARD: &str = r#"if ($http_host = "") { return 444; }
if ($http_host !~* "^(?:[a-z0-9._-]+|\\[[a-f0-9:.]+\\])(?::(?:[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5]))?$") { return 400 'Request failed'; }
if ($request ~* "^[^ ]+ +[a-z][a-z0-9+.-]*:") { return 444; }
if ($request_uri ~* "^[^?]*(?:[\\x00-\\x1f\\x7f]|%(?:[01][0-9a-f]|7f)|(?:[/\\x5c]|%2f|%5c)(?:[.]|%2e){1,2}(?:[/?;\\x5c]|%2f|%5c|%3b|$))") { return 400 'Request failed'; }
if ($request_uri ~* "^(?:/|%2f){2}|^[^?]*(?:[\\x5c]|%5c|[^./?](?:[.]|%2e){2}(?:[/?;]|%2f|%3b|$)|(?:;|%3b)[^/?]*%2f)") { return 400 'Request failed'; }
"#;
// Empty parameter-only segments and private endpoints have no unambiguous
// upstream path. $uri is decoded and excludes the query string.
const PUBLIC_PATH_GUARD: &str = r#"if ($uri ~ "(?:/;|^/(?:_gate|_access|_nrg|[.]well-known/acme-challenge)(?:;|/.*;))") { return 400 'Request failed'; }
"#;
const INTERNAL_PATH_GUARD: &str = r#"if ($uri ~ ";") { return 400 'Request failed'; }
"#;
const TLS_GUARD: &str = "if ($ssl_server_name != $host) { return 421 'Request failed'; }\n";

// auth_delay runs in the access phase only. Public returns a private 470
// after rejecting a form, so only that request enters the delayed location.
// The final lookup uses Angie's request ID and never resubmits credentials.
const FORM_DENIAL: &str =
    "location = /_nrg/form-denied { internal; access_log off; return 401 'Denied'; }\n";

fn form_delay(service: &str) -> String {
    format!(
        "location @ysnp_{service}_wait {{
    access_log off;
    error_log stderr emerg;
    auth_request /_nrg/form-denied;
    auth_delay {}s;
    error_page 401 = @ysnp_{service}_reply;
    error_page 500 @ysnp_failure;
}}\n",
        crate::throttle::FAILURE_SECONDS
    )
}

fn basic_delay(settings: &Value) -> Result<u64> {
    let delay = settings
        .get("login_delay")
        .map(number)
        .transpose()?
        .unwrap_or(5);
    if !(2..=60).contains(&delay) {
        return Err("invalid login delay".into());
    }
    Ok(u64::from(delay).max(crate::throttle::FAILURE_SECONDS))
}

// Only an actual 401 from the policy check reaches this named location.
// The initial challenge ends in the rewrite phase. Submitted credentials
// take the delayed access phase without another password verification.
fn basic_challenge(settings: &Value, redirect: &str) -> Result<String> {
    let delay = basic_delay(settings)?;
    let challenge = r#"add_header WWW-Authenticate 'Basic realm="Restricted", charset="UTF-8"' always;
default_type text/plain;"#;
    Ok(format!(
        r#"location = /_nrg/basic-denied {{ internal; access_log off; return 401 'Denied'; }}
location @ysnp_basic {{
{redirect}{challenge}
if ($http_authorization = "") {{ return 401 'Request failed'; }}
auth_request /_nrg/basic-denied;
auth_delay {delay}s;
error_page 401 = @ysnp_basic_reply;
error_page 500 @ysnp_failure;
}}
location @ysnp_basic_reply {{
{challenge}
return 401 'Request failed';
}}
"#
    ))
}

pub fn render(host: &Value, settings: &Value, lists: &[Value], locks: &[Value]) -> Result<String> {
    let id = host["id"]
        .as_i64()
        .filter(|n| *n > 0)
        .ok_or("invalid host ID")?;
    eligible(host, settings)?;
    // The checker also evaluates this policy on every live request.
    Policy::compile(settings, Some(host), &format!("hosts:{id}"), lists, locks)?;
    let domains = host["domains"].as_array().ok_or("hostnames required")?;
    if !(1..=128).contains(&domains.len()) {
        return Err("invalid hostname count".into());
    }
    let mut names = BTreeSet::new();
    for raw in domains {
        let domain = raw.as_str().ok_or("invalid hostname")?;
        if !names.insert(name(domain.strip_suffix('/').unwrap_or(domain), true)?) {
            return Err("duplicate hostname".into());
        }
    }
    let guard = wildcards::guard(host, id, &names)?;
    let names = names.into_iter().collect::<Vec<_>>().join(" ");
    let basic = host["login"] == "basic";
    let gui = matches!(host["login"].as_str(), Some("gui" | "gui_totp" | "totp"));
    let force = flag(host, "force_ssl", false)? || basic || gui;
    let portal = if gui {
        include_str!("portal_location.conf").replace("@ID@", &id.to_string())
            + FORM_DENIAL
            + &form_delay("portal")
    } else {
        "location ^~ /_gate/ { return 404; }".to_owned()
    };
    let credential = if basic {
        "proxy_set_header Authorization $http_authorization;"
    } else {
        ""
    };
    let h3 = flag(host, "http3", true)?;
    let h2 = flag(host, "http2", true)? || h3;
    let forbidden = match field(settings, "blocked_response", "444")? {
        "444" => "return 444;",
        "403" => "return 403 'Request failed';",
        _ => return Err("invalid denial policy".into()),
    };
    let local = LocalAddresses::read()?;
    let responses = responses::Responses::new(host, settings, false, &local)?;
    let close = forbidden == "return 444;";
    let errors = |recover| {
        let pages = responses.errors(gui, close, recover);
        if basic {
            live::basic_errors(&pages)
        } else {
            pages
        }
    };
    let normal_errors = errors(false);
    let challenge_location = if basic {
        basic_challenge(settings, "")?
    } else {
        String::new()
    };
    let mut pool = String::new();
    let mut body = format!(
        r#"server_name {names};
server_tokens off;
{normal_errors}
location = /_ysnp_failure {{ internal; default_type text/plain; return 200 'Request failed'; }}
location @ysnp_redirect {{ default_type text/plain; return 200 'Redirect'; }}
location @ysnp_failure {{ default_type text/plain; return 200 'Request failed'; }}
location @ysnp_denied {{ default_type text/plain; {forbidden} }}
{portal}
{challenge_location}location ^~ /_nrg/ {{ return 404; }}
location = /_ysnp_check {{
    internal;
    client_max_body_size 0;
    proxy_pass http://unix:/run/gateway/checks.sock:/hosts/{id};
    proxy_method GET;
    proxy_pass_request_headers off;
    proxy_pass_request_body off;
    proxy_cache off;
    proxy_ignore_headers X-Accel-Redirect;
    proxy_set_header Content-Length "";
    proxy_set_header Host internal;
    proxy_set_header X-Client-IP $remote_addr;
    proxy_buffer_size 8k;
    proxy_set_header X-Gate-Cookie $ysnp_mixed_cookie;
    {credential}
}}
location / {{
    auth_request /_ysnp_check;
    recursive_error_pages on;
"#
    );
    if flag(host, "block_exploits", false)? {
        body.push_str(r#"if ($args ~* "(union.+select|base64_decode|proc/self/environ|(%3c|<)script|=\.\./|=https?://)") { return 403; }
if ($uri ~* "/(\.env|\.git|\.svn)(/|;|$)") { return 403; }
"#);
    }
    match field(host, "type", "")? {
        "proxy" if responses.maintenance => {
            // try_files follows the access phase. A rewrite-phase return
            // here would show the maintenance page before authentication.
            body.push_str("root /;\ntry_files /_ysnp_absent @ysnp_alternative;\n");
        }
        "proxy" => {
            if responses.recover() {
                writeln!(body, "{}\nproxy_intercept_errors off;", errors(true))?;
            }
            proxy_location(host, &mut body, &mut pool, (id, 0), None, &local, None)?;
        }
        kind @ ("dead" | "redirect") => {
            // A plain return in the public location precedes auth_request.
            // Jump only after the access phase, using a fixed absent path.
            let reply = if kind == "dead" {
                "return 404;".to_string()
            } else {
                redirect(host)?
            };
            writeln!(
                body,
                "root /;\ntry_files /_ysnp_absent @ysnp_destination;\n}}\nlocation @ysnp_destination {{ {reply}"
            )?;
        }
        _ => return Err("unsupported host type".into()),
    }
    body.push_str("}\n");
    let plain = if force {
        format!("server_name {names};\nlocation / {{ return 444; }}\n")
    } else {
        format!("{body}{}", responses.locations("")?)
    };
    let http2 = if h2 { "on" } else { "off" };
    // Both headers belong to the TLS server. A location-level add_header
    // would mask inherited headers for the portal and error handlers.
    let hsts = match (
        flag(host, "hsts", false)?,
        flag(host, "hsts_subdomains", false)?,
    ) {
        (true, true) => {
            r#"add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;"#
        }
        (true, false) => r#"add_header Strict-Transport-Security "max-age=31536000" always;"#,
        (false, _) => "",
    };
    // Keep every TLS name on the shared UDP listener. An exact disabled
    // name must take precedence over a wildcard. Reject requests arriving
    // on another name's existing QUIC connection before the access phase.
    let alt_svc = r#"add_header Alt-Svc 'h3=":19443"; ma=3600' always;"#;
    let http3 = if h3 {
        "http3 on;"
    } else {
        "http3 off;\nif ($http3) { return 421 'Request failed'; }"
    };
    let headers = format!("{}\n{hsts}", if h3 { alt_svc } else { "" });
    body.push_str(&responses.locations(&headers)?);
    let zone = if settings["monitoring_enabled"] == true
        && settings.get("native_metrics").is_none_or(|v| v == true)
    {
        format!("status_zone hosts_{id};\n")
    } else {
        String::new()
    };
    let http01 = challenge(host, false, &local)?;
    let wildcards::Guard { map, common } = guard;
    Ok(format!(
        "{pool}{map}server {{
listen 127.0.0.1:19080;
{zone}{REQUEST_GUARD}{PUBLIC_PATH_GUARD}{common}{http01}{plain}}}
server {{
listen 127.0.0.1:19443 ssl;
listen 127.0.0.1:19443 quic;
{zone}{REQUEST_GUARD}{PUBLIC_PATH_GUARD}{common}{TLS_GUARD}http2 {http2};
{http3}
{headers}
location ^~ /.well-known/acme-challenge/ {{ return 404; }}
{body}}}
"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // Exercise the emitted rules, including the config quoting layer.
    fn original_path_rejected(path: &str) -> bool {
        let mut rules = 0;
        let mut rejected = false;
        for line in REQUEST_GUARD.lines() {
            let Some(rule) = line.strip_prefix("if ($request_uri ~* \"") else {
                continue;
            };
            let pattern = rule
                .strip_suffix("\") { return 400 'Request failed'; }")
                .expect("unexpected original path guard")
                .replace(r"\\", r"\");
            rules += 1;
            rejected |= regex_lite::RegexBuilder::new(&pattern)
                .case_insensitive(true)
                .build()
                .expect("invalid original path guard")
                .is_match(path);
        }
        assert_eq!(rules, 2);
        rejected
    }

    #[test]
    fn original_path_guard_rejects_dot_segments_and_control_bytes_only_in_path() {
        for sep in ["/", "%2f", "%2F", r"\", "%5c", "%5C"] {
            for dots in [".", "..", "%2E", ".%2e", "%2E.", "%2e%2E"] {
                for end in [
                    "", "?q=a", ";", ";p/x", "%3b", "%3Bfoo/x", "/", "%2F", "%5c", r"\",
                ] {
                    let path = format!("/a{sep}{dots}{end}");
                    assert!(original_path_rejected(&path), "{path:?}");
                }
            }
        }
        for byte in (0..=31u8).chain([127]) {
            assert!(original_path_rejected(&format!("/a%{byte:02X}b")));
            assert!(original_path_rejected(&format!("/a{}b", char::from(byte))));
        }
        for path in [
            "/",
            "/.well-known/acme-challenge/token",
            "/v1.2/a..b",
            "/.hidden",
            "/file%2Etxt",
            "/public/x;jsessionid=1",
            "/file%3Bversion=2",
            "/a%2fb",
            "/%20",
            "/...",
            "/ok?q=/../&v=%0A",
            "/ok?q=/..;/x&v=.%3B",
            "/_gate/login?next=/a;b&x=%3b",
        ] {
            assert!(!original_path_rejected(path), "{path:?}");
        }
    }

    #[test]
    fn original_path_guard_rejects_paths_that_backends_route_differently() {
        for path in [
            // A leading double slash reads as an authority.
            "//open/secret",
            "///open/secret",
            "/%2fopen/secret",
            "/%2Fopen/secret",
            "//",
            // URL parsers and some servers treat a backslash as a slash.
            r"/app\admin\x",
            r"/\open/secret",
            "/app%5cadmin/x",
            "/app%5Cadmin/x",
            // Appended to a target folder, the rest becomes a dot segment.
            "/api..",
            "/api..?q=a",
            "/api../secret",
            "/api..%2fsecret",
            "/api.%2e/secret",
            "/api%2E./secret",
            "/api%2e%2E%2Fsecret",
            "/api..;a/secret",
            "/api..%3Ba/secret",
            // The decoded slash hides the remaining parameter from $uri.
            "/app;a%2fb/admin/x",
            "/app;%2Fb/admin/x",
            "/app;a%3bb%2fc/admin/x",
            "/app%3ba%2fb/admin/x",
            "/app;a;b%2fc/admin/x",
            "/x.bak;a%2fb",
        ] {
            assert!(original_path_rejected(path), "{path:?}");
        }
        for path in [
            "/open//x",
            "/open/x;jsessionid=1",
            "/open/x;v=1/a%2fb",
            "/open/a%2fb;v=1",
            "/compare/a..b",
            "/compare/a...b",
            "/wait...",
            "/v1./x",
            "/open/x?next=//a/../b&c=..",
            r"/open/x?next=\a&b=%5c&c=;%2f",
            "/open/x?..",
        ] {
            assert!(!original_path_rejected(path), "{path:?}");
        }
    }

    #[test]
    fn http_link_local_destinations_are_invalid() {
        for target in ["169.254.1.1", "::ffff:169.254.1.1", "fe80::1", "febf::1"] {
            let mut h = host();
            h["target"] = json!(target);
            assert!(render(&h, &json!({}), &[], &[]).is_err());
        }
        assert!(!link_local("192.168.0.10".parse().unwrap()));
        assert!(!link_local("fd00::1".parse().unwrap()));
    }

    fn host() -> Value {
        json!({"id":7,"enabled":true,"type":"proxy","domains":["proxy.example.org"],
            "target":"192.0.2.1","port":8080,"scheme":"http","proxy_request_buffering":false,
            "websockets":true,"proxy_buffering":true,"block_exploits":true})
    }

    fn config(host: &Value) -> Result<String> {
        render(host, &json!({}), &[], &[])
    }

    #[test]
    fn legacy_hosts_stream_by_default_and_keep_the_upload_limit() -> Result<()> {
        let mut h = host();
        for key in BUFFER_FLAGS {
            h.as_object_mut().unwrap().remove(key);
        }
        h["tuning"] = json!({
            "client_body_buffer_size":{"enabled":true,"value":"256k"},
            "client_max_body_size":{"enabled":true,"value":"20g"}
        });
        for request in [false, true] {
            if request {
                h["proxy_request_buffering"] = json!(true);
            }
            for response in [false, true] {
                if response {
                    h["proxy_buffering"] = json!(true);
                }
                let c = config(&h)?;
                for (key, enabled) in [
                    ("proxy_request_buffering", request),
                    ("proxy_buffering", response),
                ] {
                    let value = if enabled { "on" } else { "off" };
                    assert_eq!(c.matches(&format!("{key} {value};")).count(), 2);
                }
                assert_eq!(c.matches("client_max_body_size 20g;").count(), 2);
                assert_eq!(c.contains("client_body_buffer_size "), request);
                assert_eq!(c.contains("client_body_buffer_size 256k;"), request);
                h.as_object_mut().unwrap().remove("proxy_buffering");
            }
        }
        h.as_object_mut().unwrap().remove("tuning");
        let c = config(&h)?;
        assert_eq!(c.matches("client_body_buffer_size 128k;").count(), 2);
        assert!(c.contains("proxy_read_timeout 3600s;"));
        Ok(())
    }

    #[test]
    fn interface_addresses_only_block_the_gateways_own_ports() -> Result<()> {
        let local = LocalAddresses(BTreeSet::from([
            "172.17.0.5".parse()?,
            "2001:db8::5".parse()?,
        ]));
        for address in [
            "172.17.0.5",
            "::ffff:172.17.0.5",
            "2001:db8::5",
            "127.0.0.2",
            "::1",
        ] {
            let ip = address.parse()?;
            for port in [80, 81, 82, 443, 19081] {
                assert!(local.listener(ip, port, true));
            }
            assert!(local.listener(ip, 19443, false));
            assert!(!local.listener(ip, 19443, true));
            assert!(!local.listener(ip, 8080, true));
            let mut row = host();
            row["target"] = json!(format!("{address}/app"));
            row["port"] = json!(443);
            row["acme_passthrough"] = json!(true);
            assert!(challenge(&row, true, &local).is_err());
            assert!(
                proxy_location(
                    &row,
                    &mut String::new(),
                    &mut String::new(),
                    (1, 0),
                    None,
                    &local,
                    None
                )
                .is_err()
            );
            row["offline_action"] = json!("target");
            row["offline_target"] = json!(address);
            row["offline_port"] = json!(80);
            assert!(responses::Responses::new(&row, &json!({}), true, &local).is_err());
        }
        assert!(!local.listener("172.17.0.6".parse()?, 443, true));
        Ok(())
    }

    #[test]
    fn loopback_routes_use_private_authorization_and_filter_headers() -> Result<()> {
        let mut h = host();
        h["domains"] = json!(["proxy.example.org", "*.LAB.example.org"]);
        let c = config(&h)?;
        assert_eq!(
            c.matches("server_name *.lab.example.org proxy.example.org;")
                .count(),
            2
        );
        assert!(c.contains("listen 127.0.0.1:19080;"));
        assert!(c.contains("listen 127.0.0.1:19443 ssl;"));
        assert_eq!(c.matches("include /run/config/http01.conf;").count(), 1);
        for directive in [
            "proxy_pass http://192.0.2.1:8080;",
            "auth_request /_ysnp_check;",
            "proxy_pass http://unix:/run/gateway/checks.sock:/hosts/7;",
            "proxy_method GET;",
            "proxy_pass_request_headers off;",
            "proxy_pass_request_body off;",
            "proxy_set_header X-Client-IP $remote_addr;",
            "auth_request_set $ysnp_cookie $ysnp_clean_cookie;",
            "proxy_set_header X-Gate-Cookie $ysnp_mixed_cookie;",
            "proxy_set_header X-Gate-Cookie \"\";",
            "proxy_set_header Authorization \"\";",
            "proxy_set_header Cookie $ysnp_cookie;",
            "proxy_set_header X-Forwarded-For $remote_addr;",
            "proxy_set_header Upgrade $ysnp_upgrade;",
            "proxy_buffering on;",
            "proxy_request_buffering off;",
            "proxy_read_timeout 3600s;",
        ] {
            assert_eq!(c.matches(directive).count(), 2, "{directive}");
        }
        Ok(())
    }

    #[test]
    fn wildcard_accepts_only_anonymous_matching_authorities() -> Result<()> {
        let mut h = host();
        h["domains"] = json!(["*.LAB.example.org", "exact.example.org"]);
        let c = config(&h)?;
        assert_eq!(
            c.matches("if ($ysnp_authority_7 = 0) { return 444; }")
                .count(),
            2
        );
        assert!(c.contains("map $host $ysnp_authority_7 {"));
        assert!(c.contains("?[.]lab[.]example[.]org$"));
        assert!(c.contains("^exact[.]example[.]org$"));
        assert_eq!(c.matches("if ($ssl_server_name != $host)").count(), 1);
        h["forward_auth"] = json!(true);
        assert!(config(&h).is_err());
        h["forward_auth"] = json!(false);
        h["user_list_ids"] = json!([8]);
        for method in ["gui", "basic", "gui_totp"] {
            h["login"] = json!(method);
            assert!(config(&h).is_err());
        }
        h["login"] = json!("totp");
        h["totp_keys"] = json!([{"name":"masked","secret":"masked"}]);
        assert!(config(&h).is_err());
        Ok(())
    }

    #[test]
    fn status_zones_only_use_the_numeric_host_id_when_enabled() -> Result<()> {
        for (settings, expected) in [
            (json!({}), 0),
            (json!({"monitoring_enabled":false,"native_metrics":true}), 0),
            (json!({"monitoring_enabled":true,"native_metrics":false}), 0),
            (json!({"monitoring_enabled":true}), 2),
            (json!({"monitoring_enabled":true,"native_metrics":true}), 2),
        ] {
            let text = render(&host(), &settings, &[], &[])?;
            assert_eq!(text.matches("status_zone hosts_7;").count(), expected);
        }
        let mut h = host();
        h["target"] = json!("127.0.0.1");
        h["port"] = json!(8182);
        assert!(config(&h).is_err());
        Ok(())
    }

    #[test]
    fn browser_protocols_only_advertise_http3_on_enabled_tls_hosts() -> Result<()> {
        let mut h = host();
        let defaults = config(&h)?;
        assert!(defaults.contains("http2 on;\nhttp3 on;"));
        for (h2, h3) in [(true, true), (true, false), (false, true), (false, false)] {
            h["http2"] = json!(h2);
            h["http3"] = json!(h3);
            let c = config(&h)?;
            let (http, tls) = c.split_once("listen 127.0.0.1:19443 ssl;").unwrap();
            assert!(!http.contains(" quic;") && !http.contains("add_header Alt-Svc"));
            assert_eq!(tls.matches("listen 127.0.0.1:19443 quic;").count(), 1);
            assert!(!tls.contains("reuseport"));
            assert_eq!(tls.contains("http2 on;"), h2 || h3);
            assert_eq!(tls.contains("http2 off;"), !(h2 || h3));
            assert_eq!(tls.contains("http3 on;"), h3);
            assert_eq!(tls.contains("http3 off;"), !h3);
            assert!(tls.contains("proxy_hide_header Alt-Svc;"));
            assert!(tls.contains("proxy_http_version 1.1;"));
            if h3 {
                assert!(tls.contains(r#"add_header Alt-Svc 'h3=":19443"; ma=3600' always;"#));
                assert!(tls.contains(TLS_GUARD));
                assert!(!tls.contains("if ($http3) { return 421"));
            } else {
                assert!(!tls.contains("add_header Alt-Svc"));
                let guard = tls
                    .find("if ($http3) { return 421 'Request failed'; }")
                    .unwrap();
                assert!(guard < tls.find("auth_request /_ysnp_check;").unwrap());
            }
        }
        Ok(())
    }

    #[test]
    fn tls_only_basic_and_verified_private_destination() -> Result<()> {
        let mut h = host();
        h["login"] = json!("basic");
        h["user_list_ids"] = json!([1]);
        h["scheme"] = json!("https");
        h["target"] = json!("2001:db8::1/folder");
        h["upstream_tls_name"] = json!("private.example.org");
        h["upstream_verify"] = json!(true);
        h["upstream_http_version"] = json!("3");
        h["tuning"] = json!({"client_max_body_size":{"enabled":true,"value":"250m"}});
        let c = config(&h)?;
        let (http, https) = c.split_once("listen 127.0.0.1:19443 ssl;").unwrap();
        assert!(http.contains("return 444;"));
        assert!(!http.contains("Authorization") && !http.contains("proxy_pass"));
        assert!(https.contains("auth_delay 5s;"));
        assert!(https.contains("proxy_pass https://[2001:db8::1]:8080/folder/;"));
        assert!(https.contains("proxy_ssl_verify on;"));
        assert!(https.contains("proxy_ssl_name private.example.org;"));
        assert!(https.contains("proxy_http_version 3;"));
        assert!(https.contains("if ($ysnp_upgrade) { proxy_http_version 1.1; }"));
        assert!(https.contains("client_max_body_size 250m;"));
        h["upstream_verify"] = json!(false);
        assert!(config(&h).is_err());
        Ok(())
    }

    #[test]
    fn redirect_and_dead_are_guarded_before_the_reply() -> Result<()> {
        let mut h = host();
        h["type"] = json!("redirect");
        h["redirect_url"] = json!("https://example.org:8443/go");
        h["preserve_path"] = json!(true);
        h["redirect_code"] = json!(308);
        for kind in ["redirect", "dead"] {
            h["type"] = json!(kind);
            let c = config(&h)?;
            let access = c.find("auth_request /_ysnp_check;").unwrap();
            let files = c
                .find("try_files /_ysnp_absent @ysnp_destination;")
                .unwrap();
            let reply = c.find("location @ysnp_destination").unwrap();
            assert!(access < files && files < reply);
            assert!(!c.contains("proxy_pass http://192.0.2.1"));
            assert!(c[reply..].starts_with(if kind == "redirect" {
                "location @ysnp_destination { return 308 https://example.org:8443/go$request_uri;"
            } else {
                "location @ysnp_destination { return 404;"
            }));
        }
        Ok(())
    }

    #[test]
    fn exact_http01_proof_then_explicit_device_miss_only() -> Result<()> {
        assert!(HTTP01.contains("X-Gate-Passthrough 0;"));
        assert!(!HTTP01.contains("@ysnp_device_proof"));
        assert!(!HTTP01.contains("error_page 461"));
        let mut h = host();
        h["domains"] = json!(["proxy.test"]);
        h["force_ssl"] = json!(true);
        h["acme_passthrough"] = json!(true);
        h["target"] = json!("127.0.0.1");
        h["acme_port"] = json!(19082);
        let c = config(&h)?;
        let (http, https) = c.split_once("listen 127.0.0.1:19443 ssl;").unwrap();
        assert!(!https.contains("http01.sock"));
        assert!(!https.contains("ysnp_device_proof"));
        assert!(http.contains("proxy_pass http://unix:/run/certificates/http01.sock;"));
        assert!(http.contains("proxy_set_header X-Gate-Passthrough 1;"));
        assert!(http.contains("error_page 461 = @ysnp_device_proof;"));
        assert!(!http.contains("include /run/config/http01.conf;"));
        let (local, device) = http.split_once("location @ysnp_device_proof").unwrap();
        assert!(!local.contains("127.0.0.1:19082"));
        assert!(device.contains("proxy_pass http://127.0.0.1:19082;"));
        assert!(!device.contains("X-Gate-Passthrough"));
        // The server-level Host check precedes the credential-free proof location.
        let (_, proof) = local
            .split_once("location ^~ /.well-known/acme-challenge/")
            .unwrap();
        assert!(local.contains(REQUEST_GUARD));
        for location in [HTTP01, proof, device] {
            for required in [
                "$request_method !~ ^(GET|HEAD)$",
                r#"$request_uri !~ "^/[.]well-known/acme-challenge/[A-Za-z0-9_-]{1,256}$""#,
                "proxy_pass_request_headers off;",
                "proxy_pass_request_body off;",
                "proxy_set_header Host $host;",
                "proxy_ignore_headers X-Accel-Redirect;",
                "proxy_hide_header Set-Cookie;",
                "access_log off;",
            ] {
                assert!(location.contains(required), "{required}");
            }
            for forbidden in [
                "auth_request",
                "$http_",
                "$args",
                "$arg_",
                "$remote_addr",
                "Authorization",
            ] {
                assert!(!location.contains(forbidden), "{forbidden}");
            }
        }
        h.as_object_mut().unwrap().remove("acme_port");
        // The preview uses port 19080, so an existing device on 80 is
        // reachable. The live gateway would route this request to itself.
        assert!(config(&h)?.contains("proxy_pass http://127.0.0.1:80;"));
        assert!(challenge(&h, true, &LocalAddresses::read()?).is_err());
        h["target"] = json!("2001:db8::1");
        assert!(config(&h)?.contains("proxy_pass http://[2001:db8::1]:80;"));
        Ok(())
    }

    #[test]
    fn http01_forwards_to_the_device_http_port_without_the_application_folder() -> Result<()> {
        for scheme in ["http", "https"] {
            let mut h = host();
            h["scheme"] = json!(scheme);
            h["upstream_verify"] = json!(true);
            h["upstream_tls_name"] = json!("device.example.org");
            h["target"] = json!("192.0.2.1/app");
            h["port"] = json!(8443);
            h["acme_passthrough"] = json!(true);
            h["acme_port"] = json!(8081);
            let device = challenge(&h, true, &LocalAddresses::read()?)?;
            assert!(device.contains("proxy_pass http://192.0.2.1:8081;"));
            assert!(!device.contains("/app") && !device.contains("8443"));
            assert!(device.contains("error_page 461 = @ysnp_device_proof;"));
            let c = config(&h)?;
            assert!(c.contains(&format!("proxy_pass {scheme}://192.0.2.1:8443/app/;")));
            assert_eq!(c.contains("proxy_ssl_verify on;"), scheme == "https");
            h.as_object_mut().unwrap().remove("acme_port");
            assert!(
                challenge(&h, true, &LocalAddresses::read()?)?
                    .contains("proxy_pass http://192.0.2.1:80;")
            );
        }
        Ok(())
    }

    #[test]
    fn invalid_device_proof_destinations_fail_closed() {
        for (field, value) in [
            ("target", json!("192.0.2.1/../private")),
            ("target", json!("host.example.org")),
            ("acme_port", json!("80; return 200;")),
            ("acme_port", json!(0)),
            ("acme_port", json!(65536)),
            ("scheme", json!("ftp")),
            ("type", json!("dead")),
            ("acme_passthrough", json!("on")),
        ] {
            let mut h = host();
            h["acme_passthrough"] = json!(true);
            h[field] = value;
            assert!(config(&h).is_err(), "{field}");
        }
        for port in [8181, 8182, 19080, 19081, 19443] {
            let mut h = host();
            h["acme_passthrough"] = json!(true);
            h["target"] = json!("::ffff:127.0.0.1");
            h["acme_port"] = json!(port);
            assert!(config(&h).is_err());
        }
    }

    #[test]
    fn application_login_is_confined_to_tls() -> Result<()> {
        let mut h = host();
        h["login"] = json!("gui");
        h["user_list_ids"] = json!([42]);
        let text = config(&h)?;
        let (http, https) = text.split_once("listen 127.0.0.1:19443 ssl;").unwrap();
        assert!(!http.contains("scgi_pass") && !http.contains("proxy_pass"));
        assert!(https.contains("scgi_param GATE_SCOPE hosts:7;"));
        assert!(https.contains("error_page 401 = @ysnp_login;"));
        assert!(https.contains("scgi_intercept_errors on;"));
        assert!(https.contains("error_page 470 = @ysnp_portal_wait;"));
        assert!(https.contains(FORM_DENIAL) && https.contains(&form_delay("portal")));
        assert!(https.contains("X-Gate-Cookie $ysnp_mixed_cookie"));
        Ok(())
    }
    #[test]
    fn hsts_and_alt_svc_are_inherited_by_portal_and_error_locations() -> Result<()> {
        let mut h = host();
        h["login"] = json!("gui");
        h["user_list_ids"] = json!([42]);
        for enabled in [false, true] {
            for subdomains in [false, true] {
                for quic in [false, true] {
                    h["hsts"] = json!(enabled);
                    h["hsts_subdomains"] = json!(subdomains);
                    h["http3"] = json!(quic);
                    let text = config(&h)?;
                    let (plain, tls) = text.split_once("listen 127.0.0.1:19443 ssl;").unwrap();
                    assert!(!plain.contains("Strict-Transport-Security"));
                    let (server, locations) = tls.split_once("location ^~ /.well-known/").unwrap();
                    assert!(locations.contains("scgi_pass unix:/run/config/public.sock;"));
                    assert!(!locations.contains("add_header "));
                    assert_eq!(server.contains("add_header Alt-Svc "), quic);
                    assert_eq!(
                        server
                            .matches("add_header Strict-Transport-Security ")
                            .count(),
                        usize::from(enabled)
                    );
                    if enabled {
                        let suffix = if subdomains {
                            "; includeSubDomains"
                        } else {
                            ""
                        };
                        assert!(server.contains(&format!(r#"add_header Strict-Transport-Security "max-age=31536000{suffix}" always;"#)));
                    }
                }
            }
        }
        Ok(())
    }

    #[test]
    fn host_totp_uses_only_the_tls_portal_and_never_renders_keys() -> Result<()> {
        let mut h = host();
        h["login"] = json!("totp");
        for bad in [Value::Null, json!([]), json!("PRIVATE"), json!({})] {
            h["totp_keys"] = bad;
            assert!(config(&h).is_err());
        }
        h["totp_keys"] = json!([{"name":"PRIVATE","secret":"PRIVATE"}]);
        let text = config(&h)?;
        assert!(!text.contains("PRIVATE"));
        let (plain, tls) = text.split_once("listen 127.0.0.1:19443 ssl;").unwrap();
        assert!(plain.contains("return 444;"));
        assert!(!plain.contains("scgi_pass") && !plain.contains("proxy_pass"));
        assert!(tls.contains("scgi_param GATE_SCOPE hosts:7;"));
        assert!(tls.contains("proxy_set_header X-Gate-Cookie $ysnp_mixed_cookie;"));
        assert!(tls.contains("auth_request /_ysnp_check;"));
        assert!(tls.contains("error_page 401 = @ysnp_login;"));
        h["login"] = json!("none");
        assert!(config(&h).is_err());
        Ok(())
    }
    #[test]
    fn invalid_or_unsupported_configuration_never_downgrades_policy() {
        for (k, v) in [
            ("enabled", json!(false)),
            ("migration_blocked", json!(true)),
            ("domains", json!(["*.example.test; listen 443"])),
            ("domains", json!(["x", "X"])),
            ("domains", json!(["app.example.org/admin"])),
            ("target", json!("host.internal")),
            ("target", json!("127.0.0.1/path/../admin")),
            ("port", json!("80; }")),
            ("upstream_host", json!("$http_host")),
            ("advanced", json!("return 200;")),
            ("locations", json!([{"path":"/","access":{"blocked":true}}])),
            ("certificate_id", json!(7)),
            ("cloudflare_only", json!(true)),
            ("maintenance_enabled", json!("yes")),
            ("login", json!("gui")),
            ("login", json!("basic")),
            ("allow_ids", json!([999])),
            ("http3", json!("on")),
            ("http2", json!(1)),
            ("hsts", json!("on")),
            ("hsts_subdomains", json!(1)),
            ("proxy_request_buffering", json!("off")),
            (
                "tuning",
                json!({"proxy_read_timeout":{"enabled":true,"value":"5s; return 200"}}),
            ),
            ("tuning", json!({"include":{"enabled":true,"value":"10"}})),
            ("scheme", json!("https")),
            ("type", json!("management")),
        ] {
            let mut h = host();
            h[k] = v;
            assert!(config(&h).is_err(), "{k}");
        }
        for destination in [
            "http://localhost:1234@other.invalid/",
            "javascript:bad",
            "https://example.org/$host",
            "https://example.org/;return 204",
            "https://example.org?x=y",
        ] {
            let mut h = host();
            h["type"] = json!("redirect");
            h["redirect_url"] = json!(destination);
            assert!(config(&h).is_err());
        }
        for global in [
            json!({"advanced_http":"return 200;"}),
            json!({"trusted_proxies":["127.0.0.1"]}),
            json!({"global_ids":[55]}),
        ] {
            assert!(render(&host(), &global, &[], &[]).is_err());
        }
    }
}

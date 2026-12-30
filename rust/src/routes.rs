//! Loopback-only preview routes. Callers must reserve TCP and QUIC with
//! a rejecting default_server, reject duplicate host assignments and check
//! the whole candidate with Angie before use. TLS material is inherited.
use crate::{Result, access::Policy};
use serde_json::Value;
use std::{collections::BTreeSet, fmt::Write, net::IpAddr};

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

fn challenge(host: &Value) -> Result<String> {
    if !flag(host, "acme_passthrough", false)? {
        return Ok("include /run/config/http01.conf;\n".into());
    }
    if host["type"] != "proxy" || field(host, "scheme", "http")? != "http" {
        return Err("HTTP-01 passthrough requires an HTTP proxy destination".into());
    }
    let ip = field(host, "target", "")?.parse::<IpAddr>()?.to_canonical();
    let port = host.get("acme_port").map(number).transpose()?.unwrap_or(80);
    if ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_loopback() && matches!(port, 8181 | 19080 | 19081 | 19443)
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

fn tuning(host: &Value, out: &mut String, ws: bool) -> Result<()> {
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
        if item["enabled"].as_bool().ok_or("invalid tuning switch")? {
            writeln!(out, "{key} {text};")?;
        }
    }
    Ok(())
}

fn proxy(host: &Value, out: &mut String) -> Result<()> {
    let scheme = field(host, "scheme", "http")?;
    let raw = field(host, "target", "")?;
    let (ip, folder) = raw.split_once('/').unwrap_or((raw, ""));
    let ip = ip.parse::<IpAddr>()?.to_canonical();
    let port = number(&host["port"])?;
    if ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_loopback() && matches!(port, 8181 | 19080 | 19081 | 19443)
    {
        return Err("invalid or recursive destination".into());
    }
    let mut target = std::net::SocketAddr::new(ip, port).to_string();
    if raw.contains('/') {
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
        if !flag(host, "upstream_verify", false)?
            || flag(host, "upstream_insecure", false)?
            || !field(host, "upstream_ca_pem", "")?.trim().is_empty()
        {
            return Err("verified upstream with system trust required".into());
        }
        let expected = name(field(host, "upstream_tls_name", "")?, false)?;
        if expected.parse::<IpAddr>().is_ok() {
            return Err("expected DNS name required".into());
        }
        writeln!(
            out,
            "proxy_ssl_server_name on;
proxy_ssl_name {expected};
proxy_ssl_verify on;
proxy_ssl_session_reuse off;
proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
proxy_ssl_verify_depth 4;"
        )?;
    }
    let backend = match field(host, "upstream_host", "")? {
        "" => "$host".to_owned(),
        raw => authority(raw)?,
    };
    writeln!(
        out,
        "proxy_pass {scheme}://{target};
proxy_http_version {version};
proxy_set_header Host {backend};"
    )?;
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
            out.push_str("if ($ysnp_upgrade) { proxy_http_version 1.1; }\n");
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
    for key in ["proxy_buffering", "proxy_request_buffering"] {
        let value = if flag(host, key, true)? { "on" } else { "off" };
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
    for key in [
        "cloudflare_only",
        "cache",
        "upstream_keepalive",
        "maintenance_enabled",
    ] {
        if flag(host, key, false)? {
            return Err("unsupported host feature".into());
        }
    }
    if !matches!(
        field(host, "error_page_mode", "inherit")?,
        "inherit" | "neutral"
    ) || field(settings, "error_page_mode", "neutral")? != "neutral"
        || field(host, "offline_action", "neutral")? != "neutral"
    {
        return Err("unsupported custom response".into());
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
    let names = names.into_iter().collect::<Vec<_>>().join(" ");
    let basic = host["login"] == "basic";
    let gui = matches!(host["login"].as_str(), Some("gui" | "gui_totp" | "totp"));
    let force = flag(host, "force_ssl", false)? || basic || gui;
    let portal = if gui {
        include_str!("portal_location.conf").replace("@ID@", &id.to_string())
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
    let unauthorized = if gui {
        "= @ysnp_login"
    } else {
        "@ysnp_failure"
    };
    let mut body = format!(
        r#"server_name {names};
server_tokens off;
error_page 400 414 505 /_ysnp_failure;
error_page 404 405 408 411 413 429 500 501 502 503 504 @ysnp_failure;
error_page 401 {unauthorized};
error_page 403 = @ysnp_denied;
location = /_ysnp_failure {{ internal; default_type text/plain; return 200 'Request failed'; }}
location @ysnp_failure {{ default_type text/plain; return 200 'Request failed'; }}
location @ysnp_denied {{ default_type text/plain; {forbidden} }}
{portal}
location ^~ /_nrg/ {{ return 404; }}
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
"#
    );
    if basic {
        let delay = settings
            .get("login_delay")
            .map(number)
            .transpose()?
            .unwrap_or(5);
        if !(2..=60).contains(&delay) {
            return Err("invalid login delay".into());
        }
        writeln!(body, "auth_delay {delay}s;")?;
    }
    if flag(host, "block_exploits", false)? {
        body.push_str(r#"if ($args ~* "(union.+select|base64_decode|proc/self/environ|(%3c|<)script|=\.\./|=https?://)") { return 403; }
if ($uri ~* "/(\.env|\.git|\.svn)(/|$)") { return 403; }
"#);
    }
    match field(host, "type", "")? {
        "proxy" => proxy(host, &mut body)?,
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
        body.clone()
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
    let http3 = if h3 {
        r#"http3 on;
add_header Alt-Svc 'h3=":19443"; ma=3600' always;"#
    } else {
        "http3 off;\nif ($http3) { return 421 'Request failed'; }"
    };
    let http01 = challenge(host)?;
    Ok(format!(
        "server {{
listen 127.0.0.1:19080;
{http01}{plain}}}
server {{
listen 127.0.0.1:19443 ssl;
listen 127.0.0.1:19443 quic;
http2 {http2};
{http3}
{hsts}
location ^~ /.well-known/acme-challenge/ {{ return 404; }}
{body}}}
"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn host() -> Value {
        json!({"id":7,"enabled":true,"type":"proxy","domains":["proxy.example.org","*.LAB.example.org"],
            "target":"192.0.2.1","port":8080,"scheme":"http","proxy_request_buffering":false,
            "websockets":true,"proxy_buffering":true,"block_exploits":true})
    }

    fn config(host: &Value) -> Result<String> {
        render(host, &json!({}), &[], &[])
    }

    #[test]
    fn loopback_routes_use_private_authorization_and_filter_headers() -> Result<()> {
        let c = config(&host())?;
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
                assert!(!tls.contains("return 421"));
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
        for location in [HTTP01, local, device] {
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
        assert!(config(&h)?.contains("proxy_pass http://127.0.0.1:80;"));
        h["target"] = json!("2001:db8::1");
        assert!(config(&h)?.contains("proxy_pass http://[2001:db8::1]:80;"));
        Ok(())
    }

    #[test]
    fn invalid_device_proof_destinations_fail_closed() {
        for (field, value) in [
            ("target", json!("192.0.2.1/prefix")),
            ("target", json!("host.example.org")),
            ("acme_port", json!("80; return 200;")),
            ("acme_port", json!(0)),
            ("acme_port", json!(65536)),
            ("scheme", json!("https")),
            ("type", json!("dead")),
            ("acme_passthrough", json!("on")),
        ] {
            let mut h = host();
            h["acme_passthrough"] = json!(true);
            h[field] = value;
            assert!(config(&h).is_err(), "{field}");
        }
        for port in [8181, 19080, 19081, 19443] {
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
            ("maintenance_enabled", json!(true)),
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

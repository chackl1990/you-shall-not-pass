//! Saved pages are bytes in the configuration tmpfs. Only generated file
//! names and validated destinations enter Angie directives.
use super::{LocalAddresses, field, flag, name, number};
use crate::Result;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fmt::Write,
    net::{IpAddr, SocketAddr},
};

const MAX_HTML: usize = 256 * 1024;
const PAGE_HEADERS: &str = r#"default_type text/html;
add_header Content-Security-Policy "sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline'; frame-ancestors 'none'" always;"#;

fn html<'a>(row: &'a Value, key: &str, required: bool) -> Result<&'a str> {
    let source = field(row, key, "")?;
    if source.len() > MAX_HTML || required && source.trim().is_empty() {
        return Err("invalid custom HTML".into());
    }
    Ok(source)
}

fn error<'a>(host: &'a Value, settings: &'a Value) -> Result<Option<&'a str>> {
    let global = field(settings, "error_page_mode", "neutral")?;
    let local = field(host, "error_page_mode", "inherit")?;
    let shared = html(settings, "error_html", global == "html")?;
    let own = html(host, "error_html", local == "html")?;
    if !matches!(global, "neutral" | "html") {
        return Err("invalid error page mode".into());
    }
    match local {
        "inherit" => Ok((global == "html").then_some(shared)),
        "neutral" => Ok(None),
        "html" => Ok(Some(own)),
        _ => Err("invalid error page mode".into()),
    }
}

pub(super) fn filename(data: &str) -> String {
    format!("page-{:x}.html", Sha256::digest(data.as_bytes()))
}

pub(super) struct Responses<'a> {
    error: Option<&'a str>,
    page: Option<&'a str>,
    pub(super) maintenance: bool,
    target: Option<String>,
}

fn selection<'a>(host: &'a Value, mode: &str) -> Result<(&'a str, Option<&'a str>)> {
    let action = field(host, &format!("{mode}_action"), "neutral")?;
    if !matches!(action, "neutral" | "target" | "html") {
        return Err("invalid availability action".into());
    }
    let body = html(host, &format!("{mode}_html"), action == "html")?;
    Ok((
        action,
        (action != "neutral" && !body.is_empty()).then_some(body),
    ))
}

/// Only selected files for this route, with no user-provided path fragments.
/// The startup renderer deduplicates names and enforces the total file budget.
pub fn pages<'a>(host: &'a Value, settings: &'a Value) -> Result<Vec<(String, &'a str)>> {
    let mut files = Vec::new();
    if let Some(page) = error(host, settings)? {
        files.push((filename(page), page));
    }
    if host["type"] == "proxy" {
        let mode = if flag(host, "maintenance_enabled", false)? {
            "maintenance"
        } else {
            "offline"
        };
        if let (_, Some(page)) = selection(host, mode)?
            && files.first().is_none_or(|(_, other)| *other != page)
        {
            files.push((filename(page), page));
        }
    }
    Ok(files)
}

fn alternate(host: &Value, mode: &str, live: bool, local: &LocalAddresses) -> Result<String> {
    let scheme = field(host, &format!("{mode}_scheme"), "http")?;
    let ip = field(host, &format!("{mode}_target"), "")?
        .parse::<IpAddr>()?
        .to_canonical();
    let port = number(&host[format!("{mode}_port")])?;
    if !matches!(scheme, "http" | "https")
        || super::link_local(ip)
        || ip.is_unspecified()
        || ip.is_multicast()
        || local.listener(ip, port, live)
        || (field(host, "target", "")?
            .split('/')
            .next()
            .and_then(|v| v.parse::<IpAddr>().ok())
            .is_some_and(|primary| primary.to_canonical() == ip)
            && number(&host["port"])? == port)
    {
        return Err("invalid alternative destination".into());
    }
    let mut config = String::new();
    let dns = field(host, &format!("{mode}_tls_name"), "")?;
    if scheme == "https" && dns.is_empty() {
        return Err("invalid alternative destination".into());
    }
    if !dns.is_empty() {
        let dns = name(dns, false)?;
        if dns.parse::<IpAddr>().is_ok() {
            return Err("invalid alternative destination".into());
        }
        writeln!(config, "proxy_set_header Host {dns}:{port};")?;
        if scheme == "https" {
            writeln!(config, "proxy_ssl_name {dns};")?;
        }
    } else {
        config.push_str("proxy_set_header Host $proxy_host;\n");
    }
    if scheme == "https" {
        config.push_str("proxy_ssl_server_name on;\nproxy_ssl_verify on;\nproxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;\nproxy_ssl_verify_depth 4;\n");
    }
    writeln!(
        config,
        "proxy_pass {scheme}://{};",
        SocketAddr::new(ip, port)
    )?;
    Ok(config)
}

impl<'a> Responses<'a> {
    pub(super) fn new(
        host: &'a Value,
        settings: &'a Value,
        live: bool,
        local: &LocalAddresses,
    ) -> Result<Self> {
        let maintenance = flag(host, "maintenance_enabled", false)?;
        let mut result = Self {
            error: error(host, settings)?,
            page: None,
            maintenance,
            target: None,
        };
        if host["type"] != "proxy" {
            if maintenance {
                return Err("maintenance requires proxy".into());
            }
            return Ok(result);
        }
        for mode in ["offline", "maintenance"] {
            let (action, body) = selection(host, mode)?;
            let target = if action == "target" {
                Some(
                    alternate(host, mode, live, local)
                        .map_err(|_| "invalid alternative destination")?,
                )
            } else {
                None
            };
            if (mode == "maintenance") == maintenance {
                result.page = body;
                result.target = target;
            }
        }
        Ok(result)
    }

    /// The offline recovery rule belongs only to the authorized public
    /// location. A failure of auth_request or the portal is never a failover.
    pub(super) fn errors(&self, gui: bool, close: bool, recover: bool) -> String {
        let custom = self.error.is_some();
        let fallback = if custom {
            "/_nrg/custom-error"
        } else {
            "@ysnp_failure"
        };
        let early = if custom { fallback } else { "/_ysnp_failure" };
        let login = if gui { "= @ysnp_login" } else { fallback };
        let blocked = if custom && !close {
            fallback
        } else {
            "= @ysnp_denied"
        };
        let gateway = if recover && self.target.is_some() {
            "= @ysnp_alternative"
        } else if recover && self.page.is_some() {
            "=503 /_nrg/availability"
        } else {
            fallback
        };
        // Defining one error_page in a location stops inheritance. Keep
        // neutral redirect and TLS error bodies alongside every policy.
        format!("error_page 301 302 303 307 308 @ysnp_redirect;
error_page 494 495 496 497 =400 @ysnp_failure;
error_page 400 414 505 {early};
error_page 402 404 405 406 407 408 409 410 411 412 413 415 416 417 421 422 423 424 425 426 428 429 431 451 500 501 503 506 507 508 {fallback};
error_page 401 {login};
error_page 403 {blocked};
error_page 502 504 {gateway};")
    }

    pub(super) fn recover(&self) -> bool {
        !self.maintenance && (self.target.is_some() || self.page.is_some())
    }

    pub(super) fn locations(&self, headers: &str) -> Result<String> {
        let mut out = String::new();
        if let Some(page) = self.error {
            writeln!(
                out,
                "location = /_nrg/custom-error {{
internal;
add_header Cache-Control 'no-store' always;
{headers}
{PAGE_HEADERS}
alias /run/config/{};
}}",
                filename(page)
            )?;
        }
        if !self.maintenance && !self.recover() {
            return Ok(out);
        }
        writeln!(
            out,
            "location = /_nrg/availability {{
internal;
add_header Cache-Control 'no-store' always;
{headers}"
        )?;
        if let Some(page) = self.page {
            writeln!(out, "{PAGE_HEADERS}\nalias /run/config/{};", filename(page))?;
        } else {
            let message = if self.maintenance {
                "Service temporarily unavailable due to maintenance."
            } else {
                "Service temporarily unavailable."
            };
            writeln!(out, "default_type text/plain; return 503 '{message}';")?;
        }
        out.push_str("}\n");
        if let Some(target) = &self.target {
            // A named error_page keeps the incoming method. Only safe reads
            // may reach the second application. Never replay a client body.
            writeln!(
                out,
                r#"location @ysnp_alternative {{
recursive_error_pages on;
error_page 502 503 504 =503 /_nrg/availability;
if ($request_method !~ ^(GET|HEAD)$) {{ return 503; }}
add_header Cache-Control 'no-store' always;
{headers}
proxy_http_version 1.1;
proxy_intercept_errors off;
proxy_connect_timeout 3s;
proxy_read_timeout 10s;
proxy_send_timeout 10s;
proxy_pass_request_headers off;
proxy_pass_request_body off;
proxy_set_header Content-Length "";
proxy_set_header Transfer-Encoding "";
proxy_set_header Connection close;
proxy_hide_header Set-Cookie;
proxy_hide_header Alt-Svc;
proxy_hide_header X-Gate-Cookie;
proxy_hide_header X-Gate-Block;
proxy_ignore_headers X-Accel-Redirect;
proxy_cache off;
proxy_next_upstream off;
{target}}}"#
            )?;
        } else if self.maintenance {
            out.push_str("location @ysnp_alternative { error_page 503 =503 /_nrg/availability; return 503; }\n");
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routes::{check_pool_limit, render};
    use serde_json::json;
    fn host() -> Value {
        json!({"id":31,"enabled":true,"type":"proxy","domains":["test.example"],
          "target":"192.0.2.1","scheme":"http","port":8080,"hsts":true})
    }
    fn config(h: &Value) -> Result<String> {
        render(h, &json!({}), &[], &[])
    }
    #[test]
    fn maintenance_admission_precedes_response_and_skips_primary() -> Result<()> {
        let mut h = host();
        h["maintenance_enabled"] = json!(true);
        h["login"] = json!("gui");
        h["user_list_ids"] = json!([4]);
        let text = config(&h)?;
        let (http, tls) = text.split_once("listen 127.0.0.1:19443 ssl;").unwrap();
        assert!(!http.contains("maintenance"));
        assert!(!text.contains("192.0.2.1"));
        assert!(tls.contains("error_page 401 = @ysnp_login;"));
        let public = tls
            .split_once("location / {")
            .unwrap()
            .1
            .split_once('}')
            .unwrap()
            .0;
        assert!(public.contains("auth_request /_ysnp_check;"));
        assert!(public.contains("try_files /_ysnp_absent @ysnp_alternative;"));
        assert!(!public.contains("return "));
        assert!(tls.contains("return 503 'Service temporarily unavailable due to maintenance.';"));
        h["maintenance_action"] = json!("html");
        h["maintenance_html"] = json!("<b>offline</b>");
        let text = config(&h)?;
        assert!(!text.contains("<b>offline"));
        assert!(text.contains("error_page 503 =503 /_nrg/availability;"));
        assert!(text.contains("location = /_nrg/availability {\ninternal;"));
        assert!(text.contains("alias /run/config/page-"));
        assert_eq!(text.matches("add_header Alt-Svc").count(), 2);
        assert_eq!(
            text.matches("add_header Strict-Transport-Security").count(),
            2
        );
        Ok(())
    }

    #[test]
    fn saved_html_is_sandboxed_deduplicated_and_never_part_of_the_config() -> Result<()> {
        let mut h = host();
        let data = "</b> $host ; } include /private; <script>alert(1)</script>";
        let settings = json!({"error_page_mode":"html","error_html":data,"blocked_response":"403"});
        h["offline_action"] = json!("html");
        h["offline_html"] = json!(data);
        let files = pages(&h, &settings)?;
        assert_eq!(files, vec![(filename(data), data)]);
        let config = render(&h, &settings, &[], &[])?;
        assert!(!config.contains("include /private"));
        assert!(config.contains("error_page 403 /_nrg/custom-error;"));
        assert!(config.contains("error_page 502 504 =503 /_nrg/availability;"));
        assert_eq!(
            config.matches("add_header Content-Security-Policy").count(),
            4
        );
        assert_eq!(
            config
                .matches("add_header Cache-Control 'no-store' always;")
                .count(),
            4
        );
        assert_eq!(
            config
                .matches(&format!("alias /run/config/{};", filename(data)))
                .count(),
            4
        );
        let (http, tls) = config.split_once("listen 127.0.0.1:19443 ssl;").unwrap();
        assert!(
            !http.contains("Strict-Transport-Security") && !http.contains("add_header Alt-Svc")
        );
        assert_eq!(tls.matches("Strict-Transport-Security").count(), 3);
        h["error_page_mode"] = json!("neutral");
        assert!(!render(&h, &settings, &[], &[])?.contains("custom-error"));
        h["error_page_mode"] = json!("html");
        h["error_html"] = json!("host-specific");
        assert_eq!(pages(&h, &settings)?.len(), 2);
        assert!(render(&h, &json!({}), &[], &[])?.contains("error_page 403 = @ysnp_denied;"));
        h["error_html"] = json!("   ");
        assert!(pages(&h, &settings).is_err());
        h["error_html"] = json!("x".repeat(MAX_HTML));
        assert!(pages(&h, &settings).is_ok());
        h["offline_html"] = json!("x".repeat(MAX_HTML + 1));
        assert!(pages(&h, &settings).is_err());
        Ok(())
    }

    #[test]
    fn alternate_never_replays_writes_credentials_or_primary_tls_exception() -> Result<()> {
        let mut h = host();
        h["login"] = json!("basic");
        h["user_list_ids"] = json!([2]);
        h["scheme"] = json!("https");
        h["upstream_insecure"] = json!(true);
        h["upstream_verify"] = json!(false);
        for mode in ["offline", "maintenance"] {
            h["maintenance_enabled"] = json!(mode == "maintenance");
            h[format!("{mode}_action")] = json!("target");
            h[format!("{mode}_scheme")] = json!("https");
            h[format!("{mode}_target")] = json!("2001:db8::1");
            h[format!("{mode}_port")] = json!(443);
            assert!(config(&h).is_err());
            h[format!("{mode}_tls_name")] = json!("fallback.test");
            let text = config(&h)?;
            let (primary, alt) = text.split_once("location @ysnp_alternative {").unwrap();
            assert!(primary.contains("auth_request /_ysnp_check;"));
            assert!(primary.contains("error_page 401 = @ysnp_basic;"));
            assert!(!primary.contains("error_page 401 = @ysnp_alternative;"));
            assert_eq!(primary.contains("proxy_ssl_verify off;"), mode == "offline");
            assert_eq!(
                primary.contains("error_page 502 504 = @ysnp_alternative;"),
                mode == "offline"
            );
            for required in [
                "if ($request_method !~ ^(GET|HEAD)$) { return 503; }",
                "proxy_pass_request_headers off;",
                "proxy_pass_request_body off;",
                "proxy_hide_header Set-Cookie;",
                "proxy_next_upstream off;",
                "proxy_ssl_verify on;",
                "proxy_ssl_name fallback.test;",
                "proxy_pass https://[2001:db8::1]:443;",
                "error_page 502 503 504 =503 /_nrg/availability;",
            ] {
                assert!(alt.contains(required), "{required}");
            }
            assert!(!alt.contains("proxy_ssl_verify off") && !alt.contains("$http_"));
        }
        Ok(())
    }

    #[test]
    fn unsafe_alternative_destinations_fail_closed() {
        for (target, port) in [
            ("192.0.2.1", 8080),
            ("::ffff:127.0.0.1", 19443),
            ("127.0.0.1", 19080),
            ("127.0.0.1", 8182),
            ("192.0.2.2; return 200", 80),
            ("192.0.2.1/path", 80),
            ("::", 80),
        ] {
            let mut h = host();
            h["offline_action"] = json!("target");
            h["offline_target"] = json!(target);
            h["offline_port"] = json!(port);
            assert!(config(&h).is_err());
        }
    }

    #[test]
    fn keepalive_is_bounded_and_per_host() -> Result<()> {
        let mut h = host();
        h["target"] = json!("192.0.2.1/foo");
        h["upstream_keepalive"] = json!(true);
        h["proxy_redirect"] = json!(false);
        let text = config(&h)?;
        assert_eq!(text.matches("upstream ysnp_pool_31_0 { server 192.0.2.1:8080; keepalive 2; keepalive_timeout 15s; keepalive_requests 100; }").count(),1);
        assert_eq!(
            text.matches("proxy_pass http://ysnp_pool_31_0/foo/;")
                .count(),
            2
        );
        assert!(check_pool_limit(&text.repeat(64)).is_ok());
        assert!(check_pool_limit(&text.repeat(65)).is_err());
        for (field, val) in [
            ("forward_auth", json!(true)),
            ("proxy_redirect", json!(true)),
            ("scheme", json!("https")),
            ("upstream_http_version", json!("2")),
        ] {
            let mut invalid = h.clone();
            invalid[field] = val;
            assert!(config(&invalid).is_err());
        }
        h["maintenance_enabled"] = json!(true);
        assert!(!config(&h)?.contains("ysnp_pool_"));
        Ok(())
    }

    #[test]
    fn explicit_https_verification_exception_and_trusted_ca_path() -> Result<()> {
        let mut h = host();
        h["scheme"] = json!("https");
        h["upstream_insecure"] = json!(true);
        assert!(config(&h).is_err());
        h["upstream_verify"] = json!(false);
        assert!(config(&h)?.contains("proxy_ssl_verify off;"));
        h["upstream_verify"] = json!(true);
        h["upstream_tls_name"] = json!("backend.test");
        assert!(config(&h).is_err());
        h["upstream_insecure"] = json!(false);
        let ca = format!("/run/config/ca-{}.pem", "f".repeat(64));
        h["upstream_ca_pem"] = json!(ca);
        assert!(config(&h)?.contains(&format!("proxy_ssl_trusted_certificate {ca};")));
        for bad in [
            "/tmp/ca.pem".to_owned(),
            format!("{ca}; include /tmp/file"),
            ca.to_uppercase(),
            ca.replace("ff", "F"),
        ] {
            h["upstream_ca_pem"] = json!(bad);
            assert!(config(&h).is_err());
        }
        Ok(())
    }
}

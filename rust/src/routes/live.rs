//! Live Angie configuration. Angie selects a normalized prefix, then asks
//! the gateway for that exact, server-selected policy before proxying. Even
//! redirects, HTTPS upgrades, maintenance and the default site are guarded.
use super::{
    directives::Snippet,
    responses::{Responses, filename},
    *,
};
use crate::{
    management::{https_enabled, id, requires_https},
    store::GatewayData,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};

pub struct Routes {
    pub config: String,
    pub workers: u64,
    pub protocols: protocol::Targets,
    pub checks: BTreeMap<String, Value>,
    pub files: HashMap<String, String>,
    pub certificates: HashMap<u64, Vec<String>>,
}
const GLOBAL: &str = r#"
map $http_cookie $ysnp_mixed_cookie {
    default "";
    ~*(?:__Host-(?:csrf|s_|ysnp_|nrg_)|nrg_) $http_cookie;
}
map $ysnp_mixed_cookie $ysnp_clean_cookie {
    "" $http_cookie;
    default $upstream_http_x_gate_cookie;
}
map $uri $asset_age { default off; ~*\.(css|js|gif|png|jpg|jpeg|webp|svg|ico|woff2?)$ 30m; }
map $scheme $x_forwarded_scheme { default $scheme; }
map $scheme $x_forwarded_proto { default $scheme; }
map $http_upgrade $connection_upgrade { default upgrade; '' close; }
map $http_host $forward_host { default $http_host; '' $host; }
map $request $gate_log_scope { default default; }
map $request $gate_proxy_suffix { default ""; }
auth_request_set $ysnp_visitor $upstream_http_x_gate_visitor;
auth_request_set $ysnp_reason $upstream_http_x_gate_block;
auth_request_set $ysnp_auth_status $upstream_status;
map $ysnp_visitor $ysnp_ip { "" $remote_addr; default $ysnp_visitor; }
ssl_protocols TLSv1.2 TLSv1.3;
server_tokens off;
"#;
const EXPLOITS: &str = r#"if ($args ~* "(union.+select|base64_decode|proc/self/environ|(%3c|<)script|=\.\./|=https?://)") { return 403; }
if ($uri ~* "/(\.env|\.git|\.svn)(/|$)") { return 403; }
"#;
const CHECKS: &str = r#"internal;
client_max_body_size 0;
proxy_method GET;
proxy_pass_request_headers off;
proxy_pass_request_body off;
proxy_cache off;
proxy_ignore_headers X-Accel-Redirect;
proxy_set_header Content-Length "";
proxy_set_header Host internal;
proxy_set_header X-Client-IP $remote_addr;
proxy_set_header X-Gate-Forwarded $http_x_forwarded_for;
proxy_set_header X-Gate-Real $http_x_real_ip;
proxy_set_header X-Gate-Cloudflare $http_cf_connecting_ip;
proxy_buffer_size 8k;
proxy_buffers 4 8k;
proxy_set_header X-Gate-Cookie $ysnp_mixed_cookie;
"#;
fn auth_location(index: usize, path: &str, basic: bool, upgrade: bool) -> String {
    let credential = if basic && !upgrade {
        "proxy_set_header Authorization $http_authorization;\n"
    } else {
        ""
    };
    let redirect = if upgrade {
        "proxy_set_header X-Gate-Redirect 1;\n"
    } else {
        ""
    };
    format!(
        "location = /_nrg/check/{index} {{\n{CHECKS}{credential}{redirect}proxy_pass http://unix:/run/gateway/checks.sock:{path};\n}}\n"
    )
}
fn auth(index: usize) -> String {
    format!(
        "auth_request /_nrg/check/{index};\nrecursive_error_pages on;\nauth_request_set $ysnp_visitor $upstream_http_x_gate_visitor;\nauth_request_set $ysnp_change $upstream_http_x_gate_redirect;\nauth_request_set $ysnp_reason $upstream_http_x_gate_block;\nauth_request_set $ysnp_auth_status $upstream_status;\n"
    )
}
fn guarded(target: &str, index: usize, location: &str) -> String {
    format!(
        "location {location} {{\n{}root /;\ntry_files /_ysnp_absent @{target};\n}}\n",
        auth(index)
    )
}
fn header(status: &str) -> Result<String> {
    Ok(match status {
        "403" => "return 403 'Request failed';",
        "444" => "return 444;",
        _ => return Err("invalid block status".into()),
    }
    .into())
}
fn basic_errors(errors: &str) -> String {
    errors
        .lines()
        .map(|line| {
            if line.starts_with("error_page 401 ") {
                "error_page 401 = @ysnp_basic;"
            } else {
                line
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n"
}
fn privacy(r: &Responses<'_>, status: &str, gui: bool) -> Result<String> {
    let denied = header(status)?;
    Ok(format!("{}\nlocation = /_ysnp_failure {{ internal; default_type text/plain; return 200 'Request failed'; }}
location @ysnp_redirect {{ default_type text/plain; return 200 'Redirect'; }}
location @ysnp_failure {{ default_type text/plain; return 200 'Request failed'; }}
location @ysnp_denied {{ default_type text/plain; {denied} }}
location ^~ /_nrg/ {{ return 404; }}\n",r.errors(gui,status=="444",false)))
}
fn listen(port: u16, flags: &str, ipv6: bool) -> String {
    let mut text = format!("listen 0.0.0.0:{port} {flags};\n");
    if ipv6 {
        text.push_str(&format!("listen [::]:{port} {flags};\n"));
    }
    text
}
fn denied_prefix(s: &str) -> bool {
    [
        "/_gate",
        "/_nrg",
        "/.well-known/acme-challenge",
        "/_ysnp_failure",
    ]
    .iter()
    .any(|p| s == *p || s.strip_prefix(p).is_some_and(|t| t.starts_with('/')))
}
fn source_names(row: &Value) -> Result<BTreeMap<Vec<String>, BTreeSet<String>>> {
    let mut groups = BTreeMap::<String, Vec<String>>::new();
    let names = row["domains"]
        .as_array()
        .filter(|v| !v.is_empty() && v.len() <= 128)
        .ok_or("domains required")?;
    for raw in names {
        let raw = raw.as_str().ok_or("invalid source")?;
        let (host, path) = raw.split_at(raw.find('/').unwrap_or(raw.len()));
        let host = if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
            format!("[{ip}]")
        } else {
            name(host, true)?
        };
        if !path.is_empty() && !crate::management::allowed_path(path) {
            return Err("invalid folder".into());
        }
        let prefix = path.strip_suffix('/').unwrap_or(path);
        if !prefix.is_empty() && (row["type"] != "proxy" || denied_prefix(prefix)) {
            return Err("invalid source folder".into());
        }
        let prefixes = groups.entry(host).or_default();
        if prefixes.iter().any(|p| {
            format!("{prefix}/").starts_with(&format!("{p}/"))
                || format!("{p}/").starts_with(&format!("{prefix}/"))
        }) {
            return Err("overlapping source paths".into());
        }
        prefixes.push(prefix.to_owned());
    }
    let mut out = BTreeMap::<Vec<String>, BTreeSet<String>>::new();
    for (name, prefixes) in groups {
        out.entry(prefixes).or_default().insert(name);
    }
    Ok(out)
}

fn mappings(route: &Value, prefixes: &[String]) -> Result<Vec<(String, String)>> {
    let raw = field(route, "target", "")?;
    let (_, folder) = raw.split_at(raw.find('/').unwrap_or(raw.len()));
    let relative = field(route, "path", "/")?;
    if !crate::management::allowed_path(relative)
        || denied_prefix(relative)
        || !folder.is_empty() && !crate::management::allowed_path(folder)
    {
        return Err("invalid location".into());
    }
    let directory = format!("{}/", folder.strip_suffix('/').unwrap_or(folder));
    let mut out = vec![];
    for prefix in prefixes {
        if relative != "/" {
            let target = if prefix.is_empty() || !folder.is_empty() {
                folder
            } else {
                relative
            };
            out.push((format!("{prefix}{relative}"), target.into()));
        } else if prefix.is_empty() {
            out.push((
                "/".into(),
                if folder.is_empty() {
                    String::new()
                } else {
                    directory.clone()
                },
            ));
        } else {
            out.push((
                format!("= {prefix}"),
                if folder.is_empty() {
                    directory.clone()
                } else {
                    folder.into()
                },
            ));
            out.push((format!("{prefix}/"), directory.clone()));
        }
    }
    Ok(out)
}

fn scope(row: &Value, stream: bool) -> Result<(String, String)> {
    let id = id(row)?;
    let kind = if stream { "streams" } else { "hosts" };
    Ok((format!("{kind}:{id}"), format!("/{kind}/{id}")))
}
fn portal(row: &Value, stream: bool, console: bool) -> Result<String> {
    let id = id(row)?;
    let (scope, _) = scope(row, stream)?;
    let mut content=include_str!("../portal_location.conf").replace("hosts:@ID@",&scope)
        .replace("scgi_param GATE_IP $remote_addr;","scgi_param GATE_IP $remote_addr;\n    scgi_param XFF $http_x_forwarded_for;\n    scgi_param REAL_IP $http_x_real_ip;\n    scgi_param CF_IP $http_cf_connecting_ip;");
    if console {
        content = content.replace("/_gate/", "/_access/").replace(
            "scgi_param COOKIE $http_cookie;",
            &format!("scgi_param COOKIE \"$outer_session_{id}; $outer_csrf_{id}\";"),
        );
    }
    Ok(content)
}
fn console_maps(n: i64) -> String {
    let session = &format!("{:x}", Sha256::digest(format!("hosts:{n}")))[..12];
    format!(
        r#"map $http_cookie $outer_session_{n} {{
    default "";
    "~(?:^|; *)(__Host-s_{session}=[A-Za-z0-9_-]{{43}})(?:;|$)" $1;
}}
map $http_cookie $outer_csrf_{n} {{
    default "";
    "~(?:^|; *)(__Host-nrg_access=[a-f0-9]{{64}})(?:;|$)" $1;
}}
"#
    )
}
// Pass no body, bearer credential or application cookie to the session
// check. A 401 hands just the sign-in flow to Public. Every protected
// operation goes from Angie to Management with a single-use grant.
fn console_locations(via_host: bool) -> String {
    let outer = if via_host {
        r#"location = /api { return 404; }
location ^~ /api/ { return 404; }
location = /metrics { return 404; }
location = /_gate/setup { return 404; }
location / {
    auth_request /_nrg/check/0;
    recursive_error_pages on;
    auth_request_set $ysnp_visitor $upstream_http_x_gate_visitor;
    root /;
    try_files /_ysnp_absent @ysnp_console;
}
location @ysnp_console"#
    } else {
        "location /"
    };
    let (entry, visitor, forwarded, real, authorization) = if via_host {
        ("host", "$ysnp_visitor", "\"\"", "\"\"", "\"\"")
    } else {
        (
            "port",
            "$remote_addr",
            "$http_x_forwarded_for",
            "$http_x_real_ip",
            "$http_authorization",
        )
    };
    let identity = format!(
        r#"proxy_http_version 1.1;
    proxy_set_header Connection close;
    proxy_buffer_size 16k;
    proxy_buffers 4 16k;
    proxy_set_header Host $http_host;
    proxy_set_header X-Gate-Visitor {visitor};
    proxy_set_header X-Ysnp-Entry {entry};
    proxy_set_header X-Forwarded-For {forwarded};
    proxy_set_header X-Real-IP {real};
    proxy_ignore_headers X-Accel-Redirect;
    proxy_hide_header X-Ysnp-Key;
    proxy_hide_header X-Ysnp-Deny;
    proxy_cache off;
    proxy_next_upstream off;
    proxy_redirect off;
    proxy_intercept_errors off;"#
    );
    format!(
        r#"client_max_body_size 100m;
location = /_nrg/console-auth {{
    internal;
    {identity}
    proxy_pass_request_headers off;
    proxy_pass_request_body off;
    proxy_method GET;
    proxy_set_header Content-Length "";
    proxy_set_header X-Ysnp-Method $ysnp_console_method;
    proxy_set_header X-Ysnp-Uri $request_uri;
    proxy_set_header Cookie "$ysnp_console_ticket; $ysnp_console_csrf";
    proxy_pass http://unix:/run/console/auth.sock:/check;
}}
{outer} {{
    set $ysnp_console_method $request_method;
    auth_request /_nrg/console-auth;
    auth_request_set $ysnp_console_key $upstream_http_x_ysnp_key;
    auth_request_set $ysnp_console_denial $upstream_http_x_ysnp_deny;
    recursive_error_pages on;
    error_page 401 = @ysnp_signin;
    error_page 403 = @ysnp_console_denied;
    error_page 500 502 503 504 = @ysnp_console_unavailable;
    {identity}
    proxy_set_header X-Ysnp-Method "";
    proxy_set_header X-Ysnp-Uri "";
    proxy_set_header X-Ysnp-Key $ysnp_console_key;
    proxy_set_header Authorization {authorization};
    proxy_read_timeout 1250s;
    proxy_pass http://unix:/run/console/http.sock;
}}
location @ysnp_signin {{
    {identity}
    proxy_pass_request_headers off;
    proxy_set_header Content-Type $http_content_type;
    proxy_set_header Origin $http_origin;
    proxy_set_header X-CSRF-Token $http_x_csrf_token;
    proxy_set_header Cookie $http_cookie;
    error_page 500 502 503 504 = @ysnp_console_unavailable;
    proxy_set_header X-Ysnp-Method "";
    proxy_set_header X-Ysnp-Uri "";
    proxy_set_header X-Ysnp-Key "";
    proxy_set_header Authorization "";
    proxy_pass http://unix:/run/console/auth.sock;
}}
location @ysnp_console_redirect {{
    add_header Cache-Control no-store always;
    return 200 "";
}}
location @ysnp_console_denied {{
    default_type text/plain;
    set $ysnp_empty "";
    error_page 303 @ysnp_console_redirect;
    add_header Cache-Control no-store always;
    if ($ysnp_console_denial = login) {{ return 303 /login; }}
    if ($ysnp_console_denial = verify) {{ return 303 /_gate/verify; }}
    if ($ysnp_console_denial = setup) {{ return 303 /_gate/setup; }}
    if ($ysnp_console_denial = account) {{ return 303 /account; }}
    if ($ysnp_console_denial = hidden) {{ return 404 $ysnp_empty; }}
    if ($ysnp_console_denial = wrong) {{ return 421 $ysnp_empty; }}
    if ($ysnp_console_denial = close) {{ return 444; }}
    return 403 $ysnp_empty;
}}
location @ysnp_console_unavailable {{
    default_type text/plain;
    return 503 'Request failed';
}}
"#
    )
}

const CONSOLE_COOKIES: &str = r#"map $http_cookie $ysnp_console_ticket {
    default "";
    "~(?:^|;[ ]*)(__Host-ysnp_updates=[0-9A-Fa-f]{64})(?:;|$)" $1;
}
map $http_cookie $ysnp_console_csrf {
    default "";
    "~(?:^|;[ ]*)(__Host-ysnp_csrf=[0-9A-Fa-f]{64})(?:;|$)" $1;
}
"#;

fn management_port(ipv6: bool) -> String {
    let bind = listen(81, "ssl", ipv6);
    let locations = console_locations(false);
    format!(
        r#"{CONSOLE_COOKIES}
server {{
{bind}
server_name _;
absolute_redirect off;
access_log off;
error_log stderr emerg;
ssl_protocols TLSv1.2 TLSv1.3;
ssl_certificate /run/config/management.pem;
ssl_certificate_key /run/config/management.key;
error_page 400 403 404 405 408 413 414 421 429 494 495 496 497 500 501 502 503 504 505 @ysnp_console_error;
location @ysnp_console_error {{ default_type text/plain; return 200 'Request failed'; }}
{locations}
}}
"#
    )
}

// Angie records only server-selected numeric IDs. Never derive a metric
// name from an SNI field, a request header or a path.
fn metrics(scope: &str) -> String {
    format!(
        r#"status_zone {scope};
metric ysnp_protocol $ysnp_service_protocol=1 on=end;
metric ysnp_totals {scope}_$ysnp_class=1 on=end;
metric ysnp_totals {scope}_bytes=$body_bytes_sent on=end;
metric ysnp_totals {scope}_received=$request_length on=end;
metric ysnp_totals {scope}_timed_count=$ysnp_timed_count on=end;
metric ysnp_totals {scope}_timed_seconds=$ysnp_timed_seconds on=end;
metric ysnp_totals $ysnp_open=1 on=response;
metric ysnp_totals $ysnp_close=1 on=end;
metric ysnp_totals $ysnp_failure=1 on=end;
metric ysnp_latency_v2 $ysnp_request=$request_time on=end;
metric ysnp_latency_v2 $ysnp_timed_origin=$ysnp_last_time on=end;
"#
    )
}
fn native_metrics(count: usize) -> String {
    let base = include_str!("../bin/ysnp-management/monitoring/native.conf")
        .split_once("metric ysnp_protocol ")
        .expect("native metric declarations")
        .0;
    let size = count.saturating_mul(4).max(512).next_power_of_two();
    let mut setup = base.replace("ysnp_totals:256k", &format!("ysnp_totals:{size}k"));
    setup.push_str(r#"
map $status $ysnp_class { ~^1 info; ~^2 success; ~^3 redirect; ~^4 client_errors; default server_errors; }
map $ysnp_long_lived $ysnp_timed_count { "" 1; default 0; }
map $ysnp_long_lived $ysnp_timed_seconds { "" $request_time; default 0; }
"#);
    setup
}

fn defaults(
    settings: &Value,
    status: &str,
    quic: bool,
    native: bool,
    ipv6: bool,
    files: &mut HashMap<String, String>,
) -> Result<String> {
    let host = json!({});
    let r = Responses::new(&host, settings, true)?;
    let body=match field(settings,"default_site","block")?{
        "block"=>header(status)?,
        value@("403"|"444")=>header(value)?,
        "404"=>"return 404;".into(),
        "redirect"=>redirect(&json!({"redirect_code":302,"redirect_url":settings["default_redirect_url"]}))?,
        "welcome"=>r#"default_type text/html; return 200 "<!doctype html><title>Welcome</title><h1>Welcome</h1>";"#.into(),
        "html"=>{
            let raw=field(settings,"default_html","")?;
            if !(1..=262144).contains(&raw.len()){return Err("invalid HTML".into());}
            let name=filename(raw);
            files.insert(name.clone(),raw.into());
            format!("default_type text/html;\nadd_header Content-Security-Policy \"sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline'; frame-ancestors 'none'\" always;\nroot /run/config;\ntry_files /{name} =404;")
        }
        _=>return Err("invalid default site".into())
    };
    for (name, page) in pages(&host, settings)? {
        files.insert(name, page.into());
    }
    let mut content = privacy(&r, status, false)?.replace(
        "error_page 400 414 505 ",
        "error_page 400 =444 /_nrg/invalid-request;\nerror_page 414 505 ",
    );
    content += "location = /_nrg/invalid-request { internal; return 444; }\n";
    content += &r.locations("")?;
    content += &auth_location(0, "/global", false, false);
    content += &guarded("ysnp_default", 0, "/");
    writeln!(content, "location @ysnp_default {{ {body} }}")?;
    let zone = if native {
        metrics("default_http")
    } else {
        String::new()
    };
    let udp = if quic {
        listen(443, "quic reuseport default_server", ipv6)
    } else {
        String::new()
    };
    let mut diagnostics = String::new();
    if settings["monitoring_enabled"] != false {
        let prefix = "error_log syslog:server=unix:/run/config/events.sock,nohostname,tag=";
        writeln!(diagnostics, "{prefix}ysnp_error warn;")?;
        writeln!(
            diagnostics,
            "{prefix}ysnp_error info \"filter=message:handshake rejected\";"
        )?;
        if settings["persist_tls_rejected"] != false {
            writeln!(
                diagnostics,
                "{prefix}ysnp_sni debug format=json \"filter=message:SSL server name:\";"
            )?;
        }
    }
    Ok(format!(
        "server {{\n{}{zone}include /run/config/http01.conf;\n{content}}}\nserver {{\n{}{udp}{zone}{diagnostics}ssl_reject_handshake on;\n{content}}}\n",
        listen(80, "default_server", ipv6),
        listen(443, "ssl default_server", ipv6)
    ))
}

fn authorization(row: &Value, route: &Value) -> Result<Value> {
    let source = &route["access"];
    if source.is_null() {
        if ["npm_access_list_id", "access_list_id"]
            .iter()
            .any(|k| !row[*k].is_null() && row[*k] != 0 && row[*k] != "0")
            || ["npm_access_list_id", "access_list_id"]
                .iter()
                .any(|k| !route[*k].is_null() && route[*k] != 0 && route[*k] != "0")
        {
            return Err("unresolved access list".into());
        }
        return Ok(row.clone());
    }
    if source == &json!({"blocked":true}) {
        return Ok(json!({"id":row["id"],"enabled":false,"login":"none"}));
    }
    if !matches!(field(source, "login", "")?, "none" | "basic")
        || source.as_object().is_none_or(|o| {
            o.keys().any(|k| {
                !matches!(
                    k.as_str(),
                    "user_list_ids"
                        | "login"
                        | "allow_ids"
                        | "deny_ids"
                        | "logic"
                        | "conflict"
                        | "default_rule"
                        | "forward_auth"
                        | "bypass_ids"
                        | "otp_bypass_ids"
                        | "api_acl_id"
                )
            })
        })
        || !inactive(source, "bypass_ids")
        || !inactive(source, "otp_bypass_ids")
        || (source["login"] == "basic") == inactive(source, "user_list_ids")
    {
        return Err("invalid location policy".into());
    }
    let mut effective = source.clone();
    effective["id"] = row["id"].clone();
    effective["enabled"] = json!(true);
    effective["cloudflare_only"] = json!(flag(row, "cloudflare_only", false)?);
    Ok(effective)
}
fn check_settings(row: &Value, settings: &Value) -> Result<()> {
    let routes = row["locations"].as_array();
    if row["migration_blocked"] == true
        || row.get("locations").is_some() && routes.is_none()
        || [
            "access",
            "user_ids",
            "group_ids",
            "totp_user_ids",
            "basic_credentials",
        ]
        .iter()
        .any(|k| !inactive(row, k))
        || !matches!(
            field(row, "login", "none")?,
            "none" | "gui" | "gui_totp" | "basic" | "totp"
        )
    {
        return Err("invalid active policy".into());
    }
    check_keepalive(row, settings)?;
    if row["type"] == "management"
        && (!inactive(row, "manager_ids")
            || !inactive(row, "advanced")
            || !inactive(row, "locations")
            || row["domains"].as_array().is_none_or(|a| {
                a.len() != 1 || a[0].as_str().is_none_or(|s| s.contains(['/', '*']))
            }))
    {
        return Err("invalid console host".into());
    }
    Ok(())
}
pub(crate) fn check_keepalive(row: &Value, settings: &Value) -> Result<()> {
    let routes = row["locations"].as_array();
    if flag(row, "upstream_keepalive", false)?
        && (row["type"] != "proxy"
            || field(row, "scheme", "http")? != "http"
            || field(row, "upstream_http_version", "1.1")? != "1.1"
            || row["proxy_redirect"] != false
            || flag(row, "forward_auth", false)?
            || !Snippet::parse(field(settings, "advanced_http", "")?)?
                .text
                .is_empty()
            || std::iter::once(row)
                .chain(routes.into_iter().flatten())
                .any(|loc| {
                    !field(loc, "advanced", "")
                        .and_then(Snippet::parse)
                        .is_ok_and(|s| s.text.is_empty())
                })
            || routes
                .into_iter()
                .flatten()
                .any(|v| v["scheme"] != "http" || v["access"]["forward_auth"] == true))
    {
        return Err("invalid upstream keepalive settings".into());
    }
    if row["type"] == "proxy"
        && matches!(field(row, "upstream_http_version", "1.1")?, "2" | "3")
        && (!https_enabled(row)
            || row["scheme"] != "https"
            || routes.into_iter().flatten().any(|v| v["scheme"] != "https"))
    {
        return Err("upstream protocol requires TLS".into());
    }
    Ok(())
}
fn location_headers(row: &Value, headers: &str, quic: bool) -> Result<(String, String)> {
    let mut options = String::new();
    let h3 = quic && flag(row, "http3", true)?;
    let mut headers = headers.to_string();
    if quic {
        if h3 {
            options.push_str("http3 on;\n");
            writeln!(
                headers,
                "add_header Alt-Svc 'h3=\":{}\"; ma=3600' always;",
                super::published_port(443)
            )?;
        } else {
            options.push_str("http3 off;\nif ($http3) { return 421 'Request failed'; }\n");
        }
    }
    if flag(row, "http2", true)? || h3 {
        options.push_str("http2 on;\n");
    }
    if flag(row, "hsts", false)? {
        let suffix = if flag(row, "hsts_subdomains", false)? {
            "; includeSubDomains"
        } else {
            ""
        };
        writeln!(
            headers,
            "add_header Strict-Transport-Security \"max-age=31536000{suffix}\" always;"
        )?;
    }
    Ok((options, headers))
}
fn location_effective(row: &Value, route: &Value, policy: &Value, index: usize) -> Result<Value> {
    let mut target = row.clone();
    let fields = target.as_object_mut().ok_or("invalid host")?;
    for key in [
        "domains",
        "locations",
        "totp_keys",
        "access",
        "maintenance_html",
        "offline_html",
        "error_html",
    ] {
        fields.remove(key);
    }
    if index > 0 {
        target["target"] = route["target"].clone();
        target["port"] = route["port"].clone();
        target["scheme"] = json!(field(route, "scheme", "http")?);
        target["upstream_tls_name"] = json!(field(route, "ysnp_name", "")?);
        target["upstream_host"] = json!("");
        target["upstream_verify"] = json!(true);
        target["upstream_insecure"] = json!(false);
    }
    target["forward_auth"] = json!(flag(policy, "forward_auth", false)?);
    target["ysnp_verify_address"] = json!(true);
    Ok(target)
}

struct Renderer<'a> {
    settings: &'a Value,
    status: &'a str,
    native: bool,
    ipv6: bool,
    quic: bool,
    serial: i64,
    result: Routes,
    pools: BTreeSet<String>,
    names: HashSet<String>,
}
impl Renderer<'_> {
    fn add(&mut self, row: &Value, stream: bool) -> Result<()> {
        let n = id(row)?;
        check_settings(row, self.settings)?;
        let (scope, base) = scope(row, stream)?;
        let console = row["type"] == "management";
        let restricted = field(self.settings, "management_domain", "")?.to_ascii_lowercase();
        let groups = source_names(row)?;
        let gui = matches!(field(row, "login", "none")?, "gui" | "gui_totp" | "totp");
        let secure = stream || https_enabled(row);
        let force = stream || requires_https(row);
        let tls = if let Some(value) = row.get("certificate_id").filter(|v| !v.is_null()) {
            Some(
                value
                    .as_u64()
                    .filter(|n| *n > 0)
                    .ok_or("invalid certificate association")?,
            )
        } else {
            None
        };
        if self
            .result
            .checks
            .insert(base.clone(), row.clone())
            .is_some()
        {
            return Err("duplicate service id".into());
        }
        let responses = Responses::new(row, self.settings, true)?;
        for (name, body) in pages(row, self.settings)? {
            self.result
                .files
                .entry(name)
                .or_insert_with(|| body.to_string());
        }
        if console && (gui || row["login"] == "basic") {
            self.result.config += &console_maps(n);
        }
        let mut routes = Vec::new();
        let mut paths = HashSet::new();
        if row["type"] == "proxy" {
            for (i, route) in row["locations"]
                .as_array()
                .into_iter()
                .flatten()
                .enumerate()
            {
                let path = field(route, "path", "")?;
                if !paths.insert(path) || !route.is_object() {
                    return Err("duplicate or invalid path".into());
                }
                let policy = if route["access"].is_null() {
                    if ["npm_access_list_id", "access_list_id"]
                        .iter()
                        .any(|k| !route[*k].is_null() && route[*k] != 0 && route[*k] != "0")
                    {
                        return Err("unresolved access list".into());
                    }
                    None
                } else {
                    Some(authorization(row, route)?)
                };
                let check = if let Some(effective) = &policy {
                    let key = format!("{base}/{}", i + 1);
                    self.result.checks.insert(key.clone(), effective.clone());
                    key
                } else {
                    base.clone()
                };
                routes.push((i + 1, route, policy, check));
            }
            if !paths.contains("/") {
                routes.push((0, row, None, base.clone()));
            }
        } else if !stream && !matches!(field(row, "type", "")?, "management" | "dead" | "redirect")
        {
            return Err("invalid host kind".into());
        }
        let custom = Snippet::parse(field(row, "advanced", "")?)?;
        let pool = flag(row, "upstream_keepalive", false)?;
        if (responses.maintenance || pool) && !custom.text.is_empty() {
            return Err("incompatible host directives".into());
        }
        for (prefixes, names) in groups {
            for name in &names {
                if !self.names.insert(name.clone())
                    || !restricted.is_empty() && (console != (name == &restricted))
                {
                    return Err("duplicate or conflicting service domain".into());
                }
                if let Some(cert) = tls {
                    self.result
                        .certificates
                        .entry(cert)
                        .or_default()
                        .push(name.trim_matches(['[', ']']).into());
                }
            }
            self.serial += 1;
            let guard = wildcards::guard_for(row, self.serial, &names, true)?;
            let names = names.iter().cloned().collect::<Vec<_>>().join(" ");
            self.result.config += &guard.map;
            let mut common = format!(
                "server_name {names};\nabsolute_redirect off;\n{}set $gate_log_scope {};\n",
                guard.common,
                if console { "admin" } else { &scope }
            );
            if self.native && !console {
                common += &metrics(&scope.replace(':', "_"));
            }
            let mut upgrade = String::new();
            if force {
                let code = if flag(row, "force_ssl", false)? {
                    301
                } else {
                    308
                };
                upgrade += &format!(
                    "server {{\n{}{common}{}",
                    listen(80, "", self.ipv6),
                    challenge(row, true)?
                );
                upgrade += &privacy(&responses, self.status, false)?;
                upgrade += &responses.locations("")?;
                upgrade += &auth_location(0, &base, false, true);
                upgrade += &guarded("ysnp_upgrade", 0, "/");
                if routes.iter().any(|v| v.2.is_some()) {
                    for (i, route, _, check) in &routes {
                        if *i != 0 {
                            upgrade += &auth_location(*i, check, false, true);
                        }
                        for (matched, _) in mappings(route, &prefixes)? {
                            if matched != "/" {
                                upgrade += &guarded("ysnp_upgrade", *i, &matched);
                            } else if *i > 0 {
                                upgrade = upgrade.replace(
                                    &guarded("ysnp_upgrade", 0, "/"),
                                    &guarded("ysnp_upgrade", *i, "/"),
                                );
                            }
                        }
                    }
                }
                writeln!(
                    upgrade,
                    "location @ysnp_upgrade {{ return {code} https://$host{}$request_uri; }}\n}}",
                    super::published_suffix(443)
                )?;
            }
            let mut server = String::from("server {\n");
            if !force {
                server += &listen(80, "", self.ipv6);
            }
            let mut headers = String::new();
            if secure {
                server += &listen(443, "ssl", self.ipv6);
                if self.quic {
                    server += &listen(443, "quic", self.ipv6);
                }
                let cert = tls
                    .map(|n| format!("server-{n}"))
                    .unwrap_or_else(|| "gateway".into());
                writeln!(
                    server,
                    "ssl_certificate /run/config/{cert}.pem;\nssl_certificate_key /run/config/{cert}.key;"
                )?;
                let (options, additional) = location_headers(row, "", self.quic)?;
                headers = additional;
                server += &options;
                server += &headers;
            }
            server += &common;
            if secure && !guard.tls.is_empty() {
                server += if force {
                    guard.tls
                } else {
                    "set $ysnp_mismatch $ssl_server_name;\nif ($scheme = http) { set $ysnp_mismatch $host; }\nif ($ysnp_mismatch != $host) { return 421 'Request failed'; }\n"
                };
            }
            let basic_host = row["login"] == "basic";
            let errors = privacy(&responses, self.status, gui)?;
            server += &if basic_host {
                basic_errors(&errors)
            } else {
                errors
            };
            if basic_host
                || routes
                    .iter()
                    .any(|(_, _, policy, _)| policy.as_ref().is_some_and(|p| p["login"] == "basic"))
            {
                let prefix = if console { "/_access" } else { "/_gate" };
                writeln!(
                    server,
                    r#"location @ysnp_basic {{
absolute_redirect off;
if ($ysnp_change = change) {{ return 303 {prefix}/login; }}
add_header WWW-Authenticate 'Basic realm="Restricted", charset="UTF-8"' always;
default_type text/plain;
return 401 'Request failed';
}}"#
                )?;
            }
            server += &responses.locations(&headers)?;
            server += &if force {
                "include /run/config/http01.conf;\n".to_string()
            } else {
                challenge(row, true)?
            };
            if flag(row, "block_exploits", false)? {
                server += EXPLOITS;
            }
            if gui || stream || basic_host {
                server += &portal(row, stream, console)?;
                server.push('\n');
            } else if !console {
                server += "location ^~ /_gate/ { return 404; }\n";
            }
            server += &auth_location(0, &base, row["login"] == "basic", stream);
            if stream {
                server += &guarded("ysnp_stream", 0, "/");
                server +=
                    "location @ysnp_stream { absolute_redirect off; return 303 /_gate/stream; }\n";
            } else if console {
                server += &console_locations(true);
            } else {
                if row["type"] == "proxy" && !inactive(row, "target") {
                    let host =
                        authority(field(row, "target", "")?.split('/').next().unwrap_or(""))?;
                    let scheme = field(row, "scheme", "http")?;
                    if !matches!(scheme, "http" | "https") {
                        return Err("invalid scheme".into());
                    }
                    writeln!(
                        server,
                        "set $forward_scheme {scheme};\nset $server {host};\nset $port {};",
                        number(&row["port"])?
                    )?;
                }
                server += &custom.text;
                if row["type"] == "proxy" {
                    for (i, route, own, check) in &routes {
                        let policy = own.as_ref().unwrap_or(row);
                        let basic = policy["login"] == "basic";
                        if *i > 0 {
                            server += &auth_location(*i, check, basic, false);
                        }
                        let effective = location_effective(row, route, policy, *i)?;
                        let extra = if *i > 0 {
                            Snippet::parse(field(route, "advanced", "")?)?
                        } else {
                            Snippet::default()
                        };
                        if (responses.maintenance || pool) && !extra.text.is_empty() {
                            return Err("incompatible location directives".into());
                        }
                        for (matched, uri) in mappings(route, &prefixes)? {
                            writeln!(server, "location {matched} {{\n{}", auth(*i))?;
                            if basic {
                                let delay = self.settings["login_delay"].as_u64().unwrap_or(5);
                                if !(2..=60).contains(&delay) {
                                    return Err("invalid authentication delay".into());
                                }
                                writeln!(
                                    server,
                                    "auth_delay {}s;",
                                    delay.max(crate::throttle::FAILURE_SECONDS)
                                )?;
                            }
                            if responses.recover() || own.is_some() {
                                let error = responses.errors(
                                    gui && own.is_none(),
                                    self.status == "444",
                                    responses.recover(),
                                );
                                let error = if basic { basic_errors(&error) } else { error };
                                writeln!(server, "{error}\nproxy_intercept_errors off;")?;
                            }
                            if responses.maintenance {
                                server += "root /;\ntry_files /_ysnp_absent @ysnp_alternative;\n";
                            } else {
                                let mut configuration = String::new();
                                let mut pools = String::new();
                                proxy_location(
                                    &effective,
                                    &mut configuration,
                                    &mut pools,
                                    n,
                                    *i,
                                    Some(&uri),
                                    Some(&mut self.result.protocols),
                                )?;
                                if !pools.is_empty() {
                                    self.pools.insert(pools);
                                }
                                for line in configuration.lines() {
                                    if line.split_ascii_whitespace().next().is_some_and(|k| {
                                        extra.names.contains(k)
                                            && matches!(
                                                k,
                                                "proxy_redirect"
                                                    | "proxy_connect_timeout"
                                                    | "proxy_send_timeout"
                                                    | "proxy_read_timeout"
                                                    | "send_timeout"
                                                    | "proxy_buffering"
                                                    | "proxy_request_buffering"
                                                    | "client_max_body_size"
                                                    | "client_body_buffer_size"
                                            )
                                    }) {
                                        continue;
                                    }
                                    writeln!(
                                        server,
                                        "{}",
                                        line.replace(" $remote_addr;", " $ysnp_ip;")
                                            .replace(" $host;", " $forward_host;")
                                    )?;
                                }
                                if flag(row, "cache", false)? {
                                    server += "expires $asset_age;\n";
                                }
                                server += &extra.text;
                            }
                            server += "}\n";
                        }
                    }
                    if !prefixes.iter().any(|p| p.is_empty()) {
                        server += "location / { return 404; }\n";
                        if gui {
                            server += &guarded("ysnp_source", 0, "= /");
                            writeln!(
                                server,
                                "location @ysnp_source {{ absolute_redirect off; return 302 {}/; }}",
                                prefixes[0]
                            )?;
                        }
                    }
                } else {
                    server += &guarded("ysnp_destination", 0, "/");
                    let action = if row["type"] == "dead" {
                        "return 404;".to_string()
                    } else {
                        redirect(row)?
                    };
                    writeln!(server, "location @ysnp_destination {{ {action} }}")?;
                }
            }
            server += "}\n";
            self.result.config += &upgrade;
            self.result.config += &server;
            if self.result.config.len() > 6 * 1024 * 1024 {
                return Err("generated route limit exceeded".into());
            }
        }
        Ok(())
    }
}

pub(crate) fn stream_portal(row: &Value) -> bool {
    row["enabled"] != false
        && row["login"]
            .as_str()
            .is_some_and(|s| !matches!(s, "none" | ""))
}

pub fn render(data: &GatewayData, ipv6: bool) -> Result<Routes> {
    let s = &data.settings;
    let status = field(s, "blocked_response", "444")?;
    let native = flag(s, "monitoring_enabled", true)? && flag(s, "native_metrics", true)?;
    let workers = match field(s, "worker_mode", "balanced")? {
        "low_memory" => 1,
        "balanced" => 2,
        "custom" => s["worker_count"]
            .as_u64()
            .filter(|v| (1..=8).contains(v))
            .ok_or("invalid worker count")?,
        _ => return Err("unknown worker mode".into()),
    };
    let active = |r: &&Value| r["enabled"] != false;
    let portals: Vec<_> = data.streams.iter().filter(|r| stream_portal(r)).collect();
    let quic = portals.iter().any(|v| v["http3"] != false)
        || data
            .hosts
            .iter()
            .filter(active)
            .any(|h| https_enabled(h) && h["http3"] != false);
    let mut result = Routes {
        config: GLOBAL.into(),
        protocols: protocol::Targets::default(),
        workers,
        checks: BTreeMap::new(),
        files: HashMap::new(),
        certificates: HashMap::new(),
    };
    result.checks.insert("/global".into(), Value::Null);
    if native {
        result.config +=
            &native_metrics(data.hosts.iter().filter(active).count() + portals.len() + 1);
    }
    result.config += &crate::logbook::directives(data)?;
    let custom = Snippet::parse(field(s, "advanced_http", "")?)?;
    if flag(s, "tls_session_cache", false)? && !custom.names.contains("ssl_session_cache") {
        result.config += "ssl_session_cache shared:ysnp_tls:2m;\n";
    }
    if quic && flag(s, "quic_gso", false)? && !custom.names.contains("quic_gso") {
        result.config += "quic_gso on;\n";
    }
    result.config += &custom.text;
    result.config += &management_port(ipv6);
    result.config += &defaults(s, status, quic, native, ipv6, &mut result.files)?;
    let mut renderer = Renderer {
        settings: s,
        status,
        native,
        quic,
        ipv6,
        serial: 0,
        result,
        pools: BTreeSet::new(),
        names: HashSet::new(),
    };
    for stream in portals {
        let mut row = stream.clone();
        // Only the browser page uses this override. TCP always uses the
        // original manual certificate_id. Absence preserves legacy streams.
        if let Some(cert) = stream.get("auth_certificate_id") {
            row["certificate_id"] = cert.clone();
        }
        let name = name(field(stream, "auth_domain", "")?, false)?;
        row["domains"] = json!([name]);
        row["type"] = json!("stream");
        let id = id(stream)?;
        renderer
            .add(&row, true)
            .map_err(|error| format!("streams:{id}: {error}"))?;
    }
    for row in data.hosts.iter().filter(active) {
        // Keep private startup diagnostics actionable without logging the
        // domain, upstream address or the contents of the record.
        let id = id(row)?;
        renderer
            .add(row, false)
            .map_err(|error| format!("hosts:{id}: {error}"))?;
    }
    if renderer.pools.len() > 64 {
        return Err("too many keepalive pools".into());
    }
    let mut config = renderer.pools.into_iter().collect::<String>();
    config += &renderer.result.config;
    renderer.result.config = if s["monitoring_enabled"] != false {
        proof_logs(&config)
    } else {
        config
    };
    Ok(renderer.result)
}

pub fn proof_logs(config: &str) -> String {
    // Do not change any unrelated access_log off, including the portal.
    config.replace("access_log off;\n    if ($scheme != http)","set $ysnp_acme local;\n    if ($scheme != http)")
        .replace("location @ysnp_device_proof {\n    error_log stderr emerg;\n    set $ysnp_acme local;",
            "location @ysnp_device_proof {\n    error_log stderr emerg;\n    set $ysnp_acme device;")
}

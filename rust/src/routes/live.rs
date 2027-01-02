//! Live Angie configuration. Angie selects a normalized prefix, then asks
//! a private access location for the exact policy before proxying. Even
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
map $https $ysnp_hsts { default ""; on "max-age=31536000"; }
map $https $ysnp_hsts_subdomains { default ""; on "max-age=31536000; includeSubDomains"; }
limit_req_zone $binary_remote_addr zone=ysnp_requests:2m rate=60r/s;
limit_conn_zone $binary_remote_addr zone=ysnp_connections:2m;
limit_req_status 429;
limit_conn_status 429;
limit_req_log_level info;
limit_conn_log_level info;
"#;
// Admission runs before the trusted-header check. Use only the connection
// peer, share budgets across names and leave the private timer server alone.
const PUBLIC_LIMITS: &str =
    "limit_req zone=ysnp_requests burst=120 nodelay;\nlimit_conn ysnp_connections 64;\n";
const EXPLOITS: &str = r#"if ($args ~* "(union.+select|base64_decode|proc/self/environ|(%3c|<)script|=\.\./|=https?://)") { return 403; }
if ($uri ~* "/(\.env|\.git|\.svn)(/|;|$)") { return 403; }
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
    check_location(index, path, basic, upgrade, "")
}
fn check_location(index: usize, path: &str, basic: bool, upgrade: bool, local: &str) -> String {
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
        "location = /_nrg/check/{index} {{\n{CHECKS}{credential}{redirect}{local}proxy_pass http://unix:/run/gateway/checks.sock:{path};\n}}\n"
    )
}
fn auth(index: usize) -> String {
    access_check(index, false)
}
fn access_check(index: usize, local: bool) -> String {
    let (reason, status) = if local {
        ("$ysnp_check_reason", "$ysnp_check_status")
    } else {
        ("$upstream_http_x_gate_block", "$upstream_status")
    };
    format!(
        "auth_request /_nrg/check/{index};\nrecursive_error_pages on;\nauth_request_set $ysnp_visitor $upstream_http_x_gate_visitor;\nauth_request_set $ysnp_change $upstream_http_x_gate_redirect;\nauth_request_set $ysnp_reason {reason};\nauth_request_set $ysnp_auth_status {status};\n"
    )
}
fn guarded(target: &str, index: usize, location: &str) -> String {
    guarded_with_filter(target, index, location, "")
}
fn guarded_with_filter(target: &str, index: usize, location: &str, filter: &str) -> String {
    format!(
        "location {location} {{\n{}{filter}root /;\ntry_files /_ysnp_absent @{target};\n}}\n",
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
pub(super) fn basic_errors(errors: &str) -> String {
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

// Only requests carrying path parameters need a second policy lookup.
// Each stage removes the parameters of one segment. Keep the work bounded
// and fail closed on overflow. Never rewrite the actual upstream URI.
fn parameter_maps(out: &mut String) -> Result<()> {
    out.push_str("map $uri $ysnp_parameterized { default \"\"; \"~;\" $uri; }\n");
    let mut previous = "$ysnp_parameterized".to_owned();
    for i in 1..=8 {
        let next = format!("$ysnp_strip_{i}");
        writeln!(
            out,
            r#"map {previous} {next} {{ default {previous}; "~^([^;]*);[^/]*(.*)$" "$1$2"; }}"#
        )?;
        previous = next;
    }
    writeln!(
        out,
        "map $ysnp_parameterized $ysnp_policy_path {{ \"\" \"\"; default {previous}; }}"
    )?;
    Ok(())
}

// Mirror the generated, case-sensitive exact and longest-prefix locations.
// Distinct mappings also have distinct target path translations. Compare
// them before an HTTP upgrade, auth_request or a local network shortcut.
fn literal(path: &str) -> String {
    path.replace('.', "[.]").replace('+', "[+]")
}
fn compare_routes(out: &mut String, serial: i64, mut paths: Vec<String>) -> Result<String> {
    paths.sort_by_key(|s| (!s.starts_with("= "), std::cmp::Reverse(s.len())));
    let mut entries = String::new();
    for (i, path) in paths.iter().enumerate() {
        let (path, end) = path
            .strip_prefix("= ")
            .map_or((path.as_str(), ""), |s| (s, "$"));
        // mappings() restricts paths to the allowed_path alphabet.
        writeln!(entries, "\"~^{}{end}\" {i};", literal(path))?;
    }
    for (suffix, input) in [
        ("raw", "$ysnp_parameterized"),
        ("clean", "$ysnp_policy_path"),
    ] {
        writeln!(
            out,
            "map {input} $ysnp_route_{serial}_{suffix} {{\n\"\" none;\ndefault outside;\n{entries}}}"
        )?;
    }
    Ok(format!(
        "if ($ysnp_route_{serial}_raw != $ysnp_route_{serial}_clean) {{ return 400 'Request failed'; }}\n"
    ))
}

// Many application servers ignore case when routing. Angie does not, so
// /ADMIN/ would fall through to a less restrictive parent location. Reject a
// path if ignoring case selects a location with different access or filters.
// Spellings that only differ in their destination or buffering stay valid.
fn compare_case(out: &mut String, serial: i64, routes: &[(String, usize)]) -> Result<String> {
    if routes.iter().all(|(_, policy)| *policy == routes[0].1) {
        return Ok(String::new());
    }
    let mut paths = routes.to_vec();
    for (path, policy) in routes {
        // Angie redirects /admin to a generated /admin/ location.
        if let Some(bare) = path.strip_suffix('/').filter(|p| !p.is_empty()) {
            let exact = format!("= {bare}");
            if !routes.iter().any(|(p, _)| p == bare || *p == exact) {
                paths.push((exact, *policy));
            }
        }
    }
    paths.sort_by_key(|(s, _)| {
        (
            !s.starts_with("= "),
            std::cmp::Reverse(s.len()),
            s.to_ascii_lowercase(),
        )
    });
    let pattern = |path: &str| {
        path.strip_prefix("= ").map_or_else(
            || format!("^{}", literal(path)),
            |s| format!("^{}$", literal(s)),
        )
    };
    let (mut strict, mut folded) = (String::new(), String::new());
    for group in paths.chunk_by(|a, b| a.0.eq_ignore_ascii_case(&b.0)) {
        for (path, policy) in group {
            let line = format!("\"~{}\" {policy};\n", pattern(path));
            strict += &line;
            folded += &line;
        }
        // Configured spellings keep their own policy. Any other spelling is
        // ambiguous if those policies differ.
        let (path, policy) = &group[0];
        let other = if group.iter().all(|(_, p)| p == policy) {
            policy.to_string()
        } else {
            "ambiguous".into()
        };
        writeln!(folded, "\"~*{}\" {other};", pattern(path))?;
    }
    writeln!(
        out,
        "map $uri $ysnp_policy_{serial} {{\ndefault outside;\n{strict}}}\nmap $uri $ysnp_policy_{serial}_case {{\ndefault outside;\n{folded}}}\nmap $ysnp_policy_path $ysnp_policy_{serial}_clean {{\n\"\" $ysnp_policy_{serial};\ndefault outside;\n{folded}}}"
    )?;
    Ok(["case", "clean"]
        .map(|kind| {
            format!(
                "if ($ysnp_policy_{serial} != $ysnp_policy_{serial}_{kind}) {{ return 400 'Request failed'; }}\n"
            )
        })
        .concat())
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
    proxy_redirect off;"#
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
    proxy_set_header X-Gate-Request-Id "";
    proxy_set_header X-Gate-Reply "";
    proxy_set_header Authorization {authorization};
    proxy_read_timeout 1250s;
    proxy_pass http://unix:/run/console/http.sock;
}}
location @ysnp_signin {{
    {identity}
    recursive_error_pages on;
    proxy_intercept_errors on;
    error_page 470 = @ysnp_console_wait;
    proxy_set_header X-Gate-Request-Id $request_id;
    proxy_set_header X-Gate-Reply "";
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
location @ysnp_console_reply {{
    error_log stderr emerg;
    proxy_pass http://unix:/run/console/auth.sock;
    proxy_http_version 1.1;
    proxy_method GET;
    proxy_pass_request_headers off;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header Host 127.0.0.1;
    proxy_set_header X-Ysnp-Entry port;
    proxy_set_header X-Gate-Visitor 127.0.0.1;
    proxy_set_header X-Gate-Reply $request_id;
    proxy_set_header Connection close;
    proxy_ignore_headers X-Accel-Redirect;
    proxy_cache off;
    proxy_next_upstream off;
    proxy_redirect off;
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

// An operator can open port 81 by IP during setup. TLS clients normally
// omit SNI for an IP literal. Named requests must always match the SNI.
const CONSOLE_COOKIES: &str = r#"map $host $ysnp_console_ip {
    default "";
    ~^[0-9.]+$ $host;
    ~: $host;
}
map $ssl_server_name $ysnp_console_sni {
    default $ssl_server_name;
    "" $ysnp_console_ip;
}
map $http_cookie $ysnp_console_ticket {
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
    let delay = form_delay("console");
    format!(
        r#"{CONSOLE_COOKIES}
server {{
{bind}
server_name _;
absolute_redirect off;
set $gate_log_scope admin;
error_log stderr emerg;
{PUBLIC_LIMITS}{REQUEST_GUARD}{INTERNAL_PATH_GUARD}if ($ysnp_console_sni != $host) {{ return 421 'Request failed'; }}
ssl_certificate /run/config/management.pem;
ssl_certificate_key /run/config/management.key;
error_page 400 403 404 405 408 413 414 421 429 494 495 496 497 500 501 502 503 504 505 @ysnp_failure;
location @ysnp_failure {{ default_type text/plain; return 200 'Request failed'; }}
{FORM_DENIAL}{locations}{delay}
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
    local: &LocalAddresses,
    settings: &Value,
    status: &str,
    quic: bool,
    native: bool,
    ipv6: bool,
    files: &mut HashMap<String, String>,
) -> Result<String> {
    let host = json!({});
    let r = Responses::new(&host, settings, true, local)?;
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
        "server {{\n{}{zone}{PUBLIC_LIMITS}{REQUEST_GUARD}include /run/config/http01.conf;\n{content}}}\nserver {{\n{}{udp}{zone}{PUBLIC_LIMITS}{diagnostics}ssl_reject_handshake on;\n{REQUEST_GUARD}{TLS_GUARD}{content}}}\n",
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
    if flag(row, "hsts", crate::management::default_hsts(row))? {
        let suffix = if flag(row, "hsts_subdomains", false)? {
            "_subdomains"
        } else {
            ""
        };
        // One header even when an upstream also supplies HSTS. The filter
        // covers errors and locations defining their own add_header rules.
        writeln!(
            options,
            "more_set_headers 'Strict-Transport-Security: $ysnp_hsts{suffix}';"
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

// Evaluate the original normalized path in the public location. Terminal
// actions pass through the same auth_request before producing a response.
fn filter_guard(
    filters: &crate::filters::Maps,
    host: &Value,
    route: &Value,
    i: usize,
    errors: &str,
    internal: &mut String,
    access: &str,
) -> Result<String> {
    let Some(var) = filters.var(host, route)? else {
        return Ok(String::new());
    };
    if internal.is_empty() {
        let code = crate::filters::code(host)?;
        let body = if code == 444 { "" } else { " 'Request failed'" };
        writeln!(
            internal,
            "location @ysnp_filter_result {{\nabsolute_redirect off;\nif ($ysnp_filter ~ ^drop_) {{ return 444; }}\nif ($ysnp_filter ~ ^not_found_) {{ return 404 'Request failed'; }}\n{}return {code}{body};\n}}",
            filters.redirects
        )?;
    }
    writeln!(
        internal,
        "location = /_nrg/filter/{i} {{\ninternal;\n{}{errors}\nroot /;\ntry_files /_ysnp_absent @ysnp_filter_result;\n}}",
        access
    )?;
    let clean = var.replacen("$ysnp_", "$ysnp_clean_", 1);
    Ok(format!(
        "set $ysnp_filter {var};\nset $ysnp_clean_filter {clean};\nif ($ysnp_action != $ysnp_clean_action) {{ return 400 'Request failed'; }}\nif ($ysnp_filter ~ ^(deny|not_found|redirect|drop)_) {{ rewrite ^ /_nrg/filter/{i} last; }}\n"
    ))
}

struct Renderer<'a> {
    filters: crate::filters::Maps,
    networks: Option<super::network::Maps<'a>>,
    legacy_basic: bool,
    local: LocalAddresses,
    settings: &'a Value,
    status: &'a str,
    native: bool,
    ipv6: bool,
    quic: bool,
    serial: i64,
    result: Routes,
    pools: BTreeSet<String>,
    names: HashSet<String>,
    paused: BTreeSet<String>,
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
        let responses = Responses::new(row, self.settings, true, &self.local)?;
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
        let mut snippets = vec![Snippet::default()];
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
                snippets.push(Snippet::parse(field(route, "advanced", "")?)?);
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
        let mut local = HashMap::new();
        if let Some(networks) = &mut self.networks
            && custom.text.is_empty()
            && row["type"] == "proxy"
        {
            for (i, route, own, _) in &routes {
                if field(route, "advanced", "")?.trim().is_empty() {
                    let policy = own.as_ref().unwrap_or(row);
                    let check = networks.for_route(policy, &scope)?;
                    if !check.is_empty() {
                        local.insert(*i, check);
                    }
                }
            }
        }
        let pool = flag(row, "upstream_keepalive", false)?;
        if (responses.maintenance || pool) && !custom.text.is_empty() {
            return Err("incompatible host directives".into());
        }
        // Custom routing cannot be mirrored by the generated prefix table.
        let custom_routing = std::iter::once(&custom).chain(&snippets).any(|s| {
            ["location", "rewrite", "try_files", "proxy_pass"]
                .iter()
                .any(|name| s.names.contains(*name))
        });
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
            let guard = wildcards::guard_for(row, self.serial, &names, Some(&self.paused))?;
            let names = names.iter().cloned().collect::<Vec<_>>().join(" ");
            self.result.config += &guard.map;
            let mut common = format!(
                "server_name {names};\nabsolute_redirect off;\nset $gate_log_scope {};\n{PUBLIC_LIMITS}{REQUEST_GUARD}",
                if console { "admin" } else { &scope },
            );
            if console || stream || custom_routing {
                common += INTERNAL_PATH_GUARD;
            } else {
                common += PUBLIC_PATH_GUARD;
                common += "if ($ysnp_policy_path ~ \";\") { return 400 'Request failed'; }\n";
                if !paths.is_empty() || prefixes.iter().any(|p| !p.is_empty()) {
                    let mut matched = Vec::new();
                    for (_, route, _, _) in &routes {
                        matched.extend(
                            mappings(route, &prefixes)?
                                .into_iter()
                                .map(|(path, _)| path),
                        );
                    }
                    common += &compare_routes(&mut self.result.config, self.serial, matched)?;
                }
            }
            // A host directive can add its own locations next to the generated
            // ones. Their access cannot be compared here.
            if !paths.is_empty() && !custom.names.contains("location") {
                let mut policies: Vec<(String, Option<&str>, &str)> = Vec::new();
                let mut matched = Vec::new();
                for (i, route, own, _) in &routes {
                    let restricted = [
                        "allow",
                        "deny",
                        "satisfy",
                        "auth_basic",
                        "auth_basic_user_file",
                        "auth_request",
                        "limit_except",
                        "internal",
                        "if",
                        "return",
                    ]
                    .iter()
                    .any(|name| snippets[*i].names.contains(*name));
                    let policy = (
                        own.as_ref().map(Value::to_string).unwrap_or_default(),
                        self.filters.var(row, route)?,
                        if restricted {
                            field(route, "advanced", "")?
                        } else {
                            ""
                        },
                    );
                    let index = policies
                        .iter()
                        .position(|p| *p == policy)
                        .unwrap_or_else(|| {
                            policies.push(policy);
                            policies.len() - 1
                        });
                    matched.extend(
                        mappings(route, &prefixes)?
                            .into_iter()
                            .map(|(path, _)| (path, index)),
                    );
                }
                common += &compare_case(&mut self.result.config, self.serial, &matched)?;
            }
            common += &guard.common;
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
                    challenge(row, true, &self.local)?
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
            let mut internal = String::new();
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
            if secure {
                server += if force {
                    TLS_GUARD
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
                let redirect = format!(
                    "absolute_redirect off;\nif ($ysnp_change = change) {{ return 303 {prefix}/login; }}\n"
                );
                if self.legacy_basic {
                    writeln!(
                        server,
                        r#"location @ysnp_basic {{
{redirect}add_header WWW-Authenticate 'Basic realm="Restricted", charset="UTF-8"' always;
default_type text/plain;
return 401 'Request failed';
}}"#
                    )?;
                } else {
                    server += &basic_challenge(self.settings, &redirect)?;
                }
            }
            server += &responses.locations(&headers)?;
            server += &if force {
                "include /run/config/http01.conf;\n".to_string()
            } else {
                challenge(row, true, &self.local)?
            };
            if flag(row, "block_exploits", false)? {
                server += EXPLOITS;
            }
            if gui || stream || basic_host || console {
                server += FORM_DENIAL;
            }
            if gui || stream || basic_host {
                server += &portal(row, stream, console)?;
                server += &form_delay("portal");
                server.push('\n');
            } else if !console {
                server += "location ^~ /_gate/ { return 404; }\n";
            }
            server += &check_location(
                0,
                &base,
                row["login"] == "basic",
                stream,
                local.get(&0).map_or("", String::as_str),
            );
            if stream {
                server += &guarded("ysnp_stream", 0, "/");
                server +=
                    "location @ysnp_stream { absolute_redirect off; return 303 /_gate/stream; }\n";
            } else if console {
                server += &console_locations(true);
                server += &form_delay("console");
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
                            server += &check_location(
                                *i,
                                check,
                                basic,
                                false,
                                local.get(i).map_or("", String::as_str),
                            );
                        }
                        let mut effective = location_effective(row, route, policy, *i)?;
                        let extra = &snippets[*i];
                        if (responses.maintenance || pool) && !extra.text.is_empty() {
                            return Err("incompatible location directives".into());
                        }
                        for (key, &value) in custom.buffering.iter().chain(&extra.buffering) {
                            effective[key] = json!(value);
                        }
                        let errors = if own.is_some() {
                            let errors = responses.errors(false, self.status == "444", false);
                            if basic { basic_errors(&errors) } else { errors }
                        } else {
                            String::new()
                        };
                        let access = access_check(*i, local.contains_key(i));
                        let filter = filter_guard(
                            &self.filters,
                            row,
                            route,
                            *i,
                            &errors,
                            &mut internal,
                            &access,
                        )?;
                        for (matched, uri) in mappings(route, &prefixes)? {
                            writeln!(server, "location {matched} {{\n{access}")?;
                            server += &filter;
                            if basic && self.legacy_basic {
                                writeln!(server, "auth_delay {}s;", basic_delay(self.settings)?)?;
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
                                    (n, *i),
                                    Some(&uri),
                                    &self.local,
                                    Some(&mut self.result.protocols),
                                )?;
                                if !pools.is_empty() {
                                    self.pools.insert(pools);
                                }
                                for line in configuration.lines() {
                                    if line.split_ascii_whitespace().next().is_some_and(|k| match k
                                    {
                                        "proxy_buffering" | "proxy_request_buffering" => {
                                            custom.buffering.contains_key(k)
                                                || extra.buffering.contains_key(k)
                                        }
                                        "client_body_buffer_size" => {
                                            custom.body_buffer_size || extra.body_buffer_size
                                        }
                                        "proxy_redirect"
                                        | "proxy_connect_timeout"
                                        | "proxy_send_timeout"
                                        | "proxy_read_timeout"
                                        | "send_timeout"
                                        | "client_max_body_size" => extra.names.contains(k),
                                        _ => false,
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
                    let filter =
                        filter_guard(&self.filters, row, row, 0, "", &mut internal, &auth(0))?;
                    server += &guarded_with_filter("ysnp_destination", 0, "/", &filter);
                    let action = if row["type"] == "dead" {
                        "return 404;".to_string()
                    } else {
                        redirect(row)?
                    };
                    writeln!(server, "location @ysnp_destination {{ {action} }}")?;
                }
            }
            server += &internal;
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
    render_config(data, ipv6, false, true)
}

// Comparison only. An application-only restart can keep the previously
// validated Basic prompt behavior until Angie takes a new configuration.
pub fn previous_basic_config(data: &GatewayData) -> Result<String> {
    Ok(render_config(data, data.settings["ysnp_ipv6"] != false, true, false)?.config)
}

/// Comparison only for application-only updates. An older pinned Angie
/// configuration still sends every decision to the current gateway.
pub fn previous_gateway_config(data: &GatewayData) -> Result<String> {
    Ok(render_config(data, data.settings["ysnp_ipv6"] != false, false, false)?.config)
}
fn render_config(
    data: &GatewayData,
    ipv6: bool,
    legacy_basic: bool,
    native_acl: bool,
) -> Result<Routes> {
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
    parameter_maps(&mut result.config)?;
    let filters = crate::filters::Maps::new(&data.filters, &data.hosts)?;
    result.config += &filters.config;
    result.config += &crate::logbook::directives(data, !filters.config.is_empty())?;
    let custom = Snippet::parse(field(s, "advanced_http", "")?)?;
    // The console and gateway forward enough distinct headers to exceed
    // Angie's default hash buckets. Respect each operator override separately.
    if !custom.names.contains("proxy_headers_hash_max_size") {
        result.config += "proxy_headers_hash_max_size 1024;\n";
    }
    if !custom.names.contains("proxy_headers_hash_bucket_size") {
        result.config += "proxy_headers_hash_bucket_size 128;\n";
    }
    if flag(s, "tls_session_cache", false)? && !custom.names.contains("ssl_session_cache") {
        result.config += "ssl_session_cache shared:ysnp_tls:2m;\n";
    }
    if quic && flag(s, "quic_gso", false)? && !custom.names.contains("quic_gso") {
        result.config += "quic_gso on;\n";
    }
    result.config += &custom.text;
    result.config += &management_port(ipv6);
    let local = LocalAddresses::read()?;
    result.config += &defaults(&local, s, status, quic, native, ipv6, &mut result.files)?;
    let mut renderer = Renderer {
        filters,
        networks: (native_acl && custom.text.is_empty())
            .then(|| super::network::Maps::new(data))
            .transpose()?,
        legacy_basic,
        local,
        settings: s,
        status,
        native,
        quic,
        ipv6,
        serial: 0,
        result,
        pools: BTreeSet::new(),
        names: HashSet::new(),
        paused: wildcards::paused(data),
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
        if let Err(error) = renderer.add(row, false) {
            // Optional inline checks must never push a valid host over the
            // route budget and cause it to be disabled during recovery.
            if native_acl && renderer.result.config.len() > 6 * 1024 * 1024 {
                return render_config(data, ipv6, legacy_basic, false);
            }
            return Err(format!("hosts:{id}: {error}").into());
        }
    }
    if renderer.pools.len() > 64 {
        return Err("too many keepalive pools".into());
    }
    let mut config = renderer.pools.into_iter().collect::<String>();
    if let Some(networks) = renderer.networks {
        config += &networks.config();
    }
    config += &renderer.result.config;
    if config.len() > 6 * 1024 * 1024 && native_acl {
        return render_config(data, ipv6, legacy_basic, false);
    }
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

#[test]
fn proxy_header_hash_defaults_respect_http_overrides() -> Result<()> {
    for (custom, max, bucket) in [
        ("", 1024, 128),
        ("proxy_headers_hash_max_size 2048;", 2048, 128),
        ("proxy_headers_hash_bucket_size 256;", 1024, 256),
        (
            "proxy_headers_hash_max_size 4096; proxy_headers_hash_bucket_size 512;",
            4096,
            512,
        ),
    ] {
        let data: GatewayData = serde_json::from_value(json!({
            "settings":{"advanced_http":custom},
            "hosts":[], "streams":[], "lists":[], "locks":[],
            "members":[], "user_lists":[], "certificates":[]
        }))?;
        let config = render(&data, false)?.config;
        for (name, value) in [("max_size", max), ("bucket_size", bucket)] {
            let key = format!("proxy_headers_hash_{name}");
            assert_eq!(config.matches(&key).count(), 1);
            assert!(config.contains(&format!("{key} {value};")));
        }
    }
    Ok(())
}

#[test]
fn login_delays_use_private_access_checks_and_bodyless_lookups() -> Result<()> {
    let data: GatewayData = serde_json::from_value(json!({
        "settings":{"login_delay":12},
        "hosts":[{"id":1,"type":"management","domains":["console.test"],"login":"gui"},
                 {"id":2,"type":"management","domains":["admin.test"],"login":"none"}],
        "streams":[{"id":3,"auth_domain":"stream.test","login":"gui"}],
        "lists":[], "locks":[], "members":[], "user_lists":[], "certificates":[]
    }))?;
    let config = render(&data, false)?.config;
    assert_eq!(config.matches(FORM_DENIAL).count(), 4);
    for (service, count) in [("console", 3), ("portal", 2)] {
        assert_eq!(config.matches(&form_delay(service)).count(), count);
        assert!(config.contains(&format!("error_page 470 = @ysnp_{service}_wait;")));
        assert!(config.contains(&format!("error_page 401 = @ysnp_{service}_reply;")));
    }
    assert!(config.contains("location ^~ /_access/"));
    assert!(config.contains("proxy_set_header X-Gate-Reply \"\";"));
    for (location, protocol, id) in [
        ("portal", "scgi", "scgi_param GATE_REPLY $request_id;"),
        (
            "console",
            "proxy",
            "proxy_set_header X-Gate-Reply $request_id;",
        ),
    ] {
        let start = format!("location @ysnp_{location}_reply {{");
        let body = config
            .split_once(&start)
            .unwrap()
            .1
            .split_once('}')
            .unwrap()
            .0;
        assert!(body.contains(id));
        if location == "console" {
            assert!(!body.contains("access_log off;"));
        }
        assert!(body.contains(&format!("{protocol}_pass_request_body off;")));
        assert!(body.contains(&format!("{protocol}_pass_request_headers off;")));
    }
    Ok(())
}

#[test]
fn every_http_host_checks_the_request_and_every_tls_host_checks_sni() -> Result<()> {
    let data: GatewayData = serde_json::from_value(json!({
        "settings":{},
        "hosts":[{"id":1,"type":"management","domains":["admin.test"],"login":"none"},
                 {"id":2,"type":"proxy","domains":["web.test","alias.test"],"target":"127.0.0.1","port":8080,"certificate_id":10},
                 {"id":3,"type":"proxy","domains":["*.wild.test"],"target":"127.0.0.1","port":8080,"force_ssl":true},
                 {"id":4,"type":"proxy","domains":["plain.test"],"target":"127.0.0.1","port":8080},
                 {"id":6,"type":"proxy","domains":["login.test"],"target":"127.0.0.1","port":8080,"login":"gui"},
                 {"id":7,"type":"management","domains":["outer.test"],"login":"gui"}],
        "streams":[{"id":5,"auth_domain":"stream.test","login":"gui"}],
        "lists":[], "locks":[], "members":[], "user_lists":[], "certificates":[]
    }))?;
    let config = render(&data, false)?.config;
    for scope in ["hosts:6", "hosts:7", "streams:5"] {
        assert!(config.contains(&format!("scgi_param GATE_SCOPE {scope};")));
    }
    let mut listeners = [0; 3];
    let mut management_port = false;
    for server in config.split("server {\n").skip(1) {
        assert_eq!(server.matches(PUBLIC_LIMITS).count(), 1);
        assert_eq!(server.matches(REQUEST_GUARD).count(), 1);
        let before_locations = server.split_once("location ").unwrap().0;
        assert!(before_locations.contains(REQUEST_GUARD));
        if ["admin.test", "outer.test", "stream.test"]
            .iter()
            .any(|name| server.contains(&format!("server_name {name};")))
            || server.contains("listen 0.0.0.0:81 ssl")
        {
            assert!(before_locations.contains(INTERNAL_PATH_GUARD));
        } else if server.contains("server_name login.test;") {
            assert!(before_locations.contains(PUBLIC_PATH_GUARD));
        }
        if server.contains("listen 0.0.0.0:81 ssl") {
            management_port = true;
            assert!(server.contains("if ($ysnp_console_sni != $host) { return 421"));
            continue;
        }
        let http = server.contains("listen 0.0.0.0:80 ");
        let tls = server.contains("listen 0.0.0.0:443 ");
        match (http, tls) {
            (true, false) => {
                listeners[0] += 1;
                assert!(!server.contains("$ssl_server_name"));
            }
            (false, true) => {
                listeners[1] += 1;
                assert!(server.contains(TLS_GUARD));
            }
            (true, true) => {
                listeners[2] += 1;
                assert!(server.contains("set $ysnp_mismatch $ssl_server_name;"));
                assert!(server.contains("if ($scheme = http) { set $ysnp_mismatch $host; }"));
                assert!(server.contains("if ($ysnp_mismatch != $host) { return 421"));
            }
            _ => panic!("missing HTTP listener"),
        }
    }
    assert!(management_port);
    assert!(listeners.into_iter().all(|n| n > 0));
    Ok(())
}

#[test]
fn public_limits_share_peer_zones_and_hsts_respects_host_preferences() -> Result<()> {
    let data: GatewayData = serde_json::from_value(json!({
        "settings":{"monitoring_enabled":false},
        "hosts":[{"id":1,"type":"management","domains":["fallback.test"],"login":"none"},
                 {"id":2,"type":"management","domains":["secure.test"],"certificate_id":10,"login":"none"},
                 {"id":3,"type":"management","domains":["optout.test"],"certificate_id":11,"hsts":false,"login":"none"},
                 {"id":4,"type":"proxy","domains":["mixed.test"],"target":"127.0.0.1","port":8080,"certificate_id":10,"hsts":true,"hsts_subdomains":true}],
        "streams":[], "lists":[], "locks":[], "members":[], "user_lists":[], "certificates":[]
    }))?;
    let config = render(&data, true)?.config;
    for directive in [
        "limit_req_zone $binary_remote_addr zone=ysnp_requests:2m rate=60r/s;",
        "limit_conn_zone $binary_remote_addr zone=ysnp_connections:2m;",
        "limit_req_status 429;",
        "limit_conn_status 429;",
        "ssl_protocols TLSv1.2 TLSv1.3;",
        "map $https $ysnp_hsts { default \"\"; on \"max-age=31536000\"; }",
    ] {
        assert_eq!(config.matches(directive).count(), 1);
    }
    let mut enabled = 0;
    for server in config.split("server {\n").skip(1) {
        let header = server.contains("Strict-Transport-Security:");
        let secure = server.contains("listen 0.0.0.0:443 ssl");
        let mixed = server.contains("server_name mixed.test;");
        assert_eq!(
            header,
            secure && (server.contains("server_name secure.test;") || mixed)
        );
        assert_eq!(server.contains("$ysnp_hsts_subdomains"), mixed);
        enabled += usize::from(header);
    }
    assert_eq!(enabled, 2);
    Ok(())
}

#[test]
fn basic_challenge_runs_after_policy_and_only_delays_submitted_credentials() -> Result<()> {
    let mut data: GatewayData = serde_json::from_value(json!({
        "settings":{"login_delay":12,"ysnp_ipv6":false},
        "hosts":[{"id":7,"type":"proxy","domains":["proxy.example.org"],"enabled":true,
        "scheme":"http","target":"192.0.2.90","port":8080,"certificate_id":2,
        "login":"basic","user_list_ids":[1],"force_ssl":true}],
        "streams": [], "lists": [],"locks": [], "members": [], "user_lists": [], "certificates": []
    }))?;
    for index in 0..=1 {
        if index == 1 {
            data.hosts[0]["login"] = json!("none");
            data.hosts[0]["user_list_ids"] = json!([]);
            data.hosts[0]["locations"] = json!([{"path":"/private","scheme":"http","target":"192.0.2.90","port":8080,
                "access":{"login":"basic","user_list_ids":[1]}}]);
        }
        let config = render(&data, false)?.config;
        assert!(config.contains(&auth(index)));
        assert!(config.contains("error_page 401 = @ysnp_basic;"));
        let (_, block) = config.split_once("location @ysnp_basic {").unwrap();
        let (block, _) = block.split_once("location @ysnp_basic_reply {").unwrap();
        assert!(block.contains(
            r#"if ($http_authorization = "") { return 401 'Request failed'; }
auth_request /_nrg/basic-denied;
auth_delay 12s;"#
        ));
        assert_eq!(config.matches("auth_delay 12s;").count(), 1);
        let old = previous_basic_config(&data)?;
        assert!(!old.contains("@ysnp_basic_reply"));
        assert!(old.contains("auth_delay 12s;"));
    }
    Ok(())
}

#[test]
fn host_and_location_buffering_directives_override_only_their_own_scope() -> Result<()> {
    let mut data: GatewayData = serde_json::from_value(json!({
        "settings":{},
        "hosts":[{"id":1,"type":"proxy","domains":["web.test"],"target":"127.0.0.1","port":27885,
                  "advanced":"# proxy_buffering on;\nproxy_request_buffering on;",
                  "locations":[{"path":"/custom/","scheme":"http","target":"127.0.0.1","port":27885,
                                "advanced":"proxy_request_buffering off; proxy_buffering on;"}]}],
        "streams":[], "lists":[], "locks":[], "members":[], "user_lists":[], "certificates":[]
    }))?;
    let config = render(&data, false)?.config;
    assert_eq!(config.matches("proxy_request_buffering on;").count(), 1);
    assert_eq!(config.matches("proxy_request_buffering off;").count(), 1);
    assert_eq!(config.matches("proxy_buffering off;").count(), 1);
    assert_eq!(config.matches("client_body_buffer_size 128k;").count(), 1);
    assert!(config.contains("proxy_request_buffering off; proxy_buffering on;"));
    let view = crate::management::public("hosts", &data.hosts[0], true);
    assert_eq!(view["proxy_request_buffering"], true);
    assert_eq!(view["proxy_buffering"], false);

    data.hosts[0]["advanced"] = json!("proxy_request_buffering on; client_body_buffer_size 64k;");
    let config = render(&data, false)?.config;
    assert_eq!(config.matches("client_body_buffer_size ").count(), 1);
    assert!(config.contains("client_body_buffer_size 64k;"));
    data.hosts[0]["advanced"] = json!("location /nested/ { proxy_request_buffering on; }");
    let view = crate::management::public("hosts", &data.hosts[0], true);
    assert_eq!(view["proxy_request_buffering"], false);
    Ok(())
}

#[test]
fn path_parameters_cannot_change_the_selected_location() -> Result<()> {
    let mut maps = String::new();
    parameter_maps(&mut maps)?;
    let guard = compare_routes(
        &mut maps,
        1,
        ["/", "/secret/", "/public/", "/public/a.b+/", "= /folder"]
            .map(String::from)
            .to_vec(),
    )?;
    assert!(guard.contains("$ysnp_route_1_raw != $ysnp_route_1_clean"));
    let mut rules = Vec::new();
    for suffix in ["raw", "clean"] {
        let start = format!("$ysnp_route_1_{suffix} {{\n");
        let entries = maps
            .split_once(&start)
            .unwrap()
            .1
            .split_once('}')
            .unwrap()
            .0;
        rules.push(entries);
    }
    assert_eq!(rules[0], rules[1]);
    let patterns = rules[0]
        .lines()
        .filter_map(|line| line.strip_prefix("\"~")?.split_once('"'))
        .map(|(pattern, _)| regex_lite::Regex::new(pattern))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let route = |path: &str| patterns.iter().position(|p| p.is_match(path)).unwrap();
    let strip = maps
        .lines()
        .find(|line| line.starts_with("map $ysnp_parameterized $ysnp_strip_1 "))
        .unwrap();
    let strip = regex_lite::Regex::new(
        strip
            .split_once("\"~")
            .unwrap()
            .1
            .split_once('"')
            .unwrap()
            .0,
    )?;
    for (path, same) in [
        ("/secret;a/x", false),
        ("/public;a/x", false),
        ("/folder;a", false),
        ("/public/a.b+;v=1/x", false),
        ("/public/axb+;v=1/x", true),
        ("/public/x;jsessionid=1", true),
        ("/secret/x;v=2/y;v=1", true),
    ] {
        let mut clean = path.to_owned();
        for _ in 0..8 {
            clean = strip.replace(&clean, "$1$2").into_owned();
        }
        assert_eq!(route(path) == route(&clean), same, "{path}");
    }
    Ok(())
}

#[test]
fn letter_case_cannot_select_a_different_access_policy() -> Result<()> {
    type Rules = Vec<(Option<regex_lite::Regex>, String)>;
    let rules = |config: &str, name: &str| -> Result<Rules> {
        let (_, rest) = config.split_once(&format!(" {name} {{\n")).unwrap();
        rest.split_once("\n}")
            .unwrap()
            .0
            .lines()
            .filter_map(|line| line.strip_suffix(';')?.rsplit_once(' '))
            .filter(|(key, _)| *key != "\"\"")
            .map(|(key, policy)| {
                let regex = match key.trim_matches('"').strip_prefix('~') {
                    Some(raw) => Some(
                        regex_lite::RegexBuilder::new(raw.trim_start_matches('*'))
                            .case_insensitive(raw.starts_with('*'))
                            .build()?,
                    ),
                    None => None,
                };
                Ok((regex, policy.to_owned()))
            })
            .collect()
    };
    fn select<'a>(rules: &'a Rules, path: &str) -> &'a str {
        rules
            .iter()
            .find(|(r, _)| r.as_ref().is_some_and(|r| r.is_match(path)))
            .or_else(|| rules.iter().find(|(r, _)| r.is_none()))
            .map(|(_, policy)| policy.as_str())
            .unwrap()
    }
    let routes = [
        ("/", 0),
        ("/app/admin/", 1),
        ("/files/", 0),
        ("/v1.2/", 1),
        ("/Team/", 0),
        ("/team/", 1),
        ("= /folder", 1),
        ("/bare", 1),
        ("/bare/", 0),
    ]
    .map(|(path, policy)| (path.to_owned(), policy));
    let mut config = String::new();
    let guard = compare_case(&mut config, 7, &routes)?;
    assert_eq!(guard.matches("return 400").count(), 2);
    let strict = rules(&config, "$ysnp_policy_7")?;
    let folded = rules(&config, "$ysnp_policy_7_case")?;
    let clean = rules(&config, "$ysnp_policy_7_clean")?;
    for (path, accepted) in [
        ("/app/admin/x", true),
        ("/app/admin", true),
        ("/app/ADMIN/x", false),
        ("/App/admin/x", false),
        ("/app/ADMIN", false),
        ("/app/administrator", true),
        ("/APP/other", true),
        ("/FILES/x", true),
        ("/V1.2/x", false),
        ("/V1x2/x", true),
        ("/Team/x", true),
        ("/team/x", true),
        ("/TEAM/x", false),
        ("/FOLDER", false),
        ("/FOLDER/x", true),
        ("/bare", true),
        ("/bare/x", true),
        ("/BARE/x", true),
        ("/BARE", false),
    ] {
        assert_eq!(
            select(&strict, path) == select(&folded, path),
            accepted,
            "{path}"
        );
    }
    // The application can strip parameters and ignore case at the same time.
    for (path, stripped, accepted) in [
        ("/app;a/ADMIN/x", "/app/ADMIN/x", false),
        ("/app;a/admin", "/app/admin", false),
        ("/app/admin/x;a", "/app/admin/x", true),
        ("/Files;a/x", "/Files/x", true),
    ] {
        assert_eq!(
            select(&strict, path) == select(&clean, stripped),
            accepted,
            "{path}"
        );
    }

    let site = |locations: Value| -> Result<String> {
        let data: GatewayData = serde_json::from_value(json!({
            "settings":{}, "hosts":[{"id":1,"type":"proxy","domains":["web.test"],
                "target":"127.0.0.1","port":27885,"locations":locations}],
            "filters":[{"id":11,"filter_default":"allow","filter_epoch":"abcdef0123456789",
                "filter_rules":[{"pattern":"*.php","case_sensitive":false,"action":"deny"}]}],
            "streams":[],"lists":[],"locks":[],"members":[],"user_lists":[],"certificates":[]
        }))?;
        Ok(render(&data, false)?.config)
    };
    let location = json!({"path":"/app/admin/","scheme":"http","target":"127.0.0.1","port":27885});
    let plain = site(json!([location]))?;
    assert!(!plain.contains("$ysnp_policy_1 "));
    for (key, value) in [
        ("access", json!({"login":"none","default_rule":"deny"})),
        ("filter_ids", json!([11])),
        ("advanced", json!("return 403;")),
    ] {
        let mut changed = location.clone();
        changed[key] = value;
        let config = site(json!([changed]))?;
        let guard = "if ($ysnp_policy_1 != $ysnp_policy_1_case) { return 400 'Request failed'; }";
        let (before, _) = config.split_once("location /app/admin/ {").unwrap();
        assert!(before.contains(guard), "{key}");
    }
    Ok(())
}

#[test]
fn request_filters_share_maps_and_preserve_location_authorization() -> Result<()> {
    let mut data: GatewayData = serde_json::from_value(json!({
        "settings":{"monitoring_enabled":true},
        "hosts":[{"id":1,"type":"proxy","domains":["web.test"],"target":"127.0.0.1","port":27885,
                  "filter_ids":[10,11],"filter_code":410,"locations":[
                    {"path":"/custom/","scheme":"http","target":"127.0.0.1","port":27885,
                     "filter_ids":[11],"access":{"login":"none","default_rule":"deny"}},
                    {"path":"/inherit/","scheme":"http","target":"127.0.0.1","port":27885}]},
                 {"id":2,"type":"dead","domains":["gone.test"],"filter_ids":[11]}],
        "filters":[{"id":10,"filter_default":"allow","filter_epoch":"1234567890abcdef","filter_rules":[
            {"pattern":"*/safe.php","case_sensitive":true,"action":"allow"},
            {"pattern":"/safe.php","case_sensitive":true,"action":"allow"},
            {"pattern":"/one/*","case_sensitive":false,"action":"deny"},
            {"pattern":"/old/**","case_sensitive":true,"action":"redirect","target":"/new"},
            {"pattern":"/drop","case_sensitive":true,"action":"drop"},
            {"pattern":"/watch","case_sensitive":true,"action":"log"}]},
            {"id":11,"filter_default":"allow","filter_epoch":"abcdef0123456789","filter_rules":[
            {"pattern":"*.php","case_sensitive":true,"action":"deny"},
            {"pattern":"~ ^/api/v[0-9]+/","case_sensitive":true,"action":"not_found"}]}],
        "streams":[], "lists":[], "locks":[], "members":[], "user_lists":[], "certificates":[]
    }))?;
    let config = render(&data, false)?.config;
    assert_eq!(config.matches("map $uri $ysnp_rf_11 ").count(), 1);
    assert_eq!(
        config
            .matches("map $ysnp_policy_path $ysnp_clean_rf_11 ")
            .count(),
        1
    );
    // Both the original and normalized path maps must honor saved blocking rules.
    for (token, mode) in [
        ("deny_11_1_", "~*"),
        ("not_found_11_2_", "~*"),
        ("drop_10_5_", "~*"),
        ("redirect_10_4_", "~"),
        ("allow_10_2_", "~"),
    ] {
        let entries = config
            .lines()
            .filter(|line| line.starts_with("\"~") && line.contains(token))
            .collect::<Vec<_>>();
        assert_eq!(entries.len(), 2);
        for entry in entries {
            assert!(entry.starts_with(&format!("\"{mode}^")), "{entry}");
        }
    }
    assert_eq!(config.matches(r"\.php(?:/|$)").count(), 2);
    assert!(config.contains("set $ysnp_clean_filter $ysnp_clean_rf_11;"));
    assert!(config.contains("set $ysnp_clean_filter $ysnp_clean_chain_"));
    assert!(config.contains("if ($ysnp_action != $ysnp_clean_action) { return 400"));
    assert!(config.contains("if ($ysnp_route_1_raw != $ysnp_route_1_clean) { return 400"));
    assert!(config.contains("set $ysnp_filter $ysnp_rf_11;"));
    assert!(config.contains("location = /_nrg/filter/1 {\ninternal;\nauth_request /_nrg/check/1;"));
    assert!(config.contains("return 410 'Request failed';"));
    assert!(config.contains(r#""filter":"$ysnp_filter""#));
    assert_eq!(config.matches("location @ysnp_filter_result {").count(), 2);
    data.hosts[0]["filter_ids"] = json!([999]);
    assert!(render(&data, false).is_err());
    data.hosts.clear();
    assert!(!render(&data, false)?.config.contains("$ysnp_filter"));
    Ok(())
}

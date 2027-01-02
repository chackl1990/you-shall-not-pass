//! Server-rendered, role-scoped management editors. Reuse the same fields,
//! validation and record versions for native forms and API operations.
use super::{editor::Editor, ui::escape, *};
use std::fmt::Write as _;
use ysnp::management::{self, Change, fields, resource};

pub(super) fn kind(path: &str) -> Option<&'static str> {
    match path {
        "/filters" => Some("filters"),
        "/hosts" => Some("hosts"),
        "/streams" => Some("streams"),
        "/users" => Some("users"),
        "/user_lists" => Some("user_lists"),
        "/members" => Some("members"),
        "/lists" => Some("lists"),
        "/security" => Some("locks"),
        "/settings" => Some("settings"),
        _ => None,
    }
}
fn uri(kind: &str) -> String {
    if kind == "locks" {
        "/security".into()
    } else {
        format!("/{kind}")
    }
}
fn title(kind: &str) -> &'static str {
    match kind {
        "hosts" => "Hosts",
        "filters" => "Filters",
        "streams" => "Streams",
        "users" => "Management users",
        "user_lists" => "User lists",
        "members" => "List members",
        "lists" => "Access lists",
        "locks" => "Security",
        "settings" => "Settings",
        _ => "Overview",
    }
}

pub(super) fn parse(path: &str) -> Result<Option<(String, i64, Option<i64>)>> {
    let (path, parent) = match path.split_once("?list_id=") {
        Some((base @ ("/members" | "/members/new"), raw)) => (base, Some(record_id(raw)?)),
        _ => (path, None),
    };
    let (base, selected) = match path.trim_end_matches('/').rsplit_once('/') {
        Some((base, raw)) if !base.is_empty() && (kind(base).is_some() || base == "/locks") => {
            (base, if raw == "new" { 0 } else { record_id(raw)? })
        }
        _ => (path.trim_end_matches('/'), i64::MAX),
    };
    let base = match base {
        "/user-lists" => "/user_lists",
        "/access-lists" => "/lists",
        "/locks" if selected != i64::MAX => "/security",
        _ => base,
    };
    if let Some(k) = kind(base) {
        if k == "settings" && selected != i64::MAX && selected != 1 {
            return Err("invalid settings path".into());
        }
        Ok(Some((
            base.into(),
            if k == "settings" { 1 } else { selected },
            parent,
        )))
    } else {
        Ok(None)
    }
}
pub(super) fn allowed(path: &str, field: &str) -> bool {
    if path == "/resource-confirmation" {
        return !matches!(field, "_sealed" | "_form")
            && (field == "resource_path"
                || allowed("/hosts", field)
                || allowed("/streams", field));
    }
    let Some(k) = kind(path) else {
        return false;
    };
    matches!(
        field,
        "action"
            | "_form"
            | "_sealed"
            | "revision"
            | "id"
            | "snapshot"
            | "new_key"
            | "remove_keys"
            | "reset_totp"
            | "review_import"
            | "list_parent"
    ) || k == "locks" && field == "source"
        || fields::keys(k).contains(&field)
}
pub(super) fn insert(form: &mut BTreeMap<String, String>, key: &str, value: String) -> Result<()> {
    if key.ends_with("_ids") || key == "remove_keys" {
        let old = form.entry(key.into()).or_default();
        if value.is_empty() && old.is_empty() {
            return Ok(());
        }
        if value.is_empty()
            || value.len() > 18
            || !value.bytes().all(|c| c.is_ascii_digit())
            || old.len() > 65536
        {
            return Err("invalid selection".into());
        }
        if !old.is_empty() {
            old.push(',');
        }
        old.push_str(&value);
        return Ok(());
    }
    if let Some(prev) = form.insert(key.into(), value.clone())
        && !(fields::BOOL.contains(&key) && prev == "0" && value == "1")
    {
        return Err("duplicate field".into());
    }
    Ok(())
}

pub(super) fn confirm(action: &str) -> bool {
    matches!(
        action,
        "save"
            | "delete"
            | "restore"
            | "duplicate"
            | "enable"
            | "disable"
            | "maintenance_on"
            | "maintenance_off"
    )
}
fn plain(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Array(values) => values.iter().map(plain).collect::<Vec<_>>().join("\n"),
        _ => value.to_string(),
    }
}
fn text_value(value: &Value) -> String {
    escape(&plain(value))
}
fn selections(raw: &str) -> Result<Vec<i64>> {
    let mut ids = Vec::new();
    for s in raw.split(',').filter(|s| !s.is_empty()) {
        let n = record_id(s)?;
        if !ids.contains(&n) {
            ids.push(n);
        }
    }
    Ok(ids)
}
fn input(form: &BTreeMap<String, String>, kind: &str) -> Result<Value> {
    let mut result = json!({});
    if let Some(raw) = form.get("id").filter(|s| !s.is_empty()) {
        result["id"] = json!(record_id(raw)?);
    }
    for &k in fields::keys(kind) {
        let Some(raw) = form.get(k) else {
            continue;
        };
        let s = raw.trim();
        let data = if fields::BOOL.contains(&k) {
            match s {
                "0" => json!(false),
                "1" => json!(true),
                _ => return Err("invalid switch".into()),
            }
        } else if k.ends_with("_ids") {
            json!(selections(s)?)
        } else if s == "auto"
            && (k == "certificate_id" && kind == "hosts" && result["id"].is_null()
                || k == "auth_certificate_id" && kind == "streams")
        {
            json!("auto")
        } else if fields::NUM.contains(&k) {
            if s.is_empty() {
                if k.ends_with("certificate_id") || k == "expires_at" {
                    Value::Null
                } else {
                    continue;
                }
            } else {
                json!(s.parse::<i64>()?)
            }
        } else if matches!(k, "locations" | "tuning" | "filter_rules") {
            if s.is_empty() {
                if k == "locations" {
                    json!([])
                } else {
                    json!({})
                }
            } else {
                serde_json::from_str(s)?
            }
        } else if matches!(
            k,
            "trusted_proxies"
                | "dns_servers"
                | "domains"
                | "entries"
                | "access_log_redact_terms"
                | "access_log_paths"
        ) {
            let lines = matches!(k, "access_log_redact_terms" | "access_log_paths");
            let mut seen = std::collections::BTreeSet::new();
            let entries = s
                .split(|c: char| c == '\n' || !lines && (c == ',' || c.is_whitespace()))
                .map(str::trim)
                .filter(|s| !s.is_empty() && seen.insert(*s))
                .collect::<Vec<_>>();
            json!(entries)
        } else if matches!(
            k,
            "offline_html"
                | "maintenance_html"
                | "error_html"
                | "advanced_http"
                | "advanced"
                | "default_html"
                | "upstream_ca_pem"
        ) {
            json!(raw)
        } else {
            json!(s)
        };
        result[k] = data;
    }
    if kind == "hosts" && result["login"] == "none" {
        result["forward_auth"] = json!(false);
    }
    Ok(result)
}

#[test]
fn no_authentication_turns_off_header_forwarding() -> Result<()> {
    let mut form = BTreeMap::from([
        ("login".into(), "none".into()),
        ("forward_auth".into(), "1".into()),
    ]);
    assert_eq!(input(&form, "hosts")?["forward_auth"], false);
    form.insert("login".into(), "basic".into());
    assert_eq!(input(&form, "hosts")?["forward_auth"], true);
    Ok(())
}

#[test]
fn service_editor_help_covers_every_field() {
    let help = include_str!("field-help.js");
    for kind in ["hosts", "streams"] {
        for key in fields::keys(kind) {
            assert!(
                help.contains(&format!("\n    {key}: ")),
                "missing help for {kind}.{key}"
            );
        }
    }
}

fn options(kind: &str, k: &str) -> Vec<(&'static str, &'static str)> {
    match k {
        "vl_auth" => vec![
            ("none", "None"),
            ("basic", "Basic Auth"),
            ("bearer", "Bearer token"),
        ],
        "filter_default" => vec![
            ("allow", "Continue to the next set"),
            ("deny", "Deny with host response"),
        ],
        "filter_code" => vec![
            ("403", "403 · Forbidden"),
            ("404", "404 · Not found"),
            ("410", "410 · Gone"),
            ("418", "418"),
            ("429", "429 · Too many requests"),
            ("444", "444 · Close connection"),
            ("451", "451 · Unavailable for legal reasons"),
            ("503", "503 · Service unavailable"),
        ],
        "type" if kind == "hosts" => vec![
            ("proxy", "Proxy host"),
            ("redirect", "Redirection"),
            ("dead", "404 host"),
            ("management", "Management console"),
        ],
        "type" if kind == "lists" => vec![
            ("addresses", "IP / Networks & Ranges / DNS"),
            ("country", "Countries"),
            ("feed", "IP feeds"),
            ("combined", "Combined lists"),
        ],
        "type" if kind == "locks" => vec![
            ("hard", "Hard lock"),
            ("soft", "Soft lock"),
            ("white", "Security whitelist"),
        ],
        "scheme" | "maintenance_scheme" | "offline_scheme" => {
            vec![("http", "HTTP"), ("https", "HTTPS")]
        }
        "redirect_code" => vec![
            ("301", "301"),
            ("302", "302"),
            ("303", "303"),
            ("307", "307"),
            ("308", "308"),
        ],
        "upstream_http_version" => vec![
            ("1.1", "HTTP/1.1"),
            ("2", "Up to HTTP/2"),
            ("3", "Up to HTTP/3 (QUIC)"),
        ],
        "login" => vec![
            ("none", "No authentication"),
            ("basic", "Basic authentication"),
            ("gui", "GUI login"),
            ("gui_totp", "GUI login + TOTP"),
            ("totp", "TOTP only"),
        ],
        "access_log_url" => vec![
            ("disabled", "Disabled URL"),
            ("domain", "Domain only"),
            ("sanitized", "Domain and sanitized path"),
            ("allowlist", "Domain and allowlisted paths"),
        ],
        "logic" => vec![
            ("and", "AND · Network and login"),
            ("or", "OR · Network or login"),
        ],
        "default_rule" | "conflict" => vec![("allow", "Allow"), ("deny", "Deny")],
        "maintenance_action" | "offline_action" => vec![
            ("neutral", "Neutral page"),
            ("target", "Alternative destination"),
            ("html", "Custom HTML"),
        ],
        "error_page_mode" => {
            if kind == "hosts" {
                vec![
                    ("inherit", "Use global settings"),
                    ("neutral", "Neutral page"),
                    ("html", "Custom HTML"),
                ]
            } else {
                vec![("neutral", "Neutral page"), ("html", "Custom HTML")]
            }
        }
        "connection_mode" => vec![
            ("restricted", "Restricted · 60-second connection window"),
            ("unrestricted", "Unrestricted (Insecure) · IP-wide access"),
        ],
        "worker_mode" => vec![
            ("low_memory", "Low Memory (1 worker)"),
            ("balanced", "Balanced (2 workers)"),
            ("custom", "Custom"),
        ],
        "default_site" => vec![
            ("block", "Follow blocked connection handling (default)"),
            ("444", "444 · Close connection without a response"),
            ("403", "403 · Forbidden"),
            ("404", "404 · Not found"),
            ("welcome", "Welcome page"),
            ("redirect", "Redirect"),
            ("html", "Custom HTML"),
        ],
        "geoip_source" => vec![
            ("dbip", "DB-IP Country Lite · Default"),
            ("ipdeny", "IPdeny · OpenWrt banIP"),
            ("mmdb", "Custom MMDB URL"),
            ("paused", "Keep local data · no downloads"),
        ],
        "blocked_response" => vec![
            ("444", "444 · Close connection without a response"),
            ("403", "403 · Forbidden"),
        ],
        "format" => vec![
            ("plain", "Plain text"),
            ("csv", "CSV"),
            ("json", "JSON"),
            ("ndjson", "NDJSON"),
        ],
        "timezone" => operations::ZONES.lines().map(|z| (z, z)).collect(),
        "scope" => vec![("global", "Global"), ("admin", "Management")],
        _ => vec![],
    }
}

fn section(kind: &str, k: &str) -> &'static str {
    if kind == "settings" && k.starts_with("vl_") {
        return "VictoriaLogs";
    }
    if k.starts_with("maintenance_") || k.starts_with("offline_") {
        return "Pages";
    }
    match k {
        "blocked_response"
        | "default_site"
        | "default_redirect_url"
        | "default_html"
        | "error_page_mode"
        | "error_html"
            if kind == "settings" =>
        {
            "Error pages / codes"
        }
        "filter_ids" | "filter_code" => "Filters",
        "error_page_mode" | "error_html" => "Pages",
        "auth_certificate_id"
        | "stream_tls"
        | "certificate_id"
        | "force_ssl"
        | "http2"
        | "http3"
        | "hsts"
        | "hsts_subdomains"
        | "acme_passthrough"
        | "acme_port" => "SSL/TLS",
        "allow_ids" | "deny_ids" | "logic" | "default_rule" | "conflict" | "cloudflare_only" => {
            "Access"
        }
        "login" | "user_list_ids" | "bypass_ids" | "otp_bypass_ids" | "forward_auth" => "Login",
        "manager_ids" => "Managers",
        "advanced"
        | "locations"
        | "tuning"
        | "upstream_keepalive"
        | "proxy_request_buffering"
        | "proxy_buffering" => "Advanced",
        "global_ids" | "trusted_proxies" | "dns_servers" | "proxy_dns_grace" | "dns_grace"
        | "geoip_source" | "geoip_url" => "Network",
        "worker_mode"
        | "worker_count"
        | "native_metrics"
        | "quic_gso"
        | "tls_session_cache"
        | "log_interval"
        | "stream_check_interval"
        | "advanced_http" => "Angie",
        "session_hours"
        | "api_token_days"
        | "remember_days"
        | "admin_remember"
        | "login_delay"
        | "landlock_mode"
        | "access_log_redact_terms" => "Security",
        "metrics_allow_ids"
        | "metrics_enabled"
        | "metrics_token_required"
        | "monitoring_enabled" => "Monitoring",
        _ => match kind {
            "settings" => "Management",
            "users" | "members" => "Account",
            _ => "General",
        },
    }
}

fn locations(out: &mut String, row: &Value, view: &Value) -> Result<()> {
    let choices = |collection: &str| -> Result<String> {
        let mut html = String::new();
        for list in view[collection].as_array().into_iter().flatten() {
            if collection == "user_lists" && list["type"] != "local" {
                continue;
            }
            let (flag, comment) = if list["enabled"] == true {
                ("", "")
            } else {
                ("disabled", " · Disabled")
            };
            write!(
                html,
                r#"<option value="{}" {flag}>{}{comment}</option>"#,
                management::id(list)?,
                text_value(&list["name"])
            )?;
        }
        Ok(html)
    };
    let raw = row
        .get("locations")
        .map(serde_json::to_string_pretty)
        .transpose()?
        .unwrap_or_else(|| "[]".into());
    write!(
        out,
        include_str!("locations.html"),
        locations = escape(&raw),
        lists = choices("lists")?,
        accounts = choices("user_lists")?
    )?;
    Ok(())
}

fn render_field(
    out: &mut String,
    kind: &str,
    k: &str,
    row: &Value,
    view: &Value,
    admin: bool,
) -> Result<()> {
    if k == "filter_ids" {
        write!(
            out,
            r#"<section class="col-12" data-field="filter_ids"><h3>Filter sets in evaluation order</h3>
<p class="text-secondary">The first match wins. Locations with their own sets replace this order. Access checks still apply.</p>
<div id="filter-order" data-admin="{admin}" data-sets="{}"><input type="hidden" name="filter_ids" value="">"#,
            escape(&view["filters"].to_string())
        )?;
        for id in ysnp::filters::ids(row)? {
            write!(
                out,
                r#"<input type="hidden" name="filter_ids" value="{id}">"#
            )?;
        }
        out.push_str("</div></section>");
        return Ok(());
    }
    if k == "filter_rules" {
        write!(
            out,
            include_str!("filters.html"),
            total = view["hits"]["total"].as_u64().unwrap_or(0),
            hits = escape(&view["hits"].to_string()),
            rules = escape(&row[k].to_string())
        )?;
        return Ok(());
    }
    if admin && kind == "hosts" && k == "locations" {
        return locations(out, row, view);
    }
    if kind == "lists" && k == "entries" {
        write!(out, include_str!("entries.html"), text_value(&row[k]))?;
        return Ok(());
    }
    let v = &row[k];
    let label = match (kind, k) {
        ("hosts", "filter_code") => "Response for Deny".to_string(),
        ("filters", "name") => "Filter set name".to_string(),
        ("filters", "filter_default") => "If no rule matches".to_string(),
        ("hosts" | "streams", "name") => "Service name".to_string(),
        ("hosts", "domains") => "Domains / Sources".to_string(),
        ("hosts", "http3") => "HTTP/3".to_string(),
        ("hosts", "cloudflare_only") => "Require Cloudflare connection".to_string(),
        ("hosts", "target") => "Destination".to_string(),
        ("hosts", "port") => "Forward port".to_string(),
        ("streams", "certificate_id") => "TCP termination certificate".to_string(),
        ("users" | "members", "name") => "Display name".to_string(),
        ("users", "totp_required") => "Require authenticator for management".to_string(),
        ("lists", "name") => "List name".to_string(),
        ("lists", "type") => "Source".to_string(),
        ("locks", "type") => "Action".to_string(),
        ("locks", "rule") => "IP address, network, range or DNS name".to_string(),
        ("locks", "expires_at") => "Expires (UTC Unix time, optional)".to_string(),
        ("hosts", "upstream_insecure") => {
            "I accept the risk of skipping verification of this HTTPS upstream".to_string()
        }
        ("lists", "url") => "HTTPS feed URL".to_string(),
        ("members", "list_id") => "User list".to_string(),
        ("users" | "members", "email") => "Email".to_string(),
        ("hosts", "tuning") => "Proxy settings".to_string(),
        ("hosts", "error_page_mode") => "Gateway error page".to_string(),
        _ => fields::label(k),
    };
    if k == "trusted_proxies" && admin && kind == "settings" {
        out.push_str(r#"<div class="col-12" data-field="trusted_proxies"><fieldset class="border rounded p-3" id="trusted-proxies">
<legend class="float-none w-auto px-1 fs-4 mb-0">Trusted reverse proxies</legend>
<div class="d-flex flex-wrap gap-3 mb-2 align-items-center"><span class="badge bg-green-lt">Built-in Angie · automatic</span>"#);
        if let Some((connected, effective)) = super::ui::connection() {
            write!(
                out,
                r#"<span>Connected peer <code>{connected}</code></span><span>Effective client <code>{effective}</code></span>"#
            )?;
        }
        write!(
            out,
            r#"</div>
<p class="mb-1"><strong>Leave this list empty for direct connections.</strong> The built-in Angie is already handled automatically.</p>
<p class="mb-1">If another proxy sits in front of this gateway, add its address only if it replaces or sanitizes client IP headers. For example, if a load balancer at <code>10.0.0.5</code> forwards requests here, add <code>10.0.0.5</code>.</p>
<p class="text-secondary mb-1">Network rules, sign-in locks and OTP exemptions use the effective client address after checking forwarded headers.</p>
<p class="text-secondary mb-2">This applies to management, HTTP hosts and stream sign-in pages. TCP and UDP connections always use the direct peer. Cloudflare-only services use a separate check.</p>
<label class="form-label" for="f-{k}">IP address, CIDR or DNS name</label>
<textarea class="form-control" rows="3" id="f-{k}" name="{k}">{}</textarea></fieldset></div>"#,
            text_value(v)
        )?;
        return Ok(());
    }
    if k == "landlock_mode" && admin && kind == "settings" {
        let status = ysnp::isolation::enforced_abi()
            .map(|n| format!("Enforced · ABI {n}"))
            .unwrap_or_else(|| "Unavailable".into());
        let public = super::ui::public_status();
        let supervisor = super::ui::supervisor_abi()
            .map(|n| format!("Enforced · ABI {n}"))
            .unwrap_or_else(|| "Unavailable".into());
        write!(
            out,
            r#"<section class="col-12" id="isolation">
<h3 class="mb-1">Filesystem isolation</h3>
<p>Active mode <strong>Strict</strong> · Landlock <strong>{status}</strong></p>
<div class="table-responsive"><table class="table table-vcenter">
<thead><tr><th>Service</th><th>Landlock</th><th>Access</th></tr></thead>
<tbody><tr><td>Supervisor</td><td>{supervisor}</td><td>All services inherit the supervisor policy. Workers apply narrower rules for their roles.</td></tr>
<tr><td>Rust-Management</td><td>Enforced</td><td>Private sessions. Separate workers handle authorized changes to installation data.</td></tr>
<tr><td>Angie</td><td>Enforced</td><td>Generated routes, active TLS keys, private service sockets and temporary buffers.</td></tr>
<tr><td>Rust-Public</td><td>{public}</td><td>Sign-in forms use private sockets. The renderer cannot open files or initiate network connections.</td></tr>
</tbody></table></div>
<p class="text-secondary">The Rust services require Linux Landlock ABI 3 or later. The supervisor holds the installation lock and starts workers only after their isolation checks.</p>
</section>"#
        )?;
        return Ok(());
    }
    if k == "type" && kind == "user_lists" {
        return Ok(());
    }
    if k == "vl_enabled" {
        out.push_str(r#"<div class="col-12"><p>Use one base URL for a single node. For a cluster, enter separate base URLs for vlinsert and vlselect. YSNP adds the API paths. Use HTTPS for credentials.</p>
<p class="text-secondary">Use a unique instance name with letters, digits, dots, underscores or hyphens. Remote reads have no local fallback.</p>
<button type="button" class="btn btn-outline-primary" id="vl-check">Test connection</button> <span class="form-hint">Tests the saved endpoints. Save changes first.</span></div>"#);
    }
    if k == "vl_instance" {
        out.push_str(r#"<div class="col-12"><p class="form-hint">Turning off local storage stops new detail logs even if remote delivery fails. Existing files expire normally. Hourly totals, filter counts and security locks stay local.</p></div>"#);
    }
    if k == "vl_ca" {
        out.push_str(r#"<div class="col-md-6"><label class="form-label">Password or bearer token<input type="password" class="form-control" autocomplete="new-password" name="secret" data-secret disabled maxlength="1024"></label><p class="form-hint">Leave blank to keep the saved credential. Re-enter it when changing endpoints, tenant, authentication or TLS. Select None to clear.</p></div>"#);
    }
    if k == "vl_access_allow" {
        out.push_str(r#"<div class="col-12"><h3>Send these log categories</h3><p class="form-hint">Access includes console requests. Management sends internal Rust events only. Host and stream logging preferences still apply.</p></div>"#);
    }
    let area = matches!(
        k,
        "vl_ca"
            | "advanced_http"
            | "default_html"
            | "domains"
            | "upstream_ca_pem"
            | "advanced"
            | "locations"
            | "tuning"
            | "trusted_proxies"
            | "dns_servers"
            | "entries"
            | "access_log_paths"
            | "access_log_redact_terms"
            | "error_html"
            | "maintenance_html"
            | "offline_html"
    );
    let collection = match k {
        "allow_ids" | "deny_ids" | "bypass_ids" | "otp_bypass_ids" | "metrics_allow_ids"
        | "global_ids" | "list_ids" => Some("lists"),
        "list_id" | "user_list_ids" => Some("user_lists"),
        "manager_ids" => Some("users"),
        "certificate_id" | "auth_certificate_id" | "management_certificate_id" => {
            Some("certificates")
        }
        _ => None,
    };
    let options = options(kind, k);
    let multiple = k.ends_with("_ids");
    let size = if area {
        "col-12"
    } else if multiple {
        "col-md-6"
    } else {
        "col-md-6 col-xl-4"
    };
    if matches!(k, "default_rule" | "conflict") {
        let suffix = if k == "conflict" { " wins" } else { "" };
        write!(
            out,
            r#"<div class="col-md-6" data-field="{k}"><fieldset class="rule-pair" id="f-{k}"><legend class="form-label">{label}</legend>"#
        )?;
        for (rule, caption, symbol) in [("deny", "Deny", "×"), ("allow", "Allow", "✓")] {
            let checked = if v == rule || v.is_null() && (k == "conflict") == (rule == "deny") {
                "checked"
            } else {
                ""
            };
            write!(
                out,
                r#"<label class="rule-{rule}"><input type="radio" name="{k}" value="{rule}" {checked}>
<span class="rule-caption rule-{rule}"><span aria-hidden="true">{symbol}</span> {caption}{suffix}</span></label>"#
            )?;
        }
        out.push_str("</fieldset></div>");
        return Ok(());
    }
    let size = match k {
        "proxy_request_buffering" | "proxy_buffering" => "col-12",
        "allow_ids" => "col-md-6 rule-allow",
        "bypass_ids" if resource(kind) => "col-md-6 rule-allow",
        "deny_ids" | "global_ids" => "col-md-6 rule-deny",
        "cloudflare_only" => "col-12",
        "geoip_source" => "col-12",
        "geoip_url" => "col-12",
        _ => size,
    };
    let marker = if k == "upstream_insecure" {
        r#"id="upstream-risk""#
    } else {
        ""
    };
    let toggle = fields::BOOL.contains(&k);
    let extra = if toggle { " switch-field" } else { "" };
    write!(
        out,
        r#"<div class="{size}{extra}" data-field="{k}" {marker}>"#
    )?;
    if toggle {
        // An HTTP host may have no saved TLS choice. Start with verification
        // enabled and never reuse a dormant exception on a switch to HTTPS.
        let on = match k {
            "upstream_verify" if row["scheme"] != "https" => true,
            "upstream_insecure" if row["scheme"] != "https" => false,
            _ => v == true,
        };
        let checked = if on { "checked" } else { "" };
        write!(
            out,
            r#"<label class="form-check form-switch mb-0"><input type="hidden" name="{k}" value="0"><input type="checkbox" class="form-check-input" id="f-{k}" name="{k}" value="1" {checked}><span class="form-check-label">{label}</span></label>"#
        )?;
    } else {
        let icon = match k {
            "deny_ids" | "global_ids" => r#"<span aria-hidden="true">×</span> "#,
            "bypass_ids" if resource(kind) => r#"<span aria-hidden="true">✓</span> "#,
            "allow_ids" => r#"<span aria-hidden="true">✓</span> "#,
            _ => "",
        };
        write!(
            out,
            r#"<label class="form-label" for="f-{k}">{icon}{label}</label>"#
        )?;
        if collection.is_some() || !options.is_empty() {
            if k == "geoip_source" {
                out.push_str(r#"<div class="country-choice">"#);
            }
            let mult = if multiple {
                write!(out, r#"<input type="hidden" name="{k}" value="">"#)?;
                "multiple size=\"5\""
            } else {
                ""
            };
            write!(
                out,
                r#"<select class="form-select" name="{k}" id="f-{k}" {mult}>"#
            )?;
            let current = plain(v);
            let mut add = |value: &str, title: &str| -> Result<()> {
                let selected = if current == value
                    || multiple
                        && v.as_array()
                            .is_some_and(|ids| ids.iter().any(|id| id.to_string() == value))
                {
                    "selected"
                } else {
                    ""
                };
                write!(
                    out,
                    r#"<option value="{}" {selected}>{}</option>"#,
                    escape(value),
                    escape(title)
                )?;
                Ok(())
            };
            for (value, title) in options {
                if !admin && value == "management" {
                    continue;
                }
                add(value, title)?;
            }
            if k == "scope" {
                for source in ["hosts", "streams"] {
                    for item in view[source].as_array().into_iter().flatten() {
                        add(
                            &format!("{source}:{}", item["id"]),
                            &format!("{} · {}", title(source), plain(&item["name"])),
                        )?;
                    }
                }
            }
            if let Some(items) = collection {
                if k.ends_with("certificate_id") {
                    if kind == "hosts" && row["id"].is_null() {
                        add("auto", "Automatic · Match domains")?;
                    }
                    if k == "auth_certificate_id" {
                        add("auto", "Automatic · Match authorization hostname")?;
                    }
                    if kind == "streams" && k == "certificate_id" {
                        add("", "Choose a TCP certificate")?;
                    } else {
                        add("", "Default self-signed certificate")?;
                    }
                    // Only ready certificates are offered for a new assignment.
                    // Keep the installed one selected during a renewal or retry.
                    if let Some(n) = v.as_i64().filter(|n| *n > 0)
                        && !view[items]
                            .as_array()
                            .is_some_and(|certs| certs.iter().any(|c| c["id"] == n))
                    {
                        add(
                            &current,
                            &format!("Certificate #{n} · current selection, check status"),
                        )?;
                    }
                }
                for item in view[items].as_array().into_iter().flatten() {
                    if (k == "list_ids" && item["id"] == row["id"])
                        || matches!(k, "metrics_allow_ids" | "otp_bypass_ids")
                            && !matches!(item["type"].as_str(), Some("network" | "ip"))
                        || items == "user_lists" && item["type"] != "local"
                    {
                        continue;
                    }
                    let suffix = if item["enabled"] == false {
                        " (disabled)"
                    } else {
                        ""
                    };
                    add(
                        &item["id"].to_string(),
                        &format!("{}{}", plain(&item["name"]), suffix),
                    )?;
                }
            }
            out.push_str("</select>");
            if k == "geoip_source" {
                out.push_str(r#"<button type="button" class="btn btn-outline-primary" id="test-country">Test source</button></div><div class="form-hint text-break" id="country-test-result" role="status"></div>
<div class="form-hint">DB-IP Country Lite and IPdeny are checked every 24 hours. DB-IP publishes monthly. If an update fails, the last valid database stays active. <a href="https://db-ip.com/" target="_blank" rel="noreferrer">IP Geolocation by DB-IP</a> · <a href="https://creativecommons.org/licenses/by/4.0/" target="_blank" rel="noreferrer">CC BY 4.0</a></div>"#);
            }
        } else if area {
            let value = if matches!(k, "locations" | "tuning") && !v.is_null() {
                serde_json::to_string_pretty(v)?
            } else {
                plain(v)
            };
            let rows = if matches!(
                k,
                "locations" | "tuning" | "entries" | "advanced" | "advanced_http"
            ) {
                8
            } else {
                3
            };
            write!(
                out,
                r#"<textarea spellcheck="false" class="form-control font-monospace" id="f-{k}" name="{k}" rows="{rows}">{}</textarea>"#,
                escape(&value)
            )?;
        } else {
            let input = if fields::NUM.contains(&k) {
                "number"
            } else if k == "email" {
                "email"
            } else {
                "text"
            };
            let extra = match k {
                "name" if kind == "filters" => {
                    r#"required maxlength="80" placeholder="e.g. PHP paths""#
                }
                "username" if !row["id"].is_null() => "readonly",
                "stream_check_interval" => r#"inputmode="decimal" required"#,
                "log_interval" => r#"min="1" max="60" required"#,
                "log_limit_gib" => r#"min="1" max="1024" required"#,
                "login_delay" => r#"min="2" max="60" required"#,
                "dns_grace" | "proxy_dns_grace" => r#"min="0" max="86400" step="1" required"#,
                "worker_count" => r#"min="1" max="8" required"#,
                _ => "",
            };
            write!(
                out,
                r#"<input class="form-control" type="{input}" id="f-{k}" name="{k}" value="{}" {extra}>"#,
                text_value(v)
            )?;
        }
    }
    if k == "filter_code" {
        out.push_str(r#"<div class="form-hint">Used for Deny in host and location sets. 444 closes the connection without a response.</div>"#);
    }
    if k == "proxy_request_buffering" {
        out.push_str(r#"<div class="form-hint">Leave off to stream uploads to the destination. The maximum request size applies either way.</div>"#);
    }
    if k == "proxy_buffering" {
        out.push_str(r#"<div class="form-hint">Leave off to stream responses to the client. Enable to let Angie buffer responses from a faster destination.</div>"#);
    }
    if kind == "hosts" && k == "advanced" {
        out.push_str(r#"<div class="form-hint">Explicit buffering directives here take precedence over the buffering controls. A custom location can override them for its own path.</div>"#);
    }
    if kind == "settings" && k == "blocked_response" {
        out.push_str(r#"<div class="form-hint">Applies to blocked IP addresses and denied requests. With 444, Angie closes the connection without sending an HTTP response.</div>"#);
    }
    if kind == "settings" && k == "default_site" {
        out.push_str(r#"<div class="form-hint">For unknown HTTP hostnames. Follow the block setting above or choose a separate response. Unknown TLS names are rejected during the handshake.</div>"#);
    }
    if admin && kind == "hosts" && k == "target" {
        out.push_str(r#"<details class="mt-2"><summary>Connection and TLS diagnostics</summary>
<label class="form-label mt-2">WebSocket path (optional)<input class="form-control" id="probe-ws-path" placeholder="/socket" maxlength="1024"></label>
<p class="text-secondary">The check connects to the configured destination directly. It does not forward credentials or follow redirects.</p>
<button type="button" class="btn btn-primary" id="test-upstream">Test upstream connection</button>
<div class="mt-2 text-break" role="status" id="probe-result"></div></details>"#);
    }
    if admin && kind == "streams" && k == "auth_certificate_id" {
        out.push_str(r#"<span class="form-hint" id="certificate-hint">Only for browser sign-in. Automatic matches the authorization hostname and prefers a matching wildcard certificate.</span>"#);
    }
    if kind == "streams" && k == "stream_tls" {
        out.push_str(r#"<div class="form-hint">TCP termination requires a manually selected certificate. Leave this off for plain TCP or TLS passthrough.</div>"#);
    }
    if admin && kind == "hosts" && k == "certificate_id" {
        out.push_str(r#"<span class="form-hint" id="certificate-hint">Automatic selection prefers a matching wildcard certificate.</span><button type="button" class="btn btn-sm mt-2" id="suggest-certificate">Find a matching certificate</button><div class="mt-1" role="status" id="match-result"></div>"#);
    }
    match k{
        "dns_servers" => out.push_str(r#"<div class="form-hint">Enter up to 16 IP addresses or <code>local</code> (system DNS), one per line. The first server returning addresses wins. Use only internal resolvers for private names.</div>"#),
        "proxy_dns_grace" => out.push_str(r#"<div class="form-hint">After the DNS record expires, keep the last valid proxy addresses for this long. The default is 300 seconds (5 minutes). Set 0 to stop trusting expired addresses immediately.</div>"#),
        "type" if kind=="hosts" => out.push_str(r#"<div id="console-description" hidden class="form-hint">Public signs you in with a management account over HTTPS. This hostname is reserved for the console.</div><div id="console-conflict" class="alert alert-warning" role="alert" hidden>Remove assigned managers, filters, custom locations and custom directives before changing the host to a management console.</div>"#),
        "login" if kind=="hosts" => out.push_str(r#"<div id="console-login" hidden class="form-hint">Public always requires a management account and its configured second factor. Choose “Management account only” for a single sign-in. Other choices add a separate application login.</div>"#),
        "port" if kind=="hosts" => out.push_str(r#"<div id="console-port-hint" class="form-hint" hidden>To publish this management console on port 81, select Management console for the host type.</div>"#),
        "acme_port" => out.push_str(r#"<div class="form-hint" id="acme-routing"></div>"#),
        "upstream_keepalive" => out.push_str(r#"<div class="form-hint" id="keepalive-hint" role="status">Plain HTTP/1.1 destinations only. Client HTTPS is supported.</div>"#),
        "upstream_http_version" => out.push_str(r#"<div class="form-hint" id="protocol-hint">Each destination uses the highest available version up to this limit, including HTTP/1.1 and HTTP/1.0 for older servers. HTTP/2 and HTTP/3 require HTTPS for clients and all destinations.</div>"#),
        "cloudflare_only"=>out.push_str(r#"<div class="form-hint" id="cloudflare-rule-hint">Only accept requests from verified Cloudflare ranges. Use CF-Connecting-IP as the visitor address for access rules.</div>"#),
        "http3"=>out.push_str(r#"<div class="form-hint" id="http3-hint">Publish UDP port 443 alongside TCP 443. Clients can still use HTTPS over TCP.</div>"#),
        "logic"=>out.push_str(r#"<div class="alert alert-warning mt-2" id="or-warning" hidden>With the default rule set to Allow, OR lets visitors from unmatched addresses in without signing in.</div>"#),
        "otp_bypass_ids"=>out.push_str(r#"<span class="form-hint">Only static IP and network lists can skip the second factor. Management sign-in always requires its own factors.</span>"#),
        "domains"=>out.push_str(r#"<span class="form-hint">Enter one domain or domain/folder per line. Use *.example.org for a wildcard.</span>"#),
        "access_log_paths"=>out.push_str(r#"<span class="form-hint">Use one literal path per line. Credentials and query strings are never logged.</span>"#),
        "maintenance_enabled"=>out.push_str(r#"<span class="form-hint">Existing access rules still apply. The proxy does not replay writes to the alternative destination.</span>"#),
        "management_domain"=>out.push_str(r#"<span class="form-hint">Open the console on the exact hostname before restricting it. Leave this empty to allow direct IP access.</span>"#),
        _=>()
    }
    out.push_str("</div>");
    Ok(())
}

fn heading(e: &Editor<'_>, kind: &str, view: &Value, body: &str) -> String {
    let current = if kind == "members" {
        "/user_lists".into()
    } else {
        uri(kind)
    };
    ui::workspace(
        title(kind),
        &e.plain(),
        &current,
        body,
        view["admin"] == true && e.admin,
        e.name,
    )
}
fn warning(kind: &str) -> &'static str {
    if kind == "streams" {
        r#"<div class="alert alert-warning">Stream access is shared by clients behind the same public IP address. Keep the authorization page open. Restricted mode limits the connection window to 60 seconds.</div>"#
    } else {
        ""
    }
}
// Imported rows can still contain invalid sources awaiting review. Build
// links only for a concrete address and a validated optional path.
fn public_url(kind: &str, row: &Value) -> Option<String> {
    let (source, scheme) = match kind {
        "hosts" => (
            row["domains"]
                .as_array()?
                .iter()
                .filter_map(Value::as_str)
                .find(|domain| !domain.starts_with("*."))?,
            if row["https_enabled"] == true {
                "https"
            } else {
                "http"
            },
        ),
        "streams" if row["login"] != "none" => (row["auth_domain"].as_str()?, "https"),
        _ => return None,
    };
    let (host, suffix) = source.split_at(source.find('/').unwrap_or(source.len()));
    if !management::valid_host(host, false)
        || !suffix.is_empty() && (kind != "hosts" || !management::allowed_path(suffix))
    {
        return None;
    }
    let path = if kind == "streams" {
        "/_gate/stream"
    } else {
        suffix
    };
    let port = ysnp::routes::published_suffix(if scheme == "https" { 443 } else { 80 });
    if host.contains(':') {
        Some(format!("{scheme}://[{host}]{port}{path}"))
    } else {
        Some(format!("{scheme}://{host}{port}{path}"))
    }
}
fn service_actions(
    html: &mut String,
    kind: &str,
    row: &Value,
    admin: bool,
    list: bool,
) -> Result<()> {
    let mut button = |action: &str, title: &str, path: &str, attributes: &str| {
        write!(
            html,
            r#"<button type="button" class="btn btn-icon btn-sm host-action" data-operation="{action}" title="{title}" aria-label="{title}" aria-haspopup="dialog" {attributes}><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="{path}"/></svg></button>"#
        )
    };
    if row["enabled"] == true {
        button("disable", "Disable", "M6 4h4v16H6zM14 4h4v16h-4z", "")?;
    } else if row["migration_blocked"] == true {
        button(
            "enable",
            "Review the import before enabling",
            "M7 4l13 8-13 8z",
            "disabled",
        )?;
    } else {
        button("enable", "Enable", "M7 4l13 8-13 8z", "")?;
    }
    if kind == "hosts" && row["type"] == "proxy" {
        let barrier = "M3 7h18v8H3zM6 15v5m12-5v5M6 4v3m12-3v3M3 13l6-6m-2 8 8-8m-2 8 8-8";
        if row["maintenance_enabled"] == true {
            button(
                "maintenance_off",
                "Disable maintenance mode",
                barrier,
                r#"aria-pressed="true""#,
            )?;
        } else {
            button(
                "maintenance_on",
                "Enable maintenance mode",
                barrier,
                r#"aria-pressed="false""#,
            )?;
        }
    }
    if admin && kind == "streams" && row["login"] != "none" {
        button(
            "revoke",
            "Revoke browser access",
            "M5.6 5.6l12.8 12.8M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0",
            "",
        )?;
    }
    if list && admin {
        button("delete", "Delete", ui::TRASH_ICON, "")?;
    }
    Ok(())
}

fn service_editor_header(
    kind: &str,
    admin: bool,
    row: &Value,
    id: i64,
    revision: &str,
    writable: bool,
    back: &str,
) -> Result<String> {
    let name = row["name"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or_else(|| row["domains"][0].as_str())
        .unwrap_or_default();
    let label = escape(name);
    let service = if kind == "streams" { "Stream" } else { "Host" };
    let mut html = format!(
        r#"<h2 class="card-title me-auto text-truncate">Edit {label}</h2><div class="host-actions ms-auto" role="group" aria-label="{service} actions" data-host-tools data-id="{id}" data-version="{revision}" data-label="{label}">"#
    );
    if writable {
        service_actions(&mut html, kind, row, admin, false)?;
    }
    let mut link = |title: &str, target: &str, path: &str, close: &str| {
        write!(
            html,
            r#"<a class="btn btn-icon btn-sm host-action" href="{target}" title="{title}" aria-label="{title}" {close}><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="{path}"/></svg></a>"#
        )
    };
    if kind == "hosts" && row["type"] == "management" {
        if admin {
            link(
                "View management access",
                "/logs?log=access&amp;scope=admin",
                ui::LOG_ICON,
                "",
            )?;
        }
    } else {
        link(
            "View logs",
            &format!("/logs?log=access&amp;scope={kind}:{id}"),
            ui::LOG_ICON,
            "",
        )?;
    }
    link("Close", back, "M6 6l12 12M6 18 18 6", "data-editor-close")?;
    html.push_str("</div>");
    Ok(html)
}

fn row_actions(html: &mut String, kind: &str, view: &Value, row: &Value) -> Result<()> {
    let admin = view["admin"] == true;
    if resource(kind) && view["writable"] == true {
        return service_actions(html, kind, row, admin, true);
    }
    if view["writable"] != true || !(admin || kind == "locks" && row["type"] == "soft") {
        return Ok(());
    }
    if kind == "lists" && row["type"] == "feed" && row["enabled"] != false {
        html.push_str(
            r#"<button type="button" class="btn btn-sm" data-operation="refresh">Refresh</button>"#,
        );
    }
    let label = if kind == "locks" { "Remove" } else { "Delete" };
    write!(
        html,
        r#"<button type="button" class="btn btn-sm btn-outline-danger" data-operation="delete">{label}</button>"#
    )?;
    Ok(())
}
fn action_dialog(e: &Editor<'_>, kind: &str, view: &Value) -> String {
    if view["writable"] != true || !(view["admin"] == true || kind == "locks" || resource(kind)) {
        return String::new();
    }
    let auth = if e.admin || resource(kind) {
        ui::dialog_fields(e.factor)
    } else {
        String::new()
    };
    let parent = view["parent"]["id"]
        .as_i64()
        .map(|n| format!(r#"<input type="hidden" name="list_id" value="{n}">"#))
        .unwrap_or_default();
    format!(
        r#"<dialog id="credential-dialog" aria-labelledby="confirm-title">
<form action="{}" method="post" data-sealed autocomplete="off">
{}{parent}<input type="hidden" name="action"><input type="hidden" name="id"><input type="hidden" name="revision">
<div class="card-header"><h2 class="card-title" id="confirm-title">Confirm action</h2></div>
<div class="card-body">
<p id="confirm-message" class="text-break"></p><div data-credentials>{auth}</div></div>
<div class="card-footer d-flex gap-2 justify-content-end">
<button type="button" class="btn" data-cancel>Cancel</button><button type="submit" class="btn btn-danger">Confirm</button>
</div></form></dialog>"#,
        uri(kind),
        e.signed()
    )
}

fn list(e: &Editor<'_>, kind: &str, view: &Value) -> Result<String> {
    let admin = view["admin"] == true;
    let base = uri(kind);
    let title = title(kind);
    let mut html = warning(kind).to_string();
    let mut suffix = String::new();
    if let Some(id) = view["parent"]["id"].as_i64() {
        suffix = format!("?list_id={id}");
        write!(
            html,
            r#"<a class="btn btn-link mb-2" href="/user_lists">Back to user lists</a><h2>{}</h2>"#,
            text_value(&view["parent"]["name"])
        )?;
    }
    let new = if admin && view["writable"] == true {
        format!(
            r#"<a class="btn btn-primary" href="{base}/new{suffix}">Add {}</a>"#,
            title.to_ascii_lowercase().trim_end_matches('s')
        )
    } else {
        String::new()
    };
    if kind == "filters" {
        html.push_str(r#"<p>Create reusable lists of request paths, then assign them under <strong>Hosts → Edit → Filters</strong>. For example, <code>*.php</code> matches PHP files at any depth. Changes to a shared set apply to all hosts and locations using it.</p>"#);
    }
    let mut columns = match kind {
        "filters" => vec![
            ("name", "Name"),
            ("count", "Rules"),
            ("filter_default", "On miss"),
            ("hits", "Hits"),
        ],
        "hosts" => vec![
            ("name", "Name"),
            ("enabled", "Status"),
            ("domains", "Domains / Sources"),
            ("type", "Host type"),
            ("login", "Authentication"),
        ],
        "streams" => vec![
            ("name", "Name"),
            ("enabled", "Status"),
            ("incoming_port", "Incoming"),
            ("target", "Destination"),
            ("login", "Login"),
            ("connection_mode", "Window"),
        ],
        "users" | "members" => vec![
            ("username", "Username"),
            ("name", "Display name"),
            ("totp_required", "TOTP"),
        ],
        "user_lists" => vec![("name", "Name"), ("type", "Source"), ("count", "Members")],
        "lists" => vec![
            ("name", "Name"),
            ("type", "Source"),
            ("count", "Entries"),
            ("source_status", "Last refresh"),
        ],
        "locks" => vec![
            ("rule", "Address"),
            ("type", "Action"),
            ("scope", "Scope"),
            ("expires_at", "Expires"),
        ],
        _ => return Err("unknown list".into()),
    };
    columns.insert(0, ("id", "ID"));
    if kind == "users" {
        columns.push(("admin", "Administrator"));
    }
    if !matches!(kind, "locks" | "filters") && !resource(kind) {
        columns.push(("enabled", "Status"));
    }
    write!(
        html,
        r#"<section class="card"><div class="card-header d-flex flex-wrap gap-2"><h2 class="card-title me-auto">{title}</h2>{new}</div>
<div class="card-body"><input type="search" data-filter="{kind}" class="form-control" placeholder="Filter {title}" aria-label="Filter {title}"></div>
<div class="table-responsive"><table class="table table-vcenter card-table" data-list="{base}" id="{kind}" data-sort-by="1"><thead><tr>"#
    )?;
    for (_, label) in &columns {
        write!(html, "<th>{label}</th>")?;
    }
    let actions = !resource(kind) || view["writable"] == true;
    if resource(kind) && actions {
        html.push_str(r#"<th data-no-sort class="text-end">Actions</th>"#);
    } else if actions {
        html.push_str("<th data-no-sort>Actions</th>");
    }
    html.push_str("</tr></thead><tbody>");
    let rows = view["rows"].as_array().ok_or("missing rows")?;
    if rows.is_empty() {
        write!(
            html,
            r#"<tr data-sort-fixed><td class="text-secondary text-center p-4" colspan="{}">No entries yet.</td></tr>"#,
            columns.len() + usize::from(actions)
        )?;
    }
    for row in rows {
        let id = management::id(row)?;
        let label = ["name", "username", "rule"]
            .iter()
            .filter_map(|&k| row[k].as_str())
            .find(|s| !s.is_empty())
            .unwrap_or_default();
        let link = public_url(kind, row);
        write!(
            html,
            r#"<tr data-row data-edit="{base}/{id}" data-id="{id}" data-version="{}" data-label="{}">"#,
            text_value(&row["revision"]),
            escape(label)
        )?;
        for &(k, _) in &columns {
            let mut value = match row[k].as_bool() {
                Some(true) if k == "enabled" => {
                    r#"<span class="badge bg-green-lt">Active</span>"#.to_string()
                }
                Some(false) if k == "enabled" => {
                    r#"<span class="badge bg-secondary-lt">Disabled</span>"#.to_string()
                }
                Some(true) => "Yes".into(),
                Some(false) => "No".into(),
                None => text_value(&row[k]),
            };
            match k {
                "id" => {
                    write!(
                        html,
                        r#"<td class="record-id"><a href="{base}/{id}" class="text-reset" aria-label="Edit ID {id}">{id}</a></td>"#
                    )?;
                    continue;
                }
                "connection_mode" if kind == "streams" => {
                    value = if row["login"] == "none" {
                        r#"<span class="text-secondary" title="No browser authorization">—</span>"#
                            .into()
                    } else if row[k] == "restricted" {
                        r#"<span title="Restricted · 60 seconds per protocol">60 s</span>"#.into()
                    } else {
                        r#"<span class="text-danger" title="Unrestricted (Insecure) · IP-wide access">Unlimited</span>"#.into()
                    };
                }
                "login" if kind == "streams" => {
                    value = match row[k].as_str() {
                        Some("none") => "None".into(),
                        Some("gui") => "GUI".into(),
                        Some("gui_totp") => "GUI + TOTP".into(),
                        Some("totp") => "TOTP".into(),
                        _ => value,
                    };
                }
                "type" | "login" | "connection_mode" | "filter_default" => {
                    if let Some((_, caption)) =
                        options(kind, k).iter().find(|(key, _)| row[k] == *key)
                    {
                        value = escape(caption);
                    }
                }
                "name" if kind == "streams" => {
                    value = if let Some(url) = link.as_deref() {
                        format!(
                            r#"<strong><a href="{url}" target="_blank" rel="noopener noreferrer" title="Authorize access in a new tab">{value}<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 4h6v6M20 4l-10 10M10 5H5a1 1 0 0 0-1 1v13a1 1 0 0 0 1 1h13a1 1 0 0 0 1-1v-5"/></svg><span class="visually-hidden"> Authorize</span></a></strong>"#
                        )
                    } else {
                        format!("<strong>{value}</strong>")
                    };
                }
                "name" if kind == "hosts" => {
                    value = if let Some(url) = link.as_deref() {
                        format!(
                            r#"<strong><a href="{url}" target="_blank" rel="noopener noreferrer" title="Open {url} in a new tab">{value}</a></strong>"#
                        )
                    } else {
                        format!("<strong>{value}</strong>")
                    };
                }
                "domains" => {
                    value = row[k]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(text_value)
                        .collect::<Vec<_>>()
                        .join("<br>");
                }
                "incoming_port" => {
                    let protocols = [("tcp", "TCP"), ("udp", "UDP")]
                        .into_iter()
                        .filter_map(|(k, p)| (row[k] == true).then_some(p))
                        .collect::<Vec<_>>()
                        .join(" / ");
                    write!(value, r#" <span class="text-secondary">{protocols}</span>"#)?;
                }
                "enabled"
                    if kind == "hosts"
                        && row["type"] == "proxy"
                        && row["enabled"] == true
                        && row["maintenance_enabled"] == true =>
                {
                    value = r#"<span class="badge bg-orange-lt">Maintenance</span>"#.into();
                }
                _ => {}
            }
            if k == "target"
                && !value.is_empty()
                && let Some(n) = row["port"].as_i64()
            {
                if value.contains(':') && !value.starts_with('[') {
                    value = format!("[{value}]");
                }
                write!(value, ":{n}")?;
            }
            if k == "name" && row["migration_blocked"] == true {
                value.push_str(r#" <span class="badge bg-warning-lt">Review required</span>"#);
            }
            if k == "name" && admin {
                value.push_str(match row["startup_recovery"].as_str() {
                    Some("advanced") => {
                        r#" <span class="badge bg-warning-lt">Custom directives disabled</span>"#
                    }
                    Some("disabled") => {
                        r#" <span class="badge bg-danger-lt">Disabled at startup</span>"#
                    }
                    _ => "",
                });
            }
            if k == "expires_at"
                && let Some(n) = row[k].as_i64()
            {
                value = format!(r#"<time data-time="{n}">{n}</time>"#);
            }
            let class = if kind == "streams" {
                "stream-value"
            } else {
                "text-wrap text-break"
            };
            write!(html, r#"<td class="{class}">{value}</td>"#)?;
        }
        if !actions {
            html.push_str("</tr>");
            continue;
        }
        html.push_str(if resource(kind) {
            r#"<td><div class="host-actions">"#
        } else {
            r#"<td><div class="d-flex justify-content-end gap-2">"#
        });
        if kind == "user_lists" && row["type"] == "local" {
            write!(
                html,
                r#"<a class="btn btn-sm" href="/members?list_id={id}">Members</a> "#
            )?;
        }
        if !resource(kind) {
            write!(html, r#"<a class="btn btn-sm" href="{base}/{id}">Edit</a>"#)?;
        }
        row_actions(&mut html, kind, view, row)?;
        html.push_str("</div></td></tr>");
    }
    html.push_str("</tbody></table></div></section>");
    html.push_str(&action_dialog(e, kind, view));
    Ok(heading(e, kind, view, &html))
}

// The Login tab also reveals this section. Keep its separately signed rule
// forms outside the editor so they cannot submit host or stream fields.
fn protection(
    html: &mut String,
    e: &Editor<'_>,
    kind: &str,
    view: &Value,
    id: Option<i64>,
) -> Result<()> {
    let (tone, button) = ("rule-deny", "btn-outline-danger");
    write!(
        html,
        r#"<section id="panel-protection" class="{tone}" aria-labelledby="protection-title"><h3 id="protection-title" class="mb-2">Sign-in protection</h3>"#
    )?;
    if let Some(n) = id {
        let form = e.secondary.as_deref().ok_or("missing security binding")?;
        let signed = format!(
            r#"{}<input type="hidden" name="scope" value="{kind}:{n}"><input type="hidden" name="source" value="service">"#,
            ui::secure(e.csrf, form)
        );
        let confirm = if e.admin { e.confirm() } else { String::new() };
        let writable = view["writable"] == true;
        if writable && e.admin {
            write!(
                html,
                r#"<form method="post" action="/security" class="login-rule" data-sealed>{signed}
<input type="hidden" name="action" value="save">
<label class="form-label">Address, network, range or DNS name<input required class="form-control mt-1" name="rule" maxlength="255"></label>
<label class="form-label">Action<select name="type" class="form-select mt-1"><option value="hard">Hard lock</option><option value="soft">Soft lock</option><option value="white">Security whitelist</option></select></label>
{confirm}<button type="submit" class="btn {button}">Add rule</button>
</form>"#
            )?;
        }
        html.push_str(r#"<div class="table-responsive"><table class="table table-vcenter"><thead><tr><th>Rule</th><th>Action</th><th>Expires</th><th></th></tr></thead><tbody>"#);
        let rules = view["locks"].as_array().ok_or("missing locks")?;
        if rules.is_empty() {
            html.push_str(r#"<tr><td class="text-secondary" colspan="4">No rules for this service.</td></tr>"#);
        }
        for row in rules {
            let rule = management::id(row)?;
            let expiry = row["expires_at"]
                .as_i64()
                .map(|t| format!(r#"<time data-time="{t}">{t}</time>"#))
                .unwrap_or_else(|| "—".into());
            write!(
                html,
                "<tr><td>{}</td><td>{}</td><td>{expiry}</td><td>",
                text_value(&row["rule"]),
                text_value(&row["type"])
            )?;
            if writable && (e.admin || row["type"] == "soft") {
                write!(
                    html,
                    r#"<form method="post" action="/security" data-sealed>{signed}
<input type="hidden" name="id" value="{rule}"><input type="hidden" name="revision" value="{}"><input type="hidden" name="action" value="delete">
{confirm}<button type="submit" class="btn btn-sm btn-outline-danger">Remove rule</button></form>"#,
                    text_value(&row["revision"])
                )?;
            }
            html.push_str("</td></tr>");
        }
        html.push_str("</tbody></table></div>");
    } else {
        html.push_str("<p>Save this service first. Then open it to manage sign-in locks and whitelist entries.</p>");
    }
    html.push_str("</section>");
    Ok(())
}

// An individual list owns the member table. Only ids and presentation
// fields leave the worker. Use a single sealed form, even for large lists.
fn member_table(html: &mut String, e: &Editor<'_>, view: &Value, id: i64) -> Result<()> {
    let members = view["members"].as_array().ok_or("missing members")?;
    let local = view["record"]["type"] == "local";
    let writable = view["writable"] == true;
    html.push_str(r#"<section class="card mt-3"><div class="card-header d-flex flex-wrap gap-2"><h2 class="card-title">Members</h2>
<input class="form-control w-auto" type="search" data-filter aria-label="Filter members" placeholder="Filter members">"#);
    if local && writable {
        write!(
            html,
            r#"<a class="ms-auto btn btn-primary" href="/members/new?list_id={id}">Add member</a>"#
        )?;
    }
    write!(
        html,
        r#"</div><div class="table-responsive"><table class="table table-vcenter card-table" data-list="/user_lists/{id}" data-sort-by="1"><thead><tr>
<th class="record-id">ID</th><th>Username</th><th>Status</th><th>Require OTP</th><th data-no-sort>Actions</th></tr></thead><tbody>"#
    )?;
    if members.is_empty() {
        html.push_str(r#"<tr data-sort-fixed><td colspan="5" class="text-secondary">No members yet.</td></tr>"#);
    }
    for row in members {
        let n = management::id(row)?;
        let username = text_value(&row["username"]);
        let status = if !local {
            "Disabled"
        } else if row["npm_reset_required"] == true {
            "Reset required"
        } else if row["enabled"] == true {
            "Enabled"
        } else {
            "Disabled"
        };
        let otp = if row["totp_required"] == true {
            "Yes"
        } else {
            "No"
        };
        if local {
            write!(
                html,
                r#"<tr data-row data-edit="/members/{n}"><td class="record-id">{n}</td><td><a href="/members/{n}">{username}</a></td>"#
            )?;
        } else {
            write!(
                html,
                r#"<tr data-row><td class="record-id">{n}</td><td>{username}</td>"#
            )?;
        }
        write!(html, r#"<td>{status}</td><td>{otp}</td><td>"#)?;
        if writable {
            write!(
                html,
                r#"<button type="button" class="btn btn-sm btn-outline-danger" data-delete-member="{n}" data-version="{}" data-label="{username}">Delete</button>"#,
                text_value(&row["revision"])
            )?;
        }
        html.push_str("</td></tr>");
    }
    html.push_str("</tbody></table></div></section>");
    if writable && !members.is_empty() {
        let form = e.secondary.as_deref().ok_or("missing member binding")?;
        write!(
            html,
            r#"<form id="member-delete" method="post" action="/members" data-sealed>
{}<input type="hidden" name="action" value="delete"><input type="hidden" name="id"><input type="hidden" name="revision">
{}<button hidden type="submit">Delete member</button></form>"#,
            ui::secure(e.csrf, form),
            e.confirm()
        )?;
    }
    Ok(())
}

fn edit(e: &Editor<'_>, kind: &str, view: &Value) -> Result<String> {
    let admin = view["admin"] == true;
    let base = uri(kind);
    let row = &view["record"];
    let id = row["id"].as_i64();
    let revision = text_value(&view["revision"]);
    let mut html = warning(kind).to_string();
    let back = if kind == "members"
        && let Some(n) = row["list_id"].as_i64()
    {
        format!("/user_lists/{n}")
    } else if kind == "settings" {
        "/".into()
    } else {
        base.clone()
    };
    let form_id = match kind {
        "lists" => r#"id="list-editor""#,
        "filters" => r#"id="filter-editor""#,
        "hosts" => r#"id="host-editor""#,
        "streams" => r#"id="stream-editor""#,
        _ => "",
    };
    let selected = if let Some(n) = id {
        format!(r#"<input type="hidden" name="id" value="{n}">"#)
    } else {
        String::new()
    };
    let versioned = format!(
        r#"{}{selected}<input type="hidden" name="revision" value="{revision}">"#,
        e.signed()
    );
    let writable = view["writable"] == true && (admin || resource(kind));
    if row["npm_reset_required"] == true {
        html.push_str(r#"<div class="alert alert-warning">Reset the imported password before enabling this account.</div>"#);
    }
    let service_type = text_value(&row["type"]);
    let locations_tls = view["location_tls"] != false;
    let locations_basic = view["location_basic"] == true;
    let custom_http = view["custom_http"] == true;
    let has_certificate = row["certificate_id"].as_i64().is_some_and(|id| id > 0);
    let heading_text = if kind == "filters" {
        if id.is_some() {
            "Edit filter"
        } else {
            "Add filter"
        }
    } else if kind == "settings" {
        "Configuration"
    } else if id.is_some() {
        "Edit"
    } else {
        "Add"
    };
    let header = if resource(kind)
        && let Some(n) = id
    {
        service_editor_header(kind, admin, row, n, &revision, writable, &back)?
    } else {
        format!(
            r#"<h2 class="card-title me-auto">{heading_text}</h2><a href="{back}" class="btn-close" aria-label="Close" data-editor-close></a>"#
        )
    };
    // Keep the dialog header above the entire scroll area, including
    // member lists and revision history outside the edit form.
    let header = format!(r#"<div class="card-header">{header}</div>"#);
    let inline_header = if kind == "settings" {
        header.as_str()
    } else {
        ""
    };
    write!(
        html,
        r#"<form class="card resource-editor" {form_id} autocomplete="off" data-kind="{kind}" data-type="{service_type}" data-location-tls="{locations_tls}" data-location-basic="{locations_basic}" data-custom-http="{custom_http}" data-certificate="{has_certificate}" method="post" action="{base}" data-sealed>{versioned}
<input type="hidden" name="action" value="save">{inline_header}"#
    )?;
    for (field, title) in [
        ("source", "Feed"),
        ("country", "Country database"),
        ("edge", "Cloudflare ranges"),
    ] {
        if let Some(state) = view.get(field) {
            write!(
                html,
                r#"<div class="card-body"><strong>{title}</strong> · {}"#,
                text_value(&state["status"])
            )?;
            if let Some(time) = state["updated_at"].as_i64() {
                let label = if field == "country" {
                    "Last successful update "
                } else {
                    ""
                };
                write!(html, r#" · {label}<time data-time="{time}">{time}</time>"#)?;
            }
            if field == "country"
                && row["geoip_source"] != "paused"
                && let Some(time) = state["refresh_at"].as_i64().filter(|n| *n > 0)
            {
                write!(
                    html,
                    r#" · Next check <time data-time="{time}">{time}</time>"#
                )?;
            }
            if field != "country" {
                write!(
                    html,
                    " · {} entries · +{} / −{}",
                    text_value(&state["count"]),
                    text_value(&state["added"]),
                    text_value(&state["removed"])
                )?;
            }
            html.push_str("</div>");
        }
    }
    if kind == "lists" {
        let catalog: Vec<Value> =
            serde_json::from_str(include_str!("../../../../app/catalog/feeds.json"))?;
        html.push_str(r#"<div class="card-body"><label class="form-label" for="feed-catalog">Optional feed catalog</label><select class="form-select" id="feed-catalog"><option value="">Custom source</option>"#);
        for item in catalog {
            write!(
                html,
                r#"<option value="{}" data-format="{}" data-column="{}">{}</option>"#,
                text_value(&item["url"]),
                text_value(&item["format"]),
                text_value(&item["column"]),
                text_value(&item["name"])
            )?;
        }
        html.push_str("</select></div>");
    }
    if admin
        && kind == "settings"
        && let Some(previous) = view["startup_http"].as_str()
    {
        write!(
            html,
            r#"<div class="alert alert-warning m-3 d-block" role="alert"><strong>Custom HTTP directives disabled at startup.</strong> Review the saved text before adding corrected HTTP directives under Angie.<details><summary>Previous version</summary><pre>{}</pre></details></div>"#,
            escape(previous)
        )?;
    }
    if admin && resource(kind) {
        html.push_str(match view["startup_recovery"].as_str() {
            Some("advanced") => r#"<div class="alert alert-warning m-3 d-block" role="alert"><strong>Custom directives disabled at startup.</strong> The host passed validation without its custom server and location directives. Review access rules and the saved text under Previous version before adding corrected directives in Advanced.</div>"#,
            Some("disabled") => r#"<div class="alert alert-danger m-3 d-block" role="alert"><strong>Disabled at startup.</strong> This service failed route validation. Check its destinations, certificates and access settings before enabling it again.</div>"#,
            _ => "",
        });
    }
    if row["migration_blocked"] == true {
        html.push_str(r#"<div class="alert alert-warning m-3 d-block">This service was imported from NPM. Review its access rules, TLS settings, destinations and custom directives before enabling it."#);
        if admin {
            html.push_str(r#"<label class="form-check mt-2"><input class="form-check-input" type="checkbox" name="review_import" value="1"> I have reviewed this import</label>"#);
        }
        html.push_str("</div>");
    }
    let sections = [
        "General",
        "Management",
        "Account",
        "Network",
        "Pages",
        "Error pages / codes",
        "SSL/TLS",
        "Access",
        "Filters",
        "Login",
        "Managers",
        "Advanced",
        "Angie",
        "Monitoring",
        "VictoriaLogs",
        "Security",
    ];
    for name in sections {
        let mut body = String::new();
        let ordered = &[
            "name",
            "type",
            "username",
            "domains",
            "scheme",
            "target",
            "port",
            "incoming_port",
            "tcp",
            "udp",
            "login",
            "cloudflare_only",
            "filter_code",
            "default_rule",
            "conflict",
            "deny_ids",
            "allow_ids",
            "logic",
            "enabled",
            "proxy_request_buffering",
            "proxy_buffering",
            "tuning",
        ];
        let keys = fields::keys(kind);
        for &k in ordered
            .iter()
            .filter(|k| keys.contains(k))
            .chain(keys.iter().filter(|k| !ordered.contains(k)))
        {
            if section(kind, k) != name || !admin && fields::ADMIN.contains(&k) {
                continue;
            }
            if name == "Pages" {
                let heading = match k {
                    "maintenance_enabled" => Some("Maintenance"),
                    "offline_action" => Some("Offline fallback"),
                    "error_page_mode" => Some("Error pages"),
                    _ => None,
                };
                if let Some(title) = heading {
                    write!(
                        body,
                        r#"<h3 class="col-12 mb-0" data-heading-for="{k}">{title}</h3>"#
                    )?;
                }
            }
            render_field(&mut body, kind, k, row, view, admin)?;
        }
        if name == "Login" && resource(kind) {
            for (i, key) in row["keys"].as_array().into_iter().flatten().enumerate() {
                write!(
                    body,
                    r#"<div class="col-md-4" data-field="remove_keys"><label class="form-check"><input class="form-check-input" type="checkbox" name="remove_keys" value="{i}">Remove authenticator · {}</label></div>"#,
                    text_value(key)
                )?;
            }
            body.push_str(r#"<div class="col-md-6" data-field="new_key"><label class="form-label">Create a named TOTP-only key<input class="form-control" id="f-new_key" name="new_key" maxlength="128"></label></div>"#);
        }
        if name == "Account" && matches!(kind, "users" | "members") {
            let required = if id.is_none() { "required" } else { "" };
            write!(
                body,
                r#"<div class="col-md-6"><label class="form-label">Password · minimum 10 characters<input id="f-password" name="password" type="password" minlength="10" class="form-control" autocomplete="new-password" data-secret disabled {required}></label></div>
<div class="col-md-6"><label class="form-label">Repeat password<input id="f-confirm" name="confirm" type="password" minlength="10" class="form-control" autocomplete="new-password" data-secret disabled {required}></label></div>"#
            )?;
            if row["enrolled"] == true {
                body.push_str(r#"<div class="col-12"><label class="form-check"><input class="form-check-input" type="checkbox" name="reset_totp" value="1">Clear authenticator enrollment</label></div>"#);
            }
        }
        if body.is_empty() {
            continue;
        }
        let general = matches!(name, "General" | "Management" | "Account");
        let open = if general { "open" } else { "" };
        write!(
            html,
            r#"<details class="card-body" data-panel="{name}" {open}><summary class="h3">{name}</summary><div class="row g-3">{body}</div></details>"#
        )?;
    }
    let confirm = e.confirm();
    let mut footer = String::new();
    if writable {
        let routine = if resource(kind) && id.is_some() {
            "data-routine"
        } else {
            ""
        };
        write!(html, r#"<div class="card-body" {routine}>{confirm}</div>"#)?;
        let owner = match kind {
            "hosts" => r#"form="host-editor""#,
            "streams" => r#"form="stream-editor""#,
            _ => "",
        };
        write!(
            footer,
            r#"<div class="card-footer d-flex gap-2 justify-content-end"><a href="{back}" class="btn">Cancel</a><button type="submit" {owner} class="btn btn-primary">Save changes</button></div>"#
        )?;
    }
    if resource(kind) {
        // Keep the separately sealed rule forms outside the service form. Its
        // submit button can follow them via the native form association.
        html.push_str("</form>");
        protection(&mut html, e, kind, view, id)?;
        html.push_str(&footer);
    } else {
        html.push_str(&footer);
        html.push_str("</form>");
        if admin && kind == "settings" {
            write!(
                html,
                r#"<form id="vl-test" method="post" action="/settings">{}<input type="hidden" name="action" value="victoria_test"></form>"#,
                e.plain()
            )?;
        }
    }
    if admin
        && kind == "user_lists"
        && let Some(n) = id
    {
        member_table(&mut html, e, view, n)?;
    }
    if id.is_some() && kind != "settings" && view["writable"] == true {
        html.push_str(r#"<div class="record-actions">"#);
        let mut extra = |action: &str, label: &str, class: &str, fields: &str| -> Result<()> {
            let auth = if kind == "locks" && !admin || matches!(action, "refresh" | "revoke") {
                ""
            } else {
                &confirm
            };
            let ask = if auth.is_empty() {
                r#"data-ask="Confirm this action for the current entry.""#
            } else {
                ""
            };
            write!(
                html,
                r#"<form method="post" action="{base}" data-sealed>{versioned}<input type="hidden" name="action" value="{action}">{fields}{auth}<button class="btn btn-sm {class}" {ask}>{label}</button></form>"#
            )?;
            Ok(())
        };
        if writable && kind == "lists" && row["type"] == "feed" && row["enabled"] != false {
            extra("refresh", "Refresh feed", "btn-outline-primary", "")?;
        }
        if writable && !matches!(kind, "filters" | "locks") && !resource(kind) {
            if row["enabled"] == true {
                extra("disable", "Disable", "btn-outline-warning", "")?;
            } else {
                extra("enable", "Enable", "btn-outline-success", "")?;
            }
        }
        if resource(kind) && admin {
            extra(
                "duplicate",
                "Duplicate as disabled",
                "btn-outline-primary",
                "",
            )?;
        }
        if admin || kind == "locks" && row["type"] == "soft" {
            extra(
                "delete",
                if kind == "locks" {
                    "Remove lock"
                } else {
                    "Delete"
                },
                "btn-outline-danger",
                "",
            )?;
        }
        html.push_str("</div>");
        if admin && resource(kind) {
            for rev in view["revisions"].as_array().into_iter().flatten() {
                let snapshot = management::id(rev)?;
                let time = rev["at"].as_i64().ok_or("missing snapshot time")?;
                write!(
                    html,
                    r#"<details class="revision-row"><summary>Previous version · <time data-time="{time}">{time}</time></summary>
<div class="table-responsive"><table class="table mb-0"><thead><tr><th>Setting</th><th>Previous</th><th>Current</th></tr></thead><tbody>"#
                )?;
                let previous = rev["previous"]
                    .as_object()
                    .ok_or("missing revision changes")?;
                for (field, old) in previous {
                    write!(
                        html,
                        r#"<tr><td>{}</td><td><pre>{}</pre></td><td><pre>{}</pre></td></tr>"#,
                        escape(&fields::label(field)),
                        text_value(old),
                        text_value(&row[field])
                    )?;
                }
                if previous.is_empty() {
                    html.push_str(r#"<tr><td colspan="3" class="text-secondary">No visible setting changes.</td></tr>"#);
                }
                write!(
                    html,
                    r#"</tbody></table></div><form method="post" action="{base}" data-sealed>{versioned}
<input type="hidden" name="action" value="restore"><input type="hidden" name="snapshot" value="{snapshot}">
{confirm}<button class="btn btn-outline-warning">Restore version</button></form></details>"#
                )?;
            }
        }
    }
    if kind != "settings" {
        html = format!(
            r#"<dialog id="record-editor" aria-label="{} · {heading_text}">{header}{html}</dialog>"#,
            title(kind)
        );
    }
    if resource(kind) && id.is_some() && writable {
        html.push_str(&action_dialog(e, kind, view));
    }
    Ok(heading(e, kind, view, &html))
}

impl Console {
    pub(super) fn resource_confirmation(&self, actor: &str, r: &Request) -> Result<String> {
        let target = r.form.get("resource_path").ok_or("missing path")?;
        let (base, raw) = target.rsplit_once('/').ok_or("invalid path")?;
        let n = record_id(raw)?;
        let kind = kind(base)
            .filter(|k| resource(k))
            .ok_or("unknown resource")?;
        if r.form
            .keys()
            .any(|k| k != "_csrf" && k != "resource_path" && !allowed(base, k))
        {
            return Err("unsupported field".into());
        }
        let mut attrs = input(&r.form, kind)?;
        if attrs.get("id").is_some_and(|id| id != n) {
            return Err("resource mismatch".into());
        }
        attrs["id"] = json!(n);
        let extra = ["new_key", "remove_keys", "review_import"]
            .iter()
            .any(|k| r.form.get(*k).is_some_and(|s| !s.trim().is_empty()));
        let version = r.form.get("revision").cloned().unwrap_or_default();
        let reply = self.perform(
            actor,
            Operation::Confirmation {
                kind: kind.into(),
                attrs,
                revision: version,
                extra,
            },
        )?;
        if let Some(required) = reply["required"].as_bool() {
            Ok(diagnostics::json_reply(
                "200 OK",
                &json!({"required":required}),
            ))
        } else {
            Ok(response("403 Forbidden", "", ""))
        }
    }
    pub(super) fn records(&self, e: &Editor<'_>, r: &Request, kind: &str) -> Result<String> {
        let base = uri(kind);
        let failure = |note: Option<&str>| {
            let message = escape(note.unwrap_or("Could not complete the request. Check the latest record, permissions, references and configuration."));
            response(
                "409 Conflict",
                "",
                &ui::workspace(
                    title(kind),
                    &e.plain(),
                    &base,
                    &format!(
                        r#"<div class="alert alert-danger" role="alert">{message}</div><a class="btn" href="{base}">Return to {}</a>"#,
                        title(kind)
                    ),
                    e.admin,
                    e.name,
                ),
            )
        };
        if !r.post {
            let view = self.perform(
                e.name,
                Operation::Records {
                    kind: kind.into(),
                    selected: (r.before != i64::MAX).then_some(r.before),
                    parent: r.parent,
                },
            )?;
            if view.get("error").is_some() {
                return Ok(failure(None));
            }
            let html = if view.get("record").is_some() {
                edit(e, kind, &view)?
            } else {
                list(e, kind, &view)?
            };
            return Ok(response("200 OK", "", &html));
        }
        let revision = e.get("revision").to_string();
        let action = e.get("action");
        if action == "victoria_test" && e.admin && kind == "settings" {
            let reply = self.perform(
                e.name,
                Operation::Logs {
                    query: ysnp::logbook::Query {
                        log: "victoria_test".into(),
                        ..Default::default()
                    },
                },
            )?;
            let (level, note) = if reply["ok"] == true {
                ("success", "VictoriaLogs connection successful.")
            } else {
                (
                    "danger",
                    "VictoriaLogs connection failed. Check the saved URLs, tenant, TLS and credentials.",
                )
            };
            return Ok(response(
                "200 OK",
                "",
                &ui::workspace(
                    "VictoriaLogs",
                    &e.plain(),
                    "/settings",
                    &format!(
                        r#"<div class="alert alert-{level}" role="alert">{note}</div><a href="/settings#victoria">Back to VictoriaLogs</a>"#
                    ),
                    true,
                    e.name,
                ),
            ));
        }
        if action == "refresh" && kind == "lists" && e.admin {
            let id = e.id()?;
            let reply = self.perform(e.name, Operation::RefreshFeed { id, revision })?;
            return Ok(if reply["ok"] == true {
                response("303 See Other", &format!("Location: /lists/{id}\r\n"), "")
            } else {
                failure(None)
            });
        }
        let change = match action {
            "save" => {
                let attrs = input(e.input, kind)?;
                if kind == "filters"
                    && let Err(err) = ysnp::filters::validate(&attrs)
                {
                    return Ok(failure(Some(&err.to_string())));
                }
                if e.secret("password") != e.secret("confirm") {
                    return Ok(failure(None));
                }
                let remove_keys = e
                    .get("remove_keys")
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(str::parse)
                    .collect::<std::result::Result<Vec<usize>, _>>()?;
                Change::Save {
                    attrs,
                    revision,
                    confirmed: e.confirmed,
                    password: e
                        .secret(if kind == "settings" {
                            "secret"
                        } else {
                            "password"
                        })
                        .into(),
                    reset_totp: e.checkbox("reset_totp")?,
                    review: e.checkbox("review_import")?,
                    new_key: e.get("new_key").into(),
                    remove_keys,
                    hostname: r.hostname.clone(),
                }
            }
            "delete" => Change::Delete {
                id: e.id()?,
                revision,
            },
            "revoke" if kind == "streams" && e.admin => Change::Revoke {
                id: e.id()?,
                revision,
            },
            "duplicate" => Change::Duplicate {
                id: e.id()?,
                revision,
            },
            "restore" => Change::Restore {
                id: e.id()?,
                revision,
                snapshot: record_id(e.get("snapshot"))?,
            },
            "maintenance_on" | "maintenance_off" if kind == "hosts" && e.confirmed => {
                Change::Maintenance {
                    id: e.id()?,
                    revision,
                    enabled: action == "maintenance_on",
                }
            }
            "enable" | "disable" => Change::Toggle {
                id: e.id()?,
                revision,
                enabled: action == "enable",
            },
            _ => return Err("unknown action".into()),
        };
        let result = self.perform(
            e.name,
            Operation::Change {
                kind: kind.into(),
                change,
            },
        )?;
        if result.get("error").is_some() {
            return Ok(failure(result["message"].as_str()));
        }
        if let Some(key) = result.get("enroll") {
            let name = key["name"].as_str().ok_or("missing label")?;
            let secret = key["secret"].as_str().ok_or("missing code")?;
            let qr = ysnp::identity::enrollment_qr(name, secret, "YouShallNotPass")?;
            let html = format!(
                r#"<section class="card card-body"><h2>{}</h2><p>Scan this code in your authenticator. The setup key is shown once.</p>{qr}<code>{}</code><a class="btn mt-3" href="{base}">Done</a></section>"#,
                escape(name),
                escape(secret)
            );
            return Ok(response(
                "200 OK",
                "",
                &ui::workspace("Authenticator", &e.plain(), &base, &html, e.admin, e.name),
            ));
        }
        let location = if kind == "locks"
            && e.get("source") == "service"
            && let Some((kind, raw)) = e.get("scope").split_once(':')
            && resource(kind)
            && let Ok(n) = record_id(raw)
        {
            format!("/{kind}/{n}?saved=1#panel-protection")
        } else if action == "duplicate" {
            format!("{base}/{}", management::id(&result)?)
        } else if kind == "user_lists" && action == "save" {
            format!("/user_lists/{}?saved=1", management::id(&result)?)
        } else if kind == "members"
            && let Some(n) = result["list_id"].as_i64()
        {
            format!("/user_lists/{n}?saved=1")
        } else {
            format!("{base}?saved=1")
        };
        Ok(response(
            "303 See Other",
            &format!("Location: {location}\r\n"),
            "",
        ))
    }
}

#[test]
fn http_editor_defaults_to_verified_tls_even_for_imported_hosts() -> Result<()> {
    for row in [
        json!({"scheme":"http","type":"proxy","npm_origin":"proxy_host #1"}),
        json!({"scheme":"http","type":"proxy","upstream_verify":false}),
        json!({"scheme":"https","type":"proxy","upstream_verify":false,"upstream_insecure":true}),
    ] {
        for key in ["upstream_verify", "upstream_insecure"] {
            let mut html = String::new();
            render_field(&mut html, "hosts", key, &row, &json!({}), true)?;
            assert_eq!(
                html.contains(" checked"),
                (key == "upstream_verify") == (row["scheme"] == "http")
            );
        }
    }
    Ok(())
}

#[test]
fn log_limit_renders_and_round_trips_as_gib() -> Result<()> {
    let row = ysnp::management::defaults("settings");
    let mut html = String::new();
    render_field(
        &mut html,
        "settings",
        "log_limit_gib",
        &row,
        &json!({}),
        true,
    )?;
    assert!(html.contains(r#"name="log_limit_gib" value="5""#));
    assert!(html.contains(r#"min="1" max="1024""#));
    let form = BTreeMap::from([("log_limit_gib".into(), "9".into())]);
    assert_eq!(input(&form, "settings")?["log_limit_gib"], 9);
    Ok(())
}

#[test]
fn dns_settings_render_defaults_and_keep_resolver_order() -> Result<()> {
    let row = ysnp::management::defaults("settings");
    let mut html = String::new();
    for field in ["dns_servers", "proxy_dns_grace"] {
        assert_eq!(section("settings", field), "Network");
        render_field(&mut html, "settings", field, &row, &json!({}), true)?;
    }
    assert!(html.contains("1.1.1.1\n8.8.8.8\nlocal"));
    assert!(html.contains(r#"name="proxy_dns_grace" value="300""#));
    let form = BTreeMap::from([
        ("dns_servers".into(), "local\n192.0.2.3\n2001:db8::1".into()),
        ("proxy_dns_grace".into(), "42".into()),
    ]);
    let row = input(&form, "settings")?;
    assert_eq!(
        row["dns_servers"],
        json!(["local", "192.0.2.3", "2001:db8::1"])
    );
    assert_eq!(row["proxy_dns_grace"], 42);
    Ok(())
}

#[test]
fn buffering_controls_are_off_in_advanced_and_separate_from_the_body_limit() {
    let row = ysnp::management::defaults("hosts");
    for key in ["proxy_request_buffering", "proxy_buffering"] {
        assert_eq!(section("hosts", key), "Advanced");
        assert_eq!(row[key], false);
    }
    let tuning = &row["tuning"];
    assert_eq!(
        tuning["client_body_buffer_size"],
        json!({"enabled":false,"value":"128k"})
    );
    assert_eq!(
        tuning["client_max_body_size"],
        json!({"enabled":true,"value":"100m"})
    );
}

#[test]
fn filter_forms_preserve_order_and_offer_the_same_response_codes_as_angie() -> Result<()> {
    let editor = Editor {
        admin: true,
        confirmed: false,
        name: "test",
        csrf: "test",
        factor: false,
        form: String::new(),
        secondary: Some("test".into()),
        input: &BTreeMap::new(),
        secrets: BTreeMap::new(),
    };
    let mut fields = BTreeMap::new();
    for id in ["", "9", "2"] {
        insert(&mut fields, "filter_ids", id.into())?;
    }
    insert(&mut fields, "filter_code", "410".into())?;
    assert_eq!(
        input(&fields, "hosts")?,
        json!({"filter_ids":[9,2],"filter_code":410})
    );
    let codes = options("hosts", "filter_code")
        .iter()
        .map(|(v, _)| v.parse::<u16>().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(codes, ysnp::filters::CODES);
    let mut view =
        json!({"admin":true,"writable":true,"record":ysnp::management::defaults("filters")});
    let html = edit(&editor, "filters", &view)?;
    assert!(html.contains("name=\"filter_rules\""));
    assert!(html.contains("name=\"filter_default\""));
    assert_eq!(kind("/filters"), Some("filters"));
    assert!(html.contains("Filter set name"));
    assert!(html.contains(r#"<dialog id="record-editor""#));
    assert!(html.contains("Add filter"));
    assert!(html.contains(r#"data-layout="list""#));
    assert!(html.contains(r#"data-layout="single""#));
    // Check the examples displayed by the editor against the production parser.
    let patterns = html
        .split(r#"data-example=""#)
        .skip(1)
        .map(|part| part.split('"').next().unwrap())
        .collect::<Vec<_>>();
    for pattern in ["*.php", "/*.php", "/*", "/admin/*", "/admin/**"] {
        assert!(patterns.contains(&pattern));
    }
    let examples = patterns
        .iter()
        .map(|pattern| json!({"pattern":pattern,"action":"deny","case_sensitive":true}))
        .collect::<Vec<_>>();
    ysnp::filters::validate(
        &json!({"name":"Examples","filter_default":"allow","filter_rules":examples}),
    )?;
    view["record"]["id"] = json!(7);
    view["hits"] = json!({"1":1,"2":3,"total":4});
    let existing = edit(&editor, "filters", &view)?;
    assert!(existing.contains("Edit filter"));
    assert!(existing.contains("4 saved hits"));
    let listing = list(
        &editor,
        "filters",
        &json!({"admin":true,"writable":true,"rows":[]}),
    )?;
    assert!(listing.contains("Hosts → Edit → Filters"));
    view["record"] = ysnp::management::defaults("hosts");
    view["record"]["filter_ids"] = json!([9, 2]);
    view["record"]["locations"] =
        json!([{"path":"/custom/","scheme":"http","port":8080,"target":"example.test"}]);
    view["filters"] =
        json!([{"id":2,"name":"Block"},{"id":9,"name":"Public"},{"id":4,"name":"Watch"}]);
    let html = edit(&editor, "hosts", &view)?;
    assert!(html.contains("data-panel=\"Filters\""));
    assert!(html.contains("class=\"loc-filters\""));
    assert!(html.contains("name=\"filter_ids\" value=\"9\""));

    Ok(())
}

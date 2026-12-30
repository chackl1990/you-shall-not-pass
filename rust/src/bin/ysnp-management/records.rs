//! Server-rendered, role-scoped management editors. Reuse the same fields,
//! validation and record versions for native forms and API operations.
use super::{editor::Editor, ui::escape, *};
use std::fmt::Write as _;
use ysnp::management::{self, Change, fields, resource};

pub(super) fn kind(path: &str) -> Option<&'static str> {
    match path {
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
    ) || fields::keys(k).contains(&field)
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
        "save" | "delete" | "restore" | "duplicate" | "enable" | "disable"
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
        } else if k == "certificate_id" && s == "auto" && kind == "hosts" && result["id"].is_null()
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
        } else if matches!(k, "locations" | "tuning") {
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
    Ok(result)
}

fn options(kind: &str, k: &str) -> Vec<(&'static str, &'static str)> {
    match k {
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
            ("1.1", "HTTP/1.1 (default)"),
            ("2", "HTTP/2"),
            ("3", "HTTP/3 (QUIC)"),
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
            ("block", "Follow blocked connection settings"),
            ("444", "Close connection"),
            ("403", "Forbidden"),
            ("404", "Not found"),
            ("welcome", "Welcome page"),
            ("redirect", "Redirect"),
            ("html", "Custom HTML"),
        ],
        "geoip_source" => vec![
            ("ipdeny", "IPdeny · OpenWrt banIP · every 6 hours"),
            ("mmdb", "Custom MMDB URL"),
            ("paused", "Keep local data · no downloads"),
        ],
        "blocked_response" => vec![
            ("444", "Close connection without response (444)"),
            ("403", "Return Forbidden (403)"),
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
    if k.starts_with("maintenance_") || k.starts_with("offline_") {
        return "Availability";
    }
    match k {
        "error_page_mode" | "error_html" => "Error pages",
        "certificate_id" | "force_ssl" | "http2" | "http3" | "hsts" | "hsts_subdomains"
        | "acme_passthrough" | "acme_port" => "SSL/TLS",
        "allow_ids" | "deny_ids" | "logic" | "default_rule" | "conflict" | "cloudflare_only" => {
            "Access"
        }
        "login" | "user_list_ids" | "bypass_ids" | "otp_bypass_ids" | "forward_auth" => "Login",
        "manager_ids" => "Managers",
        "advanced" | "locations" | "tuning" | "upstream_keepalive" => "Advanced",
        "global_ids" | "trusted_proxies" | "dns_grace" | "geoip_source" | "geoip_url" => "Network",
        "worker_mode"
        | "worker_count"
        | "native_metrics"
        | "quic_gso"
        | "tls_session_cache"
        | "log_interval"
        | "stream_check_interval"
        | "default_site"
        | "default_redirect_url"
        | "default_html"
        | "advanced_http" => "Angie",
        "session_hours"
        | "api_token_days"
        | "remember_days"
        | "admin_remember"
        | "login_delay"
        | "blocked_response"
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
    if admin && kind == "hosts" && k == "locations" {
        return locations(out, row, view);
    }
    if kind == "lists" && k == "entries" {
        write!(out, include_str!("entries.html"), text_value(&row[k]))?;
        return Ok(());
    }
    let v = &row[k];
    let label = match (kind, k) {
        ("hosts" | "streams", "name") => "Service name".to_string(),
        ("hosts", "target") => "Destination".to_string(),
        ("hosts", "port") => "Forward port".to_string(),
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
    if k == "landlock_mode" || k == "type" && kind == "user_lists" {
        return Ok(());
    }
    let area = matches!(
        k,
        "advanced_http"
            | "default_html"
            | "domains"
            | "upstream_ca_pem"
            | "advanced"
            | "locations"
            | "tuning"
            | "trusted_proxies"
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
        "certificate_id" | "management_certificate_id" => Some("certificates"),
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
    write!(out, r#"<div class="{size}" data-field="{k}">"#)?;
    if fields::BOOL.contains(&k) {
        let checked = if v == true { "checked" } else { "" };
        write!(
            out,
            r#"<label class="form-check form-switch mt-4"><input type="hidden" name="{k}" value="0"><input type="checkbox" class="form-check-input" id="f-{k}" name="{k}" value="1" {checked}><span class="form-check-label">{label}</span></label>"#
        )?;
    } else {
        write!(
            out,
            r#"<label class="form-label" for="f-{k}">{label}</label>"#
        )?;
        if collection.is_some() || !options.is_empty() {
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
                    add("", "Default self-signed certificate")?;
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
            let input = if fields::NUM.contains(&k) || k == "stream_check_interval" {
                "number"
            } else if k == "email" {
                "email"
            } else {
                "text"
            };
            let extra = if k == "username" && !row["id"].is_null() {
                "readonly"
            } else if k == "stream_check_interval" {
                r#"min="0.1" max="60" step="0.1""#
            } else {
                ""
            };
            write!(
                out,
                r#"<input class="form-control" type="{input}" id="f-{k}" name="{k}" value="{}" {extra}>"#,
                text_value(v)
            )?;
        }
    }
    if admin && kind == "hosts" && k == "target" {
        out.push_str(r#"<details class="mt-2"><summary>Connection and TLS diagnostics</summary>
<label class="form-label mt-2">WebSocket path (optional)<input class="form-control" id="probe-path" placeholder="/socket" maxlength="1024"></label>
<label class="form-check"><input class="form-check-input" id="probe-insecure" type="checkbox">Allow invalid certificates for this check only</label>
<p class="text-secondary">The check connects to the configured destination directly. It does not forward credentials or follow redirects.</p>
<button type="button" class="btn btn-primary" id="test-upstream">Test upstream connection</button>
<div class="mt-2 text-break" role="status" id="probe-result"></div></details>"#);
    }
    if admin && kind == "hosts" && k == "certificate_id" {
        out.push_str(r#"<button type="button" class="btn btn-sm mt-2" id="suggest-certificate">Find a matching certificate</button><div class="mt-1" role="status" id="match-result"></div>"#);
    }
    match k{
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
    let mut columns = match kind {
        "hosts" => vec![
            ("name", "Name"),
            ("domains", "Domains / Sources"),
            ("type", "Type"),
            ("target", "Destination"),
            ("login", "Login"),
        ],
        "streams" => vec![
            ("name", "Name"),
            ("incoming_port", "Incoming port"),
            ("target", "Destination"),
            ("connection_mode", "Browser connection mode"),
            ("login", "Login"),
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
    if kind == "users" {
        columns.push(("admin", "Administrator"));
    }
    if kind != "locks" {
        columns.push(("enabled", "Status"));
    }
    write!(
        html,
        r#"<section class="card"><div class="card-header d-flex flex-wrap gap-2"><h2 class="card-title me-auto">{title}</h2>{new}</div>
<div class="card-body"><input type="search" data-filter="{kind}" class="form-control" placeholder="Filter {title}" aria-label="Filter {title}"></div>
<div class="table-responsive"><table class="table table-vcenter card-table" data-list="{base}" id="{kind}" data-sort-by="0"><thead><tr>"#
    )?;
    for (_, label) in &columns {
        write!(html, "<th>{label}</th>")?;
    }
    html.push_str("<th data-no-sort>Actions</th></tr></thead><tbody>");
    let rows = view["rows"].as_array().ok_or("missing rows")?;
    if rows.is_empty() {
        write!(
            html,
            r#"<tr data-sort-fixed><td class="text-secondary text-center p-4" colspan="{}">No entries yet.</td></tr>"#,
            columns.len() + 1
        )?;
    }
    for row in rows {
        let id = management::id(row)?;
        write!(html, r#"<tr data-row data-edit="{base}/{id}">"#)?;
        for &(k, _) in &columns {
            let mut value = match row[k].as_bool() {
                Some(true) if k == "enabled" => {
                    r#"<span class="badge bg-green-lt">Enabled</span>"#.to_string()
                }
                Some(false) if k == "enabled" => {
                    r#"<span class="badge bg-secondary-lt">Disabled</span>"#.to_string()
                }
                Some(true) => "Yes".into(),
                Some(false) => "No".into(),
                None => text_value(&row[k]),
            };
            if k == "target"
                && !value.is_empty()
                && let Some(n) = row["port"].as_i64()
            {
                write!(value, ":{n}")?;
            }
            if k == "name" && row["migration_blocked"] == true {
                value.push_str(r#" <span class="badge bg-warning-lt">Review required</span>"#);
            }
            if k == "expires_at"
                && let Some(n) = row[k].as_i64()
            {
                value = format!(r#"<time data-time="{n}">{n}</time>"#);
            }
            write!(html, r#"<td class="text-wrap">{value}</td>"#)?;
        }
        html.push_str(r#"<td class="text-nowrap">"#);
        if kind == "user_lists" && row["type"] == "local" {
            write!(
                html,
                r#"<a class="btn btn-sm" href="/members?list_id={id}">Members</a> "#
            )?;
        }
        write!(
            html,
            r#"<a class="btn btn-sm" href="{base}/{id}">Edit</a></td></tr>"#
        )?;
    }
    html.push_str("</tbody></table></div></section>");
    Ok(heading(e, kind, view, &html))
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
        format!("{base}?list_id={n}")
    } else if kind == "settings" {
        "/".into()
    } else {
        base.clone()
    };
    let form_id = if kind == "lists" {
        r#"id="list-editor""#
    } else {
        ""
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
    let heading_text = if kind == "settings" {
        "Configuration"
    } else if id.is_some() {
        "Edit"
    } else {
        "Add"
    };
    write!(
        html,
        r#"<form class="card resource-editor" {form_id} autocomplete="off" data-kind="{kind}" data-type="{service_type}" method="post" action="{base}" data-sealed>{versioned}
<input type="hidden" name="action" value="save"><div class="card-header"><h2 class="card-title me-auto">{heading_text}</h2><a href="{back}" class="btn-close" aria-label="Close"></a></div>"#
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
                write!(html, r#" · <time data-time="{time}">{time}</time>"#)?;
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
        "Availability",
        "Error pages",
        "SSL/TLS",
        "Access",
        "Login",
        "Managers",
        "Advanced",
        "Angie",
        "Monitoring",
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
            "default_rule",
            "conflict",
            "logic",
            "enabled",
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
            render_field(&mut body, kind, k, row, view, admin)?;
        }
        if name == "Login" && resource(kind) {
            for (i, key) in row["keys"].as_array().into_iter().flatten().enumerate() {
                write!(
                    body,
                    r#"<div class="col-md-4"><label class="form-check"><input class="form-check-input" type="checkbox" name="remove_keys" value="{i}">Remove authenticator · {}</label></div>"#,
                    text_value(key)
                )?;
            }
            body.push_str(r#"<div class="col-md-6" data-field="new_key"><label class="form-label">Create a named TOTP-only key<input class="form-control" name="new_key" maxlength="128"></label></div>"#);
        }
        if name == "Account" && matches!(kind, "users" | "members") {
            let required = if id.is_none() { "required" } else { "" };
            write!(
                body,
                r#"<div class="col-md-6"><label class="form-label">Password · minimum 10 characters<input name="password" type="password" minlength="10" class="form-control" autocomplete="new-password" data-secret disabled {required}></label></div>
<div class="col-md-6"><label class="form-label">Repeat password<input name="confirm" type="password" minlength="10" class="form-control" autocomplete="new-password" data-secret disabled {required}></label></div>"#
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
            r#"<details class="card-body" {open}><summary class="h3">{name}</summary><div class="row g-3 mt-1">{body}</div></details>"#
        )?;
    }
    let confirm = e.confirm();
    if writable {
        let routine = if resource(kind) && id.is_some() {
            "data-routine"
        } else {
            ""
        };
        write!(
            html,
            r#"<div class="card-body" {routine}>{confirm}</div><div class="card-footer d-flex gap-2 justify-content-end"><a href="{back}" class="btn">Cancel</a><button type="submit" class="btn btn-primary">Save</button></div>"#
        )?;
    }
    html.push_str("</form>");
    if id.is_some() && kind != "settings" && view["writable"] == true {
        let mut extra = |action: &str, label: &str, class: &str, fields: &str| -> Result<()> {
            let auth = if kind == "locks" && !admin || matches!(action, "refresh" | "revoke") {
                ""
            } else {
                &confirm
            };
            write!(
                html,
                r#"<details class="card card-body mt-3"><summary>{label}</summary><form method="post" action="{base}" data-sealed>{versioned}<input type="hidden" name="action" value="{action}">{fields}{auth}<button class="btn {class}">{label}</button></form></details>"#
            )?;
            Ok(())
        };
        if writable && kind == "lists" && row["type"] == "feed" && row["enabled"] != false {
            extra("refresh", "Refresh feed", "btn-outline-primary", "")?;
        }
        if writable && kind != "locks" {
            if row["enabled"] == true {
                extra("disable", "Disable", "btn-outline-warning", "")?;
            } else {
                extra("enable", "Enable", "btn-outline-success", "")?;
            }
        }
        if admin && kind == "streams" && row["login"] != "none" {
            extra(
                "revoke",
                "Revoke all active browser grants",
                "btn-outline-danger",
                "",
            )?;
        }
        if resource(kind) && admin {
            extra(
                "duplicate",
                "Duplicate as disabled",
                "btn-outline-primary",
                "",
            )?;
            if let Some(revisions) = view["revisions"].as_array().filter(|a| !a.is_empty()) {
                let mut options = String::from(
                    r#"<label class="form-label mt-2">Saved revision<select name="snapshot" class="form-select">"#,
                );
                for rev in revisions {
                    let n = management::id(rev)?;
                    let time = rev["at"]
                        .as_i64()
                        .and_then(|ts| time::OffsetDateTime::from_unix_timestamp(ts).ok())
                        .map(|v| v.to_string())
                        .unwrap_or_default();
                    write!(
                        options,
                        r#"<option value="{n}">#{n} · {} UTC</option>"#,
                        escape(&time)
                    )?;
                }
                options.push_str("</select></label>");
                extra(
                    "restore",
                    "Restore previous revision",
                    "btn-outline-warning",
                    &options,
                )?;
            }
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
    }
    if kind != "settings" {
        html = format!(
            r#"<dialog id="record-editor" aria-label="{} · {heading_text}">{html}</dialog>"#,
            title(kind)
        );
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
        let failure = || {
            response(
                "409 Conflict",
                "",
                &ui::workspace(
                    title(kind),
                    &e.plain(),
                    &base,
                    &format!(
                        r#"<div class="alert alert-danger" role="alert">Could not complete the request. Check the latest record, permissions, references and configuration.</div><a class="btn" href="{base}">Return to {}</a>"#,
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
                return Ok(failure());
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
        if action == "refresh" && kind == "lists" && e.admin {
            let id = e.id()?;
            let reply = self.perform(e.name, Operation::RefreshFeed { id, revision })?;
            return Ok(if reply["ok"] == true {
                response("303 See Other", &format!("Location: /lists/{id}\r\n"), "")
            } else {
                failure()
            });
        }
        let change = match action {
            "save" => {
                let attrs = input(e.input, kind)?;
                if e.secret("password") != e.secret("confirm") {
                    return Ok(failure());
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
                    password: e.secret("password").into(),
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
            return Ok(failure());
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
        let location = if action == "duplicate" {
            format!("{base}/{}", management::id(&result)?)
        } else if kind == "members" && !e.get("list_id").is_empty() {
            format!("/members?list_id={}", record_id(e.get("list_id"))?)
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

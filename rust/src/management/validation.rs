use super::*;
use crate::access::{self, Ranges};
use std::collections::{HashMap, HashSet};

pub(super) fn field(k: &str, v: &Value) -> Result<()> {
    if matches!(k, "advanced" | "advanced_http") {
        crate::routes::validate_directives(v.as_str().ok_or("invalid snippet")?)?;
    }
    let valid = if k == "id" {
        v.as_i64().is_some_and(|n| n > 0)
    } else if fields::BOOL.contains(&k) {
        v.is_boolean()
    } else if fields::NUM.contains(&k) || k == "api_acl_id" {
        v.is_i64()
            || (v.is_null()
                && matches!(
                    k,
                    "certificate_id"
                        | "auth_certificate_id"
                        | "management_certificate_id"
                        | "expires_at"
                        | "api_acl_id"
                ))
            || matches!(k, "certificate_id" | "auth_certificate_id") && v == "auto"
    } else if k.ends_with("_ids") {
        v.as_array().is_some_and(|ids| {
            ids.len() <= 4096 && ids.iter().all(|n| n.as_i64().is_some_and(|n| n > 0))
        })
    } else if matches!(
        k,
        "entries"
            | "domains"
            | "trusted_proxies"
            | "dns_servers"
            | "access_log_redact_terms"
            | "access_log_paths"
    ) {
        v.as_array().is_some_and(|list| {
            list.len() <= 65536
                && list.iter().all(|v| {
                    v.as_str().is_some_and(|s| {
                        !s.is_empty() && s.len() <= 2048 && !s.chars().any(char::is_control)
                    })
                })
        })
    } else if matches!(k, "locations" | "totp_keys" | "filter_rules") {
        v.as_array()
            .is_some_and(|list| list.len() <= 256 && list.iter().all(Value::is_object))
    } else if k == "tuning" {
        v.is_object()
    } else if k == "column" && v.is_u64() {
        true
    } else if k == "stream_check_interval" {
        v.is_number() || v.is_string()
    } else if k == "totp_secret" && v.is_null() {
        true
    } else if matches!(
        k,
        "vl_ca"
            | "advanced"
            | "advanced_http"
            | "maintenance_html"
            | "offline_html"
            | "default_html"
            | "error_html"
            | "upstream_ca_pem"
    ) {
        v.as_str()
            .is_some_and(|s| s.len() <= 262144 && !s.contains('\0'))
    } else {
        v.as_str()
            .is_some_and(|s| s.len() <= 8192 && !s.chars().any(char::is_control))
    };
    if !valid {
        return Err("invalid field type".into());
    }
    Ok(())
}
fn choice(row: &Value, k: &str, values: &[&str]) -> Result<()> {
    if row
        .get(k)
        .is_some_and(|v| v.as_str().is_none_or(|s| !values.contains(&s)))
    {
        return Err("unknown setting".into());
    }
    Ok(())
}
pub fn stream_interval(settings: &Value) -> Result<f64> {
    let Some(value) = settings.get("stream_check_interval") else {
        return Ok(3.0);
    };
    let seconds = if let Some(raw) = value.as_str() {
        let raw = raw.trim().replace(',', ".");
        let (whole, fract) = raw.split_once('.').unwrap_or((&raw, "0"));
        if !(1..=2).contains(&whole.len())
            || fract.is_empty()
            || !whole
                .bytes()
                .chain(fract.bytes())
                .all(|b| b.is_ascii_digit())
        {
            return Err("invalid stream interval".into());
        }
        raw.parse()?
    } else {
        value.as_f64().ok_or("invalid stream interval")?
    };
    if !(0.1..=60.0).contains(&seconds) {
        return Err("invalid stream interval".into());
    }
    Ok(seconds)
}
fn range(row: &Value, key: &str, min: i64, max: i64) -> Result<()> {
    if row
        .get(key)
        .is_some_and(|v| v.as_i64().is_none_or(|n| !(min..=max).contains(&n)))
    {
        return Err("value outside permitted range".into());
    }
    Ok(())
}
fn dns_name(s: &str) -> bool {
    crate::feeds::name(s)
}
pub fn address_entry(s: &str) -> bool {
    dns_name(s) || Ranges::new([s]).is_ok()
}
pub fn allowed_path(s: &str) -> bool {
    s.starts_with('/')
        && s.len() <= 1024
        && !s.contains("//")
        && !s.split('/').any(|p| matches!(p, "." | ".."))
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._~+/,:!=-".contains(&c))
}
pub fn feed_url(raw: &str) -> Result<ureq::http::Uri> {
    if raw.len() > 4096
        || raw.contains(['#', '\\'])
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("invalid feed URL".into());
    }
    let uri = raw.parse::<ureq::http::Uri>()?;
    let authority = uri.authority().ok_or("feed host required")?;
    if uri.scheme_str() != Some("https")
        || authority.as_str().contains('@')
        || uri.port_u16().unwrap_or(443) != 443
        || authority.host().is_empty()
    {
        return Err("public HTTPS source on port 443 required".into());
    }
    Ok(uri)
}
pub fn normalize_list(row: &mut Value) -> Result<()> {
    if row["type"] == "addresses" {
        let entries = row["entries"].as_array().ok_or("entries required")?;
        let n = entries
            .iter()
            .filter(|v| v.as_str().is_some_and(dns_name))
            .count();
        let kind = if n == 0 {
            if entries
                .iter()
                .any(|e| e.as_str().is_some_and(|s| s.contains(['/', '-'])))
            {
                "network"
            } else {
                "ip"
            }
        } else if n == entries.len() {
            "dns"
        } else {
            "mixed"
        };
        row["type"] = json!(kind);
    }
    Ok(())
}
fn tree<'a>(
    row: &'a Value,
    by_id: &HashMap<i64, &'a Value>,
    path: &mut HashSet<i64>,
    visited: &mut HashSet<i64>,
    active: bool,
) -> Result<()> {
    if active && row["enabled"] != true {
        return Err("inactive location list".into());
    }
    if row["type"] != "combined" {
        return Ok(());
    }
    let n = row["id"].as_i64().unwrap_or(0);
    if path.len() > 32 || !path.insert(n) {
        return Err("cyclic or excessive list nesting".into());
    }
    if visited.insert(n) {
        for child in row["list_ids"].as_array().into_iter().flatten() {
            let child = by_id
                .get(&child.as_i64().ok_or("invalid child list")?)
                .ok_or("unknown child list")?;
            tree(child, by_id, path, visited, active)?;
        }
    }
    path.remove(&n);
    Ok(())
}
pub fn validate_network(db: &Connection, row: &Value) -> Result<()> {
    if row["name"].as_str().is_none_or(|s| s.trim().is_empty()) {
        return Err("list name required".into());
    }
    let kind = row["type"].as_str().ok_or("missing network source")?;
    match kind {
        "feed" => {
            feed_url(row["url"].as_str().ok_or("missing feed URL")?)?;
            range(row, "interval", 300, 604800)?;
            choice(row, "format", &["plain", "csv", "json", "ndjson"])?;
            if row["format"] == "csv"
                && row["column"]
                    .as_str()
                    .is_some_and(|v| v.len() > 3 || !v.bytes().all(|c| c.is_ascii_digit()))
            {
                return Err("invalid CSV column".into());
            }
        }
        "combined" => {
            let lists = all(db, "lists")?;
            let mut by_id = lists
                .iter()
                .map(|list| Ok((id(list)?, list)))
                .collect::<Result<HashMap<_, _>>>()?;
            by_id.insert(row["id"].as_i64().unwrap_or(0), row);
            tree(row, &by_id, &mut HashSet::new(), &mut HashSet::new(), false)?;
        }
        "ip" | "network" | "mixed" | "country" | "dns" => {
            for e in row["entries"].as_array().into_iter().flatten() {
                let entry = e.as_str().ok_or("invalid entry")?;
                let valid = match kind {
                    "ip" => access::address(entry).is_ok(),
                    "network" => Ranges::new([entry]).is_ok(),
                    "mixed" => address_entry(entry),
                    "country" => entry.len() == 2 && entry.bytes().all(|b| b.is_ascii_alphabetic()),
                    "dns" => dns_name(entry),
                    _ => false,
                };
                if !valid {
                    return Err("invalid network list entry".into());
                }
            }
        }
        _ => return Err("invalid network list type".into()),
    }
    Ok(())
}
pub(super) fn lock(db: &Connection, row: &Value) -> Result<()> {
    if !matches!(row["type"].as_str(), Some("soft" | "hard" | "white"))
        || !row["rule"].as_str().is_some_and(address_entry)
    {
        return Err("invalid lock".into());
    }
    let scope = row["scope"].as_str().ok_or("lock scope missing")?;
    if !matches!(scope, "admin" | "global") {
        let (kind, raw) = scope.split_once(':').ok_or("unknown scope")?;
        let n = raw.parse::<i64>()?;
        if !resource(kind) || n <= 0 || n.to_string() != raw {
            return Err("invalid scope".into());
        }
        get(db, kind, n)?;
    }
    Ok(())
}

pub fn requires_https(row: &Value) -> bool {
    row["type"] == "management"
        || row["force_ssl"] == true
        || row["login"]
            .as_str()
            .is_some_and(|s| !matches!(s, "" | "none"))
        || row["type"] == "proxy"
            && row["locations"]
                .as_array()
                .is_some_and(|a| a.iter().any(|r| r["access"]["login"] == "basic"))
}
pub fn https_enabled(row: &Value) -> bool {
    !row["certificate_id"].is_null() || requires_https(row)
}
fn upstream_tls(row: &Value) -> bool {
    https_enabled(row)
        && row["scheme"] == "https"
        && row["locations"]
            .as_array()
            .is_none_or(|a| a.iter().all(|loc| loc["scheme"] == "https"))
}
pub(super) fn normalize_host(row: &mut Value, input: &Value, old: &Value) -> Result<()> {
    if input["http2"] == false && input.get("http3").is_none() {
        row["http3"] = json!(false);
    }
    if row["http2"] == false && row["http3"] != false {
        row["http2"] = json!(true);
    }
    let proxy = row["type"] == "proxy";
    let entering_tls =
        proxy && row["scheme"] == "https" && (old["type"] != "proxy" || old["scheme"] != "https");
    if entering_tls && (input["upstream_insecure"] == true) != (input["upstream_verify"] == false) {
        return Err("explicit upstream TLS policy required".into());
    }
    // Never inherit a dormant exception from an HTTP destination.
    if entering_tls && input.get("upstream_verify").is_none()
        || old.is_null() && row.get("upstream_verify").is_none()
    {
        row["upstream_verify"] = json!(true);
    }
    // A switch-only update (e.g. via the API) must not revive an old size.
    // Leave absent tuning alone so the legacy timeout defaults still apply.
    if proxy
        && let Some(enabled) = input["proxy_request_buffering"].as_bool()
        && old["proxy_request_buffering"] != enabled
        && input.get("tuning").is_none()
        && let Some(size) = row
            .get_mut("tuning")
            .and_then(|t| t.get_mut("client_body_buffer_size"))
    {
        *size = json!({"enabled":enabled,"value":crate::routes::DEFAULT_BODY_BUFFER});
    }
    let tls = row["scheme"] == "https";
    let upstream_tls = upstream_tls(row);
    let management = row["type"] == "management";
    let cleanup = row["upstream_verify"] == true || !tls;
    let fields = row.as_object_mut().ok_or("invalid host")?;
    if cleanup {
        fields.remove("upstream_insecure");
    }
    if !proxy {
        for k in fields::PROXY_ONLY {
            fields.remove(*k);
        }
    } else if input.get("upstream_http_version").is_none()
        && !upstream_tls
        && fields.contains_key("upstream_http_version")
    {
        fields.insert("upstream_http_version".into(), json!("1.1"));
    }
    if management {
        for k in [
            "error_page_mode",
            "error_html",
            "target",
            "scheme",
            "port",
            "websockets",
            "cache",
            "proxy_redirect",
            "proxy_buffering",
            "proxy_request_buffering",
            "upstream_keepalive",
            "tuning",
            "acme_passthrough",
            "acme_port",
            "forward_auth",
            "persist_access_log",
            "access_log_url",
            "access_log_paths",
            "redirect_url",
            "redirect_code",
            "preserve_path",
        ] {
            fields.remove(k);
        }
        fields.insert("force_ssl".into(), json!(true));
    }
    Ok(())
}
#[test]
fn toggling_uploads_without_tuning_resets_only_the_request_buffer() -> Result<()> {
    let update = json!({"proxy_request_buffering":true});
    let mut row = json!({"type":"proxy","proxy_request_buffering":true});
    let old = json!({"type":"proxy","proxy_request_buffering":false});
    normalize_host(&mut row, &update, &old)?;
    assert!(row.get("tuning").is_none());
    row["tuning"] = json!({
        "client_body_buffer_size":{"enabled":true,"value":"512k"},
        "client_max_body_size":{"enabled":true,"value":"5g"}
    });
    normalize_host(&mut row, &update, &old)?;
    assert_eq!(
        row["tuning"]["client_body_buffer_size"],
        json!({"enabled":true,"value":"128k"})
    );
    assert_eq!(row["tuning"]["client_max_body_size"]["value"], "5g");
    Ok(())
}

fn policy_options(row: &Value) -> Result<()> {
    choice(row, "logic", &["and", "or"])?;
    for key in ["conflict", "default_rule"] {
        choice(row, key, &["allow", "deny"])?;
    }
    Ok(())
}
pub(crate) fn acl_policy(acl: &Value) -> Value {
    let auth = acl["has_items"] == true;
    let net = acl["clients"].as_array().is_some_and(|v| !v.is_empty());
    let array = |v: &Value| if v.is_null() { json!([]) } else { json!([v]) };
    json!({"api_acl_id":acl["id"],"login":if auth{"basic"}else{"none"},
        "forward_auth":!auth||acl["pass_auth"]==true,"user_list_ids":if auth{array(&acl["list_id"])}else{json!([])},
        "bypass_ids":[],"otp_bypass_ids":[],"allow_ids":array(&acl["networks"]["allow"]),"deny_ids":array(&acl["networks"]["deny"]),
        "default_rule":if net{"deny"}else{"allow"},"conflict":"deny","logic":if auth&&net&&acl["satisfy_any"]==true{"or"}else{"and"}})
}

pub fn name(raw: &str, wild: bool) -> bool {
    if raw.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    let host = if wild {
        raw.strip_prefix("*.").unwrap_or(raw)
    } else {
        raw
    };
    raw.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

impl Context<'_> {
    pub(super) fn validate_refs(&self, row: &Value) -> Result<()> {
        for &(kind, keys) in REFERENCES {
            for &k in keys {
                let Some(v) = row.get(k).filter(|v| !v.is_null()) else {
                    continue;
                };
                let ids = if k.ends_with("_ids") {
                    v.as_array().ok_or("expected ID array")?.as_slice()
                } else {
                    std::slice::from_ref(v)
                };
                for raw in ids {
                    let n = raw.as_i64().filter(|n| *n > 0).ok_or("invalid reference")?;
                    let target = get(self.db, kind, n)?;
                    if kind == "certificates" && !certificates::active(&target) {
                        return Err("certificate not available".into());
                    }
                    if matches!(k, "metrics_allow_ids" | "otp_bypass_ids")
                        && !matches!(target["type"].as_str(), Some("ip" | "network"))
                    {
                        return Err("static IP or network list required".into());
                    }
                    if k == "user_list_ids" && target["type"] != "local" {
                        return Err("local application list required".into());
                    }
                }
            }
        }
        Ok(())
    }
    fn locations(&self, row: &Value) -> Result<()> {
        let mut paths = HashSet::new();
        let routes = match row.get("locations") {
            None => return Ok(()),
            Some(v) => v.as_array().ok_or("invalid location list")?,
        };
        for route in routes {
            let path = route["path"].as_str().ok_or("missing path")?;
            if !allowed_path(path)
                || !paths.insert(path)
                || ["/_gate", "/_nrg", "/.well-known/acme-challenge"]
                    .iter()
                    .any(|p| path == *p || path.starts_with(&format!("{p}/")))
            {
                return Err("invalid, reserved or duplicate location".into());
            }
            if let Some(raw) = route.get("advanced") {
                field("advanced", raw)?;
            }
            choice(route, "scheme", &["http", "https"])?;
            if row["type"] == "proxy" && row["enabled"] == true {
                let raw = route["target"].as_str().ok_or("missing location target")?;
                let (host, path) = raw.split_at(raw.find('/').unwrap_or(raw.len()));
                if !name(host, false)
                    || !path.is_empty() && !allowed_path(path)
                    || !route["port"]
                        .as_u64()
                        .or_else(|| route["port"].as_str()?.parse().ok())
                        .is_some_and(|p| (1..=65535).contains(&p))
                {
                    return Err("invalid location destination".into());
                }
            }
            for id in crate::filters::ids(route)? {
                get(self.db, "filters", id)?;
            }
            let access = &route["access"];
            if access.is_null() {
                if ["npm_access_list_id", "access_list_id"]
                    .iter()
                    .any(|&k| !route[k].is_null() && route[k] != 0 && route[k] != "0")
                {
                    return Err("unresolved access list".into());
                }
                continue;
            }
            if access == &json!({"blocked":true}) {
                continue;
            }
            for (k, v) in access.as_object().ok_or("invalid location access")? {
                if !matches!(
                    k.as_str(),
                    "login"
                        | "user_list_ids"
                        | "allow_ids"
                        | "deny_ids"
                        | "logic"
                        | "default_rule"
                        | "conflict"
                        | "forward_auth"
                        | "bypass_ids"
                        | "otp_bypass_ids"
                        | "api_acl_id"
                ) {
                    return Err("unexpected location field".into());
                }
                field(k, v)?;
            }
            policy_options(access)?;
            if !matches!(access["login"].as_str(), Some("none" | "basic"))
                || (access["login"] == "basic")
                    != access["user_list_ids"]
                        .as_array()
                        .is_some_and(|ids| !ids.is_empty())
                || ["bypass_ids", "otp_bypass_ids"]
                    .iter()
                    .any(|&k| access.get(k).is_some_and(|v| v != &json!([])))
            {
                return Err("invalid location authentication".into());
            }
            self.validate_refs(access)?;
            if access
                .get("api_acl_id")
                .is_some_and(|v| v.as_i64().is_none_or(|n| n < 1))
            {
                return Err("invalid location ACL reference".into());
            }
            if let Some(n) = access["api_acl_id"].as_i64()
                && acl_policy(&get(self.db, "api_acls", n)?) != *access
            {
                return Err("location ACL changed".into());
            }
            for (k, kind) in [
                ("allow_ids", "lists"),
                ("deny_ids", "lists"),
                ("user_list_ids", "user_lists"),
            ] {
                if let Some(refs) = access[k].as_array().filter(|v| !v.is_empty()) {
                    let lists = all(self.db, kind)?;
                    let by_id = lists
                        .iter()
                        .map(|list| Ok((id(list)?, list)))
                        .collect::<Result<HashMap<_, _>>>()?;
                    let mut visited = HashSet::new();
                    for entry in refs {
                        let list = by_id
                            .get(&entry.as_i64().ok_or("missing list")?)
                            .ok_or("missing list")?;
                        tree(list, &by_id, &mut HashSet::new(), &mut visited, true)?;
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn import_tls(&self, kind: &str, row: &Value, retained: bool) -> Result<()> {
        if row["npm_certificate_id"].is_null() {
            return Ok(());
        }
        let cf = kind == "hosts" && row["cloudflare_only"] == true;
        if cf && row["certificate_id"].is_null() {
            return Ok(());
        }
        let n = row["certificate_id"]
            .as_i64()
            .ok_or("import requires certificate assignment")?;
        let cert = get(self.db, "certificates", n)?;
        // A renewal attempt changes the order state, not the live TLS identity.
        // Never allow an unready certificate on initial review or reassignment.
        // The installed key, fingerprint, validity and names are checked below.
        if cert["status"] != "ready" && !(retained && certificates::active(&cert)) {
            return Err("certificate is not ready".into());
        }
        let mut names = if kind == "hosts" {
            row["domains"]
                .as_array()
                .ok_or("missing domains")?
                .iter()
                .filter_map(Value::as_str)
                .map(|s| s.split('/').next().unwrap_or("").to_ascii_lowercase())
                .collect::<Vec<_>>()
        } else {
            row["auth_domain"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .into_iter()
                .collect()
        };
        if cf || names.is_empty() || kind == "streams" && row.get("auth_certificate_id").is_some() {
            names = serde_json::from_value(cert["domains"].clone())?;
        }
        live_certs::pair(self.dir, &cert, &names)?;
        Ok(())
    }

    pub(super) fn validate_resource(&self, kind: &str, row: &Value, old: &Value) -> Result<()> {
        for (k, v) in row.as_object().ok_or("invalid resource")? {
            if fields::keys(kind).contains(&k.as_str()) {
                field(k, v)?;
            }
        }
        choice(row, "login", &["none", "basic", "gui", "gui_totp", "totp"])?;
        choice(
            row,
            "access_log_url",
            &["disabled", "domain", "sanitized", "allowlist"],
        )?;
        if let Some(paths) = row["access_log_paths"].as_array()
            && (paths.len() > 64
                || !paths.iter().all(|p| {
                    p.as_str()
                        .is_some_and(|s| s.len() <= 256 && allowed_path(s))
                }))
        {
            return Err("invalid log path".into());
        }
        policy_options(row)?;
        if [
            "user_ids",
            "group_ids",
            "totp_user_ids",
            "basic_credentials",
        ]
        .iter()
        .any(|&k| row.get(k).is_some())
        {
            return Err("replace legacy assignments with local lists".into());
        }
        if row["enabled"] == true {
            if row["login"] == "totp" && row["totp_keys"].as_array().is_none_or(Vec::is_empty) {
                return Err("add a TOTP key first".into());
            }
            if row["migration_blocked"] == true {
                return Err("review the imported service first".into());
            }
            let retained = old["migration_blocked"] != true
                && old["certificate_id"].is_i64()
                && old["certificate_id"] == row["certificate_id"];
            self.import_tls(kind, row, retained)?;
        }
        if kind == "streams" {
            if row["stream_tls"] == true
                && row["enabled"] == true
                && (row["tcp"] != true || row["certificate_id"].as_i64().is_none_or(|n| n <= 0))
            {
                return Err("select a TCP certificate for TLS termination".into());
            }
            for key in ["connection_limit", "client_connection_limit"] {
                range(row, key, 1, 352)?;
            }
            range(row, "timeout", 5, 3600)?;
            choice(row, "connection_mode", &["restricted", "unrestricted"])?;
            range(row, "incoming_port", 1, 65535)?;
            range(row, "port", 1, 65535)?;
            if row["enabled"] == true
                && (row["tcp"] != true && row["udp"] != true
                    || row["incoming_port"].is_null()
                    || row["port"].is_null()
                    || !row["target"].as_str().is_some_and(|s| name(s, false)))
            {
                return Err("invalid stream ports or destination".into());
            }
            return Ok(());
        }
        if !matches!(
            row["type"].as_str(),
            Some("management" | "dead" | "redirect" | "proxy")
        ) {
            return Err("unknown host type".into());
        }
        let domains = row["domains"]
            .as_array()
            .filter(|a| !a.is_empty())
            .ok_or("missing source")?;
        for entry in domains {
            let source = entry.as_str().ok_or("missing domain")?;
            let (domain, path) = source.split_at(source.find('/').unwrap_or(source.len()));
            if !name(domain, true) || !path.is_empty() && !allowed_path(path) {
                return Err("invalid domain or folder".into());
            }
        }
        if row["type"] == "management"
            && (domains.len() != 1
                || domains[0].as_str().unwrap_or("").contains(['*', '/'])
                || row["manager_ids"].as_array().is_some_and(|v| !v.is_empty())
                || row["locations"].as_array().is_some_and(|v| !v.is_empty())
                || row["advanced"]
                    .as_str()
                    .is_some_and(|s| !s.trim().is_empty()))
        {
            return Err("invalid management console host".into());
        }
        crate::filters::code(row)?;
        if !crate::filters::ids(row)?.is_empty() && row["type"] == "management" {
            return Err("cannot filter the management console".into());
        }
        self.locations(row)?;
        let settings = get(self.db, "settings", 1)?;
        crate::routes::validate_tuning(row, old)?;
        crate::routes::live::check_keepalive(row, &settings)?;
        crate::routes::pages(row, &settings)?;
        if row["acme_passthrough"] == true {
            range(row, "acme_port", 1, 65535)?;
        }
        if row["type"] == "proxy" {
            choice(row, "scheme", &["http", "https"])?;
            choice(row, "upstream_http_version", &["1.1", "2", "3"])?;
            if matches!(row["upstream_http_version"].as_str(), Some("2" | "3"))
                && !upstream_tls(row)
            {
                return Err("upstream HTTP/2 or HTTP/3 requires TLS".into());
            }
            for key in ["upstream_host", "upstream_tls_name"] {
                if row[key]
                    .as_str()
                    .is_some_and(|s| !s.is_empty() && !name(s, false))
                {
                    return Err("invalid upstream hostname".into());
                }
            }
            if let Some(pem) = row["upstream_ca_pem"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
            {
                live_certs::ca_bundle(pem.as_bytes())?;
            }
            if row["scheme"] == "https" {
                crate::routes::upstream_verification(row)?;
            }
            if row["maintenance_enabled"] == true
                && std::iter::once(row)
                    .chain(row["locations"].as_array().into_iter().flatten())
                    .any(|loc| {
                        loc["advanced"].as_str().is_some_and(|raw| {
                            raw.lines()
                                .any(|line| !line.split('#').next().unwrap_or("").trim().is_empty())
                        })
                    })
            {
                return Err("remove custom directives before enabling maintenance".into());
            }
            for mode in ["maintenance", "offline"] {
                let action = &row[format!("{mode}_action")];
                choice(
                    row,
                    &format!("{mode}_action"),
                    &["neutral", "html", "target"],
                )?;
                if action == "target" {
                    range(row, &format!("{mode}_port"), 1, 65535)?;
                    let port = row[format!("{mode}_port")]
                        .as_i64()
                        .ok_or("alternative port required")?;
                    let target = row[format!("{mode}_target")]
                        .as_str()
                        .ok_or("missing alternative")?;
                    if std::iter::once(row)
                        .chain(row["locations"].as_array().into_iter().flatten())
                        .any(|dest| {
                            dest["port"] == port
                                && dest["target"]
                                    .as_str()
                                    .and_then(|s| s.split('/').next())
                                    .is_some_and(|s| s.eq_ignore_ascii_case(target))
                        })
                    {
                        return Err("select a different alternative destination".into());
                    }
                    choice(row, &format!("{mode}_scheme"), &["http", "https"])?;
                    if !row[format!("{mode}_target")]
                        .as_str()
                        .is_some_and(|s| name(s, false))
                    {
                        return Err("invalid availability destination".into());
                    }
                }
                if action == "html"
                    && row[format!("{mode}_html")]
                        .as_str()
                        .is_none_or(|s| s.trim().is_empty())
                {
                    return Err("availability HTML required".into());
                }
            }
        }
        Ok(())
    }

    pub(super) fn validate_settings(&self, row: &mut Value) -> Result<()> {
        for (k, min, max) in [
            ("login_delay", 2, 60),
            ("session_hours", 1, 24),
            ("remember_days", 1, 90),
            ("api_token_days", 1, 30),
            ("retention", 1, 365),
            ("log_limit_gib", 1, 1024),
            ("log_interval", 1, 60),
            ("dns_grace", 0, 86400),
            ("proxy_dns_grace", 0, 86400),
            ("worker_count", 1, 8),
        ] {
            range(row, k, min, max)?;
        }
        crate::feeds::validate_resolvers(row)?;
        choice(row, "worker_mode", &["balanced", "low_memory", "custom"])?;
        choice(row, "blocked_response", &["444", "403"])?;
        choice(
            row,
            "default_site",
            &["block", "444", "403", "404", "welcome", "redirect", "html"],
        )?;
        choice(row, "geoip_source", &["dbip", "ipdeny", "mmdb", "paused"])?;
        if let Some(mode) = row.get("landlock_mode")
            && mode != "strict"
        {
            return Err("isolation is enforced by this container".into());
        }
        row["stream_check_interval"] = json!(stream_interval(row)?);
        for rule in row["trusted_proxies"].as_array().into_iter().flatten() {
            if !rule.as_str().is_some_and(address_entry) {
                return Err("invalid trusted proxy".into());
            }
        }
        if row["geoip_source"] == "mmdb"
            && let Some(s) = row["geoip_url"].as_str().filter(|s| !s.is_empty())
        {
            feed_url(&s.replace("{YYYY-MM}", "2026-01"))?;
        }
        if !row["timezone"].as_str().is_some_and(|s| {
            include_str!("../bin/ysnp-management/zones.txt")
                .lines()
                .any(|z| s == z)
        }) {
            return Err("invalid IANA time zone".into());
        }
        let domain = row["management_domain"].as_str().unwrap_or("");
        if !domain.is_empty() && !name(domain, false) {
            return Err("management hostname required".into());
        }
        if let Some(n) = row["management_certificate_id"].as_i64() {
            if domain.is_empty() {
                return Err("management certificate needs its hostname".into());
            }
            let cert = get(self.db, "certificates", n)?;
            live_certs::pair(self.dir, &cert, &[domain.into()])?;
        }
        if let Some(terms) = row["access_log_redact_terms"].as_array()
            && (terms.len() > 32
                || terms.iter().any(|s| {
                    s.as_str().is_none_or(|s| {
                        !(1..=64).contains(&s.len())
                            || s.bytes()
                                .any(|c| !c.is_ascii_alphanumeric() && !b"-_.".contains(&c))
                    })
                }))
        {
            return Err("invalid redaction markers".into());
        }
        crate::routes::pages(&json!({}), row)?;
        Ok(())
    }
}

use super::*;

pub fn defaults(kind: &str) -> Value {
    match kind {
        "filters" => json!({"filter_default":"allow","filter_rules":[]}),
        "hosts" => {
            json!({"type":"proxy","enabled":true,"scheme":"http","port":80,"force_ssl":true,"upstream_verify":true,
            "upstream_http_version":"1.1","http2":true,"http3":true,"websockets":true,"block_exploits":true,"certificate_id":"auto",
            "proxy_redirect":false,"proxy_buffering":false,"proxy_request_buffering":false,"upstream_keepalive":false,
            "acme_port":80,"redirect_code":301,"login":"none","persist_access_log":true,"access_log_url":"sanitized","error_page_mode":"inherit",
            "offline_action":"neutral","offline_scheme":"http","offline_port":80,"maintenance_action":"neutral","maintenance_scheme":"http","maintenance_port":80,
            "default_rule":"allow","conflict":"deny","logic":"and","locations":[],"tuning":{
                "proxy_connect_timeout":{"enabled":true,"value":"5s"},"proxy_read_timeout":{"enabled":true,"value":"3600s"},
                "proxy_send_timeout":{"enabled":true,"value":"30s"},"send_timeout":{"enabled":true,"value":"30s"},
                "client_body_buffer_size":{"enabled":false,"value":crate::routes::DEFAULT_BODY_BUFFER},"client_max_body_size":{"enabled":true,"value":"100m"}}})
        }
        "streams" => {
            json!({"enabled":true,"tcp":true,"udp":false,"login":"none","connection_mode":"restricted","timeout":30,"http3":true,
            "persist_access_log":true,"auth_certificate_id":"auto",
            "connection_limit":112,"client_connection_limit":32,"default_rule":"allow","conflict":"deny","logic":"and","access_log_url":"sanitized"})
        }
        "users" | "members" => json!({"enabled":true,"totp_required":false}),
        "user_lists" => json!({"enabled":true,"type":"local"}),
        "lists" => {
            json!({"enabled":true,"type":"addresses","interval":21600,"format":"plain","entries":[]})
        }
        "locks" => json!({"scope":"global","type":"hard"}),
        "settings" => {
            json!({"vl_auth":"none","vl_enabled":false,"vl_send":true,"vl_read":false,"vl_local":true,"vl_verify":true,"vl_access_allow":true,"vl_access_blocked":true,"vl_default":true,"vl_tls_rejected":true,"vl_errors":true,"vl_login_logs":true,"vl_audit":true,"vl_acme":true,"vl_management":true,"vl_public":true,"vl_relay":true,"timezone":"Europe/Vienna","worker_mode":"balanced","worker_count":2,"quic_gso":false,"tls_session_cache":false,
            "monitoring_enabled":true,"native_metrics":true,"log_interval":30,"stream_check_interval":3,"default_site":"block","error_page_mode":"neutral",
            "blocked_response":"444","login_delay":5,"admin_remember":false,"session_hours":12,"remember_days":30,"api_token_days":7,
            "retention":30,"log_limit_gib":5,"dns_grace":crate::feeds::DNS_GRACE,"proxy_dns_grace":crate::feeds::DNS_GRACE,
            "dns_servers":crate::feeds::DNS_SERVERS,"geoip_source":"dbip"})
        }
        _ => json!({}),
    }
}

pub fn public(kind: &str, row: &Value, admin: bool) -> Value {
    let mut result = json!({"id":row["id"]});
    for &k in fields::keys(kind) {
        if !fields::visible(k, admin) {
            continue;
        }
        if let Some(value) = row.get(k) {
            result[k] = value.clone();
        }
    }
    if kind == "hosts" && row["type"] == "proxy" {
        for (key, value) in crate::routes::buffering(row) {
            if fields::visible(&key, admin) {
                result[key] = json!(value);
            }
        }
    }
    for k in [
        "npm_origin",
        "migration_blocked",
        "npm_certificate_id",
        "npm_reset_required",
    ] {
        if let Some(v) = row.get(k) {
            result[k] = v.clone();
        }
    }
    if matches!(kind, "users" | "members") {
        result["enrolled"] = json!(row["totp_secret"].as_str().is_some_and(|s| !s.is_empty()));
    }
    if resource(kind) {
        result["keys"] = Value::Array(
            row["totp_keys"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|k| k["name"].clone())
                .collect(),
        );
    }
    result
}
fn item(kind: &str, row: &Value) -> Value {
    let mut out = json!({"id":row["id"],"revision":digest(row)});
    for k in [
        "name",
        "type",
        "username",
        "list_id",
        "enabled",
        "domains",
        "tcp",
        "udp",
        "incoming_port",
        "auth_domain",
        "target",
        "port",
        "login",
        "admin",
        "totp_required",
        "force_change",
        "migration_blocked",
        "npm_origin",
        "npm_reset_required",
        "certificate_id",
        "scope",
        "rule",
        "expires_at",
        "connection_mode",
        "maintenance_enabled",
        "http2",
        "http3",
        "proxy_request_buffering",
    ] {
        if let Some(v) = row.get(k) {
            out[k] = v.clone();
        }
    }
    if kind == "hosts" {
        out["https_enabled"] = json!(https_enabled(row));
    }
    if kind == "lists" {
        out["count"] = json!(row["entries"].as_array().map_or(0, Vec::len));
    }
    out
}

fn choices(db: &Connection, kind: &str) -> Result<Value> {
    let mut rows = Vec::new();
    for row in all(db, kind)? {
        if kind == "certificates" && row["status"] != "ready" {
            continue;
        }
        let name = if kind == "users" {
            &row["username"]
        } else {
            &row["name"]
        };
        rows.push(json!({"id":row["id"],"name":name,"type":row["type"],"enabled":row["enabled"]}));
    }
    Ok(Value::Array(rows))
}

fn versions(db: &Connection, key: &Secrets, kind: &str, row: &Value) -> Result<Value> {
    let n = id(row)?;
    let mut query = db.prepare("SELECT id,json_extract(payload,'$.at'),json_extract(payload,'$.snapshot') FROM records WHERE kind='revisions' AND json_extract(payload,'$.scope')=? ORDER BY id DESC LIMIT 10")?;
    let mut items = query.query([format!("{kind}:{n}")])?;
    let mut versions = Vec::new();
    while let Some(item) = items.next()? {
        let encrypted: String = item.get(2)?;
        let prior = key
            .decrypt(&encrypted)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
        let Some(prior) = prior.filter(|old| old["id"] == n) else {
            // Do not make the current settings inaccessible if a historic
            // snapshot is damaged. It cannot be offered for rollback.
            continue;
        };
        // Include only fields the current editor is allowed to display.
        // TOTP secrets, imported credentials and metadata stay in the worker.
        let mut changes = serde_json::Map::new();
        for &field in fields::keys(kind) {
            if prior[field] != row[field] {
                changes.insert(field.into(), prior[field].clone());
            }
        }
        versions.push(
            json!({"id":item.get::<_,i64>(0)?,"at":item.get::<_,i64>(1)?,"previous":changes}),
        );
    }
    Ok(Value::Array(versions))
}

pub fn view(
    dir: &Path,
    actor: &str,
    kind: &str,
    selected: Option<i64>,
    parent: Option<i64>,
    writable: bool,
) -> Result<Value> {
    crate::store::verified_secrets(dir, |db, key| {
        records(db, key, actor, kind, selected, parent, writable)
    })
}

fn records(
    db: &Connection,
    key: &Secrets,
    actor: &str,
    kind: &str,
    selected: Option<i64>,
    parent: Option<i64>,
    writable: bool,
) -> Result<Value> {
    let user = managed::actor(db, actor)?;
    let admin = administrator(&user);
    if !KINDS.contains(&kind) || !admin && !resource(kind) && kind != "locks" {
        return Err("access denied".into());
    }
    let mut view = json!({"kind":kind,"writable":writable,"admin":admin,"actor":user["id"]});
    if kind == "members"
        && let Some(n) = parent
    {
        let list = get(db, "user_lists", n)?;
        if list["type"] != "local" {
            return Err("retired list".into());
        }
        view["parent"] = item("user_lists", &list);
    }
    if let Some(n) = selected {
        if admin && kind == "hosts" {
            let settings = get(db, "settings", 1)?;
            view["custom_http"] = json!(settings["advanced_http"].as_str().is_some_and(|s| {
                s.lines()
                    .map(str::trim)
                    .any(|line| !line.is_empty() && !line.starts_with('#'))
            }));
        }
        let record = if n == 0 {
            if !admin || kind == "settings" {
                return Err("cannot create record".into());
            }
            let mut row = defaults(kind);
            if kind == "members" {
                row["list_id"] = json!(parent);
            }
            row
        } else {
            let row = get(db, kind, n)?;
            if !permitted(db, &user, kind, &row) {
                return Err("not assigned".into());
            }
            view["revision"] = json!(digest(&row));
            let mut record = public(kind, &row, admin);
            if kind == "hosts" && row.get("hsts").is_none() {
                record["hsts"] = json!(default_hsts(&row));
            }
            if kind == "user_lists" && admin {
                view["members"] = Value::Array(
                    all(db, "members")?
                        .into_iter()
                        .filter(|m| m["list_id"] == n)
                        .map(|m| item("members", &m))
                        .collect(),
                );
            }
            if kind == "hosts" {
                let locations = row["locations"]
                    .as_array()
                    .map(Vec::as_slice)
                    .unwrap_or_default();
                view["location_basic"] =
                    json!(locations.iter().any(|r| r["access"]["login"] == "basic"));
                view["location_tls"] = json!(locations.iter().all(|r| r["scheme"] == "https"));
            }
            // Legacy streams and NPM imports without a mode admit new flows
            // for the whole grant. Show that actual default so a deliberate
            // switch to restricted is submitted by the change-only form.
            if kind == "streams" && row["connection_mode"].is_null() {
                record["connection_mode"] = json!("unrestricted");
            }
            if kind == "streams" && admin && row.get("auth_certificate_id").is_none() {
                // Older streams used one field for the sign-in page and TCP.
                record["auth_certificate_id"] = if browser_login(&row) {
                    row["certificate_id"].clone()
                } else {
                    json!("auto")
                };
            }
            if kind == "streams" && admin && row["stream_tls"] != true {
                // Starting TCP termination always requires a fresh selection.
                record["certificate_id"] = Value::Null;
            }
            if kind == "lists" && row["type"] == "feed" {
                view["source"] = crate::feeds::status(db, &crate::feeds::key(&row)?)?;
            }
            if kind == "settings" {
                if admin && row["startup_recovery"] == "http" {
                    let history = versions(db, key, kind, &row)?;
                    view["startup_http"] = history[0]["previous"]["advanced_http"].clone();
                }
                if record.get("geoip_source").is_none() {
                    record["geoip_source"] =
                        json!(crate::feeds::source(db, Path::new("/data"), &row)?);
                }
                view["country"] = crate::feeds::status(db, "geoip")?;
                view["edge"] = crate::feeds::status(db, "cloudflare")?;
            }
            if kind == "settings" {
                let mut initial = defaults(kind);
                initial
                    .as_object_mut()
                    .unwrap()
                    .extend(record.as_object().unwrap().clone());
                record = initial;
            }
            if kind == "lists"
                && matches!(
                    record["type"].as_str(),
                    Some("ip" | "network" | "mixed" | "dns")
                )
            {
                record["type"] = json!("addresses");
            }
            if resource(kind) {
                let scope = format!("{kind}:{n}");
                view["locks"] = Value::Array(
                    all(db, "locks")?
                        .iter()
                        .filter(|rule| rule["scope"] == scope)
                        .map(|rule| item("locks", rule))
                        .collect(),
                );
            }
            if resource(kind) && admin {
                view["startup_recovery"] = row["startup_recovery"].clone();
                view["revisions"] = versions(db, key, kind, &row)?;
            }
            record
        };
        if kind == "hosts" {
            view["filters"] = choices(db, "filters")?;
        }
        if kind == "filters" && n > 0 {
            view["hits"] = crate::filters::counts(db, n)?;
        }
        view["record"] = record;
        if resource(kind) || matches!(kind, "lists" | "settings") {
            view["lists"] = choices(db, "lists")?;
        }
        if resource(kind) || kind == "members" {
            view["user_lists"] = choices(db, "user_lists")?;
        }
        if admin && (resource(kind) || kind == "settings") {
            view["certificates"] = choices(db, "certificates")?;
        }
        if admin && resource(kind) {
            view["users"] = choices(db, "users")?;
        }
        if admin && kind == "locks" {
            view["hosts"] = choices(db, "hosts")?;
            view["streams"] = choices(db, "streams")?;
        }
    } else {
        let mut rows = Vec::new();
        let counts = if kind == "user_lists" {
            let mut counts = std::collections::BTreeMap::new();
            for member in all(db, "members")? {
                if let Some(n) = member["list_id"].as_i64() {
                    *counts.entry(n).or_insert(0usize) += 1;
                }
            }
            counts
        } else {
            Default::default()
        };
        for row in all(db, kind)? {
            if !permitted(db, &user, kind, &row)
                || kind == "members" && parent.is_some_and(|n| row["list_id"] != n)
            {
                continue;
            }
            let mut summary = item(kind, &row);
            if kind == "filters" {
                summary["count"] = json!(row["filter_rules"].as_array().map_or(0, Vec::len));
                summary["hits"] = crate::filters::counts(db, id(&row)?)?["total"].take();
                summary["filter_default"] = row["filter_default"].clone();
            }
            if admin && resource(kind) && row.get("startup_recovery").is_some() {
                summary["startup_recovery"] = row["startup_recovery"].clone();
            }
            if kind == "lists" && row["type"] == "feed" {
                let state = crate::feeds::status(db, &crate::feeds::key(&row)?)?;
                summary["count"] = state["count"].clone();
                summary["source_status"] = state["status"].clone();
            }
            if kind == "user_lists" {
                summary["count"] = json!(counts.get(&id(&row)?).copied().unwrap_or(0));
            }
            rows.push(summary);
        }
        view["rows"] = Value::Array(rows);
    }
    Ok(view)
}

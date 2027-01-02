use super::*;
const TEXT: &[&str] = &[
    "connection_mode",
    "error_page_mode",
    "offline_action",
    "offline_scheme",
    "offline_target",
    "maintenance_action",
    "maintenance_scheme",
    "maintenance_target",
    "name",
    "type",
    "scheme",
    "upstream_http_version",
    "upstream_tls_name",
    "target",
    "redirect_url",
    "auth_domain",
    "login",
    "default_rule",
    "conflict",
    "logic",
    "path",
];
const NUM: &[&str] = &[
    "filter_code",
    "offline_port",
    "maintenance_port",
    "port",
    "acme_port",
    "incoming_port",
    "timeout",
    "connection_limit",
    "client_connection_limit",
    "redirect_code",
    "certificate_id",
    "auth_certificate_id",
];
const FLAGS: &[&str] = &[
    "upstream_verify",
    "maintenance_enabled",
    "enabled",
    "proxy_redirect",
    "proxy_buffering",
    "proxy_request_buffering",
    "acme_passthrough",
    "tcp",
    "udp",
    "stream_tls",
    "websockets",
    "cache",
    "block_exploits",
    "forward_auth",
    "force_ssl",
    "http2",
    "http3",
    "hsts",
    "hsts_subdomains",
    "preserve_path",
    "cloudflare_only",
];
const IDS: &[&str] = &[
    "filter_ids",
    "allow_ids",
    "deny_ids",
    "bypass_ids",
    "otp_bypass_ids",
    "user_list_ids",
    "manager_ids",
];
const OTHER: &[&str] = &[
    "domains",
    "locations",
    "offline_html",
    "maintenance_html",
    "error_html",
    "upstream_ca_pem",
];
const COMMON: &[(&str, &str)] = &[
    ("domain_names", "domains"),
    ("certificate_id", "certificate_id"),
    ("ssl_forced", "force_ssl"),
    ("hsts_enabled", "hsts"),
    ("hsts_subdomains", "hsts_subdomains"),
    ("http2_support", "http2"),
    ("block_exploits", "block_exploits"),
    ("enabled", "enabled"),
];
const LOCATION: &[(&str, &str)] = &[
    ("forward_host", "target"),
    ("forward_port", "port"),
    ("forward_scheme", "scheme"),
];

fn mapping(ty: &str) -> Vec<(&'static str, &'static str)> {
    let mut keys = COMMON.to_vec();
    match ty {
        "proxy" => {
            keys.extend_from_slice(LOCATION);
            keys.extend([
                ("allow_websocket_upgrade", "websockets"),
                ("caching_enabled", "cache"),
            ]);
        }
        "redirect" => keys.extend([
            ("forward_http_code", "redirect_code"),
            ("preserve_path", "preserve_path"),
        ]),
        "stream" => {
            keys = vec![
                ("incoming_port", "incoming_port"),
                ("forwarding_host", "target"),
                ("forwarding_port", "port"),
                ("tcp_forwarding", "tcp"),
                ("udp_forwarding", "udp"),
                ("certificate_id", "certificate_id"),
                ("enabled", "enabled"),
            ]
        }
        _ => (),
    }
    keys
}
fn validate(attrs: &Value, kind: &str, current: &Value, admin: bool) -> Result<()> {
    let ty = attrs.get("type").unwrap_or(&current["type"]);
    for (field, v) in attrs.as_object().ok_or("missing attributes")? {
        let k = field.as_str();
        if k.starts_with("offline_")
            || k.starts_with("maintenance_")
            || k == "upstream_http_version"
            || crate::routes::BUFFER_FLAGS.contains(&k)
        {
            require(kind == "hosts" && ty == "proxy", 422)?;
        }
        if k.starts_with("error_") {
            require(
                kind == "hosts" && matches!(ty.as_str(), Some("proxy" | "redirect" | "dead")),
                422,
            )?;
        }
        if k == "connection_mode" {
            require(kind == "streams", 422)?;
        }
        let valid = match k {
            "upstream_ca_pem" => v.as_str().is_some_and(|s| s.len() <= 65536),
            "offline_html" | "maintenance_html" | "error_html" => {
                v.as_str().is_some_and(|s| s.len() <= 262144)
            }
            "domains" => v.as_array().is_some_and(|a| a.iter().all(Value::is_string)),
            "locations" => {
                kind == "hosts"
                    && admin
                    && v.as_array().is_some_and(|loc| {
                        loc.iter().all(|l| {
                            l.as_object().is_some_and(|o| o.len() == 4)
                                && l["port"].is_i64()
                                && ["scheme", "target", "path"]
                                    .iter()
                                    .all(|&k| l[k].is_string())
                        })
                    })
            }
            "auth_certificate_id" => {
                kind == "streams" && admin && (v.is_i64() || v.is_null() || v == "auto")
            }
            _ if NUM.contains(&k) => v.is_i64() || k == "certificate_id" && v.is_null(),
            _ if FLAGS.contains(&k) => v.is_boolean(),
            _ if TEXT.contains(&k) => v.as_str().is_some_and(|s| s.len() <= 2048),
            _ if IDS.contains(&k) => v
                .as_array()
                .is_some_and(|a| a.iter().all(|n| n.as_i64().is_some_and(|n| n > 0))),
            _ => false,
        };
        require(valid, 422)?;
    }
    if attrs.get("locations").is_some()
        && current["locations"].as_array().is_some_and(|a| {
            a.iter().any(|r| {
                !r["access"].is_null()
                    || r["filter_ids"].as_array().is_some_and(|v| !v.is_empty())
                    || r["advanced"].as_str().is_some_and(|s| !s.is_empty())
            })
        })
    {
        return fail(422);
    }
    Ok(())
}
fn npm(input: &Value, ty: &str, old: &Value) -> Result<Value> {
    let keys = mapping(ty);
    let mut out = json!({});
    for (k, v) in input.as_object().ok_or("invalid input")? {
        match k.as_str() {
            "meta" => require(v == &json!({}), 422)?,
            "advanced_config" => require(v == "", 422)?,
            "trust_forwarded_proto" => require(v == false, 422)?,
            "access_list_id" => require(v == 0, 422)?,
            "forward_scheme" | "forward_domain_name" if ty == "redirect" => (),
            "locations" if ty == "proxy" => {
                let mut locations = Vec::new();
                for route in v.as_array().ok_or("expected location array")? {
                    only(
                        route,
                        &[
                            "forward_host",
                            "forward_port",
                            "forward_scheme",
                            "path",
                            "advanced_config",
                        ],
                    )?;
                    require(route.get("advanced_config").is_none_or(|v| v == ""), 422)?;
                    let mut item = json!({"path":route["path"]});
                    for &(from, to) in LOCATION {
                        item[to] = route[from].clone();
                    }
                    locations.push(item);
                }
                out[k] = Value::Array(locations);
            }
            _ => {
                let (_, to) = keys
                    .iter()
                    .find(|(from, _)| *from == k)
                    .ok_or("unknown NPM field")?;
                out[*to] = if k == "certificate_id" && v == 0 {
                    Value::Null
                } else {
                    v.clone()
                };
            }
        }
    }
    if ty == "redirect" {
        let (scheme, dest) = old["redirect_url"]
            .as_str()
            .and_then(|s| s.split_once("://"))
            .unwrap_or(("auto", ""));
        let scheme = input
            .get("forward_scheme")
            .map(|v| v.as_str().unwrap_or(""))
            .unwrap_or(scheme);
        let dest = input
            .get("forward_domain_name")
            .map(|v| v.as_str().unwrap_or(""))
            .unwrap_or(dest);
        require(
            matches!(scheme, "http" | "https" | "auto" | "$scheme") && !dest.is_empty(),
            422,
        )?;
        out["redirect_url"] = json!(format!(
            "{}://{dest}",
            if scheme == "auto" { "$scheme" } else { scheme }
        ));
    }
    if ty == "stream" {
        // NPM has only a TCP certificate. A partial edit must never turn a
        // legacy browser sign-in certificate into a TLS listener.
        if out.get("tcp").unwrap_or(&old["tcp"]) != true {
            out["stream_tls"] = json!(false);
        } else if let Some(cert) = out.get("certificate_id") {
            out["stream_tls"] = json!(!cert.is_null());
        }
    } else {
        out["type"] = json!(ty);
    }
    Ok(out)
}

#[test]
fn npm_stream_requires_an_explicit_tcp_certificate() -> Result<()> {
    let old = json!({"tcp":true,"login":"gui","certificate_id":7,"stream_tls":false});
    let update = npm(&json!({"forwarding_port":80}), "stream", &old)?;
    assert!(update.get("stream_tls").is_none());
    assert_eq!(
        npm(&json!({"certificate_id":8}), "stream", &old)?["stream_tls"],
        true
    );
    assert_eq!(
        npm(&json!({"certificate_id":0}), "stream", &old)?["stream_tls"],
        false
    );
    assert_eq!(
        npm(&json!({"tcp_forwarding":false}), "stream", &old)?["stream_tls"],
        false
    );
    Ok(())
}

impl Api<'_> {
    pub(super) fn present(&self, row: &Value, ty: Option<&str>) -> Result<Value> {
        let mut keys = vec!["id"];
        for list in [TEXT, NUM, FLAGS, IDS, OTHER] {
            keys.extend_from_slice(list);
        }
        let admin = self.admin();
        keys.retain(|key| management::fields::visible(key, admin));
        let mut output = pick(row, &keys);
        if let Some(locations) = output.get_mut("locations").and_then(Value::as_array_mut) {
            for loc in locations {
                *loc = pick(loc, &["scheme", "target", "path", "port"]);
            }
        }
        if row.get("type").is_some() {
            let secure = management::https_enabled(row);
            output["http3"] = json!(secure && row["http3"] != false);
            output["http2"] = json!(secure && (output["http3"] == true || row["http2"] != false));
        } else if ty.is_none() {
            output["connection_mode"] =
                json!(row["connection_mode"].as_str().unwrap_or("unrestricted"));
            output["http3"] = json!(row["http3"] != false);
        }
        let Some(ty) = ty else {
            if row["type"] == "proxy" {
                output["upstream_http_version"] =
                    json!(row["upstream_http_version"].as_str().unwrap_or("1.1"));
                for (key, value) in crate::routes::buffering(row) {
                    if management::fields::visible(&key, admin) {
                        output[key] = json!(value);
                    }
                }
            }
            return Ok(output);
        };
        let mut result = json!({"id":row["id"],"meta":{}});
        for (k, source) in mapping(ty) {
            if let Some(v) = output.get(source) {
                result[k] = v.clone();
            }
        }
        if result["certificate_id"].is_null() || ty == "stream" && row["stream_tls"] != true {
            result["certificate_id"] = json!(0);
        }
        if ty == "proxy" {
            result["access_list_id"] = json!(self.acl_id(row));
            // Compatibility locations use the raw ACL to translate IDs. Check
            // visibility before accessing the unprojected records.
            if !management::fields::visible("locations", admin) {
                return Ok(result);
            }
            let mut locations = Vec::new();
            for loc in row["locations"].as_array().into_iter().flatten() {
                let mut item = json!({"path":loc["path"]});
                for &(target, source) in LOCATION {
                    if let Some(v) = loc.get(source) {
                        item[target] = v.clone();
                    }
                }
                if !loc["access"].is_null() {
                    let n = self.acl_id(&loc["access"]);
                    if n > 0 {
                        item["access_list_id"] = json!(n);
                    } else {
                        item["access_managed_externally"] = json!(true);
                    }
                }
                locations.push(item);
            }
            result["locations"] = Value::Array(locations);
        } else if ty == "redirect" {
            let (scheme, dest) = row["redirect_url"]
                .as_str()
                .and_then(|s| s.split_once("://"))
                .ok_or("invalid redirect")?;
            result["forward_scheme"] = json!(if scheme == "$scheme" { "auto" } else { scheme });
            result["forward_domain_name"] = json!(dest);
        }
        Ok(result)
    }

    pub(super) fn resources(
        &self,
        profile: &str,
        collection: &str,
        tail: &[&str],
    ) -> Result<Value> {
        let kind = if collection == "streams" {
            "streams"
        } else {
            "hosts"
        };
        let ty = match (profile, collection) {
            ("v1", "hosts" | "streams") => None,
            ("nginx", "proxy-hosts") => Some("proxy"),
            ("nginx", "redirection-hosts") => Some("redirect"),
            ("nginx", "dead-hosts") => Some("dead"),
            ("nginx", "streams") => Some("stream"),
            _ => return fail(404),
        };
        let n = parse_id(tail.first())?;
        let req = self.request;
        let fits = |row: &Value| kind == "streams" || ty.is_none_or(|t| row["type"] == t);
        let old = if let Some(n) = n {
            let row = self.ctx.require(kind, n).map_err(|_| Status(404))?;
            require(fits(&row), 404)?;
            row
        } else {
            Value::Null
        };
        if let Some(action) = tail.get(1) {
            require(matches!(*action, "enable" | "disable"), 404)?;
            require(req.post(), 405)?;
            self.confirm(false)?;
            self.put(kind, json!({"id":n,"enabled":*action=="enable"}))?;
            return Ok(json!(true));
        }
        if req.get() {
            if n.is_some() {
                return self.present(&old, ty);
            }
            let rows = req.filter(
                self.visible(kind)?,
                &["name", "domains", "target", "incoming_port"],
            )?;
            return Ok(Value::Array(
                rows.iter()
                    .filter(|r| fits(r))
                    .map(|r| self.present(r, ty))
                    .collect::<Result<_>>()?,
            ));
        }
        if req.delete()
            && let Some(n) = n
        {
            self.confirm(false)?;
            self.remove(kind, n, None)?;
            return Ok(json!(true));
        }
        require(if n.is_some() { req.put() } else { req.post() }, 405)?;
        let mut input = req.body()?;
        let mut acl = None;
        let mut overrides = Vec::new();
        if ty == Some("proxy") {
            let take = |v: &mut Value| -> Result<Option<i64>> {
                let Some(raw) = v
                    .as_object_mut()
                    .ok_or("object required")?
                    .remove("access_list_id")
                else {
                    return Ok(None);
                };
                let id = raw.as_i64().filter(|n| *n >= 0).ok_or("invalid ACL")?;
                Ok((id != 0).then_some(id))
            };
            acl = take(&mut input)?;
            if let Some(items) = input.get_mut("locations").and_then(Value::as_array_mut) {
                for (i, item) in items.iter_mut().enumerate() {
                    if let Some(id) = take(item)? {
                        overrides.push((i, id));
                    }
                }
            }
        }
        let mut attrs = if let Some(ty) = ty {
            npm(&input, ty, &old)?
        } else {
            input
        };
        validate(&attrs, kind, &old, self.admin())?;
        if let Some(n) = n {
            attrs["id"] = json!(n);
        } else {
            self.require_admin()?;
            if attrs.get("name").is_none() {
                attrs["name"] = json!(
                    attrs["domains"][0]
                        .as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("Stream {}", attrs["incoming_port"]))
                );
            }
            if attrs.get("enabled").is_none() {
                attrs["enabled"] = json!(ty.is_some());
            }
            if attrs.get("login").is_none() {
                attrs["login"] = json!("none");
            }
            if kind == "streams" && ty.is_none() && attrs.get("connection_mode").is_none() {
                attrs["connection_mode"] = json!("restricted");
            }
            if ty == Some("proxy") {
                attrs["forward_auth"] = json!(true);
            }
            if ty.is_none() && kind == "hosts" {
                let mut initial = pick(
                    &management::defaults("hosts"),
                    &[
                        "force_ssl",
                        "upstream_verify",
                        "upstream_http_version",
                        "http2",
                        "http3",
                        "websockets",
                        "block_exploits",
                        "proxy_redirect",
                        "proxy_buffering",
                        "proxy_request_buffering",
                        "upstream_keepalive",
                        "tuning",
                    ],
                );
                if attrs["websockets"] == false {
                    initial["tuning"]["proxy_read_timeout"]["value"] = json!("60s");
                }
                merge(&mut initial, attrs)?;
                attrs = initial;
                if attrs["certificate_id"].is_null() {
                    attrs["certificate_id"] = json!("auto");
                }
            }
        }
        if acl.is_some() || !overrides.is_empty() || management::sensitive(&old, &attrs) {
            self.confirm(false)?;
        }
        if let Some(n) = acl {
            merge(&mut attrs, self.acl_policy(n)?)?;
        }
        for (i, n) in overrides {
            attrs["locations"][i]["access"] = self.acl_policy(n)?;
        }
        let saved = self.put(kind, attrs)?;
        self.created(n);
        self.present(&saved, ty)
    }

    pub(super) fn index(&self, endpoint: &str, n: Option<i64>) -> Result<Value> {
        self.require_admin()?;
        let kind = if endpoint == "audit-log" {
            require(!crate::logbook::victoria::remote_reads(self.db())?, 503)?;
            "audit"
        } else {
            endpoint
        };
        let project = |row: &Value| -> Result<Value> {
            Ok(match endpoint {
                "user_lists" if row["type"] != "local" => {
                    json!({"id":row["id"],"name":row["name"],"type":"retired","enabled":false})
                }
                "user_lists" => pick(row, &["id", "name", "enabled", "type"]),
                "users" => pick(row, &["id", "name", "enabled", "username", "admin"]),
                "audit-log" => {
                    let scope = row["scope"].as_str().unwrap_or("");
                    let (kind, n) = scope.split_once(':').unwrap_or((scope, ""));
                    json!({"id":row["id"],"action":row["action"],"object_type":kind,"object_id":n.parse::<i64>().unwrap_or(0),"created_on":iso(row["at"].as_i64().unwrap_or_default())?})
                }
                _ => pick(row, &["id", "at", "scope", "actor", "action"]),
            })
        };
        if let Some(n) = n {
            return project(&found(self.db(), kind, n)?);
        }
        let rows = if kind == "audit" {
            managed::recent(self.db(), kind, 100)?
        } else {
            all(self.db(), kind)?
        };
        Ok(Value::Array(
            rows.iter().map(project).collect::<Result<_>>()?,
        ))
    }

    pub(super) fn lists(&self, n: Option<i64>) -> Result<Value> {
        self.require_admin()?;
        let req = self.request;
        let row = if let Some(n) = n {
            found(self.db(), "lists", n)?
        } else {
            Value::Null
        };
        let project = |row: &Value| {
            pick(
                row,
                &[
                    "id", "name", "type", "enabled", "entries", "list_ids", "format", "interval",
                    "column",
                ],
            )
        };
        if req.get() {
            if n.is_some() {
                return Ok(project(&row));
            }
            return Ok(Value::Array(
                all(self.db(), "lists")?.iter().map(project).collect(),
            ));
        }
        self.confirm(false)?;
        if let Some(n) = n {
            require(
                !all(self.db(), "api_acls")?.iter().any(|acl| {
                    acl["networks"]
                        .as_object()
                        .is_some_and(|o| o.values().any(|v| v == n))
                }),
                422,
            )?;
            if req.delete() {
                self.remove("lists", n, None)?;
                return Ok(json!(true));
            }
        }
        require(if n.is_some() { req.put() } else { req.post() }, 405)?;
        let mut attrs = req.body()?;
        only(
            &attrs,
            &[
                "name", "type", "enabled", "entries", "list_ids", "format", "interval", "column",
                "url",
            ],
        )?;
        for k in ["column", "interval"] {
            require(attrs.get(k).is_none_or(Value::is_u64), 422)?;
        }
        if let Some(n) = n {
            attrs["id"] = json!(n);
        }
        self.created(n);
        Ok(project(&self.put("lists", attrs)?))
    }
}

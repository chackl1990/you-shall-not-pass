use super::*;
const ROUTES: &[(&str, &str)] = &[
    ("/", "get"),
    ("/schema", "get"),
    ("/tokens", "get post delete"),
    ("/tokens/2fa", "post"),
    ("/users", "get post"),
    ("/users/{userID}", "get put delete"),
    ("/users/{userID}/auth", "put"),
    ("/users/{userID}/login", "post"),
    ("/version/check", "get"),
    ("/users/{userID}/permissions", "put"),
    ("/users/{userID}/2fa", "get post delete"),
    ("/users/{userID}/2fa/enable", "post"),
    ("/users/{userID}/2fa/backup-codes", "post"),
    ("/settings", "get"),
    ("/settings/{settingID}", "get put"),
    ("/logs/sources", "get"),
    ("/logs/tail", "get"),
    ("/audit-log", "get"),
    ("/audit-log/{id}", "get"),
    ("/reports/hosts", "get"),
    ("/nginx/access-lists", "get post"),
    ("/nginx/access-lists/{listID}", "get put delete"),
    ("/nginx/certificates", "get post"),
    ("/nginx/certificates/{certID}", "get delete"),
    ("/nginx/certificates/dns-providers", "get"),
    ("/nginx/certificates/validate", "post"),
    ("/nginx/certificates/test-http", "post"),
    ("/nginx/certificates/{certID}/upload", "post"),
    ("/nginx/certificates/{certID}/download", "get"),
    ("/nginx/certificates/{certID}/renew", "post"),
    ("/nginx/certificates/{certID}/revoke", "post"),
];

fn schema() -> Value {
    let mut paths = json!({});
    let mut add = |route: &str, methods: &str| {
        let mut entry = json!({});
        for method in methods.split_ascii_whitespace() {
            entry[method] = json!({"responses":{"2XX":{"description":"Success"},"default":{"description":"Error"}}});
            if method == "post" && route.starts_with("/tokens") {
                entry[method]["security"] = json!([]);
            }
        }
        if let Some((_, tail)) = route.split_once('{')
            && let Some((id, _)) = tail.split_once('}')
        {
            entry["parameters"] =
                json!([{"name":id,"in":"path","required":true,"schema":{"type":"string"}}]);
        }
        paths[route] = entry;
    };
    for &(route, methods) in ROUTES {
        add(route, methods);
    }
    for resource in ["proxy-hosts", "redirection-hosts", "dead-hosts", "streams"] {
        let key = format!("/nginx/{resource}");
        let param = if resource == "streams" {
            "streamID"
        } else {
            "hostID"
        };
        let item = format!("{key}/{{{param}}}");
        add(&key, "get post");
        add(&item, "get put delete");
        for action in ["enable", "disable"] {
            add(&format!("{item}/{action}"), "post");
        }
    }
    json!({"openapi":"3.0.3","info":{"title":"Management API compatibility routes","version":"preview"},
        "servers":[{"url":"/api"}],"security":[{"bearerAuth":[]}],
        "components":{"securitySchemes":{"bearerAuth":{"type":"http","scheme":"bearer"}}},"paths":paths})
}
fn version() -> Value {
    let revision = |key: &str| {
        std::env::var(key).ok().filter(|v| {
            v != "unknown"
                && (1..=128).contains(&v.len())
                && v.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._+-".contains(&c))
        })
    };
    let stored = crate::activation::version();
    let current = stored["current"]
        .as_str()
        .map(str::to_owned)
        .or_else(|| revision("GATE_REVISION"));
    // Only the supervisor can verify signed release order.
    json!({"current":current,"latest":stored["latest"],"update_available":stored["update_available"]})
}
impl Api<'_> {
    pub(super) fn operations(&self, path: &[&str]) -> Result<Value> {
        let req = self.request;
        match path {
            [] if req.get() => return Ok(json!({"status":"OK","setup":true})),
            ["version", "check"] => {
                self.require_admin()?;
                require(req.get(), 405)?;
                return Ok(version());
            }
            ["schema"] if req.get() => {
                self.require_admin()?;
                return Ok(schema());
            }
            ["logs", op] => {
                require(req.get(), 405)?;
                return if *op == "sources" {
                    self.sources()
                } else {
                    self.tail()
                };
            }
            ["settings", ..] => self.require_admin()?,
            _ => return fail(405),
        }
        let mut row = get(self.db(), "settings", 1)?;
        if req.put() && path.len() == 2 {
            self.confirm(false)?;
            let input = req.body()?;
            only(&input, &["value", "meta"])?;
            let meta = input.get("meta").cloned().unwrap_or(json!({}));
            only(&meta, &["redirect", "html"])?;
            let value = if input.get("value").is_some() {
                text(&input, "value")?
            } else {
                row["default_site"].as_str().unwrap_or("block")
            };
            require(
                matches!(
                    value,
                    "congratulations"
                        | "block"
                        | "444"
                        | "403"
                        | "404"
                        | "welcome"
                        | "redirect"
                        | "html"
                ),
                422,
            )?;
            let mut change =
                json!({"id":1,"default_site":if value=="congratulations"{"welcome"}else{value}});
            for (k, name) in [
                ("html", "default_html"),
                ("redirect", "default_redirect_url"),
            ] {
                if meta.get(k).is_some() {
                    change[name] = json!(text(&meta, k)?);
                }
            }
            row = self.put("settings", change)?;
            self.work.refresh.set(true);
        } else {
            require(req.get(), 405)?;
        }
        let value = match row["default_site"].as_str().unwrap_or("block") {
            "welcome" => "congratulations",
            "block" => {
                if row["blocked_response"] == "403" {
                    "403"
                } else {
                    "444"
                }
            }
            other => other,
        };
        let mut result = json!({"id":"default-site","value":value,"name":"Default site","meta":{}});
        if value == "html" {
            result["meta"]["html"] = row["default_html"].clone();
        }
        if value == "redirect" {
            result["meta"]["redirect"] = row["default_redirect_url"].clone();
        }
        Ok(if path.len() == 1 {
            json!([result])
        } else {
            result
        })
    }
    fn sources(&self) -> Result<Value> {
        let mut out = json!({"hosts":{"proxy":[],"redirection":[],"dead":[],"stream":[]}});
        for kind in ["hosts", "streams"] {
            for row in self.visible(kind)? {
                let ty = if kind == "streams" {
                    "stream"
                } else {
                    match text(&row, "type")? {
                        "management" => continue,
                        "redirect" => "redirection",
                        other => other,
                    }
                };
                let label = if kind == "streams" {
                    format!("Port {}", row["incoming_port"])
                } else {
                    row["domains"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                out["hosts"][ty]
                    .as_array_mut()
                    .ok_or("invalid host type")?
                    .push(json!({"id":row["id"],"label":label}));
            }
        }
        if self.admin() {
            out["system"] = json!({"label":"Audit log"});
            out["letsencrypt"] = json!({"label":"ACME certificate status"});
        }
        Ok(out)
    }
    fn tail(&self) -> Result<Value> {
        // This compatibility API only represents local records.
        require(!crate::logbook::victoria::remote_reads(self.db())?, 503)?;
        let params = &self.request.query;
        require(
            params.keys().all(|k| {
                matches!(
                    k.as_str(),
                    "type" | "host_type" | "host_id" | "channel" | "search" | "lines"
                )
            }),
            422,
        )?;
        let q = |key: &str| params.get(key).map(|s| s.as_str()).unwrap_or("");
        let limit = params
            .get("lines")
            .map(|s| s.parse::<usize>())
            .transpose()?
            .unwrap_or(200);
        let term = q("search").to_lowercase();
        require(
            (1..=1000).contains(&limit) && term.chars().count() <= 200,
            422,
        )?;
        let rows: Vec<Value> = if q("type") == "host" {
            let n = q("host_id").parse::<i64>()?;
            let ty = match q("host_type") {
                "redirection" => "redirect",
                ty => ty,
            };
            let kind = if ty == "stream" { "streams" } else { "hosts" };
            let entry = self.ctx.require(kind, n).map_err(|_| Status(404))?;
            require(
                kind == "streams" || ty != "management" && entry["type"] == ty,
                404,
            )?;
            require(matches!(q("channel"), "access" | "error"), 422)?;
            let scope = format!("{kind}:{n}");
            crate::logbook::recent_http()?
                .iter()
                .filter(|r| {
                    r["scope"] == scope
                        && (q("channel") == "access" || r["status"].as_i64().unwrap_or(0) >= 400)
                })
                .map(|r| pick(r, &["at", "method", "ip", "status", "bytes"]))
                .collect()
        } else {
            self.require_admin()?;
            match q("type") {
                "system" => managed::recent(self.db(), "audit", 1000)?
                    .iter()
                    .map(|r| pick(r, &["at", "actor", "scope", "action"]))
                    .collect(),
                "letsencrypt" => all(self.db(), "certificates")?
                    .iter()
                    .rev()
                    .filter(|r| r["type"] == "acme")
                    .map(|r| {
                        pick(
                            r,
                            &[
                                "id",
                                "name",
                                "status",
                                "expires_at",
                                "next_attempt",
                                "failures",
                            ],
                        )
                    })
                    .collect(),
                _ => return fail(422),
            }
        };
        let lines: Vec<_> = rows
            .iter()
            .map(Value::to_string)
            .filter(|s| term.is_empty() || s.to_lowercase().contains(&term))
            .collect();
        Ok(
            json!({"lines":lines.iter().take(limit).rev().collect::<Vec<_>>(),"truncated":lines.len()>limit,
            "size":lines.iter().map(String::len).sum::<usize>(),"exists":!rows.is_empty()}),
        )
    }
}

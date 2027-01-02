use super::*;
use crate::{
    logbook::{
        Position, Query,
        view::{self, Permissions},
    },
    store,
};
use std::path::Path;

enum Source {
    Local(Value),
    Victoria {
        client: Result<Client>,
        access: Permissions,
        digest: String,
        interval: u64,
        write_test: bool,
        read_test: bool,
    },
}
pub fn logs(dir: &Path, actor: &str, q: &Query) -> Result<Value> {
    let test = q.log == "victoria_test";
    let setup = store::verified_secrets(dir, |db, key| {
        let v = managed::get(db, "settings", 1)?;
        if !test && (q.log == "error_counts" || v["vl_enabled"] != true || v["vl_read"] != true) {
            return Ok(Source::Local(view::activity_with_settings(
                db, actor, q, &v,
            )?));
        }
        let access = view::permissions(db, actor, q)?;
        if !access.admin && !(q.is_access() || matches!(q.log.as_str(), "audit" | "login_logs")) {
            return Err("access denied".into());
        }
        if !test && !q.is_access() && !CATEGORIES.contains(&q.log.as_str()) {
            return Err("invalid log".into());
        }
        Ok(Source::Victoria {
            client: Client::new(&v, key),
            access,
            digest: crate::management::digest(&v),
            interval: v["log_interval"].as_u64().unwrap_or(30).clamp(1, 60),
            write_test: v["vl_send"] != false,
            read_test: v["vl_read"] == true,
        })
    })?;
    let (client, access, digest, interval, write_test, read_test) = match setup {
        Source::Victoria {
            client,
            access,
            digest,
            interval,
            write_test,
            read_test,
        } => (client, access, digest, interval, write_test, read_test),
        Source::Local(local) => return Ok(local),
    };
    let failed = || json!({"remote_error":true});
    let Ok(client) = client else {
        return Ok(failed());
    };
    if test {
        let ok = (write_test || read_test)
            && (!write_test || client.send(b"").is_ok())
            && (!read_test
                || client
                    .fetch(
                        &format!("instance:={} | limit 1", json!(client.instance)),
                        None,
                    )
                    .is_ok_and(|body| {
                        body.trim().is_empty()
                            || serde_json::from_str::<Value>(&body)
                                .is_ok_and(|r| r["instance"] == client.instance)
                    }));
        return Ok(json!({"ok":ok}));
    }
    // Never hold a SQLite transaction while the remote store responds.
    let Ok(mut page) = client.page(q, &access, actor) else {
        return Ok(failed());
    };
    store::verified_read(dir, |db| {
        if access != view::permissions(db, actor, q)?
            || digest != crate::management::digest(&managed::get(db, "settings", 1)?)
        {
            return Err("log permissions changed".into());
        }
        page["interval"] = json!(interval);
        Ok(page)
    })
}
impl Client {
    fn fetch(&self, expr: &str, end: Option<u64>) -> Result<String> {
        let mut form = form_urlencoded::Serializer::new(String::new());
        form.append_pair("query", expr);
        if let Some(end) = end {
            form.append_pair("end", &end.to_string());
        }
        let mut body = self.post(false, form.finish().as_bytes())?;
        Ok(body.with_config().limit(8 * 1024 * 1024).read_to_string()?)
    }
    fn page(&self, q: &Query, access: &Permissions, actor: &str) -> Result<Value> {
        let kind = if q.is_access() { "access" } else { &q.log };
        let decision = match q.log.as_str() {
            "access_allow" => "allow",
            "access_blocked" => "blocked",
            _ => "",
        };
        let console = kind == "access" && access.admin && access.allowed.contains("admin");
        let mut selector = format!("log_type:={}", json!(kind));
        if !decision.is_empty() {
            selector += &format!(" AND decision:={}", json!(decision))
        }
        if console {
            selector = format!(r#"(({selector}) OR (log_type:="management" AND scope:="admin"))"#);
        }
        let mut expr = format!("instance:={} AND {selector}", json!(self.instance));
        let scoped = matches!(kind, "access" | "login_logs" | "audit")
            && (!access.admin || !q.scope.is_empty());
        if scoped {
            let ids = access
                .allowed
                .iter()
                .map(|s| json!(s).to_string())
                .collect::<Vec<_>>();
            if !ids.is_empty() {
                expr += &format!(" AND scope:in({})", ids.join(","))
            }
        }
        let (end, offset) = if let Some(pos) = &q.position {
            (
                *pos.ends.get("vl_end").ok_or("invalid cursor")?,
                *pos.ends.get("vl_offset").ok_or("invalid cursor")?,
            )
        } else if q.format == "history" || !q.cursor.is_empty() {
            return Err("invalid history".into());
        } else {
            (managed::now() as u64 + 1, 0)
        };
        expr += &format!(" | sort by (_time desc, event_id desc) offset {offset} limit 501");
        let body = if scoped && access.allowed.is_empty() {
            String::new()
        } else {
            self.fetch(&expr, Some(end))?
        };
        let filter = search::Search::parse(&q.search)?;
        let mut lines = vec![];
        let mut logins = vec![];
        let mut cursor = Value::Null;
        let mut last_at = managed::now();
        let mut time = crate::logbook::Timestamp::default();
        for (i, line) in body.lines().enumerate() {
            if i >= 500 {
                cursor = serde_json::to_value(Position {
                    day: crate::logbook::day(last_at)?,
                    live: false,
                    ends: BTreeMap::from([
                        ("vl_end".into(), end),
                        ("vl_offset".into(), offset + 500),
                    ]),
                })?;
                break;
            }
            if line.len() > 32768 {
                return Err("oversized event".into());
            }
            let row: Value = serde_json::from_str(line)?;
            let scope = text(&row, "scope");
            let legacy = console && scope == "admin" && row["log_type"] == "management";
            if row["instance"] != self.instance
                || !legacy && row["log_type"] != kind
                || scoped && !access.allowed.contains(scope)
                || !legacy && !decision.is_empty() && row["decision"] != decision
            {
                continue;
            }
            let msg = text(&row, "_msg");
            if msg.len() > 8192 || msg.chars().any(|c| c.is_control() && c != '\t') {
                continue;
            }
            let at = text(&row, "ysnp_at").parse::<i64>()?;
            last_at = at;
            if !msg.starts_with(time.get(at)?) {
                continue;
            }
            let converted;
            let msg = if legacy {
                let Some(line) = search::legacy_console(msg) else {
                    continue;
                };
                converted = line;
                converted.as_str()
            } else {
                msg
            };
            match kind {
                "access" | "default" => {
                    let Some(fields) = search::Fields::parse(msg) else {
                        continue;
                    };
                    if kind == "access"
                        && (!(search::service(scope) || console && scope == "admin")
                            || !fields.authorized(
                                &access.allowed,
                                scope,
                                Some(if scope.starts_with("streams:") {
                                    text(&row, "stream")
                                } else {
                                    text(&row, "host")
                                }),
                                access.admin && !scoped,
                            )
                            || !decision.is_empty() && fields.blocked() != (decision == "blocked"))
                    {
                        continue;
                    }
                    if !fields.ip.contains(&q.ip) || !filter.matches(&fields, msg) {
                        continue;
                    }
                }
                "management" if scope == "admin" || !search::management_line(msg) => continue,
                "audit" => {
                    if let Some(redacted) =
                        search::audit(msg, access.admin, actor, &access.allowed, &q.scope)
                    {
                        lines.push(redacted)
                    }
                    continue;
                }
                "login_logs" => {
                    let ip = text(&row, "client_ip");
                    let success = row["success"] == "true";
                    if crate::access::address(ip).is_err()
                        || !ip.contains(&q.ip)
                        || !q.result.is_empty() && success != (q.result == "success")
                    {
                        continue;
                    }
                    logins.push(json!({"at":at,"scope":scope,"ip":ip,"success":success,"setup":row["setup"]=="true"}));
                }
                _ => (),
            }
            lines.push(msg.to_owned())
        }
        lines.reverse();
        let day = crate::logbook::day(last_at)?;
        Ok(
            json!({"lines":lines,"logins":logins,"cursor":cursor,"day":day,"scopes":access.scope_labels,"enabled":true,"remote":true}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn config() -> Value {
        json!({"vl_enabled":true,"vl_instance":managed::random_hex::<12>().unwrap(),"vl_url":"http://127.0.0.1:19428"})
    }
    #[test]
    fn credentials_are_bound_to_the_saved_destination() {
        let key = Secrets::new(&[1; 32]).unwrap();
        let mut v = config();
        v["vl_auth"] = json!("bearer");
        configure(&mut v, &Value::Null, &key, "private-token").unwrap();
        assert!(!v.to_string().contains("private-token"));
        let old = v.clone();
        configure(&mut v, &old, &key, "").unwrap();
        v["vl_read_url"] = json!("https://example.test");
        assert!(configure(&mut v, &old, &key, "").is_err());
        for url in [
            "file:///etc/hosts",
            "https://user@example.test",
            "http://example.test?token=x",
        ] {
            assert!(endpoint(url).is_err());
        }
        let mut invalid = config();
        invalid["vl_instance"] = json!("untrusted name");
        assert!(Client::new(&invalid, &key).is_err());
    }
    #[test]
    fn local_storage_off_stages_only_detail_records_and_respects_rollback() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(
            r#"CREATE TABLE records(kind TEXT,id INTEGER,payload TEXT);
            INSERT INTO records VALUES('settings',1,'{"vl_local":false}');
            BEGIN;"#,
        )
        .unwrap();
        for kind in ["login_logs", "audit", "certificate_events"] {
            assert!(volatile(&db, kind, &json!({"at":42})).unwrap());
        }
        for kind in ["locks", "hosts", "settings"] {
            assert!(!volatile(&db, kind, &json!({})).unwrap());
        }
        assert_eq!(
            db.query_row("SELECT count(*) FROM temp.vl_events", [], |row| row
                .get::<_, u32>(0))
                .unwrap(),
            3
        );
        db.execute_batch("ROLLBACK; DELETE FROM records").unwrap();
        assert!(db.prepare("SELECT * FROM temp.vl_events").is_err());
        assert!(!volatile(&db, "login_logs", &json!({})).unwrap());
    }
    #[test]
    fn console_uses_access_categories_and_preserves_safe_request_fields() {
        let key = Secrets::new(&[2; 32]).unwrap();
        let mut cfg = config();
        cfg["vl_management"] = json!(false);
        cfg["vl_access_allow"] = json!(false);
        let c = Client::new(&cfg, &key).unwrap();
        let labels = BTreeMap::new();
        let mut row = json!({"at":managed::now(),"scope":"admin","ip":"192.0.2.1","status":200,"method":"GET","url":"/settings","bytes":42});
        assert!(c.encode(&row, &labels).unwrap().is_none());
        row["status"] = json!(403);
        row["source"] = json!("access-denied");
        let event: Value =
            serde_json::from_slice(&c.encode(&row, &labels).unwrap().unwrap()).unwrap();
        assert_eq!(event["log_type"], "access");
        assert_eq!(event["scope"], "admin");
        assert_eq!(event["host"], "management");
        assert_eq!(event["request"], "GET /settings");
        assert_eq!(event["code"], "403");
        assert_eq!(event["decision"], "blocked");
        let notice = json!({"at":managed::now(),"scope":"management","message":"Management ready"});
        assert!(c.encode(&notice, &labels).unwrap().is_none());
    }
    #[test]
    fn stream_and_unassigned_labels_and_exclusions() {
        let mut cfg = config();
        cfg["vl_access_blocked"] = json!(false);
        let c = Client::new(&cfg, &Secrets::new(&[2; 32]).unwrap()).unwrap();
        let labels = BTreeMap::from([
            ("streams:1".to_string(), "DB".to_string()),
            ("default".to_string(), "Default".to_string()),
        ]);
        let mut row = json!({"at":managed::now(),"scope":"streams:1","ip":"192.0.2.1","status":200,"method":"TCP","bytes":42});
        let read = |r: &Value| {
            serde_json::from_slice::<Value>(&c.encode(r, &labels).unwrap().unwrap()).unwrap()
        };
        let s = read(&row);
        assert!(s.get("host").is_none());
        assert_eq!(s["stream"], "DB");
        row["source"] = json!("access-denied");
        assert!(c.encode(&row, &labels).unwrap().is_none());
        row["scope"] = json!("default");
        assert_eq!(read(&row)["host"], "unassigned");
    }

    #[test]
    #[ignore = "requires local VictoriaLogs on 19428 and cluster insert/select on 19429/19430"]
    fn single_node_and_cluster_round_trip() {
        for cluster in [false, true] {
            let mut cfg = config();
            if cluster {
                cfg["vl_url"] = json!("http://127.0.0.1:19429");
                cfg["vl_read_url"] = json!("http://127.0.0.1:19430");
            }
            cfg["vl_account"] = json!("17");
            cfg["vl_project"] = json!("4");
            let c = Client::new(&cfg, &Secrets::new(&[2; 32]).unwrap()).unwrap();
            let labels = BTreeMap::from([
                ("hosts:7".to_string(), "Example".to_string()),
                ("hosts:8".to_string(), "Other".to_string()),
            ]);
            let access = Permissions {
                admin: false,
                scope_labels: labels.clone(),
                allowed: ["hosts:7".to_string()].into(),
            };
            let mut data = vec![];
            for scope in ["hosts:7", "hosts:8"] {
                for (status, source) in [(200, "upstream"), (403, "access-denied")] {
                    let row = json!({"at":managed::now(),"scope":scope,"ip":"192.0.2.1","status":status,"method":"GET","url":"https://example.test/ok","scheme":"https1.1","bytes":42,"source":source});
                    data.extend(c.encode(&row, &labels).unwrap().unwrap());
                }
            }
            let login = json!({"at":managed::now(),"scope":"login_logs","resource":"hosts:7","ip":"192.0.2.1","success":true});
            data.extend(c.encode(&login, &labels).unwrap().unwrap());
            let at = managed::now();
            let console = json!({"at":at,"scope":"admin","ip":"192.0.2.77","method":"GET","status":200,"bytes":42,"url":"/settings","scheme":"https1.1"});
            let old = json!({"at":at,"scope":"management","resource":"admin","message":"https1.1 management ZZ 192.0.2.77 GET /hosts 403 0 access-denied"});
            let notice = json!({"at":at,"scope":"management","message":"Management ready"});
            for event in [console, old, notice] {
                data.extend(c.encode(&event, &labels).unwrap().unwrap());
            }
            c.send(b"").unwrap();
            c.send(&data).unwrap();
            for log in ["access_allow", "access_blocked", "login_logs"] {
                let q = Query {
                    log: log.into(),
                    ..Default::default()
                };
                let mut page = Value::Null;
                for _ in 0..50 {
                    page = c.page(&q, &access, "manager").unwrap();
                    if !page["lines"].as_array().unwrap().is_empty() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(150));
                }
                assert_eq!(
                    page["lines"].as_array().unwrap().len(),
                    1,
                    "{log} cluster={cluster} {page}"
                );
                if log == "login_logs" {
                    assert_eq!(page["logins"][0]["success"], true);
                } else {
                    assert!(page["lines"][0].as_str().unwrap().contains("Example"));
                }
            }
            let admin = Permissions {
                admin: true,
                scope_labels: BTreeMap::new(),
                allowed: ["admin".into()].into(),
            };
            for (log, scope, expected) in [
                ("access", "admin", 2),
                ("access_blocked", "admin", 1),
                ("access_allow", "admin", 1),
                ("access", "", 6),
                ("management", "", 1),
            ] {
                let q = Query {
                    log: log.into(),
                    scope: scope.into(),
                    ..Default::default()
                };
                let page = c.page(&q, &admin, "root").unwrap();
                assert_eq!(
                    page["lines"].as_array().unwrap().len(),
                    expected,
                    "{log} {scope} cluster={cluster} {page}"
                );
                if log == "management" {
                    assert!(
                        page["lines"][0]
                            .as_str()
                            .unwrap()
                            .contains("Management ready")
                    );
                } else if scope == "admin" {
                    assert!(
                        page["lines"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .all(|l| l.as_str().unwrap().contains("192.0.2.77"))
                    );
                }
            }
        }
    }
}

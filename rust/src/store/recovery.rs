//! Only cold startup can repair persisted routing. Probes carry IDs and
//! decisions, never snippets or credentials. The normal renderer and Angie
//! must approve the complete candidate before we commit a single change.
use super::{Connection, GatewayData, Path, Result, Secrets, Value, json, managed};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const PROBE: &str = "YSNP_STARTUP_PROBE";

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Debug)]
enum Action {
    NoAdvanced,
    NoHttp,
    Disabled,
}

#[derive(Default, Deserialize, Serialize)]
pub struct Selection(BTreeMap<i64, Action>);

impl Selection {
    fn apply(&self, row: &mut Value) {
        if let Some(action) = row["id"].as_i64().and_then(|id| self.0.get(&id)) {
            action.apply(row);
        }
    }

    pub fn gateway(&self, dir: &Path) -> Result<GatewayData> {
        super::verified_secrets(dir, |db, key| {
            super::gateway_projected(db, key, |row| self.apply(row))
        })
    }
}

impl Action {
    fn apply(self, row: &mut Value) {
        match self {
            Self::NoHttp => {
                row["advanced_http"] = json!("");
                row["startup_recovery"] = json!("http");
            }
            Self::NoAdvanced => {
                let clear = |item: &mut Value| {
                    if let Some(raw) = item.get_mut("advanced") {
                        *raw = json!("");
                    }
                };
                clear(row);
                if let Some(routes) = row.get_mut("locations").and_then(Value::as_array_mut) {
                    routes.iter_mut().for_each(clear);
                }
                row["startup_recovery"] = json!("advanced");
            }
            Self::Disabled => {
                row["enabled"] = json!(false);
                row["startup_recovery"] = json!("disabled");
            }
        }
    }

    fn message(self) -> &'static str {
        match self {
            Self::NoHttp => {
                "Startup disabled custom HTTP directives. Review Settings and the saved text."
            }
            Self::NoAdvanced => {
                "Startup disabled custom Angie directives. Review Advanced and the previous version."
            }
            Self::Disabled => {
                "Startup disabled this service after route validation failed. Review it before enabling."
            }
        }
    }
}

// Never intentionally remove an access check while keeping its server
// online. This conservative check also works on malformed snippets which
// cannot be parsed. Structured policy and TLS fields are always retained.
fn access_directives(raw: &str) -> bool {
    raw.split([';', '{', '}', '\n']).any(|line| {
        let mut words = line.split_ascii_whitespace();
        let name = words.next().unwrap_or("").trim_matches(['\'', '"']);
        match name.to_ascii_lowercase().as_str() {
            "allow"
            | "deny"
            | "satisfy"
            | "auth_basic"
            | "auth_request"
            | "auth_jwt"
            | "limit_except"
            | "ssl_verify_client"
            | "ssl_client_certificate"
            | "ssl_reject_handshake" => true,
            "return" => words.next().is_some_and(|s| s.starts_with('4')),
            _ => false,
        }
    })
}

struct Service {
    kind: &'static str,
    id: i64,
    advanced: bool,
    invalid: bool,
}

fn services(db: &Connection) -> Result<Vec<Service>> {
    let mut list = Vec::new();
    for kind in ["hosts", "streams"] {
        for row in managed::all(db, kind)? {
            if row["enabled"] == false {
                continue;
            }
            let mut item = Service {
                kind,
                id: crate::management::id(&row)?,
                advanced: false,
                invalid: false,
            };
            if kind == "hosts" {
                let mut protected = false;
                for value in
                    std::iter::once(&row).chain(row["locations"].as_array().into_iter().flatten())
                {
                    if let Some(raw) = value.get("advanced").filter(|s| !s.is_null() && *s != "") {
                        item.advanced = true;
                        protected |= raw.as_str().is_some_and(access_directives);
                        item.invalid |= raw
                            .as_str()
                            .is_none_or(|s| crate::routes::validate_directives(s).is_err());
                    }
                }
                item.advanced &= !protected;
            }
            list.push(item);
        }
    }
    Ok(list)
}

// Start from a verified base. Add groups of services, splitting a group
// only if it fails. Healthy neighbours stay enabled. This also isolates
// native angie -t failures with no reliable host ID in the error message.
fn include<T>(
    selection: &mut Selection,
    group: &[Service],
    probe: &mut impl FnMut(&Selection) -> Result<Option<T>>,
) -> Result<()> {
    for s in group {
        // The validator has already rejected these snippets independently
        // of the other hosts. Do not retry them in every subgroup.
        if s.invalid && s.advanced {
            selection.0.insert(s.id, Action::NoAdvanced);
        } else {
            selection.0.remove(&s.id);
        }
    }
    if probe(selection)?.is_some() {
        return Ok(());
    }
    for s in group {
        selection.0.insert(s.id, Action::Disabled);
    }
    if let [s] = group {
        if s.advanced && !s.invalid {
            selection.0.insert(s.id, Action::NoAdvanced);
            if probe(selection)?.is_none() {
                selection.0.insert(s.id, Action::Disabled);
            }
        }
    } else {
        let (left, right) = group.split_at(group.len() / 2);
        include(selection, left, probe)?;
        include(selection, right, probe)?;
    }
    Ok(())
}

pub fn recover<T>(
    db: &Connection,
    key: &Secrets,
    mut probe: impl FnMut(&Selection) -> Result<Option<T>>,
) -> Result<(T, Vec<String>)> {
    let services = services(db)?;
    // Most legacy installations only need this one extra check.
    let mut selection = Selection::default();
    for s in services.iter().filter(|s| s.invalid && s.advanced) {
        selection.0.insert(s.id, Action::NoAdvanced);
    }
    let verified = if !selection.0.is_empty()
        && let Some(view) = probe(&selection)?
    {
        view
    } else {
        for s in &services {
            selection.0.insert(s.id, Action::Disabled);
        }
        // Only consider global snippets if even the base config fails.
        // Never disable services to cover up a broken shared setting.
        if probe(&selection)?.is_none() {
            let settings = managed::get(db, "settings", 1)?;
            if settings["advanced_http"]
                .as_str()
                .is_none_or(|s| s.trim().is_empty() || access_directives(s))
            {
                return Err("base routing configuration rejected".into());
            }
            selection.0.insert(1, Action::NoHttp);
            probe(&selection)?.ok_or("base routing configuration rejected")?;
        }
        if !services.is_empty() {
            include(&mut selection, &services, &mut probe)?;
        }
        probe(&selection)?.ok_or("recovered routing configuration rejected")?
    };

    let mut notices = Vec::new();
    for (kind, id) in
        std::iter::once(("settings", 1)).chain(services.iter().map(|s| (s.kind, s.id)))
    {
        let Some(&action) = selection.0.get(&id) else {
            continue;
        };
        // Load the unprojected stored record. No resolved addresses, cleartext
        // factors or runtime defaults may enter a persistent host or revision.
        let mut row = super::record(
            db.prepare("SELECT id,payload FROM records WHERE kind=? AND id=?")?
                .query((kind, id))?
                .next()?
                .ok_or("missing service")?,
        )?
        .1;
        let scope = format!("{kind}:{id}");
        let snapshot = key.encrypt(&serde_json::to_vec(&row)?)?;
        managed::save(
            db,
            "revisions",
            &mut json!({"scope":scope, "at":managed::now(), "snapshot":snapshot}),
        )?;
        action.apply(&mut row);
        if kind == "streams" {
            row["grant_revision"] = json!(managed::random_hex::<16>()?);
            db.execute("DELETE FROM leases WHERE stream=?", [id])?;
            db.execute("DELETE FROM identities WHERE scope=?", [&scope])?;
        }
        managed::save(db, kind, &mut row)?;
        managed::audit(db, "startup-recovery", action.message(), &scope)?;
        notices.push(format!("{scope}: {}", action.message()));
    }
    Ok((verified, notices))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{routes, store};

    fn fixture() -> Result<(Connection, Secrets)> {
        let db = Connection::open_in_memory()?;
        db.execute_batch(
            "CREATE TABLE records(id INTEGER PRIMARY KEY,kind TEXT,payload TEXT,updated INTEGER);
            CREATE TABLE leases(stream INTEGER);
            CREATE TABLE identities(scope TEXT);
            INSERT INTO records VALUES (1,'settings','{\"id\":1}',1);",
        )?;
        // The live renderer now compiles the referenced IP lists as well.
        add(
            &db,
            "lists",
            json!({"id":900,"type":"ip","name":"office","entries":["192.0.2.42"]}),
        )?;
        Ok((db, Secrets::new(&[5; 32])?))
    }

    fn add(db: &Connection, kind: &str, value: Value) -> Result<()> {
        db.execute(
            "INSERT INTO records VALUES(?,?,?,1)",
            (value["id"].as_i64(), kind, value.to_string()),
        )?;
        Ok(())
    }

    fn host(id: i64) -> Value {
        json!({"id":id,"enabled":true,"type":"proxy","domains":[format!("host-{id}.test")],
            "scheme":"http","target":"192.0.2.1","port":8080,"default_rule":"deny","allow_ids":[900]})
    }

    fn view(db: &Connection, key: &Secrets, s: &Selection) -> Result<GatewayData> {
        let decoded: Selection = serde_json::from_str(&serde_json::to_string(s)?)?;
        store::gateway_projected(db, key, |row| decoded.apply(row))
    }

    #[test]
    fn legacy_directives_preserve_access_locations_and_an_encrypted_revision() -> Result<()> {
        for nested in [true, false] {
            let (db, key) = fixture()?;
            let mut row = host(45);
            row["advanced"] = json!("");
            row["locations"] = json!([{"path":"/docs","scheme":"http","target":"192.0.2.2","port":8081,
                "access":{"login":"none","default_rule":"deny","allow_ids":[900],"logic":"and"}}]);
            let raw = "access_log off; # private-marker";
            if nested {
                row["locations"][0]["advanced"] = json!(raw);
            } else {
                row["advanced"] = json!(raw);
            }
            add(&db, "hosts", row.clone())?;
            assert_eq!(
                routes::live::render(&store::gateway_from(&db, &key)?, false)
                    .err()
                    .unwrap()
                    .to_string(),
                "hosts:45: reserved Angie directive"
            );
            let mut calls = 0;
            let (_, notices) = recover(&db, &key, |s| {
                calls += 1;
                Ok(routes::live::render(&view(&db, &key, s)?, false).ok())
            })?;
            assert_eq!(calls, 1);
            let restored = managed::get(&db, "hosts", 45)?;
            assert_eq!(restored["enabled"], true);
            assert_eq!(restored["allow_ids"], row["allow_ids"]);
            assert_eq!(
                restored["locations"][0]["access"],
                row["locations"][0]["access"]
            );
            assert_eq!(restored["startup_recovery"], "advanced");
            assert!(!restored.to_string().contains("private-marker"));
            assert!(!notices.join("").contains("private-marker"));
            let rev = managed::all(&db, "revisions")?.pop().unwrap();
            assert!(!rev.to_string().contains("private-marker"));
            assert_eq!(
                serde_json::from_slice::<Value>(&key.decrypt(rev["snapshot"].as_str().unwrap())?)?,
                row
            );
            assert_eq!(managed::all(&db, "audit")?.len(), 1);
            routes::live::render(&store::gateway_from(&db, &key)?, false)?;
        }
        Ok(())
    }

    #[test]
    fn invalid_snippets_do_not_force_a_probe_per_host_when_a_stream_fails() -> Result<()> {
        let (db, key) = fixture()?;
        for id in 2..66 {
            let mut item = host(id);
            item["advanced"] = json!("access_log off;");
            add(&db, "hosts", item)?;
        }
        add(&db, "streams", json!({"id":66,"enabled":true}))?;
        let mut probes = 0;
        recover(&db, &key, |s| {
            probes += 1;
            assert!((2..66).all(|id| s.0.contains_key(&id)));
            Ok((s.0.get(&66) == Some(&Action::Disabled)).then_some(()))
        })?;
        assert!(probes <= 20, "{probes} probes");
        assert_eq!(managed::get(&db, "streams", 66)?["enabled"], false);
        for item in managed::all(&db, "hosts")? {
            assert_eq!(item["enabled"], true);
            assert_eq!(item["advanced"], "");
        }
        Ok(())
    }

    #[test]
    fn isolates_native_rejections_unrepairable_hosts_and_streams_together() -> Result<()> {
        let (db, key) = fixture()?;
        let mut good = host(7);
        good["advanced"] = json!("add_header X-Test ok;");
        let mut native = host(8);
        native["advanced"] = json!("unknown_directive off;");
        let mut bad = host(9);
        bad["advanced"] = json!("access_log off;");
        bad["target"] = json!("");
        for row in [good.clone(), native, bad.clone()] {
            add(&db, "hosts", row)?;
        }
        add(
            &db,
            "streams",
            json!({"id":10,"enabled":true,"advanced":"unrelated","incoming_port":443}),
        )?;
        add(
            &db,
            "streams",
            json!({"id":11,"enabled":true,"incoming_port":15000}),
        )?;
        add(
            &db,
            "hosts",
            json!({"id":12,"enabled":false,"advanced":"access_log off;"}),
        )?;
        db.execute_batch("INSERT INTO leases VALUES(10),(11); INSERT INTO identities VALUES('streams:10'),('streams:11');")?;
        let mut calls = 0;
        let (result, notices) = recover(&db, &key, |s| {
            calls += 1;
            let data = view(&db, &key, s)?;
            if data.streams[0]["enabled"] == true {
                return Ok(None);
            }
            Ok(routes::live::render(&data, false)
                .ok()
                .filter(|v| !v.config.contains("unknown_directive")))
        })?;
        assert!(calls <= 18);
        assert!(result.config.contains("add_header X-Test ok;"));
        assert_eq!(managed::get(&db, "hosts", 7)?, good);
        assert_eq!(managed::get(&db, "hosts", 8)?["advanced"], "");
        assert!(managed::get(&db, "hosts", 8)?.get("locations").is_none());
        let off = managed::get(&db, "hosts", 9)?;
        assert_eq!(off["enabled"], false);
        assert_eq!(off["advanced"], bad["advanced"]);
        assert_eq!(managed::get(&db, "streams", 10)?["enabled"], false);
        assert_eq!(managed::get(&db, "streams", 11)?["enabled"], true);
        assert!(
            managed::get(&db, "hosts", 12)?
                .get("startup_recovery")
                .is_none()
        );
        assert_eq!(
            db.query_row("SELECT stream FROM leases", [], |r| r.get::<_, i64>(0))?,
            11
        );
        assert_eq!(
            db.query_row("SELECT scope FROM identities", [], |r| r
                .get::<_, String>(0))?,
            "streams:11"
        );
        assert_eq!(notices.len(), 3);
        assert_eq!(managed::all(&db, "revisions")?.len(), 3);
        assert_eq!(
            result.config,
            routes::live::render(&store::gateway_from(&db, &key)?, false)?.config
        );
        Ok(())
    }

    #[test]
    fn bad_http_settings_and_access_directives_are_recovered_separately() -> Result<()> {
        let (db, key) = fixture()?;
        managed::save(
            &db,
            "settings",
            &mut json!({"id":1,"advanced_http":"error_log stderr;","login_delay":8}),
        )?;
        let mut wildcard = host(20);
        wildcard["domains"] = json!(["*.lab.test"]);
        add(&db, "hosts", wildcard)?;
        let mut blocked = host(21);
        blocked["domains"] = json!(["Private.Lab.Test/files"]);
        blocked["advanced"] = json!("deny all; access_log off;");
        add(&db, "hosts", blocked)?;
        let (view, notices) = recover(&db, &key, |s| {
            Ok(routes::live::render(&view(&db, &key, s)?, false).ok())
        })?;
        assert_eq!(notices.len(), 2);
        assert_eq!(managed::get(&db, "settings", 1)?["advanced_http"], "");
        assert_eq!(managed::get(&db, "settings", 1)?["login_delay"], 8);
        assert_eq!(managed::get(&db, "hosts", 20)?["enabled"], true);
        assert_eq!(managed::get(&db, "hosts", 21)?["enabled"], false);
        assert!(view.config.contains("private.lab.test 0;"));
        assert_eq!(
            view.config,
            routes::live::render(&store::gateway_from(&db, &key)?, false)?.config
        );
        Ok(())
    }

    #[test]
    fn shared_failure_or_aborted_probe_never_commits_partial_recovery() -> Result<()> {
        let (db, key) = fixture()?;
        let original = host(45);
        add(&db, "hosts", original.clone())?;
        assert!(recover::<()>(&db, &key, |_| Ok(None)).is_err());
        let mut calls = 0;
        assert!(
            recover::<()>(&db, &key, |_| {
                calls += 1;
                match calls {
                    1 => Ok(Some(())),
                    2 => Ok(None),
                    _ => Err("interrupted".into()),
                }
            })
            .is_err()
        );
        assert_eq!(managed::get(&db, "hosts", 45)?, original);
        assert!(managed::all(&db, "revisions")?.is_empty());
        assert!(managed::all(&db, "audit")?.is_empty());
        Ok(())
    }
}

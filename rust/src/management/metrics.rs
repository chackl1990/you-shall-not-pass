//! Monitoring policy, source restrictions and secret access are administrator
//! operations. Read aggregate history separately using the caller's scopes.
use super::*;
#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Change {
    View,
    Save {
        revision: String,
        enabled: bool,
        unassigned: bool,
        rejected: bool,
        allow: Vec<i64>,
        required: bool,
    },
    Collection {
        revision: String,
        enabled: bool,
        unassigned: bool,
        rejected: bool,
    },
    Access {
        revision: String,
        allow: Vec<i64>,
    },
    Key {
        revision: String,
        required: bool,
    },
}
fn required(db: &Connection) -> Result<bool> {
    let flag: i64 = db.query_row("SELECT required FROM metrics_auth WHERE id=1", [], |r| {
        r.get(0)
    })?;
    Ok(flag != 0)
}
fn selected(db: &Connection, settings: &Value) -> Result<Value> {
    let ids = settings
        .get("metrics_allow_ids")
        .cloned()
        .unwrap_or(json!([]));
    if !ids.is_array() {
        return Err("invalid monitoring policy".into());
    }
    Ok(json!({
        "enabled":settings["monitoring_enabled"]!=false,
        "unassigned":settings["persist_unassigned_http"]!=false,
        "rejected":settings["persist_tls_rejected"]!=false,
        "required":required(db)?,"allow":ids,
        "external":std::env::var_os("YSNP_EXTERNAL_METRICS").is_some()
    }))
}
pub fn apply(data: &Path, lease: &Lease, name: &str, command: Change) -> Result<Value> {
    if matches!(command, Change::View) {
        return lease.read(data, |db, key| {
            managed::admin(db, name)?;
            let settings = get(db, "settings", 1)?;
            let mut view = selected(db, &settings)?;
            view["revision"] = json!(digest(&view));
            if view["required"] == true && view["external"] != true {
                let stored: String = db.query_row(
                    "SELECT encrypted_key FROM metrics_auth WHERE id=1",
                    [],
                    |r| r.get(0),
                )?;
                let key = String::from_utf8(key.decrypt(&stored)?)?;
                if (32..=128).contains(&key.len())
                    && key
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                {
                    view["key"] = json!(key)
                }
            }
            let mut choices = vec![];
            for row in all(db, "lists")? {
                if matches!(row["type"].as_str(), Some("network" | "ip")) {
                    choices.push(
                        json!({"id":id(&row)?,"name":row["name"],"enabled":row["enabled"]!=false}),
                    )
                }
            }
            view["lists"] = json!(choices);
            if settings["vl_enabled"] == true && settings["vl_send"] != false {
                view["victoria"] = crate::logbook::counters()["victoria"].clone();
            }
            Ok(view)
        });
    }
    lease.publish(data, |db, _| {
        managed::admin(db, name)?;
        let mut settings = get(db, "settings", 1)?;
        let previous = selected(db, &settings)?;
        let (revision, collection, access, key) = match command {
            Change::View => unreachable!(),
            Change::Save {
                revision,
                enabled,
                unassigned,
                rejected,
                allow,
                required,
            } => (
                revision,
                Some((enabled, unassigned, rejected)),
                Some(allow),
                // A mounted secret always wins. Preserve the stored policy
                // for a later deployment without the external mount.
                (previous["external"] != true).then_some(required),
            ),
            // Keep the existing individual POST endpoints for older clients.
            Change::Collection {
                revision,
                enabled,
                unassigned,
                rejected,
            } => (revision, Some((enabled, unassigned, rejected)), None, None),
            Change::Access { revision, allow } => (revision, None, Some(allow), None),
            Change::Key { revision, required } => (revision, None, None, Some(required)),
        };
        if revision != digest(&previous) {
            return Err("stale preferences".into());
        }
        if let Some((enabled, unassigned, rejected)) = collection {
            settings["monitoring_enabled"] = json!(enabled);
            settings["persist_unassigned_http"] = json!(unassigned);
            settings["persist_tls_rejected"] = json!(rejected);
            if previous["enabled"] != enabled
                || previous["unassigned"] != unassigned
                || previous["rejected"] != rejected
            {
                audit(
                    db,
                    name,
                    if enabled {
                        "Enabled monitoring and updated log preferences"
                    } else {
                        "Paused monitoring"
                    },
                    "admin",
                )?;
            }
        }
        if let Some(allow) = access {
            if allow.len() > 4096 {
                return Err("too many networks".into());
            }
            let mut ids = std::collections::BTreeSet::new();
            for id in allow {
                if id <= 0 || !ids.insert(id) {
                    return Err("invalid list selection".into());
                }
                let row = get(db, "lists", id)?;
                if !matches!(row["type"].as_str(), Some("network" | "ip"))
                    || !row["entries"].is_array()
                {
                    return Err("select static IP or network lists".into());
                }
                validate_network(db, &row)?;
            }
            settings["metrics_allow_ids"] = json!(ids);
            if previous["allow"] != settings["metrics_allow_ids"] {
                audit(
                    db,
                    name,
                    if ids.is_empty() {
                        "Removed metrics IP restriction"
                    } else {
                        "Updated metrics IP allow lists"
                    },
                    "admin",
                )?;
            }
        }
        if let Some(flag) = key {
            if previous["external"] == true {
                return Err("external token is mandatory".into());
            }
            if previous["required"] != flag {
                if db.execute("UPDATE metrics_auth SET required=? WHERE id=1", [flag])? != 1 {
                    return Err("metrics policy unavailable".into());
                }
                audit(
                    db,
                    name,
                    if flag {
                        "Required metrics API key"
                    } else {
                        "Allowed metrics without an API key"
                    },
                    "admin",
                )?;
            }
        }
        let changed = previous != selected(db, &settings)?;
        if changed {
            save(db, "settings", &mut settings)?;
        }
        Ok((json!({"ok":true}), changed))
    })
}

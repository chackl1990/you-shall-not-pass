//! Store-level authorization, validation and revisions used identically by
//! the HTML console and the HTTP API. No request determines its own role.
pub mod account;
pub mod fields;
pub mod member;
pub mod metrics;
mod validation;
pub(crate) use validation::acl_policy;
mod view;
use crate::{
    Result, basic, certificates, identity, live_certs,
    store::{
        Secrets,
        managed::{self, Lease, all, audit, get, now, save},
    },
};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::Path;
pub use validation::{
    address_entry, allowed_path, feed_url, https_enabled, name as valid_host, normalize_list,
    requires_https, stream_interval, validate_network,
};
pub use view::{defaults, public, view};
pub(crate) fn default_hsts(row: &Value) -> bool {
    row["certificate_id"].as_u64().is_some_and(|id| id > 0)
        && (requires_https(row) || row["type"] == "stream")
}
pub const KINDS: &[&str] = &[
    "hosts",
    "streams",
    "users",
    "user_lists",
    "members",
    "lists",
    "filters",
    "locks",
    "settings",
];
const REFERENCES: &[(&str, &[&str])] = &[
    (
        "lists",
        &[
            "allow_ids",
            "deny_ids",
            "bypass_ids",
            "otp_bypass_ids",
            "list_ids",
            "global_ids",
            "metrics_allow_ids",
        ],
    ),
    ("filters", &["filter_ids"]),
    ("users", &["manager_ids"]),
    ("user_lists", &["user_list_ids", "list_id"]),
    (
        "certificates",
        &[
            "certificate_id",
            "auth_certificate_id",
            "management_certificate_id",
        ],
    ),
];

pub fn id(row: &Value) -> Result<i64> {
    row["id"]
        .as_i64()
        .filter(|n| *n > 0)
        .ok_or_else(|| "invalid record id".into())
}
fn browser_login(row: &Value) -> bool {
    matches!(row["login"].as_str(), Some("gui" | "gui_totp" | "totp"))
}

pub fn resource(kind: &str) -> bool {
    matches!(kind, "hosts" | "streams")
}
pub fn administrator(user: &Value) -> bool {
    user["admin"] == true && user["enabled"] == true && user.get("list_id").is_none()
}
pub fn assigned(user: &Value, kind: &str, row: &Value) -> bool {
    if user["enabled"] != true || user.get("list_id").is_some() {
        return false;
    }
    if administrator(user) {
        return true;
    }
    user["id"].as_i64().is_some_and(|id| id > 0)
        && resource(kind)
        && !(kind == "hosts" && row["type"] == "management")
        && row["manager_ids"]
            .as_array()
            .is_some_and(|a| a.contains(&user["id"]))
}
pub fn scoped(db: &Connection, user: &Value, scope: &str) -> bool {
    if administrator(user) {
        return true;
    }
    let Some((kind, raw)) = scope.split_once(':') else {
        return false;
    };
    let Ok(n) = raw.parse::<i64>() else {
        return false;
    };
    resource(kind)
        && n > 0
        && n.to_string() == raw
        && get(db, kind, n).is_ok_and(|row| assigned(user, kind, &row))
}
pub fn permitted(db: &Connection, user: &Value, kind: &str, row: &Value) -> bool {
    if administrator(user) {
        return true;
    }
    if matches!(kind, "audit" | "login_logs" | "locks" | "revisions") {
        return row["scope"]
            .as_str()
            .is_some_and(|scope| scoped(db, user, scope));
    }
    assigned(user, kind, row)
}

pub fn digest(value: &Value) -> String {
    format!("{:x}", Sha256::digest(value.to_string()))
}
fn revision(old: &Value, version: &str) -> Result<()> {
    if old.is_null() && version.is_empty() || !old.is_null() && digest(old) == version {
        Ok(())
    } else {
        Err("record changed since it was opened".into())
    }
}
pub fn sensitive(old: &Value, changes: &Value) -> bool {
    let inactive = matches!(
        old["type"].as_str(),
        Some("dead" | "management" | "redirect")
    ) && changes.get("type").is_none_or(|v| v == &old["type"]);
    old.is_null()
        || changes.as_object().is_none_or(|obj| {
            obj.iter().any(|(k, v)| {
                !fields::ROUTINE.contains(&k.as_str())
                    && old.get(k) != Some(v)
                    && !(k == "upstream_insecure" && v == false && old[k] != true)
                    && !(k == "upstream_host" && v == "" && old[k].is_null())
                    && !(inactive && fields::PROXY_ONLY.contains(&k.as_str()))
            })
        })
}

pub fn revoke(db: &Connection, uid: i64) -> Result<()> {
    db.execute("DELETE FROM identities WHERE uid=?", [uid])?;
    db.execute("DELETE FROM api_tokens WHERE uid=?", [uid])?;
    Ok(())
}
fn active_admin(db: &Connection) -> Result<()> {
    if !all(db, "users")?.iter().any(administrator) {
        return Err("keep an active administrator".into());
    }
    Ok(())
}

pub struct Context<'a> {
    pub db: &'a Connection,
    pub key: &'a Secrets,
    pub dir: &'a Path,
    pub user: &'a Value,
}
impl Context<'_> {
    pub fn audit(&self, action: &str, scope: &str) -> Result<()> {
        audit(
            self.db,
            self.user["username"]
                .as_str()
                .ok_or("management identity required")?,
            action,
            scope,
        )
    }
    pub fn admin(&self) -> Result<()> {
        if !administrator(self.user) {
            return Err("administrator required".into());
        }
        Ok(())
    }
    pub fn require(&self, kind: &str, id: i64) -> Result<Value> {
        let row = get(self.db, kind, id)?;
        if !permitted(self.db, self.user, kind, &row) {
            return Err("not assigned".into());
        }
        Ok(row)
    }
    pub fn put(&self, kind: &str, attrs: Value, review: bool, confirmed: bool) -> Result<Value> {
        self.put_with_secret(kind, attrs, review, confirmed, "")
    }
    fn put_with_secret(
        &self,
        kind: &str,
        mut attrs: Value,
        review: bool,
        confirmed: bool,
        secret: &str,
    ) -> Result<Value> {
        if !KINDS.contains(&kind) || !attrs.is_object() {
            return Err("invalid resource".into());
        }
        let old = if attrs.get("id").is_some() {
            self.require(kind, id(&attrs)?)?
        } else {
            self.admin()?;
            Value::Null
        };
        let creating = old.is_null();
        let admin = administrator(self.user);
        if !admin
            && (!resource(kind)
                || review
                || fields::ADMIN
                    .iter()
                    .any(|k| attrs.get(*k).is_some_and(|v| v != &old[*k])))
        {
            return Err("reserved operation".into());
        }
        for (k, v) in attrs.as_object().unwrap() {
            let internal = match kind {
                "users" | "members" => matches!(k.as_str(), "password_hash" | "totp_secret"),
                "hosts" | "streams" => matches!(k.as_str(), "totp_keys" | "api_acl_id"),
                _ => false,
            };
            if k != "id" && !internal && !fields::keys(kind).contains(&k.as_str()) {
                return Err("unexpected field".into());
            }
            validation::field(k, v)?;
        }
        if !confirmed && (!resource(kind) || sensitive(&old, &attrs) || review) {
            return Err("confirmation required".into());
        }
        if kind == "hosts" && creating && attrs["certificate_id"] == "auto" {
            let sources: Vec<String> = serde_json::from_value(attrs["domains"].clone())?;
            attrs["certificate_id"] = json!(certificates::preferred(self.dir, self.db, &sources)?);
        }
        let mut row = if creating { json!({}) } else { old.clone() };
        row.as_object_mut()
            .unwrap()
            .extend(attrs.as_object().unwrap().clone());
        if resource(kind)
            && (row["startup_recovery"] == "disabled" && row["enabled"] == true
                || row["startup_recovery"] == "advanced"
                    && admin
                    && (attrs.get("advanced").is_some() || attrs.get("locations").is_some()))
        {
            row.as_object_mut().unwrap().remove("startup_recovery");
        }
        if kind == "hosts" {
            if row["type"] == "management" {
                self.admin()?;
            }
            validation::normalize_host(&mut row, &attrs, &old)?;
            // Passthrough shares this address with a device that an
            // administrator trusts to obtain certificates for the host.
            let address = |v: &Value| {
                let target = v["target"].as_str().unwrap_or_default();
                target.split('/').next().unwrap_or_default().to_owned()
            };
            if !admin && old["acme_passthrough"] == true && address(&old) != address(&row) {
                return Err("an administrator must change this destination".into());
            }
        } else if kind == "streams" {
            // A stream's TCP certificate must always be an explicit selection.
            // When splitting a legacy assignment, keep its sign-in certificate
            // independent from a newly selected TCP identity.
            if row["certificate_id"] == "auto" {
                return Err("automatic selection is only available for browser sign-in".into());
            }
            if old["stream_tls"] != true
                && row["stream_tls"] == true
                && !attrs["certificate_id"].is_i64()
            {
                return Err("select a TCP certificate for TLS termination".into());
            }
            if row["auth_certificate_id"] == "auto" {
                let name = row["auth_domain"].as_str().unwrap_or("").trim();
                let selected = if browser_login(&row) && !name.is_empty() {
                    if !valid_host(name, false) {
                        return Err("invalid authorization hostname".into());
                    }
                    certificates::preferred(self.dir, self.db, &[name.to_owned()])?
                } else {
                    None
                };
                row["auth_certificate_id"] = json!(selected);
            } else if row.get("auth_certificate_id").is_none()
                && browser_login(&old)
                && attrs.get("certificate_id").is_some()
            {
                row["auth_certificate_id"] = old["certificate_id"].clone();
            }
            if old.get("auth_certificate_id").is_none()
                && browser_login(&old)
                && old["stream_tls"] != true
                && row["stream_tls"] != true
                && attrs.get("auth_certificate_id").is_some()
                && attrs.get("certificate_id").is_none()
            {
                row["certificate_id"] = Value::Null;
            }
        }
        if resource(kind) && !old["npm_origin"].is_null() && old["migration_blocked"] == true {
            if review {
                self.import_tls(kind, &row, false)?;
                row["migration_blocked"] = json!(false);
                row["npm_reviewed_at"] = json!(now());
                self.audit("Reviewed NPM import", &format!("{kind}:{}", id(&old)?))?;
            } else {
                row["migration_blocked"] = json!(true);
            }
        }
        if kind == "hosts"
            && !old["api_acl_id"].is_null()
            && attrs.get("api_acl_id").is_none()
            && [
                "type",
                "login",
                "user_list_ids",
                "allow_ids",
                "deny_ids",
                "logic",
                "conflict",
                "default_rule",
                "forward_auth",
                "bypass_ids",
                "otp_bypass_ids",
            ]
            .iter()
            .any(|&k| old[k] != row[k])
        {
            row["api_acl_id"] = Value::Null;
        }
        self.validate_refs(&row)?;
        match kind {
            "hosts" | "streams" => {
                self.validate_resource(kind, &row, &old)?;
                if !creating {
                    let snapshot = self.key.encrypt(old.to_string().as_bytes())?;
                    save(
                        self.db,
                        "revisions",
                        &mut json!({"scope":format!("{kind}:{}",id(&old)?),"at":now(),"snapshot":snapshot}),
                    )?;
                }
            }
            "users" | "members" => self.validate_user(kind, &old, &mut row, &attrs)?,
            "user_lists" => {
                if row.get("type").is_none() {
                    row["type"] = json!("local");
                }
                if row["name"].as_str().is_none_or(|s| s.trim().is_empty())
                    || row["type"] != "local"
                    || !creating && old["type"] != row["type"]
                {
                    return Err("local user list required".into());
                }
                if !creating && old != row {
                    for member in all(self.db, "members")? {
                        if member["list_id"] == row["id"] {
                            revoke(self.db, id(&member)?)?;
                        }
                    }
                }
            }
            "filters" => {
                self.admin()?;
                crate::filters::prepare_set(self.db, &mut row, &old)?;
            }
            "lists" => {
                normalize_list(&mut row)?;
                validate_network(self.db, &row)?;
                if !creating
                    && !matches!(row["type"].as_str(), Some("ip" | "network"))
                    && get(self.db, "settings", 1)?["metrics_allow_ids"]
                        .as_array()
                        .is_some_and(|ids| ids.contains(&row["id"]))
                {
                    return Err("metrics require a static list".into());
                }
            }
            "locks" => validation::lock(self.db, &row)?,
            "settings" => {
                if creating || id(&old)? != 1 {
                    return Err("no settings record".into());
                }
                if attrs.get("advanced_http").is_some() {
                    row.as_object_mut().unwrap().remove("startup_recovery");
                }
                crate::logbook::victoria::configure(&mut row, &old, self.key, secret)?;
                self.validate_settings(&mut row)?;
                row.as_object_mut().unwrap().remove("geoip_interval_hours");
                let source = crate::feeds::source(self.db, self.dir, &row)?;
                if crate::feeds::source(self.db, self.dir, &old)? != source
                    || source == "mmdb" && old["geoip_url"] != row["geoip_url"]
                {
                    self.db.execute(
                        "UPDATE access_sources SET refresh_at=0 WHERE key='geoip'",
                        [],
                    )?;
                }
            }
            _ => return Err("invalid record kind".into()),
        }
        let reset_stream = kind == "streams"
            && !creating
            && [
                "target",
                "port",
                "incoming_port",
                "tcp",
                "udp",
                "stream_tls",
                "certificate_id",
                "auth_certificate_id",
                "login",
                "auth_domain",
                "timeout",
                "totp_keys",
                "user_list_ids",
                "connection_mode",
                "enabled",
            ]
            .iter()
            .any(|k| row[*k] != old[*k]);
        if reset_stream {
            row["grant_revision"] = json!(managed::random_hex::<16>()?);
        }
        let n = save(self.db, kind, &mut row)?;
        if kind == "users" {
            active_admin(self.db)?;
        }
        if reset_stream {
            self.db.execute("DELETE FROM leases WHERE stream=?", [n])?;
            self.db.execute(
                "DELETE FROM identities WHERE scope=?",
                [format!("streams:{n}")],
            )?;
        }
        self.audit(
            if creating { "Created" } else { "Updated" },
            &format!("{kind}:{n}"),
        )?;
        Ok(row)
    }

    fn validate_user(&self, kind: &str, old: &Value, row: &mut Value, attrs: &Value) -> Result<()> {
        if old["npm_reset_required"] == true {
            let reset = attrs["password_hash"].as_str().is_none_or(str::is_empty)
                || attrs["password_hash"] == old["password_hash"];
            row["npm_reset_required"] = json!(reset);
            if row["enabled"] == true && reset {
                return Err("reset the imported password before enabling".into());
            }
        }
        if kind == "members" {
            if row["admin"] == true || !old.is_null() && old["list_id"] != row["list_id"] {
                return Err("invalid local member".into());
            }
            if get(
                self.db,
                "user_lists",
                row["list_id"].as_i64().ok_or("list required")?,
            )?["type"]
                != "local"
            {
                return Err("local list required".into());
            }
        } else if row.get("list_id").is_some() {
            return Err("invalid management account".into());
        }
        let username = row["username"].as_str().ok_or("missing username")?;
        if username.is_empty()
            || username.chars().count() > 128
            || username
                .chars()
                .any(|c| c == ':' || c.is_whitespace() || c.is_control())
            || !old.is_null() && old["username"] != row["username"]
        {
            return Err("invalid or changed username".into());
        }
        let hash = row["password_hash"].as_str().ok_or("password required")?;
        if hash.is_empty() || attrs.get("password_hash").is_some() && !basic::usable(hash) {
            return Err("unsupported password".into());
        }
        if all(self.db, kind)?.iter().any(|other| {
            other["id"] != row["id"]
                && row["list_id"] == other["list_id"]
                && other["username"]
                    .as_str()
                    .is_some_and(|n| n.to_lowercase() == username.to_lowercase())
        }) {
            return Err("duplicate username".into());
        }
        if !old.is_null() {
            revoke(self.db, id(old)?)?;
            if row["totp_secret"] != old["totp_secret"] {
                self.db
                    .execute("DELETE FROM recovery_codes WHERE uid=?", [id(old)?])?;
            }
        }
        Ok(())
    }

    pub fn remove(&self, kind: &str, n: i64, acl_id: Option<i64>) -> Result<()> {
        if !KINDS.contains(&kind) || kind == "settings" {
            return Err("cannot delete this record".into());
        }
        let row = self.require(kind, n)?;
        if !administrator(self.user) && !(kind == "locks" && row["type"] == "soft") {
            return Err("administrator required".into());
        }
        if matches!(kind, "lists" | "user_lists") {
            for acl in all(self.db, "api_acls")? {
                if acl["id"].as_i64() != acl_id
                    && (acl["list_id"] == n
                        || acl["networks"]
                            .as_object()
                            .is_some_and(|net| net.values().any(|v| v == n)))
                {
                    return Err("access list is still assigned".into());
                }
            }
        }
        if let Some((_, keys)) = REFERENCES.iter().find(|(k, _)| *k == kind) {
            for &other in KINDS {
                for source in all(self.db, other)? {
                    let referenced = |row: &Value| {
                        keys.iter().any(|&k| {
                            row[k] == n || row[k].as_array().is_some_and(|a| a.contains(&json!(n)))
                        })
                    };
                    if referenced(&source)
                        || source["locations"].as_array().is_some_and(|a| {
                            a.iter().any(|v| {
                                referenced(&v["access"]) || (kind == "filters" && referenced(v))
                            })
                        })
                    {
                        return Err("resource still referenced".into());
                    }
                }
            }
        }
        if kind == "filters" {
            self.db
                .execute("DELETE FROM filter_hits WHERE filter_id=?", [n])?;
        }
        managed::delete(self.db, kind, n)?;
        self.audit("Deleted", &format!("{kind}:{n}"))?;
        if kind == "users" {
            active_admin(self.db)?;
        }
        if matches!(kind, "members" | "users") {
            revoke(self.db, n)?;
            self.db
                .execute("DELETE FROM recovery_codes WHERE uid=?", [n])?;
        }
        if kind == "streams" {
            self.db.execute("DELETE FROM leases WHERE stream=?", [n])?;
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "op", rename_all = "snake_case")]
pub enum Change {
    Save {
        attrs: Value,
        revision: String,
        confirmed: bool,
        password: String,
        reset_totp: bool,
        review: bool,
        new_key: String,
        remove_keys: Vec<usize>,
        hostname: String,
    },
    Delete {
        id: i64,
        revision: String,
    },
    Toggle {
        id: i64,
        revision: String,
        enabled: bool,
    },
    Maintenance {
        id: i64,
        revision: String,
        enabled: bool,
    },
    Restore {
        id: i64,
        revision: String,
        snapshot: i64,
    },
    Revoke {
        id: i64,
        revision: String,
    },
    Duplicate {
        id: i64,
        revision: String,
    },
}
pub fn execute(dir: &Path, lease: &Lease, name: &str, kind: &str, change: Change) -> Result<Value> {
    use crate::activation::Update;
    use Change::*;
    let mut tls = None;
    let mut clear = None;
    let mut label_only = false;
    let result = lease.publish(dir, |db, key| {
        let user = managed::actor(db, name)?;
        let ctx = Context {
            db,
            key,
            dir,
            user: &user,
        };
        if !KINDS.contains(&kind) {
            return Err("unknown kind".into());
        }
        let mut reply = json!({});
        let row = match change {
            Save {
                mut attrs,
                revision: version,
                confirmed,
                password,
                reset_totp,
                review,
                new_key,
                mut remove_keys,
                hostname,
            } => {
                let old = if attrs.get("id").is_some() {
                    ctx.require(kind, id(&attrs)?)?
                } else {
                    Value::Null
                };
                revision(&old, &version)?;
                if !attrs.is_object()
                    || attrs
                        .as_object()
                        .unwrap()
                        .keys()
                        .any(|k| k != "id" && !fields::keys(kind).contains(&k.as_str()))
                {
                    return Err("unsupported form field".into());
                }
                if matches!(kind, "users" | "members") {
                    ctx.admin()?;
                    if !password.is_empty() {
                        attrs["password_hash"] = json!(identity::hash_password(&password)?);
                    }
                    if reset_totp {
                        attrs["totp_secret"] = Value::Null;
                    }
                }
                if resource(kind) && (!new_key.trim().is_empty() || !remove_keys.is_empty()) {
                    if !confirmed {
                        return Err("confirmation required".into());
                    }
                    let mut keys = old["totp_keys"].as_array().cloned().unwrap_or_default();
                    remove_keys.sort_unstable();
                    remove_keys.dedup();
                    for i in remove_keys.into_iter().rev() {
                        if i >= keys.len() {
                            return Err("unknown authenticator".into());
                        }
                        keys.remove(i);
                    }
                    let name = new_key.trim();
                    if !name.is_empty() {
                        if name.len() > 128
                            || name.chars().any(char::is_control)
                            || keys.iter().any(|v| v["name"] == name)
                            || keys.len() >= 32
                        {
                            return Err("invalid or duplicate authenticator name".into());
                        }
                        let secret = identity::new_factor()?;
                        keys.push(json!({"name":name,"secret":key.encrypt(secret.as_bytes())?}));
                        reply["enroll"] = json!({"name":name,"secret":secret});
                    }
                    attrs["totp_keys"] = json!(keys);
                }
                if kind == "settings"
                    && let Some(s) = attrs["management_domain"].as_str()
                {
                    let domain = s.to_ascii_lowercase();
                    if !domain.is_empty()
                        && old["management_domain"] != domain
                        && !domain.eq_ignore_ascii_case(&hostname)
                    {
                        return Err("open the console on this hostname first".into());
                    }
                    attrs["management_domain"] = json!(domain);
                }
                let saved = ctx.put_with_secret(kind, attrs, review, confirmed, &password)?;
                // Compare the validated output inside the write transaction.
                // The log policy and actual routes still require a full apply.
                if resource(kind) && !old.is_null() {
                    let mut expected = old;
                    if let Some(name) = saved.get("name") {
                        expected["name"] = name.clone();
                    }
                    label_only = saved == expected;
                }
                saved
            }
            Delete {
                id,
                revision: version,
            } => {
                let old = ctx.require(kind, id)?;
                revision(&old, &version)?;
                ctx.remove(kind, id, None)?;
                json!({"id":id,"list_id":old["list_id"]})
            }
            Toggle {
                id,
                revision: version,
                enabled,
            } => {
                if !resource(kind) && !matches!(kind, "users" | "members" | "user_lists" | "lists")
                {
                    return Err("invalid toggle".into());
                }
                revision(&ctx.require(kind, id)?, &version)?;
                ctx.put(kind, json!({"id":id,"enabled":enabled}), false, true)?
            }
            Maintenance {
                id,
                revision: version,
                enabled,
            } => {
                if kind != "hosts" {
                    return Err("maintenance requires proxy".into());
                }
                let host = ctx.require(kind, id)?;
                revision(&host, &version)?;
                if host["type"] != "proxy" {
                    return Err("maintenance requires proxy".into());
                }
                ctx.put(
                    kind,
                    json!({"id":id,"maintenance_enabled":enabled}),
                    false,
                    true,
                )?
            }
            Restore {
                id,
                revision: version,
                snapshot,
            } => {
                ctx.admin()?;
                if !resource(kind) {
                    return Err("invalid revision type".into());
                }
                let current = ctx.require(kind, id)?;
                revision(&current, &version)?;
                let rev = get(db, "revisions", snapshot)?;
                if rev["scope"] != format!("{kind}:{id}") {
                    return Err("incorrect revision".into());
                }
                let bytes = key.decrypt(rev["snapshot"].as_str().ok_or("missing snapshot")?)?;
                let mut old: Value = serde_json::from_slice(&bytes)?;
                if old["id"] != id {
                    return Err("revision mismatch".into());
                }
                old.as_object_mut().ok_or("bad revision")?.retain(|k, _| {
                    k == "id" || k == "totp_keys" || fields::keys(kind).contains(&k.as_str())
                });
                if kind == "hosts" {
                    old.as_object_mut()
                        .unwrap()
                        .entry("filter_ids")
                        .or_insert(json!([]));
                    old.as_object_mut()
                        .unwrap()
                        .entry("filter_code")
                        .or_insert(json!(403));
                }
                if kind == "hosts" && old["type"] == "proxy" {
                    if old.get("upstream_http_version").is_none() {
                        old["upstream_http_version"] = json!("1.1");
                    }
                    // Encrypted host revisions bypass the normal record reader.
                    // Do not inherit a later host's exception, CA or SNI on merge.
                    crate::store::default_legacy_upstream_tls(&mut old);
                    if old.get("upstream_verify").is_none() {
                        old["upstream_verify"] = json!(true);
                    }
                    if old["upstream_insecure"].is_null() {
                        old["upstream_insecure"] = json!(false);
                    }
                    for field in ["upstream_host", "upstream_tls_name", "upstream_ca_pem"] {
                        if old[field].is_null() {
                            old[field] = json!("");
                        }
                    }
                }
                let row = ctx.put(kind, old, false, true)?;
                ctx.audit("Restored revision", &format!("{kind}:{id}"))?;
                row
            }
            Revoke {
                id,
                revision: version,
            } => {
                ctx.admin()?;
                if kind != "streams" {
                    return Err("invalid resource type".into());
                }
                let mut row = ctx.require(kind, id)?;
                revision(&row, &version)?;
                row["grant_revision"] = json!(managed::random_hex::<16>()?);
                save(db, kind, &mut row)?;
                db.execute("DELETE FROM leases WHERE stream=?", [id])?;
                db.execute(
                    "DELETE FROM identities WHERE scope=?",
                    [format!("streams:{id}")],
                )?;
                ctx.audit("Revoked stream access", &format!("streams:{id}"))?;
                clear = Some(id);
                return Ok((json!({"id":id}), Update::None));
            }
            Duplicate {
                id,
                revision: version,
            } => {
                ctx.admin()?;
                if !resource(kind) {
                    return Err("invalid copy".into());
                }
                let mut row = ctx.require(kind, id)?;
                revision(&row, &version)?;
                if row["migration_blocked"] == true {
                    return Err("review the imported service first".into());
                }
                row.as_object_mut()
                    .ok_or("invalid service")?
                    .retain(|k, _| fields::keys(kind).contains(&k.as_str()));
                row["enabled"] = json!(false);
                row["name"] = json!(format!(
                    "{} (copy)",
                    row["name"].as_str().unwrap_or("Service")
                ));
                ctx.put(kind, row, false, true)?
            }
        };
        reply["id"] = row["id"].clone();
        if kind == "members" {
            reply["list_id"] = row["list_id"].clone();
        }
        if kind == "settings" {
            tls = Some(certificates::prepare_management(dir, &row, key)?);
        }
        let update = if kind == "users" || label_only {
            Update::None
        } else if kind == "streams" {
            Update::Streams
        } else if kind == "hosts" {
            Update::Services
        } else {
            Update::All
        };
        Ok((reply, update))
    })?;
    if label_only && dir == Path::new("/data") {
        crate::logbook::wake();
    }
    if let Some(id) = clear {
        crate::activation::clear_leases(dir, id)?;
    }
    if kind == "users" {
        crate::activation::refresh_profile(dir)?;
    }
    if let Some(changes) = tls {
        changes.commit();
    }
    Ok(result)
}

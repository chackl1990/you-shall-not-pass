pub mod managed;
pub mod recovery;
use crate::Result;
use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{Aead, Payload},
};
use argon2::password_hash::rand_core::{OsRng, RngCore};
use base64::{Engine, engine::general_purpose::STANDARD};
use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};
use std::{
    fs,
    io::{self, Read},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
};

// The Ruby store uses strict Base64 of IV || tag || ciphertext, with NRG1 as AAD.
#[derive(Clone)]
pub struct Secrets(Aes256Gcm);
impl Secrets {
    pub fn new(key: &[u8]) -> Result<Self> {
        Ok(Self(
            Aes256Gcm::new_from_slice(key).map_err(|_| "invalid master key length")?,
        ))
    }
    pub fn decrypt(&self, s: &str) -> Result<Vec<u8>> {
        let mut raw = STANDARD.decode(s)?;
        if raw.len() < 28 {
            return Err("invalid encrypted value".into());
        }
        let (nonce, body) = raw.split_at_mut(12);
        body.rotate_left(16);
        self.0
            .decrypt(
                (&*nonce).into(),
                Payload {
                    msg: body,
                    aad: b"NRG1",
                },
            )
            .map_err(|_| "authentication failed".into())
    }
    pub fn encrypt(&self, data: &[u8]) -> Result<String> {
        let mut iv = [0; 12];
        OsRng
            .try_fill_bytes(&mut iv)
            .map_err(|_| "random source unavailable")?;
        let mut body = self
            .0
            .encrypt(
                (&iv).into(),
                Payload {
                    msg: data,
                    aad: b"NRG1",
                },
            )
            .map_err(|_| "encryption failed")?;
        body.rotate_right(16);
        Ok(STANDARD.encode([iv.as_slice(), &body].concat()))
    }
}

fn sidecar(path: &Path) -> Result<Option<u64>> {
    match path.symlink_metadata() {
        Ok(meta) if meta.is_file() => Ok(Some(meta.len())),
        Ok(_) => Err("unsafe SQLite sidecar".into()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
}

// SQLite may try to create WAL sidecars even with SQLITE_OPEN_READ_ONLY.
// Only a checkpointed database with no sidecars can use immutable mode.
// Never retry a failed live read without the WAL, which can contain commits.
fn offline(dir: &Path) -> Result<bool> {
    let wal = sidecar(&dir.join("gate.sqlite-wal"))?;
    let shm = sidecar(&dir.join("gate.sqlite-shm"))?;
    let journal = sidecar(&dir.join("gate.sqlite-journal"))?;
    if journal.is_some_and(|len| len > 0) {
        return Err("pending SQLite rollback journal, use a consistent backup".into());
    }
    match (wal, shm) {
        (None, None) => Ok(true),
        (Some(_), Some(n)) if n > 0 => Ok(false),
        _ => Err("incomplete WAL snapshot, use a consistent backup".into()),
    }
}

fn immutable_uri(dir: &Path) -> Result<String> {
    use std::fmt::Write;
    let mut uri = String::from("file:");
    for &byte in dir
        .canonicalize()?
        .join("gate.sqlite")
        .as_os_str()
        .as_bytes()
    {
        match byte {
            b'/' | b'-' | b'.' | b'_' | b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' => {
                uri.push(byte as char)
            }
            _ => write!(&mut uri, "%{byte:02X}")?,
        }
    }
    uri.push_str("?mode=ro&immutable=1");
    Ok(uri)
}

/// Private, read-only overview connection. PID 1 holds the WAL open.
/// Pin the file identities, never a transaction, key, user or projection.
pub struct OverviewReader<'a> {
    dir: &'a Path,
    db: Connection,
    identity: [(u64, u64); 4],
}
impl<'a> OverviewReader<'a> {
    fn identity(dir: &Path) -> Result<[(u64, u64); 4]> {
        let file = |name| -> Result<_> {
            let meta = dir.join(name).symlink_metadata()?;
            if !meta.is_file() || meta.nlink() != 1 {
                return Err("invalid installation file".into());
            }
            Ok((meta.dev(), meta.ino()))
        };
        if !managed::writable(dir)? || offline(dir)? {
            return Err("live WAL required".into());
        }
        Ok([
            file("gate.sqlite")?,
            file("gate.sqlite-shm")?,
            file("gate.sqlite-wal")?,
            file("master.key")?,
        ])
    }

    pub fn open(dir: &'a Path) -> Result<Self> {
        let identity = Self::identity(dir)?;
        let db = Connection::open_with_flags(
            dir.join("gate.sqlite"),
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        db.busy_timeout(std::time::Duration::from_secs(3))?;
        db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY; PRAGMA query_only=ON; PRAGMA cache_size=-512;")?;
        Ok(Self { dir, db, identity })
    }

    pub fn read<T>(&mut self, read: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        if Self::identity(self.dir)? != self.identity {
            return Err("installation files changed".into());
        }
        let tx = self.db.transaction()?;
        verify_key(&tx, &master_key(self.dir)?)?;
        let result = read(&tx)?;
        tx.rollback()?;
        Ok(result)
    }
}

#[test]
fn overview_can_read_subsequent_commits_but_never_a_replaced_or_unverified_store() -> Result<()> {
    let dir = std::env::temp_dir().join(format!("ysnp-overview-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let writer = fixture(&dir)?;
    let mut reader = OverviewReader::open(&dir)?;
    let actor = |db: &Connection| managed::actor(db, "reader");
    assert!(reader.read(actor).is_err());
    writer.execute(
        "INSERT INTO records VALUES (2,'users',?)",
        [r#"{"id":2,"username":"reader","enabled":true,"admin":true}"#],
    )?;
    assert_eq!(reader.read(actor)?["admin"], true);
    assert!(
        reader
            .read(|db| Ok(db.execute("DELETE FROM records", [])?))
            .is_err()
    );
    writer.execute(
        "UPDATE records SET payload=json_set(payload,'$.enabled',json('false')) WHERE id=2",
        [],
    )?;
    assert!(reader.read(actor).is_err());
    assert!(reader.db.is_autocommit());
    writer.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    let key = dir.join("master.key");
    fs::write(&key, [9; 32])?;
    assert!(reader.read(|_| Ok(())).is_err());
    fs::write(&key, [7; 32])?;
    reader.read(|_| Ok(()))?;
    fs::rename(&key, dir.join("old.key"))?;
    fs::write(&key, [7; 32])?;
    assert!(reader.read(|_| Ok(())).is_err());
    drop(reader);
    drop(writer);
    fs::remove_dir_all(dir)?;
    Ok(())
}

fn master_key(dir: &Path) -> Result<Secrets> {
    let mut key = fs::File::options()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(dir.join("master.key"))?;
    let meta = key.metadata()?;
    if !meta.is_file() || meta.len() != 32 {
        return Err("invalid master key file".into());
    }
    let mut bytes = zeroize::Zeroizing::new([0; 32]);
    key.read_exact(&mut *bytes)?;
    Secrets::new(&*bytes)
}

pub fn verified_read<T>(dir: &Path, read: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
    verified_secrets(dir, |db, _| read(db))
}

pub(crate) fn verified_secrets<T>(
    dir: &Path,
    read: impl FnOnce(&Connection, &Secrets) -> Result<T>,
) -> Result<T> {
    let secrets = master_key(dir)?;
    let path = dir.join("gate.sqlite");
    let fingerprint = || -> Result<_> {
        let st = path.symlink_metadata()?;
        if !st.is_file() {
            return Err("regular database required".into());
        }
        Ok((
            st.dev(),
            st.ino(),
            st.len(),
            st.mtime(),
            st.mtime_nsec(),
            st.ctime(),
            st.ctime_nsec(),
        ))
    };
    let before = fingerprint()?;
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let snapshot = offline(dir)? && !(dir == Path::new("/data") && managed::writable(dir)?);
    let db = if snapshot {
        Connection::open_with_flags(immutable_uri(dir)?, flags | OpenFlags::SQLITE_OPEN_URI)?
    } else {
        Connection::open_with_flags(&path, flags)?
    };
    if !snapshot && dir == Path::new("/data") && managed::writable(dir)? {
        db.busy_timeout(std::time::Duration::from_secs(3))?;
        db.execute_batch(
            "PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY; PRAGMA query_only=ON; BEGIN;",
        )?;
        verify_key(&db, &secrets)?;
    } else {
        verify_store(&db, &secrets)?;
    }
    let result = read(&db, &secrets)?;
    // Reject a race with writer startup or a database replacement. Live
    // readers already have a consistent transaction maintained by SQLite.
    if snapshot && (!offline(dir)? || before != fingerprint()?) {
        return Err("database changed during read-only verification".into());
    }
    Ok(result)
}

fn verify_store(db: &Connection, secrets: &Secrets) -> Result<()> {
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; BEGIN;")?;
    let check: String = db.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
    if check != "ok" {
        return Err("SQLite integrity check failed".into());
    }
    verify_key(db, secrets)
}

fn verify_key(db: &Connection, secrets: &Secrets) -> Result<()> {
    let settings: String = db
        .prepare_cached("SELECT payload FROM records WHERE kind='settings' AND id=1")?
        .query_row([], |r| r.get(0))?;
    let settings: Value = serde_json::from_str(&settings)?;
    if secrets.decrypt(settings["check"].as_str().ok_or("missing key check")?)? != b"gate" {
        return Err("wrong master key".into());
    }
    let metrics: String = db
        .prepare_cached("SELECT encrypted_key FROM metrics_auth WHERE id=1")?
        .query_row([], |r| r.get(0))?;
    if secrets.decrypt(&metrics)?.is_empty() {
        return Err("empty metrics credential".into());
    }
    Ok(())
}

fn record(row: &rusqlite::Row<'_>) -> Result<(i64, Value)> {
    let id: i64 = row.get(0)?;
    let v: Value = serde_json::from_slice(row.get_ref(1)?.as_bytes()?)?;
    if v["id"].as_i64() != Some(id) {
        return Err("record id mismatch".into());
    }
    Ok((id, v))
}

// Older Ruby proxies can lack a TLS selection, or store "verify: false"
// without the separate risk acknowledgement. Resolve these rows on read,
// both for the gateway and for GUI/API edits. Never persist a migration on
// startup. New writes and contradictory switches still use strict validation.
pub(crate) fn default_legacy_upstream_tls(value: &mut Value) {
    if value["type"] == "proxy"
        && value["scheme"] == "https"
        && value.get("upstream_verify").is_none_or(|v| v == false)
        && value.get("upstream_insecure").is_none_or(|v| v == false)
    {
        value["upstream_verify"] = json!(true);
    }
}

fn service_record(kind: &str, row: &rusqlite::Row<'_>) -> Result<(i64, Value)> {
    let (id, mut value) = record(row)?;
    if kind == "hosts" {
        default_legacy_upstream_tls(&mut value);
    }
    Ok((id, value))
}

pub fn inspect(dir: &Path) -> Result<usize> {
    verified_read(dir, |db| {
        let mut st = db.prepare("SELECT id,payload FROM records")?;
        let mut rows = st.query([])?;
        let mut count = 0;
        while let Some(row) = rows.next()? {
            record(row)?;
            count += 1;
        }
        Ok(count)
    })
}

// Show only the server_name portion. Source folders may contain private
// identifiers. Match Ruby's host labels, including wildcard and local names.
fn authority(source: &str) -> Option<String> {
    let name = source.split('/').next()?;
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    if name.contains(':') {
        return name
            .parse::<std::net::Ipv6Addr>()
            .ok()
            .map(|ip| ip.to_string());
    }
    let bare = name.strip_prefix("*.").unwrap_or(name);
    bare.split('.')
        .all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        })
        .then(|| name.to_ascii_lowercase())
}

fn domains(v: &Value) -> Vec<String> {
    let mut names = Vec::new();
    let mut remaining = 640;
    if let Some(items) = v.as_array() {
        for name in items.iter().filter_map(Value::as_str).filter_map(authority) {
            if names.contains(&name) {
                continue;
            }
            // Names are ASCII and need no JSON escapes. Reserve both quotes
            // and the comma so large aliases never crowd out later hosts.
            if name.len() + 3 > remaining {
                break;
            }
            remaining -= name.len() + 3;
            names.push(name);
            if names.len() == 16 {
                break;
            }
        }
    }
    names
}

fn summary(kind: &str, id: i64, v: &Value) -> Option<Value> {
    if kind == "certificates" {
        // Never forward display names, errors, account details, PEM or paths.
        let source = match v["type"].as_str() {
            Some(s @ ("acme" | "internal" | "self_signed" | "import")) => s,
            _ => "unknown",
        };
        let status = match v["status"].as_str() {
            Some(
                s @ ("ready" | "pending" | "error" | "revoked" | "revoking" | "revoke_failed"
                | "awaiting_upload"),
            ) => s,
            _ => "unknown",
        };
        let date = |key: &str| {
            v[key]
                .as_i64()
                .filter(|n| (1..=253_402_300_799).contains(n))
        };
        let renew = matches!(source, "acme" | "internal" | "self_signed")
            && matches!(status, "ready" | "pending" | "error");
        return Some(json!({
            "id":id, "domains":domains(&v["domains"]), "source":source,
            "status":status, "deferred":v["deferred"] == true,
            "expires_at":date("expires_at"), "renew_at":if renew {date("renew_at")} else {None}
        }));
    }
    let enabled = v.get("enabled").is_none_or(|value| value == true);
    // Expose the method only. Neither free text nor account assignments are
    // part of the read-only overview.
    let login = match v.get("login") {
        None | Some(Value::Null) => "none",
        Some(Value::String(s)) => match s.as_str() {
            "" => "none",
            method @ ("none" | "basic" | "gui" | "gui_totp" | "totp") => method,
            _ => "unknown",
        },
        _ => "unknown",
    };
    if kind == "hosts" {
        let host_type = match v["type"].as_str() {
            Some(t @ ("proxy" | "redirect" | "dead" | "management")) => t,
            _ => "unknown",
        };
        let buffering = if host_type == "proxy" {
            Some(crate::routes::buffering(v)["proxy_request_buffering"])
        } else {
            None
        };
        Some(json!({
            "id":id,"domains":domains(&v["domains"]),"enabled":enabled,
            "kind":host_type,"buffering":buffering,"login":login,
            "maintenance":enabled && host_type == "proxy" && v["maintenance_enabled"] == true
        }))
    } else {
        let field = &v["incoming_port"];
        let port = field
            .as_u64()
            .or_else(|| field.as_str()?.parse().ok())
            .filter(|p| (1..=65535).contains(p))?;
        Some(json!({
            "id":id,"port":port,"tcp":v["tcp"]==true,"udp":v["udp"]==true,
            "enabled":enabled,"login":login
        }))
    }
}

// One read transaction. Counts cover every row, while previews are bounded
// and never copy raw records, credentials, targets or certificate material.
pub fn inventory(dir: &Path) -> Result<Value> {
    verified_read(dir, |db| {
        let mut report = json!({"counts":{},"hosts":[],"streams":[],"certificates":[]});
        // Count all stored services, not just the first 100 preview rows.
        // Missing enabled flags follow summary() for older snapshots. A
        // string or integer must never be treated as a JSON boolean.
        let active: i64 = db.query_row(
            "SELECT count(*) FROM records WHERE kind IN ('hosts','streams')
             AND coalesce(json_type(payload,'$.enabled'),'true')='true'",
            [],
            |r| r.get(0),
        )?;
        // Like the original dashboard, this counts saved blocks, not
        // whitelist rules or the preview's separate, live login history.
        let locks: i64 = db.query_row(
            "SELECT count(*) FROM records WHERE kind='locks'
             AND json_extract(payload,'$.type') IS NOT 'white'",
            [],
            |r| r.get(0),
        )?;
        report["counts"]["active"] = json!(active);
        report["counts"]["locks"] = json!(locks);
        let mut count = db.prepare("SELECT count(*) FROM records WHERE kind=?")?;
        let mut sample =
            db.prepare("SELECT id,payload FROM records WHERE kind=? ORDER BY id LIMIT 100")?;
        for kind in [
            "hosts",
            "streams",
            "lists",
            "users",
            "members",
            "certificates",
        ] {
            let total: i64 = count.query_row([kind], |r| r.get(0))?;
            report["counts"][kind] = json!(total);
            if matches!(kind, "hosts" | "streams") {
                let mut rows = sample.query([kind])?;
                let data = report[kind].as_array_mut().unwrap();
                while let Some(row) = rows.next()? {
                    let (id, v) = record(row)?;
                    if let Some(entry) = summary(kind, id, &v) {
                        data.push(entry);
                    }
                }
            }
        }
        // Keep absolute dates in the broker's snapshot cache. Include active
        // records beyond the table limit. Imports are always replaced by hand.
        let (expiry, renewal): (Option<i64>, Option<i64>) = db.query_row(
            "SELECT min(CASE WHEN json_type(payload,'$.expires_at')='integer'
                              AND json_extract(payload,'$.expires_at') BETWEEN 1 AND 253402300799
                             THEN json_extract(payload,'$.expires_at') END),
                    min(CASE WHEN json_extract(payload,'$.type') IN ('acme','internal','self_signed')
                              AND json_type(payload,'$.renew_at')='integer'
                              AND json_extract(payload,'$.renew_at') BETWEEN 1 AND 253402300799
                             THEN json_extract(payload,'$.renew_at') END)
             FROM records WHERE kind='certificates'
               AND json_extract(payload,'$.status') IN ('ready','pending','error')",
            [],
            |row| Ok((row.get(0)?,row.get(1)?)),
        )?;
        report["earliest_expiry"] = json!(expiry);
        report["earliest_renewal"] = json!(renewal);
        // Share the broker's existing reply limit. A large set of aliases
        // must never hide the dashboard or displace existing service rows.
        let mut remaining = (96usize * 1024).saturating_sub(serde_json::to_vec(&report)?.len());
        let mut rows = sample.query(["certificates"])?;
        let entries = report["certificates"].as_array_mut().unwrap();
        while let Some(row) = rows.next()? {
            if row.get_ref(1)?.as_bytes()?.len() > 1024 * 1024 {
                continue;
            }
            let (id, mut v) = record(row)?;
            if id < 1 {
                return Err("invalid inventory certificate id".into());
            }
            if let Some(names) = v["domains"].as_array_mut() {
                names.retain(|name| name.as_str().is_some_and(|s| !s.contains('/')));
            }
            let entry = summary("certificates", id, &v).ok_or("invalid certificate metadata")?;
            let size = serde_json::to_vec(&entry)?.len() + 1;
            if size > remaining {
                break;
            }
            entries.push(entry);
            remaining -= size;
        }
        if serde_json::to_vec(&report)?.len() > 96 * 1024 {
            return Err("inventory size limit".into());
        }
        Ok(report)
    })
}

#[test]
fn roundtrip() -> Result<()> {
    let s = Secrets::new(&[1; 32])?;
    for msg in ["", "gate", "résumé"] {
        let v = s.encrypt(msg.as_bytes())?;
        assert_eq!(s.decrypt(&v)?, msg.as_bytes());
        assert!(Secrets::new(&[2; 32])?.decrypt(&v).is_err());
    }
    assert!(s.decrypt("AA==").is_err());
    Ok(())
}

#[cfg(test)]
fn fixture(dir: &Path) -> Result<Connection> {
    let key = dir.join("master.key");
    let path = dir.join("gate.sqlite");
    fs::write(&key, [7; 32])?;
    let secrets = Secrets::new(&[7; 32])?;
    let writer = Connection::open(&path)?;
    writer.execute_batch(
        "PRAGMA journal_mode=WAL;
        CREATE TABLE records(id INTEGER PRIMARY KEY,kind TEXT,payload TEXT);
        CREATE TABLE metrics_auth(id INTEGER PRIMARY KEY, encrypted_key TEXT);",
    )?;
    let settings = serde_json::json!({"id":1,"check":secrets.encrypt(b"gate")?});
    writer.execute(
        "INSERT INTO records VALUES (1,'settings',?)",
        [settings.to_string()],
    )?;
    writer.execute(
        "INSERT INTO metrics_auth VALUES (1,?)",
        [secrets.encrypt(b"metrics fixture")?],
    )?;
    Ok(writer)
}

#[test]
fn live_and_checkpointed_wal_are_both_readable_without_writes() -> Result<()> {
    let dir = std::env::temp_dir().join(format!("ysnp-wal ?#%{}", std::process::id()));
    fs::create_dir(&dir)?;
    let path = dir.join("gate.sqlite");
    let wal = dir.join("gate.sqlite-wal");
    let shm = dir.join("gate.sqlite-shm");
    let key = dir.join("master.key");
    let writer = fixture(&dir)?;
    writer.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    let checkpoint = fs::read(&path)?;
    writer.execute("INSERT INTO records VALUES (2,'hosts',?)", [r#"{"id":2}"#])?;
    let pending = fs::read(&wal)?;
    assert!(!pending.is_empty());
    assert_eq!(inspect(&dir)?, 2); // The second row exists only in WAL.
    assert_eq!(inventory(&dir)?["counts"]["hosts"], 1);
    assert_eq!(checkpoint, fs::read(&path)?);
    assert_eq!(pending, fs::read(&wal)?);
    drop(writer);
    assert!(!wal.exists() && !shm.exists());
    let saved = fs::read(&path)?;
    assert_eq!(inspect(&dir)?, 2);
    assert_eq!(saved, fs::read(&path)?);
    assert!(!wal.exists() && !shm.exists());
    fs::write(&wal, pending)?;
    assert!(inspect(&dir).is_err()); // Never guess or regenerate a missing SHM.
    assert!(!shm.exists());
    fs::remove_file(&wal)?;
    std::os::unix::fs::symlink(&path, &wal)?;
    assert!(inspect(&dir).is_err());
    fs::remove_file(&wal)?;
    fs::write(&key, [8; 32])?;
    assert!(inspect(&dir).is_err());
    assert!(inventory(&dir).is_err());
    fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn inventory_is_bounded_and_exposes_only_public_route_metadata() -> Result<()> {
    let dir = std::env::temp_dir().join(format!("ysnp-inventory-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let writer = fixture(&dir)?;
    let insert = |kind: &str, mut payload: Value| -> Result<()> {
        payload["password"] = json!("PRIVATE");
        payload["target"] = json!("PRIVATE");
        writer.execute(
            "INSERT INTO records VALUES (?,?,?)",
            rusqlite::params![payload["id"].as_i64().unwrap(), kind, payload.to_string()],
        )?;
        Ok(())
    };
    for (i, kind) in ["lists", "users", "members", "certificates", "login_logs"]
        .iter()
        .enumerate()
    {
        insert(kind, json!({"id":i+2}))?;
    }
    insert(
        "hosts",
        json!({"id":10,"type":"proxy","domains":["App.Test/PRIVATE","APP.test","*.example.org","<PRIVATE>","https://PRIVATE","user:PRIVATE@test","::1"],"proxy_request_buffering":false,"proxy_buffering":true,"login":"gui_totp","maintenance_enabled":true,"totp_keys":["PRIVATE"]}),
    )?;
    insert(
        "hosts",
        json!({"id":11,"type":"PRIVATE","domains":["-PRIVATE","PRIVATE."],"enabled":false,"login":"PRIVATE","name":"PRIVATE"}),
    )?;
    insert(
        "streams",
        json!({"id":12,"incoming_port":"3389","port":9999,"tcp":true,"udp":false,"enabled":false}),
    )?;
    for (id, kind) in [(13, "soft"), (14, "hard"), (15, "white")] {
        insert("locks", json!({"id":id,"type":kind,"rule":"PRIVATE"}))?;
    }
    let small = inventory(&dir)?;
    assert_eq!(
        small,
        json!({
            "counts":{"hosts":2,"streams":1,"lists":1,"users":1,"members":1,"certificates":1,"active":1,"locks":2},
            "hosts":[{"id":10,"kind":"proxy","domains":["app.test","*.example.org","::1"],"buffering":false,"enabled":true,"login":"gui_totp","maintenance":true},
                     {"id":11,"kind":"unknown","domains":[],"buffering":null,"enabled":false,"login":"unknown","maintenance":false}],
            "streams":[{"id":12,"port":3389,"tcp":true,"udp":false,"enabled":false,"login":"none"}],
            "earliest_expiry": null, "earliest_renewal": null,
            "certificates":[{"id":5,"domains":[],"source":"unknown","status":"unknown","expires_at":null,"renew_at":null,"deferred":false}]
        })
    );
    let aliases = (0..35)
        .map(|i| format!("{}-{i}.example.test", "n".repeat(55)))
        .collect::<Vec<_>>();
    for id in 20..125 {
        insert(
            "hosts",
            json!({"id":id,"type":"proxy","domains":aliases,"proxy_request_buffering":true,"enabled":true,"login":"gui_totp"}),
        )?;
        insert(
            "streams",
            json!({"id":id+200,"incoming_port":65535,"udp":true,"enabled":id != 124,"login":"gui"}),
        )?;
    }
    for id in 400..505 {
        insert(
            "certificates",
            json!({"id":id,"type":"acme","status":"ready","domains":aliases,"expires_at":1000-id,"renew_at":900-id}),
        )?;
    }
    drop(writer);
    let large = inventory(&dir)?;
    assert_eq!(large["counts"]["hosts"], 107);
    assert_eq!(large["counts"]["streams"], 106);
    assert_eq!(large["counts"]["active"], 210);
    assert_eq!(large["counts"]["certificates"], 106);
    assert_eq!(large["earliest_expiry"], 496);
    assert_eq!(large["earliest_renewal"], 396);
    assert!((1..=100).contains(&large["certificates"].as_array().unwrap().len()));
    assert_eq!(large["counts"]["locks"], 2);
    assert_eq!(large["hosts"].as_array().unwrap().len(), 100);
    assert_eq!(large["streams"].as_array().unwrap().len(), 100);
    assert_eq!(large["hosts"][2]["buffering"], true);
    let output = serde_json::to_string(&large)?;
    assert!(output.len() <= 96 * 1024 && !output.contains("PRIVATE"));
    fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn certificate_inventory_keeps_only_saved_public_metadata() -> Result<()> {
    let dir = std::env::temp_dir().join(format!("ysnp-cert-inventory-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let writer = fixture(&dir)?;
    for item in [
        json!({"id":2,"name":"PRIVATE","type":"acme","status":"ready","domains":["A.test","*.A.test","A.test","PRIVATE/config","<PRIVATE>"],"expires_at":70,"renew_at":55,"deferred":true,"private_key":"PRIVATE","error":"PRIVATE","credentials":"PRIVATE"}),
        json!({"id":3,"type":"import","status":"ready","expires_at":65,"renew_at":25}),
        json!({"id":4,"type":"internal","status":"revoked","expires_at":10,"renew_at":5}),
        json!({"id":5,"type":"PRIVATE","status":"PRIVATE","expires_at":-2,"renew_at":0}),
        json!({"id":6,"type":"self_signed","status":"error","expires_at":85,"renew_at":40}),
    ] {
        writer.execute(
            "INSERT INTO records VALUES (?,'certificates',?)",
            rusqlite::params![item["id"].as_i64().unwrap(), item.to_string()],
        )?;
    }
    let report = inventory(&dir)?;
    assert!(!report.to_string().contains("PRIVATE"));
    assert_eq!(report["earliest_expiry"], 65);
    assert_eq!(report["earliest_renewal"], 40);
    let certs = &report["certificates"];
    assert_eq!(
        certs[0],
        json!({"id":2,"domains":["a.test","*.a.test"],"source":"acme","status":"ready","expires_at":70,"renew_at":55,"deferred":true})
    );
    for i in [1, 2, 3] {
        assert!(certs[i]["renew_at"].is_null());
    }
    assert!(certs[3]["expires_at"].is_null());
    drop(writer);
    fs::remove_dir_all(&dir)?;
    Ok(())
}

/// Resolve a saved network policy against a single consistent read transaction.
/// This diagnostic never creates a session, login log or stream permission.
pub fn network_policy(dir: &Path, scope: &str) -> Result<crate::access::Policy> {
    use crate::access::Policy;
    let service = match scope {
        "admin" | "global" => None,
        _ => {
            let (kind, number) = scope
                .split_once(':')
                .ok_or("expected hosts:ID or streams:ID")?;
            if !matches!(kind, "hosts" | "streams") {
                return Err("unknown service scope".into());
            }
            let id = number.parse::<i64>()?;
            if id <= 0 || id.to_string() != number {
                return Err("invalid resource id".into());
            }
            Some((kind, id))
        }
    };
    verified_read(dir, |db| {
        let one = |kind: &str, id: i64| -> Result<Value> {
            let mut query = db.prepare("SELECT id,payload FROM records WHERE kind=?1 AND id=?2")?;
            let mut rows = query.query((kind, id))?;
            Ok(record(rows.next()?.ok_or("missing configuration record")?)?.1)
        };
        let settings = one("settings", 1)?;
        let resource = service.map(|(kind, id)| one(kind, id)).transpose()?;
        let mut budget = 16usize * 1024 * 1024;
        let mut collect =
            |sql: &str, parameters: &[&dyn rusqlite::ToSql], limit: usize| -> Result<Vec<Value>> {
                let mut query = db.prepare(sql)?;
                let mut rows = query.query(parameters)?;
                let mut out = Vec::new();
                while let Some(row) = rows.next()? {
                    if out.len() == limit {
                        return Err("policy row limit exceeded".into());
                    }
                    budget = budget
                        .checked_sub(row.get_ref(1)?.as_bytes()?.len())
                        .ok_or("policy input limit")?;
                    out.push(record(row)?.1);
                }
                Ok(out)
            };
        let lists = collect(
            "SELECT id,payload FROM records WHERE kind='lists'",
            &[],
            4096,
        )?;
        let locks = collect(
            "SELECT id,payload FROM records WHERE kind='locks' AND json_extract(payload,'$.scope') IN ('global',?1)",
            &[&scope],
            65536,
        )?;
        Policy::compile(&settings, resource.as_ref(), scope, &lists, &locks)
    })
}

#[test]
fn saved_policy_reads_the_correct_service_and_pending_locks() -> Result<()> {
    use crate::access::{Decision, Reason};
    let dir = std::env::temp_dir().join(format!("ysnp-policy-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let writer = fixture(&dir)?;
    let save = |kind: &str, v: Value| -> Result<()> {
        writer.execute(
            "INSERT INTO records VALUES (?,?,?)",
            rusqlite::params![v["id"].as_i64().unwrap(), kind, v.to_string()],
        )?;
        Ok(())
    };
    save(
        "lists",
        json!({"id":8,"name":"Build","type":"network","entries":["192.0.2.0/24"]}),
    )?;
    save(
        "hosts",
        json!({"id":2,"allow_ids":[8],"default_rule":"deny","login":"gui"}),
    )?;
    save("streams", json!({"id":3,"enabled":false}))?;
    let ip = "192.0.2.5";
    let host = network_policy(&dir, "hosts:2")?;
    assert_eq!(host.check(ip, 50), Decision::Login);
    assert_eq!(
        host.check("198.51.100.1", 50),
        Decision::Deny(Reason::DefaultDeny)
    );
    assert_eq!(
        network_policy(&dir, "streams:3")?.check(ip, 50),
        Decision::Deny(Reason::Disabled)
    );
    save(
        "locks",
        json!({"id":9,"scope":"hosts:2","type":"hard","rule":ip}),
    )?;
    assert_eq!(
        network_policy(&dir, "hosts:2")?.check(ip, 50),
        Decision::Deny(Reason::HardLock)
    );
    assert_eq!(
        network_policy(&dir, "admin")?.check(ip, 50),
        Decision::Allow
    );
    for invalid in [
        "hosts:3",
        "streams:2",
        "hosts:02",
        "users:1",
        "hosts:0",
        "../admin",
    ] {
        assert!(network_policy(&dir, invalid).is_err());
    }
    drop(writer);
    fs::remove_dir_all(dir)?;
    Ok(())
}

/// Only service records. No console accounts or certificate keys are copied
/// into the long-lived gateway. All rows come from one checked transaction.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayData {
    /// Ephemeral activation hint. Never read from user-supplied settings.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stream_edit: bool,
    pub settings: Value,
    pub hosts: Vec<Value>,
    pub streams: Vec<Value>,
    pub lists: Vec<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub filters: Vec<Value>,
    pub locks: Vec<Value>,
    pub members: Vec<Value>,
    pub user_lists: Vec<Value>,
    pub certificates: Vec<Value>,
}

pub fn gateway(dir: &Path) -> Result<GatewayData> {
    verified_secrets(dir, gateway_from)
}

pub fn gateway_from(db: &Connection, secrets: &Secrets) -> Result<GatewayData> {
    gateway_projected(db, secrets, |_| {})
}

fn gateway_projected(
    db: &Connection,
    secrets: &Secrets,
    mut project: impl FnMut(&mut Value),
) -> Result<GatewayData> {
    let mut budget = 32 * 1024 * 1024usize;
    let mut query = db.prepare("SELECT id,payload FROM records WHERE kind=? ORDER BY id")?;
    let mut collect = |kind: &str, limit: usize| -> Result<Vec<Value>> {
        let mut rows = query.query([kind])?;
        let mut values = Vec::new();
        while let Some(row) = rows.next()? {
            if values.len() == limit {
                return Err("gateway record limit".into());
            }
            budget = budget
                .checked_sub(row.get_ref(1)?.as_bytes()?.len())
                .ok_or("gateway snapshot limit")?;
            values.push(service_record(kind, row)?.1);
        }
        Ok(values)
    };
    let mut settings = collect("settings", 1)?
        .pop()
        .filter(|v| v["id"] == 1)
        .ok_or("missing gateway settings")?;
    settings
        .as_object_mut()
        .ok_or("invalid settings")?
        .retain(|k, _| !k.starts_with("vl_"));
    project(&mut settings);
    let mut hosts = collect("hosts", 512)?;
    let mut streams = collect("streams", 512)?;
    for item in hosts.iter_mut().chain(streams.iter_mut()) {
        project(item);
        if item.get("enabled").is_none() {
            item["enabled"] = json!(true);
        }
    }
    host_enrollments(&mut hosts, db, secrets)?;
    host_enrollments(&mut streams, db, secrets)?;
    let mut members = collect("members", 65536)?;
    let count = hosts.len();
    hosts.append(&mut streams);
    application_enrollments(&hosts, &mut members, db, secrets)?;
    let streams = hosts.split_off(count);
    let mut lists = collect("lists", 4096)?;
    for list in &mut lists {
        crate::feeds::project(list)?;
    }
    Ok(GatewayData {
        stream_edit: false,
        settings,
        hosts,
        streams,
        lists,
        filters: collect("filters", crate::filters::MAX_SETS)?,
        locks: collect("locks", 65536)?,
        members,
        user_lists: collect("user_lists", 4096)?,
        certificates: collect("certificates", 4096)?,
    })
}

#[test]
fn legacy_proxy_tls_is_verified_unless_the_primary_exception_was_acknowledged() -> Result<()> {
    let db = Connection::open_in_memory()?;
    db.execute_batch(
        r#"CREATE TABLE records (id INTEGER, kind TEXT, payload TEXT);
           INSERT INTO records VALUES (1,'settings','{"id":1}');"#,
    )?;
    let key = Secrets::new(&[2; 32])?;
    for (verify, risk, checked) in [
        (None, None, true),
        (Some(false), None, true),
        (Some(false), Some(false), true),
        (Some(true), None, true),
        (Some(false), Some(true), false),
    ] {
        let mut host = json!({"id":7,"enabled":true,"type":"proxy","domains":["old.test"],
        "scheme":"https","target":"192.0.2.1","port":443,"locations":[
            {"path":"/other","scheme":"https","target":"192.0.2.2","port":443}
        ]});
        if let Some(value) = verify {
            host["upstream_verify"] = json!(value);
        }
        if let Some(value) = risk {
            host["upstream_insecure"] = json!(value);
        }
        db.execute("DELETE FROM records WHERE kind='hosts'", [])?;
        db.execute(
            "INSERT INTO records VALUES (7,'hosts',?)",
            [host.to_string()],
        )?;
        let data = gateway_from(&db, &key)?;
        assert_eq!(data.hosts[0]["upstream_verify"], checked);
        assert_eq!(managed::get(&db, "hosts", 7)?, data.hosts[0]);
        assert_eq!(managed::all(&db, "hosts")?, data.hosts);
        let config = crate::routes::live::render(&data, false)?.config;
        assert!(config.contains("proxy_ssl_verify on;"));
        assert_eq!(config.contains("proxy_ssl_verify off;"), !checked);
        assert!(config.contains("proxy_ssl_name 192.0.2.2;"));
        let saved: String =
            db.query_row("SELECT payload FROM records WHERE kind='hosts'", [], |r| {
                r.get(0)
            })?;
        assert_eq!(saved, host.to_string());
    }
    Ok(())
}

// Authenticate each saved factor before attaching private, in-memory fields.
// No snapshot-provided plaintext or last-used timestamp is authoritative.
fn enrollment(cipher: &str, db: &Connection, secrets: &Secrets) -> Result<(String, Option<Value>)> {
    use rusqlite::OptionalExtension;
    use sha2::{Digest, Sha256};
    if cipher.len() > 512 {
        return Err("invalid application enrollment".into());
    }
    let secret = String::from_utf8(secrets.decrypt(cipher)?).map_err(|_| "invalid enrollment")?;
    if !(8..=128).contains(&secret.len())
        || !secret
            .bytes()
            .all(|c| c.is_ascii_uppercase() || b"234567=".contains(&c))
    {
        return Err("unsupported application enrollment".into());
    }
    let hash = format!("{:x}", Sha256::digest(secret.as_bytes()));
    let floor: Option<i64> = db
        .query_row("SELECT at FROM used_codes WHERE key=?1", [&hash], |r| {
            r.get(0)
        })
        .optional()?;
    Ok((secret, floor.map(|at| json!([hash, at]))))
}

fn save_enrollment(item: &mut Value, (secret, floor): (String, Option<Value>)) {
    if let Some(mark) = floor {
        item["ysnp_totp_floor"] = mark;
    }
    item["ysnp_totp_plain"] = Value::String(secret);
}

fn host_enrollments(hosts: &mut [Value], db: &Connection, secrets: &Secrets) -> Result<()> {
    for host in hosts {
        let active = host["enabled"] == true && host["login"] == "totp";
        let Some(keys) = host.get_mut("totp_keys").and_then(Value::as_array_mut) else {
            continue;
        };
        for item in keys.iter_mut() {
            if let Some(fields) = item.as_object_mut() {
                fields.remove("ysnp_totp_plain");
                fields.remove("ysnp_totp_floor");
            }
        }
        // Keep the per-request checks bounded. Accounts::totp rejects any
        // unsupported or incomplete key set before enabling the host.
        if !active || keys.len() > crate::basic::MAX_HOST_KEYS {
            continue;
        }
        for item in keys.iter_mut() {
            if item.get("enabled").is_some_and(|v| v != true) {
                continue;
            }
            if let Some(cipher) = item.get("secret").and_then(Value::as_str) {
                let secret = enrollment(cipher, db, secrets)?;
                save_enrollment(item, secret);
            }
        }
    }
    Ok(())
}

// Reserved in-memory fields are never trusted from storage. Only decrypt
// application factors required by assigned, enabled browser-login hosts.
fn application_enrollments(
    hosts: &[Value],
    members: &mut [Value],
    db: &Connection,
    secrets: &Secrets,
) -> Result<()> {
    let assigned = hosts
        .iter()
        .filter(|h| h["enabled"] == true && matches!(h["login"].as_str(), Some("gui" | "gui_totp")))
        .flat_map(|h| h["user_list_ids"].as_array().into_iter().flatten())
        .filter_map(Value::as_i64)
        .collect::<std::collections::HashSet<_>>();
    for user in members {
        let fields = user.as_object_mut().ok_or("invalid application member")?;
        fields.remove("ysnp_totp_plain");
        fields.remove("ysnp_totp_floor");
        if user["enabled"] != true
            || !user["list_id"]
                .as_i64()
                .is_some_and(|id| assigned.contains(&id))
        {
            continue;
        }
        let Some(cipher) = user["totp_secret"].as_str().filter(|s| !s.is_empty()) else {
            continue;
        };
        let secret = enrollment(cipher, db, secrets)?;
        save_enrollment(user, secret);
    }
    Ok(())
}

#[test]
fn application_factors_are_authenticated_and_replay_watermarks_imported() -> Result<()> {
    use sha2::{Digest, Sha256};
    let db = Connection::open_in_memory()?;
    db.execute_batch("CREATE TABLE used_codes(key TEXT PRIMARY KEY,at INTEGER NOT NULL)")?;
    let key = Secrets::new(&[2; 32])?;
    let value = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    let digest = format!("{:x}", Sha256::digest(value.as_bytes()));
    db.execute("INSERT INTO used_codes VALUES(?1,1234)", [&digest])?;
    let mut resources = vec![
        json!({"login":"totp","enabled":true,"totp_keys":[
           {"secret":key.encrypt(value.as_bytes())?,"ysnp_totp_plain":"untrusted"},
           {"enabled":false,"secret":"ignored","ysnp_totp_floor":["bad",0],"ysnp_totp_plain":"untrusted"}]}),
        json!({"login":"none","enabled":true,"totp_keys":[{"ysnp_totp_plain":"bad"}]}),
    ];
    host_enrollments(&mut resources, &db, &key)?;
    assert_eq!(resources[0]["totp_keys"][0]["ysnp_totp_plain"], value);
    assert_eq!(
        resources[0]["totp_keys"][0]["ysnp_totp_floor"],
        json!([digest, 1234])
    );
    assert!(
        resources[0]["totp_keys"][1]
            .get("ysnp_totp_plain")
            .is_none()
    );
    assert!(
        resources[0]["totp_keys"][1]
            .get("ysnp_totp_floor")
            .is_none()
    );
    assert!(
        resources[1]["totp_keys"][0]
            .get("ysnp_totp_plain")
            .is_none()
    );
    resources[0]["totp_keys"][0]["secret"] = json!("tampered");
    assert!(host_enrollments(&mut resources, &db, &key).is_err());
    let mut users = vec![
        json!({"id":4,"list_id":3,"enabled":true,"totp_secret":key.encrypt(value.as_bytes())?}),
        json!({"id":5,"list_id":30,"enabled":true,"ysnp_totp_plain":"BAD","ysnp_totp_floor":["BAD",1000]}),
    ];
    let hosts = [json!({"login":"gui_totp","enabled":true,"user_list_ids":[3]})];
    application_enrollments(&hosts, &mut users, &db, &key)?;
    assert_eq!(users[0]["ysnp_totp_plain"], value);
    assert_eq!(users[0]["ysnp_totp_floor"], json!([digest, 1234]));
    assert!(users[1].get("ysnp_totp_plain").is_none() && users[1].get("ysnp_totp_floor").is_none());
    users[0]["totp_secret"] = json!("tampered");
    assert!(application_enrollments(&hosts, &mut users, &db, &key).is_err());
    Ok(())
}

// The web and monitoring workers never receive the master key or raw rows.
// Derive each view under a single verified read transaction. No fields
// supplied under private ysnp_* names may become authoritative.
fn project(
    db: &Connection,
    kind: &str,
    keys: &[&str],
    max: usize,
    budget: &mut usize,
) -> Result<Vec<Value>> {
    let mut query = db.prepare("SELECT id,payload FROM records WHERE kind=? ORDER BY id")?;
    let mut rows = query.query([kind])?;
    let mut result = Vec::new();
    while let Some(row) = rows.next()? {
        if result.len() >= max {
            return Err("profile row limit".into());
        }
        *budget = budget
            .checked_sub(row.get_ref(1)?.as_bytes()?.len())
            .ok_or("profile input limit")?;
        let (id, mut value) = record(row)?;
        if id < 1 {
            return Err("invalid profile id".into());
        }
        value
            .as_object_mut()
            .ok_or("invalid profile data")?
            .retain(|k, _| k == "id" || keys.contains(&k.as_str()));
        result.push(value);
    }
    Ok(result)
}
fn network_view(db: &Connection, budget: &mut usize) -> Result<(Vec<Value>, Vec<Value>)> {
    let mut lists = project(
        db,
        "lists",
        &[
            "name", "type", "enabled", "entries", "list_ids", "url", "format", "column",
        ],
        4096,
        budget,
    )?;
    for list in &mut lists {
        crate::feeds::project(list)?;
    }
    let mut locks = project(
        db,
        "locks",
        &["type", "scope", "expires_at", "rule", "automatic", "at"],
        65536,
        budget,
    )?;
    locks.retain(|v| {
        !v["scope"]
            .as_str()
            .is_some_and(|s| s.starts_with("hosts:") || s.starts_with("streams:"))
    });
    Ok((lists, locks))
}
pub fn console_profile(dir: &Path) -> Result<Value> {
    console_access(dir, false)
}

pub fn console_access(dir: &Path, managed: bool) -> Result<Value> {
    verified_secrets(dir, |db, secrets| {
        let mut budget = 32 * 1024 * 1024;
        let mut users = project(
            db,
            "users",
            &[
                "list_id",
                "username",
                "enabled",
                "admin",
                "password_hash",
                "force_change",
                "totp_required",
                "npm_reset_required",
                "totp_secret",
            ],
            4096,
            &mut budget,
        )?;
        if users.is_empty() && !managed {
            return Ok(Value::Null);
        }
        for user in &mut users {
            if managed {
                let eligible = managed::manager(db, user)?;
                if !eligible {
                    user["enabled"] = json!(false);
                }
                user["fingerprint"] = json!(crate::management::account::fingerprint(user));
            }
            let item = user.as_object_mut().ok_or("invalid console user")?;
            let saved = item.remove("totp_secret").unwrap_or(Value::Null);
            if (!managed && item.get("admin") != Some(&Value::Bool(true)))
                || item.get("enabled") != Some(&Value::Bool(true))
                || item.contains_key("list_id")
            {
                item.remove("password_hash");
                continue;
            }
            if !saved.is_null() && saved != "" {
                let (secret, floor) =
                    enrollment(saved.as_str().ok_or("invalid factor")?, db, secrets)?;
                user["totp_secret"] = json!("present");
                save_enrollment(user, (secret, floor));
            }
        }
        let settings = project(
            db,
            "settings",
            &[
                "global_ids",
                "login_delay",
                "session_hours",
                "remember_days",
                "admin_remember",
                "timezone",
                "management_domain",
                "blocked_response",
                "trusted_proxies",
            ],
            1,
            &mut budget,
        )?
        .pop()
        .ok_or("missing settings")?;
        let (lists, locks) = network_view(db, &mut budget)?;
        let mut view = json!({"users":users,"lists":lists,"locks":locks,"settings":settings,"managed":managed});
        if managed {
            if settings["admin_remember"] == true {
                view["remembered"] = crate::management::account::remembered(db, secrets)?;
            }
            let (cert, mut key) = crate::certificates::management_pair(dir, db)?;
            view["tls"] =
                json!({"certificate":std::str::from_utf8(&cert)?,"key":std::str::from_utf8(&key)?});
            key.fill(0);
        }
        if managed && users.is_empty() {
            view["setup"] = json!(true);
        }
        Ok(view)
    })
}

pub type MonitorView = (Value, crate::access::Policy, Vec<u8>, Vec<Value>);
pub fn monitoring(dir: &Path) -> Result<MonitorView> {
    verified_secrets(dir, |db, secrets| {
        let mut budget = 32 * 1024 * 1024;
        let mut settings = project(
            db,
            "settings",
            &[
                "monitoring_enabled",
                "native_metrics",
                "log_interval",
                "blocked_response",
                "metrics_allow_ids",
                "global_ids",
                "trusted_proxies",
            ],
            1,
            &mut budget,
        )?
        .pop()
        .ok_or("missing settings")?;
        let (lists, locks) = network_view(db, &mut budget)?;
        let policy = crate::access::Policy::current(&settings, None, "admin", &lists, &locks)?;
        let has_policy: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('metrics_auth') WHERE name='required')",
            [],
            |r| r.get(0),
        )?;
        let required = if has_policy {
            db.query_row("SELECT required FROM metrics_auth WHERE id=1", [], |r| {
                r.get::<_, i64>(0)
            })? != 0
        } else {
            true
        };
        settings["metrics_token_required"] = serde_json::Value::Bool(required);
        let key: String = db.query_row(
            "SELECT encrypted_key FROM metrics_auth WHERE id=1",
            [],
            |row| row.get(0),
        )?;
        let certs = project(
            db,
            "certificates",
            &["name", "status", "valid_from", "expires_at", "deferred"],
            4096,
            &mut budget,
        )?;
        Ok((settings, policy, secrets.decrypt(&key)?, certs))
    })
}

#[test]
fn profiles_separate_administrators_and_monitoring_secrets() -> Result<()> {
    let dir = std::env::temp_dir().join(format!("ysnp-profile-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let db = fixture(&dir)?;
    assert_eq!(console_profile(&dir)?, Value::Null);
    let factor = Secrets::new(&[7; 32])?.encrypt(b"JBSWY3DPEHPK3PXP")?;
    db.execute_batch("CREATE TABLE used_codes(key TEXT,at INTEGER)")?;
    for (id, kind, row) in [
        (
            2,
            "users",
            json!({"id":2,"username":"admin","admin":true,"enabled":true,"password_hash":"adminhash","totp_secret":factor,"ysnp_totp_plain":"spoof","ysnp_totp_floor":[1,2],"extra":"private"}),
        ),
        (
            3,
            "users",
            json!({"id":3,"admin":false,"password_hash":"private","totp_secret":"bad"}),
        ),
        (
            4,
            "certificates",
            json!({"id":4,"name":"test","private_key":"private"}),
        ),
    ] {
        db.execute(
            "INSERT INTO records VALUES (?,?,?)",
            rusqlite::params![id, kind, row.to_string()],
        )?;
    }
    let view = console_profile(&dir)?;
    assert_eq!(view["users"][0]["ysnp_totp_plain"], "JBSWY3DPEHPK3PXP");
    assert_eq!(view["users"][0]["totp_secret"], "present");
    for key in [
        "private",
        "check",
        "metrics fixture",
        "ysnp_totp_floor",
        factor.as_str(),
    ] {
        assert!(!view.to_string().contains(key));
    }
    let (settings, _, token, certs) = monitoring(&dir)?;
    assert_eq!(token, b"metrics fixture");
    assert_eq!(settings, json!({"id":1,"metrics_token_required":true}));
    assert_eq!(certs, vec![json!({"id":4,"name":"test"})]);
    drop(db);
    fs::remove_dir_all(&dir)?;
    Ok(())
}

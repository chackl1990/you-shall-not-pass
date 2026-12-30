use crate::Result;
use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{Aead, Payload},
};
use argon2::password_hash::rand_core::{OsRng, RngCore};
use base64::{Engine, engine::general_purpose::STANDARD};
use rusqlite::{Connection, OpenFlags};
use serde_json::Value;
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

pub fn inspect(dir: &Path) -> Result<usize> {
    let mut key = fs::File::options()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(dir.join("master.key"))?;
    let meta = key.metadata()?;
    if !meta.is_file() || meta.len() != 32 {
        return Err("invalid master key file".into());
    }
    let mut bytes = [0; 32];
    key.read_exact(&mut bytes)?;
    let secrets = Secrets::new(&bytes)?;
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
    let snapshot = offline(dir)?;
    let db = if snapshot {
        Connection::open_with_flags(immutable_uri(dir)?, flags | OpenFlags::SQLITE_OPEN_URI)?
    } else {
        Connection::open_with_flags(&path, flags)?
    };
    let count = inspect_rows(&db, &secrets)?;
    // Reject a race with writer startup or a database replacement. Live
    // readers already have a consistent transaction maintained by SQLite.
    if snapshot && (!offline(dir)? || before != fingerprint()?) {
        return Err("database changed during read-only verification".into());
    }
    Ok(count)
}

fn inspect_rows(db: &Connection, secrets: &Secrets) -> Result<usize> {
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; BEGIN;")?;
    let check: String = db.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
    if check != "ok" {
        return Err("SQLite integrity check failed".into());
    }
    let settings: String = db.query_row(
        "SELECT payload FROM records WHERE kind='settings' AND id=1",
        [],
        |r| r.get(0),
    )?;
    let settings: Value = serde_json::from_str(&settings)?;
    if secrets.decrypt(settings["check"].as_str().ok_or("missing key check")?)? != b"gate" {
        return Err("wrong master key".into());
    }
    let metrics: String = db.query_row(
        "SELECT encrypted_key FROM metrics_auth WHERE id=1",
        [],
        |r| r.get(0),
    )?;
    if secrets.decrypt(&metrics)?.is_empty() {
        return Err("empty metrics credential".into());
    }
    let mut st = db.prepare("SELECT id,payload FROM records")?;
    let mut rows = st.query([])?;
    let mut count = 0;
    while let Some(row) = rows.next()? {
        let v: Value = serde_json::from_str(&row.get::<_, String>(1)?)?;
        if v["id"].as_i64() != Some(row.get(0)?) {
            return Err("record id mismatch".into());
        }
        count += 1;
    }
    Ok(count)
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

#[test]
fn live_and_checkpointed_wal_are_both_readable_without_writes() -> Result<()> {
    let dir = std::env::temp_dir().join(format!("ysnp-wal ?#%{}", std::process::id()));
    fs::create_dir(&dir)?;
    let path = dir.join("gate.sqlite");
    let wal = dir.join("gate.sqlite-wal");
    let shm = dir.join("gate.sqlite-shm");
    let key = dir.join("master.key");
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
    writer.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    let checkpoint = fs::read(&path)?;
    writer.execute("INSERT INTO records VALUES (2,'hosts',?)", [r#"{"id":2}"#])?;
    let pending = fs::read(&wal)?;
    assert!(!pending.is_empty());
    assert_eq!(inspect(&dir)?, 2); // The second row exists only in WAL.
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
    fs::remove_dir_all(&dir)?;
    Ok(())
}

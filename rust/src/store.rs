use crate::Result;
use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{Aead, Payload},
};
use argon2::password_hash::rand_core::{OsRng, RngCore};
use base64::{Engine, engine::general_purpose::STANDARD};
use rusqlite::{Connection, OpenFlags};
use serde_json::Value;
use std::{fs, path::Path};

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

pub fn inspect(dir: &Path) -> Result<usize> {
    let secrets = Secrets::new(&fs::read(dir.join("master.key"))?)?;
    let db = Connection::open_with_flags(
        dir.join("gate.sqlite"),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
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

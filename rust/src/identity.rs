use crate::Result;
use argon2::{
    Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version,
    password_hash::{SaltString, rand_core::OsRng},
};
use hmac::{Hmac, Mac};
use rusqlite::Connection;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub fn hash_password(password: &str) -> Result<String> {
    if password.len() > 512 || password.chars().count() < 10 {
        return Err("invalid password length".into());
    }
    hash_imported(password)
}
pub(crate) fn hash_imported(password: &str) -> Result<String> {
    if !(1..=512).contains(&password.len()) {
        return Err("invalid imported password".into());
    }
    let a = Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(32768, 3, 1, None).unwrap(),
    );
    Ok(
        a.hash_password(password.as_bytes(), &SaltString::generate(&mut OsRng))
            .map_err(|_| "password hash failed")?
            .to_string(),
    )
}

pub struct Verifier;
impl Verifier {
    pub fn new() -> Result<Self> {
        Ok(Self)
    }
    // Caller must pass None for disabled, unknown or out-of-scope accounts.
    pub fn matches(&self, hash: Option<&str>, password: &str) -> bool {
        let actual = hash.filter(|_| (1..=512).contains(&password.len()));
        if let Some(h) = actual {
            if h.starts_with("$argon2id$")
                && let Ok(parsed) = PasswordHash::new(h)
            {
                return Argon2::default()
                    .verify_password(password.as_bytes(), &parsed)
                    .is_ok();
            }
            if ["$2a$", "$2b$", "$2y$"]
                .iter()
                .any(|prefix| h.starts_with(prefix))
                && let Ok(result) = bcrypt::verify(password, h)
            {
                return result;
            }
        }
        // Matching an unknown account always incurs the same Argon2 work.
        // No real password or reusable credential is stored for that purpose.
        let mut discarded = [0; 32];
        if let Ok(params) = Params::new(32768, 3, 1, None) {
            let _ = Argon2::new(Algorithm::Argon2id, Version::V0x13, params).hash_password_into(
                b"invalid",
                b"no matching user",
                &mut discarded,
            );
        }
        false
    }
}

// Preserve existing Base32 enrollments and their database replay keys.
pub fn accept_code(db: &Connection, secret: &str, code: &str, now: i64) -> Result<bool> {
    let raw = secret.trim_end_matches('=');
    if !(8..=128).contains(&raw.len())
        || code.len() != 6
        || !code.bytes().all(|b| b.is_ascii_digit())
        || now < 30
    {
        return Ok(false);
    }
    let mut key = Vec::new();
    let (mut bits, mut buf) = (0, 0u16);
    for b in raw.bytes() {
        let val = match b.to_ascii_uppercase() {
            v @ b'A'..=b'Z' => v - b'A',
            v @ b'2'..=b'7' => v - b'2' + 26,
            _ => return Ok(false),
        };
        buf = (buf << 5) | u16::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            key.push((buf >> bits) as u8)
        }
    }
    let mut valid = None;
    for step in (now / 30 - 1)..=(now / 30 + 1) {
        let mut mac = Hmac::<Sha1>::new_from_slice(&key)?;
        mac.update(&step.to_be_bytes());
        let digest = mac.finalize().into_bytes();
        let i = usize::from(digest[19] & 15);
        let num = u32::from_be_bytes(digest[i..i + 4].try_into()?) & 0x7fffffff;
        if bool::from(
            code.as_bytes()
                .ct_eq(format!("{:06}", num % 1000000).as_bytes()),
        ) {
            valid = Some(step * 30)
        }
    }
    let Some(stamp) = valid else { return Ok(false) };
    let id = format!("{:x}", Sha256::digest(secret.as_bytes()));
    Ok(db.execute("INSERT INTO used_codes(key,at) VALUES (?1,?2) ON CONFLICT(key) DO UPDATE SET at=excluded.at WHERE used_codes.at<excluded.at",rusqlite::params![id,stamp])?==1)
}
#[test]
fn totp_replay() -> Result<()> {
    let db = Connection::open_in_memory()?;
    db.execute_batch("CREATE TABLE used_codes(key TEXT PRIMARY KEY,at INTEGER NOT NULL)")?;
    let key = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    for (t, c) in [
        (59, "287082"),
        (1111111109, "081804"),
        (1111111111, "050471"),
        (1234567890, "005924"),
        (2000000000, "279037"),
        (20000000000, "353130"),
    ] {
        assert!(accept_code(&db, key, c, t)?);
        assert!(!accept_code(&db, key, c, t)?);
    }
    Ok(())
}
#[test]
fn imported_totp_watermark_survives_reopen_and_never_moves_backwards() -> Result<()> {
    use argon2::password_hash::rand_core::RngCore;
    use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf};

    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    let mut nonce = [0; 16];
    OsRng.fill_bytes(&mut nonce);
    let dir = std::env::temp_dir().join(format!("ysnp-replay-{:032x}", u128::from_be_bytes(nonce)));
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let scratch = Scratch(dir);
    let file = scratch.0.join("attempts.sqlite");
    let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    let key = format!("{:x}", Sha256::digest(secret));
    // Adjacent RFC 6238 steps. Both codes are in the permitted clock-skew
    // window, so only the persistent watermark can reject a replay.
    let now = 1_111_111_111;
    {
        let db = Connection::open(&file)?;
        db.execute_batch("CREATE TABLE used_codes(key TEXT PRIMARY KEY,at INTEGER NOT NULL)")?;
        // Simulate the row already consumed by Ruby before migration.
        db.execute("INSERT INTO used_codes VALUES(?1,1111111080)", [&key])?;
    }
    {
        let db = Connection::open(&file)?;
        assert!(!accept_code(&db, secret, "081804", now)?);
        assert!(accept_code(&db, secret, "050471", now)?);
    }
    {
        let db = Connection::open(&file)?;
        assert!(!accept_code(&db, secret, "050471", now)?);
        assert!(!accept_code(&db, secret, "081804", now - 2)?);
        let floor: i64 = db.query_row("SELECT at FROM used_codes WHERE key=?1", [&key], |r| {
            r.get(0)
        })?;
        assert_eq!(floor, 1_111_111_110);
        assert!(accept_code(&db, secret, "005924", 1_234_567_890)?);
    }
    Ok(())
}
#[test]
fn passwords() -> Result<()> {
    let v = Verifier::new()?;
    let pass = "migration test";
    assert!(v.matches(Some(&hash_password(pass)?), pass));
    assert!(v.matches(Some(&bcrypt::hash(pass, 4)?), pass));
    assert!(!v.matches(None, pass));
    Ok(())
}

/// Twenty random bytes produce exactly 32 unpadded RFC 4648 characters.
pub fn new_factor() -> Result<String> {
    use argon2::password_hash::rand_core::RngCore;
    const LETTERS: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut seed = [0u8; 20];
    OsRng
        .try_fill_bytes(&mut seed)
        .map_err(|_| "randomness unavailable")?;
    let (mut value, mut bits) = (0u16, 0usize);
    let mut out = String::with_capacity(32);
    for b in &seed {
        value = (value << 8) | u16::from(*b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(LETTERS[((value >> bits) & 31) as usize] as char);
        }
    }
    seed.fill(0);
    Ok(out)
}

pub fn enrollment_uri(label: &str, secret: &str, issuer: &str) -> String {
    let encode = |s: &str| {
        form_urlencoded::byte_serialize(s.as_bytes())
            .collect::<String>()
            .replace('+', "%20")
    };
    let issuer = encode(issuer);
    format!(
        "otpauth://totp/{issuer}:{}?secret={}&issuer={issuer}",
        encode(label),
        encode(secret)
    )
}

pub fn enrollment_qr(label: &str, secret: &str, issuer: &str) -> Result<String> {
    use std::fmt::Write;
    let uri = enrollment_uri(label, secret, issuer);
    let qr = qrcode::QrCode::new(uri.as_bytes())?;
    let n = qr.width();
    let mut svg = format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="216" height="216" viewBox="-4 -4 {} {}" role="img" aria-label="Authenticator enrollment" shape-rendering="crispEdges"><rect x="-4" y="-4" width="100%" height="100%" fill="white"/><path fill="black" d=""##,
        n + 8,
        n + 8
    );
    for y in 0..n {
        for x in 0..n {
            if qr[(x, y)] == qrcode::Color::Dark {
                write!(svg, "M{x} {y}h1v1h-1z")?;
            }
        }
    }
    svg.push_str("\"/></svg>");
    Ok(svg)
}

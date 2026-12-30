//! Shared Web Crypto-compatible client for the two disposable VM probes.
use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{Aead, Payload},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::{
    agreement, hkdf, hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde_json::{Value, json};
use ysnp::Result;

pub(super) fn hex(text: &str, length: usize) -> bool {
    text.len() == length && text.bytes().all(|b| matches!(b, b'0'..=b'9'|b'a'..=b'f'))
}

pub(super) fn totp(seed: &[u8], now: u64) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, seed);
    let tag = hmac::sign(&key, &(now / 30).to_be_bytes());
    let bytes = tag.as_ref();
    let offset = usize::from(bytes[19] & 15);
    let value = u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap()) & 0x7fff_ffff;
    format!("{:06}", value % 1_000_000)
}

// Match app/public/auth.js with independent one-use encrypted submissions
// for the password and, if requested, the authenticator code.
pub(super) fn seal(response: &str, fields: &[u8]) -> Result<String> {
    const FAILED: &str = "invalid secure form challenge";
    const PREFIX: &str = "MCowBQYDK2VuAyEA"; // X25519 SubjectPublicKeyInfo header
    let challenge: Value = serde_json::from_str(response).map_err(|_| FAILED)?;
    let id = challenge["id"]
        .as_str()
        .filter(|s| hex(s, 64))
        .ok_or(FAILED)?;
    let encoded = challenge["public_key"]
        .as_str()
        .and_then(|s| s.strip_prefix(PREFIX))
        .ok_or(FAILED)?;
    let raw = STANDARD.decode(encoded).map_err(|_| FAILED)?;
    let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, raw);
    let rng = SystemRandom::new();
    let pair =
        agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng).map_err(|_| FAILED)?;
    let key = format!(
        "{PREFIX}{}",
        STANDARD.encode(pair.compute_public_key().map_err(|_| FAILED)?.as_ref())
    );
    let mut secret = [0; 32];
    agreement::agree_ephemeral(pair, &peer, |shared| {
        hkdf::Salt::new(hkdf::HKDF_SHA256, id.as_bytes())
            .extract(shared)
            .expand(&[b"secure form submission"], hkdf::HKDF_SHA256)?
            .fill(&mut secret)
    })
    .map_err(|_| FAILED)?
    .map_err(|_| FAILED)?;
    let mut iv = [0; 12];
    rng.fill(&mut iv).map_err(|_| FAILED)?;
    let data = Aes256Gcm::new_from_slice(&secret)
        .map_err(|_| FAILED)?
        .encrypt(
            (&iv).into(),
            Payload {
                msg: fields,
                aad: id.as_bytes(),
            },
        )
        .map_err(|_| FAILED)?;
    Ok(
        json!({"id":id,"key":key,"iv":STANDARD.encode(iv),"data":STANDARD.encode(data)})
            .to_string(),
    )
}

pub(super) fn encode(text: &str) -> String {
    use std::fmt::Write as _;
    let mut result = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
            result.push(byte as char);
        } else {
            write!(result, "%{byte:02X}").unwrap();
        }
    }
    result
}

pub(super) fn hidden<'a>(body: &'a str, field: &str, length: usize) -> Result<&'a str> {
    body.split_once(&format!("name=\"{field}\" value=\""))
        .and_then(|(_, s)| s.split_once('"'))
        .map(|(value, _)| value)
        .filter(|s| hex(s, length))
        .ok_or_else(|| "missing hidden login field".into())
}

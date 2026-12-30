//! Sign the exact serialized body sent on the wire.
use super::*;
use hmac::{Hmac, Mac};
use ring::{
    rand::SystemRandom,
    signature::{self, RsaKeyPair},
};
use sha1::Sha1;
use time::{OffsetDateTime, macros::format_description};

pub(super) fn sha256(bytes: impl AsRef<[u8]>) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
pub(super) fn sha1(bytes: impl AsRef<[u8]>) -> String {
    format!("{:x}", Sha1::digest(bytes))
}
pub(super) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}
pub(super) fn mac(key: impl AsRef<[u8]>, msg: impl AsRef<[u8]>) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key.as_ref()).expect("HMAC key");
    mac.update(msg.as_ref());
    mac.finalize().into_bytes().to_vec()
}
pub(super) fn mac1(key: &str, msg: &str) -> Vec<u8> {
    let mut mac = Hmac::<Sha1>::new_from_slice(key.as_bytes()).expect("HMAC key");
    mac.update(msg.as_bytes());
    mac.finalize().into_bytes().to_vec()
}
pub(super) fn rsa(data: &[u8], private_key: &str, sha512: bool) -> Result<Vec<u8>> {
    let key = STANDARD.decode(private_key)?;
    let raw = if key.starts_with(b"-----") {
        pem::parse(key)?.into_contents()
    } else {
        key
    };
    let pair = RsaKeyPair::from_pkcs8(&raw)
        .or_else(|_| RsaKeyPair::from_der(&raw))
        .map_err(|_| "invalid account key")?;
    let mut signature = vec![0; pair.public().modulus_len()];
    pair.sign(
        if sha512 {
            &signature::RSA_PKCS1_SHA512
        } else {
            &signature::RSA_PKCS1_SHA256
        },
        &SystemRandom::new(),
        data,
        &mut signature,
    )
    .map_err(|_| "provider signing failed")?;
    Ok(signature)
}
pub(super) fn nonce(uuid: bool) -> Result<String> {
    use ring::rand::SecureRandom;
    let mut bytes = [0; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| "secure randomness unavailable")?;
    if !uuid {
        return Ok(hex(&bytes));
    }
    bytes[6] = (bytes[6] & 15) | 0x40;
    bytes[8] = (bytes[8] & 63) | 0x80;
    let h = hex(&bytes);
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    ))
}
pub(super) fn iso(now: OffsetDateTime) -> Result<String> {
    Ok(now.format(format_description!(
        "[year]-[month]-[day]T[hour]:[minute]:[second]Z"
    ))?)
}
pub(super) fn stamp(now: OffsetDateTime) -> Result<String> {
    Ok(now.format(format_description!(
        "[year][month][day]T[hour][minute][second]Z"
    ))?)
}
pub(super) fn date() -> String {
    httpdate::fmt_http_date(std::time::SystemTime::now())
}
pub(super) fn basic(user: &str, password: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("{user}:{password}")))
}

pub(super) fn sign(protocol: &str, call: &mut Call, env: &Fields) -> Result<()> {
    if protocol.is_empty() {
        return Ok(());
    }
    let get = |name: &str| {
        env.get(&format!("credential.{name}"))
            .map(String::as_str)
            .ok_or("missing signing field")
    };
    let uri = call.url.parse::<ureq::http::Uri>()?;
    let path = uri.path();
    let method = &call.method;
    let now = OffsetDateTime::now_utc();
    let ts = now.unix_timestamp().to_string();
    let h = &mut call.headers;
    match protocol {
        "dnsmadeeasy" => {
            let positive = |s: &str| {
                !s.starts_with('0') && !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit())
            };
            if !positive(get("domain_id")?)
                || (method == "DELETE" && !positive(env.get("result.id").ok_or("missing receipt")?))
            {
                return Err("invalid DNS Made Easy identifier".into());
            }
            let date = date();
            h.insert("x-dnsme-apikey".into(), get("api_key")?.into());
            h.insert("x-dnsme-hmac".into(), hex(&mac1(get("api_secret")?, &date)));
            h.insert("x-dnsme-requestdate".into(), date);
        }
        "websupport" | "active24" => {
            let hash = hex(&mac1(get("api_secret")?, &format!("{method} {path} {ts}")));
            h.insert("authorization".into(), basic(get("api_key")?, &hash));
            if protocol == "websupport" {
                h.insert("x-date".into(), stamp(now)?);
            } else {
                h.insert("date".into(), iso(now)?);
            }
        }
        "baidu" => {
            let stamp = iso(now)?;
            let prefix = format!("bce-auth-v1/{}/{stamp}/1800", get("access_key")?);
            let digest = sha256(&call.body);
            let canonical = format!(
                "{method}\n{path}\n\ncontent-type:application%2Fjson\nhost:{}\nx-bce-content-sha256:{digest}\nx-bce-date:{}",
                uri.host().ok_or("host")?,
                encode(&stamp)
            );
            let sig = hex(&mac(hex(&mac(get("secret_key")?, &prefix)), canonical));
            h.insert("content-type".into(), "application/json".into());
            h.insert("x-bce-content-sha256".into(), digest);
            h.insert("x-bce-date".into(), stamp);
            h.insert(
                "authorization".into(),
                format!("{prefix}/content-type;host;x-bce-content-sha256;x-bce-date/{sig}"),
            );
        }
        "constellix" => {
            let ms = (now.unix_timestamp_nanos() / 1_000_000).to_string();
            h.insert(
                "x-cns-security-token".into(),
                format!(
                    "{}:{}:{ms}",
                    get("api_key")?,
                    STANDARD.encode(mac1(get("secret_key")?, &ms))
                ),
            );
        }
        "ovh" => {
            let ck = get("consumer_key")?;
            let message = [
                get("application_secret")?,
                ck,
                method,
                &call.url,
                std::str::from_utf8(&call.body)?,
                &ts,
            ]
            .join("+");
            h.insert("x-ovh-application".into(), get("application_key")?.into());
            h.insert("x-ovh-consumer".into(), ck.into());
            h.insert("x-ovh-timestamp".into(), ts);
            h.insert("x-ovh-signature".into(), "$1$".to_string() + &sha1(message));
        }
        "powerdns" | "duckdns" | "cloudflare" => (),
        _ => return Err("unknown DNS protocol".into()),
    }
    Ok(())
}

//! Certificate records and filesystem transactions shared by management and
//! the renewal worker. All responses are projections, never raw store rows.
mod acme;
pub use acme::{activity, reserve_restart};
mod files;
pub mod renewal;
use crate::{
    Result, dns, live_certs,
    store::{
        Secrets,
        managed::{self, Lease, all, get, now, random_hex, save},
    },
};
use base64::{Engine, engine::general_purpose::STANDARD};
use files::Changes;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    io::{Cursor, Write},
    net::IpAddr,
    path::Path,
};
use time::{Duration, OffsetDateTime};
use x509_parser::prelude::{GeneralName, parse_x509_certificate};

const KIND: &str = "certificates";
pub const MAX_CHAIN: usize = 524288;
pub const MAX_KEY: usize = 65536;
pub const DIVISORS: [i64; 5] = [2, 4, 8, 16, 32];
struct Material {
    fullchain: String,
    private_key: String,
}

pub fn active(row: &Value) -> bool {
    matches!(row["status"].as_str(), Some("pending" | "ready" | "error"))
}
fn divisor(settings: &Value) -> i64 {
    settings["renewal_divisor"]
        .as_i64()
        .filter(|n| DIVISORS.contains(n))
        .unwrap_or(4)
}
fn renewal_time(start: i64, end: i64, fraction: i64) -> i64 {
    end - (end - start) / fraction
}
fn valid_domain(domain: &str) -> bool {
    if domain.parse::<IpAddr>().is_ok() {
        return true;
    }
    let s = domain.strip_prefix("*.").unwrap_or(domain);
    domain.len() <= 253
        && s.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}
pub fn normalize(raw: &[String]) -> Result<Vec<String>> {
    let mut result = Vec::new();
    for item in raw {
        let d = item.trim().to_ascii_lowercase();
        let name = d.strip_suffix('.').unwrap_or(&d);
        if name.is_empty() {
            continue;
        }
        if !valid_domain(name) {
            return Err("invalid certificate name".into());
        }
        if !result.iter().any(|n| n == name) {
            result.push(name.to_owned());
        }
    }
    if !(1..=100).contains(&result.len()) {
        return Err("expected 1 to 100 names".into());
    }
    Ok(result)
}
fn domains(row: &Value) -> Result<Vec<String>> {
    normalize(&serde_json::from_value::<Vec<String>>(
        row["domains"].clone(),
    )?)
}

fn params(names: &[String], ca: bool) -> Result<CertificateParams> {
    let mut p = CertificateParams::new(names.to_vec())?;
    let utc = OffsetDateTime::now_utc();
    p.not_before = utc - Duration::minutes(5);
    p.not_after = utc + Duration::days(if ca { 3650 } else { 365 });
    p.distinguished_name = DistinguishedName::new();
    let cn = if ca {
        "Local CA"
    } else {
        names
            .first()
            .filter(|s| s.len() <= 64)
            .map(String::as_str)
            .unwrap_or("Service")
    };
    p.distinguished_name.push(DnType::CommonName, cn);
    p.use_authority_key_identifier_extension = true;
    let mut serial = [0; 20];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut serial)
        .map_err(|_| "random source unavailable")?;
    serial[0] &= 0x7f;
    serial[19] |= 1;
    p.serial_number = Some(serial.to_vec().into());
    if ca {
        p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    } else {
        p.is_ca = IsCa::ExplicitNoCa;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    }
    Ok(p)
}

fn authority(dir: &Path, key: &Secrets) -> Result<Material> {
    let _lock = files::lock(dir, "root")?;
    let item = match files::secret(dir, "ca.json", key)? {
        Some(value) => value,
        None => {
            let signer = KeyPair::generate()?;
            let cert = params(&[], true)?.self_signed(&signer)?;
            let value = json!({"pem":cert.pem(),"key":signer.serialize_pem()});
            files::save_secret(dir, "ca.json", key, &value)?;
            value
        }
    };
    let pair = Material {
        fullchain: item["pem"].as_str().ok_or("missing CA certificate")?.into(),
        private_key: item["key"].as_str().ok_or("missing CA key")?.into(),
    };
    inspect(&pair.fullchain, Some(&pair.private_key), true)?;
    Ok(pair)
}

fn generate(dir: &Path, secrets: &Secrets, names: &[String], internal: bool) -> Result<Material> {
    let key = KeyPair::generate()?;
    let mut params = params(names, false)?;
    let cert = if internal {
        let root = authority(dir, secrets)?;
        let der = pem::parse(&root.fullchain)?;
        let (_, cert) = parse_x509_certificate(der.contents()).map_err(|_| "invalid CA")?;
        params.not_after = params.not_after.min(OffsetDateTime::from_unix_timestamp(
            cert.validity().not_after.timestamp(),
        )?);
        if params.not_after <= OffsetDateTime::now_utc() + Duration::days(1) {
            return Err("local CA renewal required".into());
        }
        let issuer =
            Issuer::from_ca_cert_pem(&root.fullchain, KeyPair::from_pem(&root.private_key)?)?;
        params.signed_by(&key, &issuer)?
    } else {
        params.self_signed(&key)?
    };
    Ok(Material {
        fullchain: cert.pem(),
        private_key: key.serialize_pem(),
    })
}

pub fn validate_key(raw: &str) -> Result<()> {
    use rustls::pki_types::{PrivateKeyDer, pem::PemObject};
    if raw.len() > MAX_KEY {
        return Err("private key too large".into());
    }
    live_certs::blocks(raw.as_bytes(), true)?;
    let parsed = PrivateKeyDer::from_pem_slice(raw.as_bytes())?;
    let key = rustls::crypto::ring::sign::any_supported_type(&parsed)?;
    if !matches!(
        key.algorithm(),
        rustls::SignatureAlgorithm::RSA | rustls::SignatureAlgorithm::ECDSA
    ) {
        return Err("unsupported private key".into());
    }
    Ok(())
}
pub fn inspect(chain: &str, key: Option<&str>, ca: bool) -> Result<Value> {
    use rustls::pki_types::{PrivateKeyDer, pem::PemObject};
    if chain.len() > MAX_CHAIN {
        return Err("certificate chain too large".into());
    }
    let count = live_certs::blocks(chain.as_bytes(), false)?;
    let blocks = pem::parse_many(chain)?;
    if blocks.len() != count {
        return Err("invalid chain".into());
    }
    let mut certificates = Vec::new();
    for (index, b) in blocks.iter().enumerate() {
        let (tail, x) = parse_x509_certificate(b.contents()).map_err(|_| "invalid certificate")?;
        if !tail.is_empty()
            || !x.validity().is_valid()
            || x.is_ca() != (index != 0 || ca)
            || blocks[..index]
                .iter()
                .any(|old| old.contents() == b.contents())
            || x.key_usage()?.is_some_and(|k| {
                if x.is_ca() {
                    !k.value.key_cert_sign()
                } else {
                    !k.value.digital_signature()
                }
            })
            || (!ca
                && x.extended_key_usage()?
                    .is_some_and(|e| !e.value.server_auth && !e.value.any))
        {
            return Err("invalid certificate constraints or lifetime".into());
        }
        certificates.push(x);
    }
    for pair in certificates.windows(2) {
        if pair[0].issuer() != pair[1].subject() {
            return Err("wrong certificate order".into());
        }
        pair[0].verify_signature(Some(pair[1].public_key()))?;
    }
    let last = certificates.last().ok_or("missing certificate")?;
    if last.issuer() == last.subject() {
        last.verify_signature(None)?;
    }
    let leaf = &certificates[0];
    if let Some(key) = key {
        validate_key(key)?;
        let private = PrivateKeyDer::from_pem_slice(key.as_bytes())?;
        let signer = rustls::crypto::ring::sign::any_supported_type(&private)?;
        if signer
            .public_key()
            .is_none_or(|pk| pk.as_ref() != leaf.public_key().raw)
        {
            return Err("key mismatch".into());
        }
    }
    let cn = leaf
        .subject()
        .iter_common_name()
        .next()
        .and_then(|v| v.as_str().ok())
        .unwrap_or_default();
    let mut names = Vec::new();
    if !ca {
        if let Some(san) = leaf.subject_alternative_name()? {
            for name in &san.value.general_names {
                let text = match name {
                    GeneralName::DNSName(s) => s.to_ascii_lowercase(),
                    GeneralName::IPAddress(ip) if ip.len() == 4 => {
                        IpAddr::from(<[u8; 4]>::try_from(*ip)?).to_string()
                    }
                    GeneralName::IPAddress(ip) if ip.len() == 16 => {
                        IpAddr::from(<[u8; 16]>::try_from(*ip)?).to_string()
                    }
                    _ => continue,
                };
                if !names.contains(&text) {
                    names.push(text);
                }
            }
        } else if !cn.is_empty() {
            names.push(cn.into());
        }
    }
    let start = leaf.validity().not_before.timestamp();
    let end = leaf.validity().not_after.timestamp();
    Ok(
        json!({"cn":cn,"domains":names,"issuer":leaf.issuer().to_string(),"dates":{"from":start,"to":end},
        "expires_at":end,"sha256":format!("{:x}",Sha256::digest(blocks[0].contents()))}),
    )
}

fn assignments(db: &Connection, id: i64) -> Result<(bool, Vec<String>)> {
    let mut names = Vec::new();
    let mut used = false;
    for kind in ["hosts", "streams", "settings"] {
        for row in all(db, kind)? {
            let field = if kind == "settings" {
                "management_certificate_id"
            } else {
                "certificate_id"
            };
            if kind == "streams" && row[field] == id {
                // A manual TCP certificate can be in use independently of
                // the browser certificate and need not cover its hostname.
                used = true;
            }
            let browser = if kind == "streams" {
                row.get("auth_certificate_id").unwrap_or(&row[field])
            } else {
                &row[field]
            };
            if browser != id {
                continue;
            }
            used = true;
            let fields = match kind {
                "hosts" => serde_json::from_value::<Vec<String>>(row["domains"].clone())?,
                "streams" => row["auth_domain"]
                    .as_str()
                    .map(String::from)
                    .into_iter()
                    .collect(),
                _ => row["management_domain"]
                    .as_str()
                    .map(String::from)
                    .into_iter()
                    .collect(),
            };
            for raw in fields {
                let domain = raw
                    .split('/')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                if !domain.is_empty() && !names.contains(&domain) {
                    names.push(domain);
                }
            }
        }
    }
    Ok((used, names))
}
pub fn preferred(dir: &Path, db: &Connection, sources: &[String]) -> Result<Option<i64>> {
    let names = normalize(
        &sources
            .iter()
            .map(|s| s.split('/').next().unwrap_or("").to_string())
            .collect::<Vec<_>>(),
    )?;
    let wildcards = names
        .iter()
        .filter(|s| s.parse::<IpAddr>().is_err())
        .filter_map(|s| s.split_once('.'))
        .map(|(_, tail)| format!("*.{tail}"))
        .collect::<Vec<_>>();
    let mut best = None;
    for row in all(db, KIND)? {
        if row["status"] != "ready" {
            continue;
        }
        let Some(id) = row["id"].as_i64() else {
            continue;
        };
        let Ok((chain, _)) = live_certs::pair(dir, &row, &names) else {
            continue;
        };
        let info = inspect(std::str::from_utf8(&chain)?, None, false)?;
        let wildcard = info["domains"]
            .as_array()
            .is_some_and(|patterns| wildcards.iter().any(|w| patterns.contains(&json!(w))));
        let rank = (
            !wildcard,
            std::cmp::Reverse(info["expires_at"].as_i64().unwrap_or(0)),
            id,
        );
        best = Some(best.map_or(rank, |old| std::cmp::min(old, rank)));
    }
    Ok(best.map(|(_, _, id)| id))
}
fn install(
    dir: &Path,
    db: &Connection,
    changes: &mut Changes,
    row: &mut Value,
    items: Material,
) -> Result<()> {
    let info = inspect(&items.fullchain, Some(&items.private_key), false)?;
    if row["domains"].as_array().is_some_and(Vec::is_empty) {
        row["domains"] = info["domains"].clone();
    }
    let mut names = domains(row)?;
    if let Some(id) = row["id"].as_i64() {
        let current = get(db, KIND, id)?;
        if current["generation"] != row["generation"]
            || matches!(
                current["status"].as_str(),
                Some("revoked" | "revoking" | "revoke_failed")
            )
        {
            return Err("certificate order changed".into());
        }
        if current.get("propagation").is_some() {
            row["propagation"] = current["propagation"].clone();
        }
        names.extend(assignments(db, id)?.1);
    }
    live_certs::verify(
        items.fullchain.as_bytes(),
        items.private_key.as_bytes(),
        &Value::Null,
        &names,
    )?;
    let start = info["dates"]["from"].as_i64().ok_or("start")?;
    let end = info["dates"]["to"].as_i64().ok_or("end")?;
    let due = renewal_time(start, end, divisor(&get(db, "settings", 1)?));
    let fields = row.as_object_mut().ok_or("invalid certificate record")?;
    fields.remove("deferred");
    fields.remove("diagnostic_version");
    fields.extend(json!({"status":"ready","leaf_names":info["domains"],"sha256":info["sha256"],
        "expires_at":end,"valid_from":start,"renew_at":due,"error":null,"failures":0,"next_attempt":0}).as_object().unwrap().clone());
    save(db, KIND, row)?;
    changes.publish(dir, &live_certs::folder(row)?, &items)
}

fn management(dir: &Path, settings: &Value, key: &Secrets, changes: &mut Changes) -> Result<bool> {
    let _lock = files::lock(dir, "management")?;
    let mut names = vec!["localhost".to_string(), "127.0.0.1".into(), "::1".into()];
    if let Some(name) = settings["management_domain"]
        .as_str()
        .filter(|s| !s.is_empty())
    {
        names.push(name.to_owned());
    }
    let mut changed = false;
    for (label, expected) in [
        ("fallback", vec!["localhost".into()]),
        ("management", normalize(&names)?),
    ] {
        if files::has_pair(dir, label)? {
            let pair = files::pair(dir, label)?;
            if let Ok(info) = inspect(&pair.fullchain, Some(&pair.private_key), false)
                && renewal_time(
                    info["dates"]["from"].as_i64().unwrap_or(0),
                    info["dates"]["to"].as_i64().unwrap_or(0),
                    divisor(settings),
                ) > now()
                && live_certs::verify(
                    pair.fullchain.as_bytes(),
                    pair.private_key.as_bytes(),
                    &Value::Null,
                    &expected,
                )
                .is_ok()
            {
                continue;
            }
        }
        changes.publish(dir, label, &generate(dir, key, &expected, false)?)?;
        changed = true;
    }
    Ok(changed)
}
pub fn management_pair(dir: &Path, db: &Connection) -> Result<(Vec<u8>, Vec<u8>)> {
    let settings = get(db, "settings", 1)?;
    if let Some(id) = settings["management_certificate_id"].as_i64() {
        let domain = settings["management_domain"]
            .as_str()
            .ok_or("no management domain")?
            .to_owned();
        return live_certs::pair(dir, &get(db, KIND, id)?, &[domain]);
    }
    default_management_pair(dir)
}
pub fn default_management_pair(dir: &Path) -> Result<(Vec<u8>, Vec<u8>)> {
    let item = files::pair(dir, "management")?;
    inspect(&item.fullchain, Some(&item.private_key), false)?;
    Ok((item.fullchain.into_bytes(), item.private_key.into_bytes()))
}
fn recalculate(dir: &Path, db: &Connection, div: i64) -> Result<()> {
    if !DIVISORS.contains(&div) {
        return Err("invalid renewal divisor".into());
    }
    for mut row in all(db, KIND)? {
        if row["type"] == "import" || !active(&row) {
            continue;
        }
        let Some(end) = row["expires_at"].as_i64() else {
            continue;
        };
        let start = if let Some(ts) = row["valid_from"].as_i64() {
            ts
        } else {
            let Ok(item) = files::pair(dir, &live_certs::folder(&row)?) else {
                continue;
            };
            let Ok(pem) = pem::parse(item.fullchain) else {
                continue;
            };
            let Ok((_, cert)) = parse_x509_certificate(pem.contents()) else {
                continue;
            };
            cert.validity().not_before.timestamp()
        };
        if end <= start {
            continue;
        }
        let due = renewal_time(start, end, div);
        if row["renew_at"] == due && row["valid_from"] == start {
            continue;
        }
        if row["status"] == "ready" && due > now() {
            row.as_object_mut().unwrap().remove("deferred");
        }
        row["valid_from"] = json!(start);
        row["renew_at"] = json!(due);
        save(db, KIND, &mut row)?;
    }
    Ok(())
}
pub fn prepare(dir: &Path) -> Result<()> {
    files::init(dir)
}

pub fn initialize(dir: &Path, lease: &Lease) -> Result<()> {
    files::init(dir)?;
    let mut changes = Changes::default();
    lease.write(dir, |db, key| {
        files::check_layout(dir, "management", "management")?;
        files::check_layout(dir, "fallback", "0")?;
        let rows = all(db, KIND)?;
        for row in &rows {
            files::check_layout(dir, &live_certs::folder(row)?, &row["id"].to_string())?;
        }
        let mut settings = get(db, "settings", 1)?;
        if settings.get("acme_enabled").is_none() {
            settings["acme_enabled"] = json!(rows.iter().any(|r| r["type"] == "acme"
                && r.get("expires_at").is_some_and(Value::is_number)
                && active(r)));
            save(db, "settings", &mut settings)?;
        }
        recalculate(dir, db, divisor(&settings))?;
        management(dir, &settings, key, &mut changes)?;
        Ok(())
    })?;
    changes.commit();
    Ok(())
}

fn archive(dir: &Path, row: &Value, include_key: bool) -> Result<Vec<u8>> {
    use zip::write::SimpleFileOptions;
    if !active(row) {
        return Err("certificate unavailable".into());
    }
    let pair = files::pair(dir, &live_certs::folder(row)?)?;
    let count = live_certs::blocks(pair.fullchain.as_bytes(), false)?;
    let chain = pem::parse_many(&pair.fullchain)?;
    if count != chain.len()
        || (!row["sha256"].is_null()
            && row["sha256"] != format!("{:x}", Sha256::digest(chain[0].contents())))
    {
        return Err("unexpected certificate".into());
    }
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let mut append = |name: &str, data: &[u8]| -> Result<()> {
        zip.start_file(
            name,
            SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored)
                .unix_permissions(0o600),
        )?;
        zip.write_all(data)?;
        Ok(())
    };
    append("cert.pem", pem::encode(&chain[0]).as_bytes())?;
    append("fullchain.pem", pair.fullchain.as_bytes())?;
    if chain.len() > 1 {
        append("chain.pem", pem::encode_many(&chain[1..]).as_bytes())?;
    }
    if include_key {
        use rustls::pki_types::{PrivateKeyDer, pem::PemObject};
        let key = rustls::crypto::ring::sign::any_supported_type(&PrivateKeyDer::from_pem_slice(
            pair.private_key.as_bytes(),
        )?)?;
        let (_, leaf) =
            parse_x509_certificate(chain[0].contents()).map_err(|_| "invalid certificate")?;
        if key
            .public_key()
            .is_none_or(|pk| pk.as_ref() != leaf.public_key().raw)
        {
            return Err("key mismatch".into());
        }
        append("privkey.pem", pair.private_key.as_bytes())?;
    }
    Ok(zip.finish()?.into_inner())
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Issue {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub domains: Vec<String>,
    pub private_key: String,
    pub fullchain: String,
    pub email: String,
    pub terms: bool,
    pub staging: Option<bool>,
    pub dns_provider: String,
    pub dns_credentials: Value,
    pub propagation: Option<u32>,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Issue {
        input: Issue,
    },
    Placeholder {
        name: String,
        domains: Vec<String>,
    },
    Replace {
        id: i64,
        fullchain: String,
        private_key: String,
    },
    Download {
        id: i64,
        private_key: bool,
    },
    Authority,
    Renew {
        id: i64,
    },
    Revoke {
        id: i64,
        reason: u32,
    },
    Delete {
        id: i64,
    },
    Requests {
        enabled: bool,
    },
    Propagation {
        id: i64,
        seconds: u32,
    },
    Divisor {
        fraction: i64,
    },
    Check,
    Probe {
        domain: String,
    },
}

pub fn summary(row: &Value) -> Value {
    let mut out = json!({});
    for f in [
        "id",
        "name",
        "domains",
        "type",
        "status",
        "deferred",
        "expires_at",
        "valid_from",
        "renew_at",
        "dns_provider",
        "staging",
        "propagation",
        "failures",
        "next_attempt",
        "revocation_reason",
        "revoked_at",
    ] {
        if let Some(value) = row.get(f) {
            out[f] = value.clone();
        }
    }
    out
}

// Older records may contain arbitrary issuer or provider response text in
// "error". Only show diagnostics produced by the redacted error formatter.
// Keep diagnostics out of the public certificate metadata and token API.
pub(crate) fn failure_detail(row: &Value) -> Option<Value> {
    if row["type"] != "acme"
        || row["deferred"] == true
        || !matches!(row["status"].as_str(), Some("error" | "revoke_failed"))
    {
        return None;
    }
    let message = row["error"].as_str()
        .filter(|s| row["diagnostic_version"] == 1
            && !s.trim().is_empty() && s.len() <= 600 && !s.chars().any(char::is_control))
        .unwrap_or("No diagnostic was recorded for this attempt. Review the request log or retry for more details.");
    let retry = row["next_attempt"]
        .as_i64()
        .filter(|&ts| row["status"] == "error" && ts > 0);
    Some(json!({"message":message,"retry":retry}))
}

fn clear_failure(row: &mut Value) {
    row["error"] = Value::Null;
    if let Some(fields) = row.as_object_mut() {
        fields.remove("diagnostic_version");
    }
}

pub fn listing(db: &Connection, writable: bool) -> Result<Value> {
    let settings = get(db, "settings", 1)?;
    let records = all(db, KIND)?
        .iter()
        .map(|row| {
            let mut out = summary(row);
            if let Some(detail) = failure_detail(row) {
                out["diagnostic"] = detail;
            }
            out
        })
        .collect::<Vec<_>>();
    let mut q = db.prepare(
        "SELECT payload FROM records WHERE kind='certificate_events' ORDER BY id DESC LIMIT 100",
    )?;
    // Pick the newest 100, then display them in insertion order. Using
    // IDs keeps start and completion in order even within the same second.
    let remote = settings["vl_enabled"] == true && settings["vl_read"] == true;
    let events = if remote {
        vec![]
    } else {
        q.query_map([], |r|r.get::<_,String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?
        .into_iter().rev()
        .filter_map(|s| {
            let row:Value=serde_json::from_str(&s).ok()?;
            Some(json!({"at":row["at"],"message":row["message"],"certificate_id":row["certificate_id"]}))
        }).collect::<Vec<_>>()
    };
    Ok(
        json!({"records":records,"providers":dns::catalog::list(db)?,"remote":remote,"events":events,"requests":settings["acme_enabled"]==true,"divisor":divisor(&settings),"writable":writable}),
    )
}
fn validate_display(s: &str) -> Result<()> {
    if s.trim().is_empty() || s.len() > 255 || s.chars().any(char::is_control) {
        return Err("invalid certificate display name".into());
    }
    Ok(())
}
fn issue(
    dir: &Path,
    db: &Connection,
    key: &Secrets,
    changes: &mut Changes,
    input: Issue,
) -> Result<Value> {
    let names = if input.kind == "import" && input.domains.is_empty() {
        let meta = inspect(&input.fullchain, Some(&input.private_key), false)?;
        domains(&meta)?
    } else {
        normalize(&input.domains)?
    };
    let label = if input.name.trim().is_empty() {
        &names[0]
    } else {
        input.name.trim()
    };
    validate_display(label)?;
    let mut row = json!({"name":label,"domains":names,"type":input.kind,"status":"pending","generation":random_hex::<16>()?});
    let material = match input.kind.as_str() {
        "acme" => {
            let (user, domain) = input.email.split_once('@').ok_or("missing email")?;
            if !input.terms
                || user.is_empty()
                || input.email.len() > 254
                || !dns::domain(&domain.to_ascii_lowercase())
                || input
                    .email
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace())
                || names.iter().any(|n| n.parse::<IpAddr>().is_ok())
            {
                return Err("invalid ACME options".into());
            }
            row["email"] = json!(input.email);
            row["terms"] = json!(true);
            row["staging"] = json!(input.staging.unwrap_or(true));
            row["dns_provider"] = json!(input.dns_provider);
            if input.dns_provider.is_empty() {
                if names.iter().any(|n| n.starts_with("*.")) {
                    return Err("wildcards require DNS-01".into());
                }
            } else {
                let timeout = input.propagation.unwrap_or(60);
                if timeout > 900 {
                    return Err("invalid DNS wait".into());
                }
                row["propagation"] = json!(timeout);
                let credentials = if let Some(raw) = input.dns_credentials.as_str() {
                    serde_json::from_str(raw)?
                } else {
                    input.dns_credentials
                };
                if !credentials.is_object() {
                    return Err("invalid DNS credentials".into());
                }
                dns::Account::configure(db, key, &mut row, &credentials)?;
            }
            if get(db, "settings", 1)?["acme_enabled"] != true {
                row["deferred"] = json!(true);
            }
            save(db, KIND, &mut row)?;
            return Ok(row);
        }
        "import" => Material {
            fullchain: input.fullchain,
            private_key: input.private_key,
        },
        "internal" | "self_signed" => generate(dir, key, &names, input.kind == "internal")?,
        _ => return Err("unknown certificate type".into()),
    };
    install(dir, db, changes, &mut row, material)?;
    Ok(row)
}

pub fn execute(dir: &Path, lease: &Lease, actor: &str, cmd: Command) -> Result<Value> {
    execute_checked(dir, lease, actor, cmd, |_| Ok(()))
}
pub(crate) fn execute_checked(
    dir: &Path,
    lease: &Lease,
    actor: &str,
    cmd: Command,
    check: impl FnOnce(&Connection) -> Result<()>,
) -> Result<Value> {
    use Command::*;
    let mut changes = Changes::default();
    let mut wake = false;
    let mut reload = false;
    let mut manual = false;
    let value=lease.publish(dir,|db,key|{
        managed::admin(db,actor)?;
        check(db)?;
        let mut reply=json!({});
        let mut scope="certificates".to_string();
        let mut event="Certificate settings";
        match cmd{
            Issue{input}=>{
                let row=issue(dir,db,key,&mut changes,input)?;
                wake=row["type"]=="acme"&&row["deferred"]!=true;
                if row["deferred"]==true {renewal::deferred(db,&row)?;}
                reply=summary(&row);event="Certificate created";
            }
            Placeholder{name,domains}=>{
                validate_display(&name)?;
                let names=if domains.is_empty(){vec![]}else{normalize(&domains)?};
                let mut row=json!({"name":name.trim(),"type":"import","domains":names,"generation":random_hex::<16>()?,"status":"awaiting_upload"});
                save(db,KIND,&mut row)?;reply=summary(&row);event="Certificate placeholder";
            }
            Replace{id,fullchain,private_key}=>{
                let mut row=get(db,KIND,id)?;
                if row["type"]!="import"{return Err("only imports can be replaced".into());}
                let private_key=if private_key.is_empty(){files::pair(dir,&live_certs::folder(&row)?)?.private_key}else{private_key};
                install(dir,db,&mut changes,&mut row,Material{fullchain,private_key})?;
                reload=assignments(db,id)?.0;
                reply=summary(&row);event="Certificate replaced";
            }
            Download{id,private_key}=>{
                let row=get(db,KIND,id)?;
                reply=json!({"zip":STANDARD.encode(archive(dir,&row,private_key)?)});
                scope=format!("certificates:{id}");
                event=if private_key{"Downloaded certificate and key"}else{"Downloaded certificate"};
            }
            Authority=>{
                reply=json!({"pem":authority(dir,key)?.fullchain});event="Downloaded public CA";
            }
            Renew{id}=>{
                let mut row=get(db,KIND,id)?;
                if row["type"]=="import"||!active(&row){return Err("renewal not possible".into());}
                row["status"]=json!("pending");clear_failure(&mut row);
                row["next_attempt"]=json!(0);row["failures"]=json!(0);
                if row["type"]=="acme"&&get(db,"settings",1)?["acme_enabled"]!=true{
                    row["deferred"]=json!(true);
                    renewal::deferred(db,&row)?;
                }
                save(db,KIND,&mut row)?;reply=summary(&row);
                event="Certificate renewal requested";wake=true;
            }
            Revoke{id,reason}=>{
                let mut row=get(db,KIND,id)?;
                if row["type"]!="acme"||!matches!(reason,0|1|4|5)||assignments(db,id)?.0 || get(db,"settings",1)?["acme_enabled"]!=true{
                    return Err("revocation not possible".into());
                }
                if row["status"]!="revoked"{
                    let data=files::pair(dir,&live_certs::folder(&row)?)?;
                    let leaf=pem::parse(&data.fullchain)?;
                    let fingerprint=format!("{:x}",Sha256::digest(leaf.contents()));
                    if !row["sha256"].is_null()&&row["sha256"]!=fingerprint{return Err("changed certificate".into());}
                    row["sha256"]=json!(fingerprint);
                    row["status"]=json!("revoking");
                    row["revocation_reason"]=json!(reason);
                    row["generation"]=json!(random_hex::<16>()?);
                    clear_failure(&mut row);save(db,KIND,&mut row)?;
                    wake=true;
                }
                reply=summary(&row);event="Certificate revocation requested";
            }
            Delete{id}=>{
                let row=get(db,KIND,id)?;
                if assignments(db,id)?.0||row["status"]=="revoking"{return Err("certificate in use".into());}
                changes.retire(dir,&live_certs::folder(&row)?)?;
                managed::delete(db,KIND,id)?;scope=format!("certificates:{id}");event="Certificate deleted";
            }
            Requests{enabled}=>{
                let mut settings=get(db,"settings",1)?;
                settings["acme_enabled"]=json!(enabled);save(db,"settings",&mut settings)?;
                if !enabled{
                    for mut row in all(db,KIND)?{
                        if row["type"]=="acme"&&renewal::due(&row,now())&&row["deferred"]!=true{
                            row["deferred"]=json!(true);save(db,KIND,&mut row)?;
                            renewal::deferred(db,&row)?;
                        }
                    }
                }
                wake=true;event=if enabled{"ACME requests enabled"}else{"ACME requests disabled"};
            }
            Propagation{id,seconds}=>{
                let mut row=get(db,KIND,id)?;
                if row["type"]!="acme"||row["dns_provider"].as_str().is_none_or(str::is_empty)||seconds>900{return Err("invalid DNS wait".into());}
                row["propagation"]=json!(seconds);save(db,KIND,&mut row)?;
                reply=summary(&row);wake=true;event="DNS propagation changed";
            }
            Divisor{fraction}=>{
                recalculate(dir,db,fraction)?;
                let mut settings=get(db,"settings",1)?;
                settings["renewal_divisor"]=json!(fraction);save(db,"settings",&mut settings)?;
                wake=true;manual=true;
            }
            Check=>{
                renewal::event(db,None,"Manual certificate check queued.")?;
                wake=true;manual=true;event="Certificate check requested";
            }
            Probe{domain}=>{
                if !dns::domain(&domain){return Err("invalid probe domain".into());}
                reply["probe"]=json!(acme::probe(&domain).is_ok());event="HTTP-01 local check";
            }
        }
        if let Some(id)=reply["id"].as_i64(){scope=format!("certificates:{id}");}
        managed::audit(db,actor,event,&scope)?;
        Ok((reply,reload))
    })?;
    changes.commit();
    if wake {
        renewal::wake(manual)?;
    }
    Ok(json!({"result":value,"reload":reload}))
}

#[cfg(test)]
mod tests;

pub struct ManagementChange(Changes);
impl ManagementChange {
    pub fn commit(self) {
        self.0.commit();
    }
}
pub fn prepare_management(dir: &Path, settings: &Value, key: &Secrets) -> Result<ManagementChange> {
    let mut changes = Changes::default();
    management(dir, settings, key, &mut changes)?;
    Ok(ManagementChange(changes))
}

pub fn local_probe(domain: &str) -> Result<&'static str> {
    if !dns::domain(domain) {
        return Err("invalid probe domain".into());
    }
    Ok(if acme::probe(domain).is_ok() {
        "ok"
    } else {
        "other:Invalid response"
    })
}

pub fn fallback_pair(dir: &Path) -> Result<(Vec<u8>, Vec<u8>)> {
    let pair = files::pair(dir, "fallback")?;
    inspect(&pair.fullchain, Some(&pair.private_key), false)?;
    Ok((pair.fullchain.into_bytes(), pair.private_key.into_bytes()))
}

/// A migration publishes PEM files and its SQL records as one transaction.
/// Dropping this guard before commit removes every partially installed pair.
#[derive(Default)]
pub(crate) struct ImportBatch(Changes);
impl ImportBatch {
    pub(crate) fn stage(
        &mut self,
        dir: &Path,
        db: Option<&Connection>,
        name: &str,
        names: &Value,
        pem: (String, String),
    ) -> Result<Option<i64>> {
        let (chain, secret) = pem;
        let check = || -> Result<Vec<String>> {
            validate_display(name)?;
            let info = inspect(&chain, Some(&secret), false)?;
            let names = if names.as_array().is_some_and(Vec::is_empty) {
                domains(&info)?
            } else {
                normalize(&serde_json::from_value::<Vec<String>>(names.clone())?)?
            };
            live_certs::verify(chain.as_bytes(), secret.as_bytes(), &Value::Null, &names)?;
            Ok(names)
        };
        let Ok(domains) = check() else {
            return Ok(None);
        };
        let Some(db) = db else { return Ok(Some(-1)) };
        files::init(dir)?;
        let mut row = json!({"name":name,"domains":domains,"type":"import","status":"pending","generation":random_hex::<16>()?});
        install(
            dir,
            db,
            &mut self.0,
            &mut row,
            Material {
                fullchain: chain,
                private_key: secret,
            },
        )?;
        Ok(row["id"].as_i64())
    }
    pub(crate) fn commit(self) {
        self.0.commit()
    }
}

pub(crate) fn proof(
    name: &str,
    token: &str,
    value: &str,
) -> Result<std::os::unix::net::UnixStream> {
    acme::reserve(
        json!({"op":"register","domain":name,"token":token,"proof":value}),
        b"ok\n",
    )
}

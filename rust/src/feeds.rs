//! ACL decisions consume immutable, memory-mapped data on a private tmpfs.
//! Network requests, parsing and replacement happen out of the request path.
//! SQLite retains the last complete source and the original Ruby source keys.
mod countries;
mod resolver;
mod scheduler;
mod table;
use crate::{
    Result,
    access::{Ranges, address},
    dns::http::Https,
    management::feed_url,
};
pub(crate) use scheduler::test_country;
pub use scheduler::{serve, source, status, wake};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io::Read;
pub use table::{Projection, country, lookup};
pub const DIRECTORY: &str = "/run/ysnp-sources";
pub const GEOIP: &str = "/data/geoip";
pub fn prepare_storage() -> Result<()> {
    use std::{fs, os::unix::fs::DirBuilderExt};
    match fs::DirBuilder::new().mode(0o700).create(GEOIP) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e.into()),
    }
    if !fs::symlink_metadata(GEOIP)?.is_dir() {
        return Err("invalid country directory".into());
    }
    Ok(())
}
pub const MAX: usize = 8 * 1024 * 1024;
pub const COUNTRY_URL: &str = "https://download.db-ip.com/free/dbip-country-lite-{YYYY-MM}.mmdb.gz";
pub const CLOUDFLARE: [&str; 2] = [
    "https://www.cloudflare.com/ips-v4",
    "https://www.cloudflare.com/ips-v6",
];
pub fn name(s: &str) -> bool {
    s.len() <= 253
        && s.bytes().any(|b| b.is_ascii_alphabetic())
        && s.contains('.')
        && s.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
pub fn project(list: &mut Value) -> Result<()> {
    list.as_object_mut()
        .ok_or("invalid list")?
        .remove("ysnp_feed_key");
    if list["type"] == "feed" && list["enabled"] != false {
        feed_url(list["url"].as_str().ok_or("missing feed URL")?)?;
        list["ysnp_feed_key"] = json!(key(list)?);
    }
    let obj = list.as_object_mut().ok_or("invalid network list")?;
    for field in ["url", "format", "column"] {
        obj.remove(field);
    }
    Ok(())
}
pub fn reference(list: &Value) -> Result<String> {
    if let Some(raw) = list["url"].as_str() {
        feed_url(raw)?;
        return key(list);
    }
    let token = list["ysnp_feed_key"].as_str().ok_or("missing source")?;
    let prefix = format!("feed:{}:", crate::management::id(list)?);
    if !token
        .strip_prefix(&prefix)
        .is_some_and(crate::management::account::valid_digest)
    {
        return Err("invalid source reference".into());
    }
    Ok(token.into())
}
pub fn key(list: &Value) -> Result<String> {
    let id = crate::management::id(list)?;
    let fields = json!([list["url"], list["format"], list["column"]]);
    Ok(format!(
        "feed:{id}:{:x}",
        Sha256::digest(serde_json::to_vec(&fields)?)
    ))
}

pub fn download(agent: &Https, raw: &str, limit: usize) -> Result<Vec<u8>> {
    use crate::dns::http::{Failure, connection_error};
    let url = feed_url(raw).map_err(|_| {
        Failure::Connection("use a public HTTPS URL on port 443 without credentials")
    })?;
    let mut response = agent
        .0
        .get(url)
        .header("Accept-Encoding", "identity")
        .call()
        .map_err(connection_error)?;
    if response.status() != 200 {
        return Err(Failure::Status(response.status().as_u16()).into());
    }
    let mut bytes = Vec::new();
    response
        .body_mut()
        .as_reader()
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Failure::Connection("download interrupted"))?;
    if bytes.len() > limit {
        return Err(Failure::Connection("download limit exceeded").into());
    }
    if bytes.starts_with(&[31, 139]) {
        let mut output = Vec::new();
        flate2::read::GzDecoder::new(&bytes[..])
            .take(limit as u64 + 1)
            .read_to_end(&mut output)
            .map_err(|_| Failure::Connection("invalid gzip file"))?;
        if output.len() > limit {
            return Err(Failure::Connection("expanded download limit exceeded").into());
        }
        bytes = output;
    }
    Ok(bytes)
}
pub fn parse(input: &[u8], list: &Value) -> Result<Vec<String>> {
    if input.len() > MAX {
        return Err("feed size limit".into());
    }
    let text = std::str::from_utf8(input)?;
    let column = list["column"]
        .as_str()
        .map(str::to_string)
        .or_else(|| list["column"].as_u64().map(|n| n.to_string()))
        .unwrap_or_default();
    let mut out = Vec::new();
    let mut add = |s: &str| -> Result<()> {
        if out.len() >= 250_000 {
            return Err("too many feed entries".into());
        }
        let s = s.trim();
        crate::access::Range::parse(s)?;
        out.push(s.to_string());
        Ok(())
    };
    match list["format"].as_str().unwrap_or("plain") {
        "plain" => {
            for line in text.lines() {
                let line = line.split(['#', ';']).next().unwrap_or("").trim();
                if !line.is_empty() {
                    add(line)?
                }
            }
        }
        "csv" => {
            let index = if column.is_empty() {
                0
            } else {
                column.parse::<usize>()?
            };
            if index > 999 {
                return Err("invalid CSV index".into());
            }
            let mut reader = csv::ReaderBuilder::new()
                .flexible(true)
                .has_headers(false)
                .from_reader(input);
            for row in reader.records() {
                let row = row?;
                add(row.get(index).ok_or("missing column")?)?;
            }
        }
        "json" => {
            let raw: Value = serde_json::from_slice(input)?;
            let array = if raw.is_object() { &raw[&column] } else { &raw };
            for row in array.as_array().ok_or("expected array")? {
                let field = if row.is_object() { &row[&column] } else { row };
                add(field.as_str().ok_or("expected string")?)?
            }
        }
        "ndjson" => {
            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                let row: Value = serde_json::from_str(line)?;
                if row.get("copyright").is_some() && row.get(&column).is_none() {
                    continue;
                }
                add(row[&column].as_str().ok_or("expected field")?)?;
            }
        }
        _ => return Err("unknown feed format".into()),
    }
    if out.is_empty() {
        return Err("empty feed".into());
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

#[cfg(test)]
mod tests;

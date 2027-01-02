//! ACL decisions consume immutable, memory-mapped data on a private tmpfs.
//! Network requests, parsing and replacement happen out of the request path.
//! SQLite retains the last complete source and the original Ruby source keys.
mod countries;
pub(crate) mod native;
mod resolver;
pub(crate) use native::{DNS_CLOCK, native_dns_id};
mod rows;
mod scheduler;
mod table;
use crate::{
    Result,
    access::{Ranges, address},
    dns::http::Https,
    management::feed_url,
};
pub(crate) use scheduler::test_country;
pub use scheduler::{SIGNAL, serve, source, status, wake};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io::Read;
pub use table::{Projection, country, lookup};
pub const DIRECTORY: &str = "/run/ysnp-sources";
pub const GEOIP: &str = "/data/geoip";
pub fn prepare_storage() -> Result<()> {
    use std::{fs, os::unix::fs::DirBuilderExt};
    // Never trust a marker left by an earlier service generation.
    if std::path::Path::new(native::DIRECTORY).try_exists()? {
        crate::isolation::gateway_dir(native::DIRECTORY, 0)?;
        native::cleanup(&Default::default())?;
    }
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
pub(crate) const DNS_GRACE: i64 = 300;
pub(crate) const DNS_SERVERS: [&str; 3] = ["1.1.1.1", "8.8.8.8", "local"];
pub(crate) fn validate_resolvers(settings: &Value) -> Result<()> {
    resolver::Policy::read(settings, true).map(|_| ())
}

// Keep proxy trust independent from ordinary DNS lists, even if a name is
// used in both. Only positive list permissions can ignore missing DNS records.
pub(crate) fn proxy_key(host: &str) -> String {
    format!("proxy:{}", host.to_ascii_lowercase())
}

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
    read_download(response.body_mut().as_reader(), limit)
}

// Stream gzip directly from the wire. Cap both byte counts, including
// the trailer, and avoid doubling a large Vec just to check for EOF.
fn read_download(source: impl Read, limit: usize) -> Result<Vec<u8>> {
    use crate::dns::http::Failure;
    let interrupted = || Failure::Connection("download interrupted");
    let mut input = source.take(limit as u64 + 1);
    let mut prefix = Vec::with_capacity(2);
    input
        .by_ref()
        .take(2)
        .read_to_end(&mut prefix)
        .map_err(|_| interrupted())?;
    let compressed = prefix == [31, 139];
    let stream = prefix.as_slice().chain(&mut input);
    let mut output = Vec::new();
    if compressed {
        let decoder = flate2::read::MultiGzDecoder::new(stream);
        read_limited(decoder, &mut output, limit).map_err(|_| {
            Failure::Connection("invalid gzip file or expanded download limit exceeded")
        })?;
    } else {
        read_limited(stream, &mut output, limit)
            .map_err(|_| Failure::Connection("download interrupted or limit exceeded"))?;
    }
    if input.limit() == 0 {
        return Err(Failure::Connection("download limit exceeded").into());
    }
    Ok(output)
}

fn read_limited(mut input: impl Read, output: &mut Vec<u8>, limit: usize) -> Result<()> {
    let mut chunk = [0; 16384];
    loop {
        let n = input.read(&mut chunk)?;
        if n == 0 {
            return Ok(());
        }
        let needed = output.len() + n;
        if needed > limit {
            return Err("download limit exceeded".into());
        }
        if needed > output.capacity() {
            let capacity = needed.max(output.capacity() * 2).min(limit);
            output.try_reserve_exact(capacity - output.len())?;
        }
        output.extend_from_slice(&chunk[..n]);
    }
}

const MAX_ENTRIES: usize = 250_000;
fn add(out: &mut Vec<String>, value: &str) -> Result<()> {
    if out.len() >= MAX_ENTRIES {
        return Err("too many feed entries".into());
    }
    let value = value.trim();
    crate::access::Range::parse(value)?;
    out.push(value.into());
    Ok(())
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
    match list["format"].as_str().unwrap_or("plain") {
        "plain" => {
            for line in text.lines() {
                let line = line.split(['#', ';']).next().unwrap_or("").trim();
                if !line.is_empty() {
                    add(&mut out, line)?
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
            rows::csv(input, index, &mut out)?;
        }
        "json" => rows::json(text, &column, &mut out)?,
        "ndjson" => {
            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                rows::line(line, &column, &mut out)?;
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

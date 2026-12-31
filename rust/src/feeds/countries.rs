//! Read the same IPD1 table as the existing deployments. No downloaded
//! file, path, symbolic link or external command is ever unpacked.
use super::*;
use std::{
    collections::BTreeSet,
    io::{BufRead, BufReader},
};
pub const URLS: [&str; 2] = [
    "https://www.ipdeny.com/ipblocks/data/countries/all-zones.tar.gz",
    "https://www.ipdeny.com/ipv6/ipaddresses/blocks/ipv6-all-zones.tar.gz",
];
pub const LIMIT: usize = 32 * 1024 * 1024;
pub const MAX_DATABASE: usize = 2 * LIMIT;
const CORE: [&str; 12] = [
    "AT", "AU", "BR", "CA", "CH", "CN", "DE", "FR", "GB", "IN", "JP", "US",
];
pub fn split(bytes: &[u8]) -> Result<usize> {
    if !(40..=MAX_DATABASE).contains(&bytes.len())
        || &bytes[..4] != b"IPD1"
        || Sha256::digest(&bytes[36..])[..] != bytes[4..36]
    {
        return Err("invalid country index".into());
    }
    let n = 40 + u32::from_be_bytes(bytes[36..40].try_into()?) as usize;
    if n <= 40
        || n >= bytes.len()
        || !(n - 40).is_multiple_of(10)
        || !(bytes.len() - n).is_multiple_of(34)
    {
        return Err("invalid country ranges".into());
    }
    Ok(n)
}
fn compile<const N: usize>(input: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let width = (N - 2) / 2;
    let mut zones = BTreeSet::new();
    let mut entries: Vec<[u8; N]> = Vec::new();
    let mut archive = tar::Archive::new(input);
    let mut remaining = LIMIT as u64;
    for item in archive.entries()?.raw(true) {
        let file = item?;
        if !file.header().entry_type().is_file() || file.size() == 0 {
            continue;
        }
        let Some(name) = file
            .path()?
            .file_name()
            .and_then(|v| v.to_str())
            .map(str::to_ascii_uppercase)
        else {
            continue;
        };
        let Some(code) = name
            .strip_suffix(".ZONE")
            .filter(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_uppercase()))
        else {
            continue;
        };
        if code == "ZZ" {
            continue;
        }
        remaining = remaining.checked_sub(file.size()).ok_or("invalid zone")?;
        if !zones.insert(code.to_string()) {
            return Err("invalid zone".into());
        }
        let mut reader = BufReader::new(file);
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.by_ref().take(4097).read_line(&mut line)?;
            if n == 0 {
                break;
            }
            if n > 4096 {
                return Err("invalid zone entry".into());
            }
            let line = line.trim_end_matches(['\r', '\n']);
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut entry = [0; N];
            let (start, mask) = line.split_once('/').ok_or("invalid zone entry")?;
            let n = mask.parse::<u32>()?;
            if mask.starts_with('0') || n == 0 || mask.len() > 3 || line.len() > 50 {
                return Err("invalid prefix".into());
            }
            match address(start)? {
                std::net::IpAddr::V4(ip) if width == 4 && n <= 32 => {
                    let tail = (1u32 << (32 - n)) - 1;
                    if ip.to_bits() & tail != 0 {
                        return Err("misaligned zone".into());
                    }
                    entry[..4].copy_from_slice(&ip.octets());
                    entry[4..8].copy_from_slice(&(ip.to_bits() | tail).to_be_bytes());
                }
                std::net::IpAddr::V6(ip) if width == 16 && n <= 128 => {
                    let tail = (1u128 << (128 - n)) - 1;
                    entry[..16].copy_from_slice(&(ip.to_bits() & !tail).to_be_bytes());
                    entry[16..32].copy_from_slice(&(ip.to_bits() | tail).to_be_bytes());
                }
                _ => return Err("wrong zone family".into()),
            }
            entry[N - 2..].copy_from_slice(code.as_bytes());
            if entries.len() >= 1_000_000 {
                return Err("too many country entries".into());
            }
            entries.push(entry);
        }
    }
    if zones.len() < 180 || CORE.iter().any(|code| !zones.contains(*code)) || entries.is_empty() {
        return Err("incomplete country archive".into());
    }
    entries.sort_unstable();
    out.try_reserve_exact(entries.len() * N)?;
    for (index, row) in entries.into_iter().enumerate() {
        if index > 0 && out[out.len() - width - 2..out.len() - 2] >= row[..width] {
            return Err("overlapping country ranges".into());
        }
        out.extend_from_slice(&row);
    }
    Ok(())
}
// Only return fixed stage labels and classified failures to the console.
// Neither a URL (possibly containing a key) nor a remote message is safe.
#[derive(Debug)]
pub(super) struct CountryFailure(&'static str, crate::dns::http::Failure);
impl std::fmt::Display for CountryFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "{} · {}", self.0, self.1)
    }
}
impl std::error::Error for CountryFailure {}

pub(super) fn get(agent: &Https, url: &str, limit: usize, stage: &'static str) -> Result<Vec<u8>> {
    download(agent, url, limit).map_err(|error| {
        let detail = error
            .downcast::<crate::dns::http::Failure>()
            .map(|f| *f)
            .unwrap_or(crate::dns::http::Failure::Connection("download failed"));
        Box::new(CountryFailure(stage, detail)) as _
    })
}
pub(super) fn invalid(stage: &'static str, reason: &'static str) -> CountryFailure {
    CountryFailure(stage, crate::dns::http::Failure::Connection(reason))
}
fn archive_error(stage: &'static str, error: Box<dyn std::error::Error>) -> CountryFailure {
    let reason = match error.to_string().as_str() {
        "incomplete country archive" => "missing country zones",
        "overlapping country ranges" => "overlapping address ranges",
        "too many country entries" => "too many address ranges",
        "invalid zone" => "duplicate or oversized zone",
        "wrong zone family" | "invalid prefix" | "invalid zone entry" | "misaligned zone" => {
            "invalid address range"
        }
        _ => "invalid country archive",
    };
    invalid(stage, reason)
}
pub fn fetch(agent: &Https) -> Result<(Vec<u8>, String)> {
    build(|url, stage| get(agent, url, LIMIT, stage))
}
fn build(mut load: impl FnMut(&str, &'static str) -> Result<Vec<u8>>) -> Result<(Vec<u8>, String)> {
    let mut out = vec![0; 40];
    let mut version = String::from("ipdeny:");
    for (i, url) in URLS.iter().enumerate() {
        let stage = if i == 0 { "IPdeny IPv4" } else { "IPdeny IPv6" };
        let bytes = load(url, stage)?;
        version.push_str(&format!("{:x}", Sha256::digest(&bytes)));
        if i == 0 {
            compile::<10>(&bytes, &mut out).map_err(|e| archive_error(stage, e))?;
            let n = (out.len() - 40) as u32;
            out[36..40].copy_from_slice(&n.to_be_bytes());
        } else {
            compile::<34>(&bytes, &mut out).map_err(|e| archive_error(stage, e))?;
        }
    }
    let hash = Sha256::digest(&out[36..]);
    out[..4].copy_from_slice(b"IPD1");
    out[4..36].copy_from_slice(&hash);
    split(&out).map_err(|_| invalid("IPdeny", "invalid combined country index"))?;
    Ok((out, version))
}
pub(super) fn mmdb<T: AsRef<[u8]>>(bytes: T) -> Result<maxminddb::Reader<T>> {
    if bytes.as_ref().len() > MAX_DATABASE {
        return Err("oversized country database".into());
    }
    let db = maxminddb::Reader::from_source(bytes)?;
    let kind = db.metadata().database_type.to_ascii_lowercase();
    if !kind.contains("country") && !kind.contains("city") {
        return Err("not a country database".into());
    }
    Ok(db)
}

pub fn check_mmdb(bytes: &[u8]) -> Result<()> {
    // Walk the tree once before publishing, never on a request thread.
    mmdb(bytes)?.verify()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn zones(v6: bool) -> Result<Vec<u8>> {
        let mut archive = tar::Builder::new(Vec::new());
        let mut codes = CORE.map(str::to_string).to_vec();
        for n in 0..26 * 26 {
            let code = format!(
                "{}{}",
                (b'A' + (n / 26) as u8) as char,
                (b'A' + (n % 26) as u8) as char
            );
            if !codes.contains(&code) {
                codes.push(code);
            }
            if codes.len() == 200 {
                break;
            }
        }
        for (i, code) in codes.iter().enumerate() {
            let range = if v6 {
                format!("2001:{:x}::/32\n", 4096 + i)
            } else {
                format!("8.42.{i}.0/24\n")
            };
            let mut h = tar::Header::new_ustar();
            h.set_mode(0o600);
            h.set_size(range.len() as u64);
            archive.append_data(
                &mut h,
                format!("{}.zone", code.to_ascii_lowercase()),
                range.as_bytes(),
            )?;
        }
        Ok(archive.into_inner()?)
    }

    #[test]
    fn both_country_archives_are_required_and_failures_are_safe() -> Result<()> {
        let (bytes, _) = build(|url, _| zones(url == URLS[1]))?;
        let split = split(&bytes)?;
        assert_eq!(split, 40 + 200 * 10);
        assert_eq!(&bytes[48..50], b"AT");
        assert_eq!(&bytes[split + 32..split + 34], b"AT");
        let err = build(|url, _| {
            if url == URLS[0] {
                zones(false)
            } else {
                Ok(b"secret response".to_vec())
            }
        })
        .unwrap_err();
        assert_eq!(err.to_string(), "IPdeny IPv6 · invalid country archive");
        Ok(())
    }
}

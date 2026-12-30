//! Read the same IPD1 table as the existing deployments. No downloaded
//! file, path, symbolic link or external command is ever unpacked.
use super::*;
use std::collections::BTreeSet;
pub const URLS: [&str; 2] = [
    "https://www.ipdeny.com/ipblocks/data/countries/all-zones.tar.gz",
    "https://www.ipdeny.com/ipv6/ipaddresses/blocks/ipv6-all-zones.tar.gz",
];
pub const LIMIT: usize = 32 * 1024 * 1024;
const CORE: [&str; 12] = [
    "AT", "AU", "BR", "CA", "CH", "CN", "DE", "FR", "GB", "IN", "JP", "US",
];
pub fn split(bytes: &[u8]) -> Result<usize> {
    if !(40..=2 * LIMIT).contains(&bytes.len())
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
    for item in archive.entries()? {
        let mut file = item?;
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
        if file.size() > LIMIT as u64 || !zones.insert(code.to_string()) {
            return Err("invalid zone".into());
        }
        let mut text = String::new();
        file.read_to_string(&mut text)?;
        for line in text
            .lines()
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
        {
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
    out.reserve(entries.len() * N);
    for (index, row) in entries.into_iter().enumerate() {
        if index > 0 && out[out.len() - width - 2..out.len() - 2] >= row[..width] {
            return Err("overlapping country ranges".into());
        }
        out.extend_from_slice(&row);
    }
    Ok(())
}
pub fn fetch(agent: &Https) -> Result<(Vec<u8>, String)> {
    let mut out = vec![0; 40];
    let mut version = String::from("ipdeny:");
    for (i, url) in URLS.iter().enumerate() {
        let bytes = download(agent, url, LIMIT)?;
        version.push_str(&format!("{:x}", Sha256::digest(&bytes)));
        if i == 0 {
            compile::<10>(&bytes, &mut out)?;
            let n = (out.len() - 40) as u32;
            out[36..40].copy_from_slice(&n.to_be_bytes());
        } else {
            compile::<34>(&bytes, &mut out)?;
        }
    }
    let hash = Sha256::digest(&out[36..]);
    out[..4].copy_from_slice(b"IPD1");
    out[4..36].copy_from_slice(&hash);
    split(&out)?;
    Ok((out, version))
}
pub fn check_mmdb(bytes: &[u8]) -> Result<()> {
    let db = maxminddb::Reader::from_source(bytes)?;
    let kind = db.metadata.database_type.to_ascii_lowercase();
    if !kind.contains("country") && !kind.contains("city") {
        return Err("not a country database".into());
    }
    Ok(())
}

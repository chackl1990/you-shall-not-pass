use super::*;
use memmap2::Mmap;
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions, Permissions},
    io::Write,
    net::IpAddr,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

pub enum Projection {
    Ranges {
        bytes: Mmap,
        split: usize,
        expires: i64,
    },
    IpDeny {
        bytes: Mmap,
        split: usize,
    },
    Mmdb(Box<maxminddb::Reader<Mmap>>),
}
fn find<'a>(bytes: &'a [u8], addr: &[u8], extra: usize) -> Option<&'a [u8]> {
    let n = addr.len();
    let stride = 2 * n + extra;
    let (mut low, mut high) = (0, bytes.len() / stride);
    while low < high {
        let mid = low + (high - low) / 2;
        let row = &bytes[mid * stride..(mid + 1) * stride];
        if &row[..n] > addr {
            high = mid
        } else if &row[n..2 * n] < addr {
            low = mid + 1
        } else {
            return Some(&row[2 * n..]);
        }
    }
    None
}
fn search(bytes: &[u8], start: usize, split: usize, addr: IpAddr, extra: usize) -> Option<&[u8]> {
    match addr.to_canonical() {
        IpAddr::V4(v) => find(&bytes[start..split], &v.octets(), extra),
        IpAddr::V6(v) => find(&bytes[split..], &v.octets(), extra),
    }
}
impl Projection {
    fn open(path: &Path, geo: bool) -> Result<(u64, Self)> {
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let m = file.metadata()?;
        if !m.is_file()
            || m.nlink() != 1
            || m.uid() != 0
            || m.mode() & 0o222 != 0
            || m.len() > countries::MAX_DATABASE as u64
        {
            return Err("untrusted range file".into());
        }
        // Root-only creation, read-only after rename. The updater unlinks
        // old inodes without ever resizing or writing a mapped version.
        let bytes = unsafe { Mmap::map(&file)? };
        let result = if geo {
            if bytes.starts_with(b"IPD1") {
                let split = countries::split(&bytes)?;
                Self::IpDeny { bytes, split }
            } else {
                Self::Mmdb(Box::new(countries::mmdb(bytes)?))
            }
        } else {
            if bytes.len() < 16 || &bytes[..4] != b"ACL1" {
                return Err("invalid range data".into());
            }
            let expires = i64::from_be_bytes(bytes[4..12].try_into()?);
            let split = 16 + u32::from_be_bytes(bytes[12..16].try_into()?) as usize;
            if split > bytes.len()
                || !(split - 16).is_multiple_of(8)
                || !(bytes.len() - split).is_multiple_of(32)
            {
                return Err("invalid ranges".into());
            }
            Self::Ranges {
                bytes,
                split,
                expires,
            }
        };
        Ok((m.ino(), result))
    }
}
struct Cached {
    checked: Instant,
    entry: Option<(u64, Projection)>,
}
static CACHE: OnceLock<Mutex<HashMap<String, Cached>>> = OnceLock::new();
fn filename(key: &str) -> String {
    format!("{:x}", Sha256::digest(key))
}
fn with<T>(key: &str, f: impl FnOnce(&Projection) -> Result<T>) -> Result<T> {
    let mut map = CACHE
        .get_or_init(Default::default)
        .lock()
        .map_err(|_| "source cache offline")?;
    if map.len() >= 1024 && !map.contains_key(key) {
        map.retain(|_, v| v.checked.elapsed() < Duration::from_secs(5));
    }
    if map.len() >= 2048 && !map.contains_key(key) {
        map.clear()
    }
    let now = Instant::now();
    if let Some(item) = map.get(key)
        // After an address is revoked Angie delegates to this lookup.
        // Recheck the inode now so the old IP cannot use a cached match.
        && !key.starts_with("dns:")
        && item.checked.elapsed() < Duration::from_secs(1)
    {
        return f(&item.entry.as_ref().ok_or("source unavailable")?.1);
    }
    let path = Path::new(DIRECTORY).join(filename(key));
    let entry = map.entry(key.into()).or_insert(Cached {
        checked: now,
        entry: None,
    });
    entry.checked = now;
    let inode = fs::symlink_metadata(&path).ok().map(|m| m.ino());
    if entry.entry.is_none() || entry.entry.as_ref().map(|v| v.0) != inode {
        entry.entry = Projection::open(&path, key == "geoip").ok();
    }
    f(&entry.entry.as_ref().ok_or("source unavailable")?.1)
}
fn valid_source(key: &str, expires: i64, now: i64) -> bool {
    expires > now || expires == 0 && key.starts_with("feed:")
}
pub fn lookup(key: &str, ip: IpAddr, now: i64) -> Result<bool> {
    let answer = with(key, |db| {
        let Projection::Ranges {
            bytes,
            split,
            expires,
        } = db
        else {
            return Err("range source required".into());
        };
        if !valid_source(key, *expires, now) || bytes.len() == 16 {
            return Err("empty or expired source".into());
        }
        Ok(search(bytes, 16, *split, ip, 0).is_some())
    });
    if key.starts_with("dns:") {
        Ok(answer.unwrap_or(false))
    } else {
        answer
    }
}
pub(super) fn active_country() -> Result<&'static str> {
    with("geoip", |db| match db {
        Projection::Mmdb(_) => Ok("MMDB"),
        Projection::IpDeny { .. } => Ok("IPdeny"),
        _ => Err("country database required".into()),
    })
}

pub fn country(ip: IpAddr) -> Result<Option<String>> {
    with("geoip", |db| match db {
        Projection::Mmdb(reader) => {
            let iso: Option<&str> = reader
                .lookup(ip.to_canonical())?
                .decode_path(&maxminddb::path!["country", "iso_code"])?;
            Ok(iso
                .filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()))
                .map(str::to_owned))
        }
        Projection::IpDeny { bytes, split } => Ok(search(bytes, 40, *split, ip, 2)
            .and_then(|code| std::str::from_utf8(code).ok())
            .map(str::to_string)),
        _ => Err("country database required".into()),
    })
}

pub(super) fn write(dir: &Path, key: &str, bytes: &[u8], persistent: bool) -> Result<()> {
    let path = dir.join(if persistent {
        key.to_string()
    } else {
        filename(key)
    });
    let stage = dir.join(format!(
        ".source-{}",
        crate::store::managed::random_hex::<12>()?
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&stage)?;
    let result = (|| -> Result<()> {
        file.write_all(bytes)?;
        if persistent {
            file.sync_all()?;
        } else {
            file.set_permissions(Permissions::from_mode(0o444))?;
        }
        fs::rename(&stage, &path)?;
        if persistent {
            File::open(dir)?.sync_all()?
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(stage);
    }
    result
}
pub(super) fn publish(key: &str, rules: &[String], expires: i64) -> Result<()> {
    let mut ranges = Ranges::default();
    if rules.is_empty() || rules.len() > MAX_ENTRIES {
        return Err("range limit".into());
    }
    ranges.0.try_reserve_exact(rules.len())?;
    for rule in rules {
        ranges.0.push(crate::access::Range::parse(rule)?);
    }
    let mut out = vec![0; 16];
    out[..4].copy_from_slice(b"ACL1");
    out[4..12].copy_from_slice(&expires.to_be_bytes());
    let mut n: u32 = 0;
    let ranges = ranges.compact();
    out.try_reserve_exact(ranges.0.len() * 32)?;
    for crate::access::Range(a, b) in ranges.0 {
        match (a, b) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                n += 8;
                out.extend_from_slice(&a.octets());
                out.extend_from_slice(&b.octets());
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                out.extend_from_slice(&a.octets());
                out.extend_from_slice(&b.octets());
            }
            _ => return Err("mixed address format".into()),
        }
    }
    out[12..16].copy_from_slice(&n.to_be_bytes());
    write(Path::new(DIRECTORY), key, &out, false)
}
pub(super) fn discard(key: &str) -> Result<()> {
    match fs::remove_file(Path::new(DIRECTORY).join(filename(key))) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}
pub(super) fn cleanup(keys: &std::collections::BTreeSet<String>) -> Result<()> {
    let mut names: std::collections::BTreeSet<_> = keys.iter().map(|s| filename(s)).collect();
    names.insert(filename("geoip"));
    for e in fs::read_dir(DIRECTORY)? {
        let entry = e?;
        if let Some(name) = entry.file_name().to_str()
            && crate::management::account::valid_digest(name)
            && !names.contains(name)
        {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

#[test]
fn proxy_trust_expires_at_the_deadline_and_requires_a_snapshot() {
    let key = proxy_key("edge.example");
    let due = 10_000;
    let expires = due + DNS_GRACE;
    assert!(valid_source(&key, expires, due + 299));
    assert!(!valid_source(&key, expires, due + 300));
    assert!(!valid_source(&key, 0, due));
    assert!(valid_source("feed:123:test", 0, due));
}

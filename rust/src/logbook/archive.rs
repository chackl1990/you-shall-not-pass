//! Keep service IDs in the folder names so that renames and historical
//! searches never broaden a manager's scope. All paths originate locally.
use super::{Result, Value, day, stamp};
use crate::store::managed::random_hex;
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use std::{
    collections::BTreeMap,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{BufRead, BufReader, Read, Seek, SeekFrom, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
pub const ROOT: &str = "/data/logs";

pub fn source(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "default" => "nginx/unassigned-http",
        "tls_rejected" => "nginx/tls-rejected",
        "errors" => "nginx/error",
        "acme" => "acme/acme",
        "audit" => "changes/changes",
        "management" => "management/management",
        "public" => "public/public",
        "relay" => "relay/relay",
        "ruby_management" => "ruby-management/ruby-management",
        "ruby_public" => "ruby-public/ruby-public",
        "ruby_relay" => "ruby-relay/ruby-relay",
        _ => return None,
    })
}
pub fn label(kind: &str, v: &Value) -> String {
    let primary = if kind == "hosts" {
        &v["domains"][0]
    } else {
        &v["auth_domain"]
    };
    let domain = primary
        .as_str()
        .unwrap_or("")
        .split('/')
        .next()
        .unwrap_or("");
    let raw = if domain.is_empty() {
        v["name"].as_str().unwrap_or("")
    } else {
        domain
    };
    let mut name = String::new();
    let mut invalid = false;
    for c in raw.replacen("*.", "wildcard.", 1).chars() {
        if name.len() >= 120 {
            break;
        }
        if name.is_empty() && !c.is_ascii_alphanumeric() {
            continue;
        }
        if c.is_ascii_alphanumeric() || "_.-".contains(c) {
            name.push(c);
            invalid = false;
        } else if !invalid {
            name.push('-');
            invalid = true;
        }
    }
    if name.is_empty() {
        name = kind.into()
    }
    name
}
pub fn directory(path: &Path, create: bool) -> Result<()> {
    if create {
        match DirBuilder::new().mode(0o700).create(path) {
            Ok(()) => (),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e.into()),
        }
    }
    let st = fs::symlink_metadata(path)?;
    if !st.is_dir() || st.uid() != unsafe { libc::geteuid() } || st.mode() & 0o077 != 0 {
        return Err("unsafe log directory".into());
    }
    Ok(())
}
fn open(path: &Path, append: bool) -> Result<File> {
    let file = OpenOptions::new()
        .read(!append)
        .append(append)
        .create(append)
        .mode(0o600)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)?;
    let st = file.metadata()?;
    if !st.is_file()
        || st.nlink() != 1
        || st.uid() != unsafe { libc::geteuid() }
        || st.mode() & 0o077 != 0
    {
        return Err("unsafe log file".into());
    }
    Ok(file)
}
fn path(scope: &str, label: &str, day: &str) -> Result<PathBuf> {
    let base = Path::new(ROOT);
    directory(base, true)?;
    if let Some((kind, raw)) = scope.split_once(':') {
        let id = raw.parse::<u64>()?;
        if !matches!(kind, "hosts" | "streams")
            || id == 0
            || label.is_empty()
            || !label
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        {
            return Err("invalid log scope".into());
        }
        let parent = base.join(kind);
        directory(&parent, true)?;
        let name = format!("{label}-#{id}");
        let folder = parent.join(&name);
        directory(&folder, true)?;
        Ok(folder.join(format!("{name}-{day}.log")))
    } else {
        let stem = source(scope).ok_or("unknown log source")?;
        let file = base.join(format!("{stem}.log"));
        directory(file.parent().unwrap(), true)?;
        if file.try_exists()? {
            seal(&file, day)?;
        }
        Ok(file)
    }
}
fn seal(file: &Path, today: &str) -> Result<()> {
    let meta = open(file, false)?.metadata()?;
    let date = day(meta.mtime())?;
    if date.as_str() >= today || meta.len() == 0 {
        return Ok(());
    }
    let stem = file
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or("invalid path")?;
    let mut name = file.with_file_name(format!("{stem}-{date}.log"));
    if name.try_exists()? || name.with_extension("log.gz").try_exists()? {
        name = file.with_file_name(format!("{stem}-{date}-part-{}.log", meta.mtime()));
    }
    if name.try_exists()? || name.with_extension("log.gz").try_exists()? {
        return Err("duplicate log path".into());
    }
    Ok(fs::rename(file, name)?)
}

pub fn append(rows: &[Value], labels: &BTreeMap<String, String>) -> Result<()> {
    let mut output: BTreeMap<(String, String), String> = BTreeMap::new();
    for row in rows {
        let at = row["at"].as_i64().ok_or("invalid event")?;
        let scope = row["scope"].as_str().ok_or("missing scope")?;
        let date = day(at)?;
        let buf = output.entry((scope.into(), date)).or_default();
        let time = stamp(at)?;
        if scope == "errors" {
            buf.push_str(&time);
            for k in [
                "severity", "service", "category", "detail", "phase", "hint", "message",
            ] {
                buf.push_str("  ");
                buf.push_str(row[k].as_str().filter(|v| !v.is_empty()).unwrap_or("-"));
            }
            buf.push('\n');
            continue;
        }
        if matches!(scope, "public" | "management" | "relay" | "acme" | "audit") {
            if let Some(text) = row["message"]
                .as_str()
                .filter(|v| !v.chars().any(char::is_control))
            {
                buf.push_str(&format!("{time}  {text}\n"));
            }
            continue;
        }
        let Some(ip) = row["ip"].as_str() else {
            continue;
        };
        let method = row["method"].as_str().unwrap_or("OTHER");
        let country = row["country"].as_str().unwrap_or("ZZ");
        if scope == "tls_rejected" {
            let name = row["sni"]
                .as_str()
                .filter(|name| super::receiver::visible_name(name))
                .unwrap_or("/");
            buf.push_str(&format!("{time} TLS rejected {country} {ip}  No matching HTTPS host (SNI missing or unrecognized) sni={name}\n"));
            continue;
        }
        let Some(label) = labels.get(scope) else {
            continue;
        };
        buf.push_str(&time);
        if let Some(value) = row["scheme"].as_str() {
            buf.push(' ');
            buf.push_str(value)
        }
        buf.push_str(&format!(
            " {label} {country} {ip} {method} {} {}",
            row["status"], row["bytes"]
        ));
        for (k, prefix) in [
            ("source", " "),
            ("reason", " reason="),
            ("block", " reason="),
            ("url", " "),
            ("requested_host", " host="),
        ] {
            if let Some(s) = row[k].as_str().filter(|s| !s.is_empty()) {
                buf.push_str(prefix);
                buf.push_str(s)
            }
        }
        buf.push('\n');
    }
    for ((scope, day), content) in output {
        if content.is_empty() {
            continue;
        }
        let label = labels.get(&scope).map(String::as_str).unwrap_or("");
        let file = path(&scope, label, &day)?;
        open(&file, true)?.write_all(content.as_bytes())?;
    }
    Ok(())
}
fn log_name(name: &str) -> bool {
    name.len() <= 255
        && (name.ends_with(".log") || name.ends_with(".log.gz"))
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-#".contains(&b))
}
fn paths(folder: &Path) -> Result<Vec<PathBuf>> {
    if !folder.try_exists()? {
        return Ok(vec![]);
    }
    directory(folder, false)?;
    let mut out = Vec::new();
    for entry in fs::read_dir(folder)?.take(10000) {
        let e = entry?;
        if e.file_type()?.is_file() && e.file_name().to_str().is_some_and(log_name) {
            out.push(e.path());
        }
    }
    Ok(out)
}
fn numeric(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}
fn dated(name: &str, legacy: bool) -> Option<&str> {
    let s = name
        .strip_suffix(".gz")
        .unwrap_or(name)
        .strip_suffix(".log")?;
    let s = if let Some((head, n)) = s.rsplit_once("-part-") {
        if !numeric(n) {
            return None;
        }
        head
    } else {
        s
    };
    let date = s.get(..10)?;
    if !date.bytes().enumerate().all(|(i, b)| {
        if i == 4 || i == 7 {
            b == b'-'
        } else {
            b.is_ascii_digit()
        }
    }) {
        return None;
    }
    if s.len() == 10 {
        return Some(date);
    }
    if !legacy {
        return None;
    }
    let s = if let Some((head, digest)) = s.rsplit_once("-legacy-") {
        if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        head
    } else {
        s
    };
    if s.len() == 10 {
        return Some(date);
    }
    let (kind, n) = s[10..].strip_prefix('-')?.split_once('-')?;
    if !super::search::service(&format!("{kind}:{n}")) {
        return None;
    }
    Some(date)
}
#[derive(Debug, Clone, Eq, PartialEq, Ord, PartialOrd)]
pub(super) struct LogFile {
    pub day: String,
    pub scope: String,
    pub path: PathBuf,
    pub current: bool,
}
impl LogFile {
    pub fn key(&self) -> String {
        // A daily file may be compressed or renamed after the first page.
        // Never pass user-controlled names or paths to the filesystem.
        let name = self.path.to_string_lossy();
        let base = if self.current {
            format!("{}-{}.log", name.trim_end_matches(".log"), self.day)
        } else {
            name.trim_end_matches(".gz").to_owned()
        };
        crate::management::account::hash(&base)
    }
}
pub(super) fn files(
    kind: &str,
    allowed: &std::collections::BTreeSet<String>,
    unrestricted: bool,
) -> Result<Vec<LogFile>> {
    let root = Path::new(ROOT);
    if !root.try_exists()? {
        return Ok(vec![]);
    }
    directory(root, false)?;
    let mut out = Vec::new();
    let mut collect = |folder: &Path, prefix: &str, scope: &str| -> Result<()> {
        for p in paths(folder)? {
            let Some(name) = p
                .file_name()
                .and_then(|s| s.to_str())
                .and_then(|s| s.strip_prefix(prefix))
            else {
                continue;
            };
            let current = name == ".log" && source(scope).is_some();
            let date = if current {
                day(p.symlink_metadata()?.mtime())?
            } else if let Some(d) = name.strip_prefix('-').and_then(|v| dated(v, false)) {
                d.to_owned()
            } else {
                continue;
            };
            out.push(LogFile {
                day: date,
                scope: scope.to_owned(),
                path: p,
                current,
            });
        }
        Ok(())
    };
    if let Some(stem) = source(kind) {
        let (folder, name) = stem.split_once('/').unwrap();
        collect(&root.join(folder), name, kind)?;
    } else if kind == "access" {
        for kind in ["hosts", "streams"] {
            let parent = root.join(kind);
            if !parent.try_exists()? {
                continue;
            }
            directory(&parent, false)?;
            for e in fs::read_dir(parent)?.take(16384) {
                let entry = e?;
                let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                    continue;
                };
                let Some((label, id)) = name.rsplit_once("-#") else {
                    continue;
                };
                if label.is_empty()
                    || !label
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
                {
                    continue;
                }
                let scope = format!("{kind}:{id}");
                if (unrestricted || allowed.contains(&scope)) && entry.file_type()?.is_dir() {
                    collect(&entry.path(), &name, &scope)?;
                }
            }
        }
    }
    if kind == "access" {
        for p in paths(&root.join("legacy"))? {
            if let Some(date) = p
                .file_name()
                .and_then(|v| v.to_str())
                .and_then(|v| dated(v, true))
            {
                out.push(LogFile {
                    day: date.to_owned(),
                    scope: String::new(),
                    path: p,
                    current: false,
                });
            }
        }
    }
    out.sort_unstable_by(|a, b| b.cmp(a));
    Ok(out)
}
// Bound both decompression and memory per request. A seekable plain log
// only reads the requested window. Compressed archives are streamed.
pub(super) struct Window {
    pub end: u64,
    pub next: u64,
    pub rows: Vec<(u64, String)>,
}
pub(super) fn tail(path: &Path, end: u64, limit: usize) -> Result<Window> {
    let mut file = open(path, false)?;
    let gzip = path.extension().is_some_and(|e| e == "gz");
    let len = file.metadata()?.len();
    let size = if gzip {
        if len < 8 {
            return Err("truncated log".into());
        }
        file.seek(SeekFrom::End(-4))?;
        let mut raw = [0; 4];
        file.read_exact(&mut raw)?;
        u32::from_le_bytes(raw) as u64
    } else {
        len
    };
    let end = end.min(size);
    let begin = end.saturating_sub(limit.min(4 * 1024 * 1024) as u64);
    file.seek(SeekFrom::Start(if gzip { 0 } else { begin }))?;
    let reader: Box<dyn Read> = if gzip {
        if begin > 128 * 1024 * 1024 {
            return Err("oversized compressed log".into());
        }
        let mut decoder = GzDecoder::new(file);
        std::io::copy(&mut (&mut decoder).take(begin), &mut std::io::sink())?;
        Box::new(decoder)
    } else {
        Box::new(file)
    };
    let mut r = BufReader::new(reader.take(end - begin));
    let mut start = begin;
    let mut next = begin;
    let mut lines = Vec::new();
    let mut raw = Vec::new();
    while r.read_until(b'\n', &mut raw)? > 0 {
        // Include the partial line in the next window. Do not lose a
        // complete line straddling a read boundary.
        if start == begin && begin > 0 && raw.ends_with(b"\n") && raw.len() <= 10000 {
            next = begin + raw.len() as u64;
        }
        if (start == 0 || start > begin)
            && raw.len() <= 10000
            && raw.ends_with(b"\n")
            && let Ok(text) = std::str::from_utf8(&raw)
        {
            lines.push((start, text.trim_end().into()));
        }
        start += raw.len() as u64;
        raw.clear();
    }
    lines.reverse();
    Ok(Window {
        end,
        next,
        rows: lines,
    })
}
fn compress(file: &Path) -> Result<()> {
    let mut reader = open(file, false)?;
    let target = file.with_extension("log.gz");
    if target.try_exists()? {
        return Ok(());
    }
    let stage = file.with_file_name(format!(".zip-{}", random_hex::<12>()?));
    let result = (|| -> Result<()> {
        let f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&stage)?;
        let mut writer = GzEncoder::new(f, Compression::fast());
        std::io::copy(&mut reader, &mut writer)?;
        writer.finish()?.sync_all()?;
        fs::rename(&stage, target)?;
        fs::remove_file(file)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(stage);
    }
    result
}
pub fn maintain(at: i64, retention: i64) -> Result<()> {
    let root = Path::new(ROOT);
    if !root.try_exists()? {
        return Ok(());
    }
    directory(root, false)?;
    let today = day(at)?;
    let cutoff = day(at - 86400 * retention)?;
    let mut folders = Vec::new();
    for kind in ["hosts", "streams"] {
        let p = root.join(kind);
        if !p.try_exists()? {
            continue;
        }
        directory(&p, false)?;
        for entry in fs::read_dir(p)?.take(16384) {
            let e = entry?;
            let name = e.file_name().to_string_lossy().to_string();
            if e.file_type()?.is_dir()
                && name
                    .rsplit_once("-#")
                    .is_some_and(|(_, id)| id.parse::<u64>().is_ok())
            {
                folders.push((e.path(), name));
            }
        }
    }
    for kind in [
        "default",
        "tls_rejected",
        "errors",
        "acme",
        "audit",
        "management",
        "public",
        "relay",
        "ruby_management",
        "ruby_public",
        "ruby_relay",
    ] {
        let (folder, stem) = source(kind).unwrap().split_once('/').unwrap();
        let p = root.join(folder);
        let file = p.join(format!("{stem}.log"));
        if p.try_exists()? {
            directory(&p, false)?;
            if file.try_exists()? {
                seal(&file, &today)?
            }
            folders.push((p, stem.into()))
        }
    }
    folders.push((root.join("legacy"), String::new()));
    for (folder, stem) in folders {
        for file in paths(&folder)? {
            let Some(name) = file.file_name().and_then(|v| v.to_str()) else {
                continue;
            };
            let Some(date) = (if stem.is_empty() {
                dated(name, true)
            } else {
                name.strip_prefix(&stem)
                    .and_then(|rest| rest.strip_prefix('-'))
                    .and_then(|f| dated(f, false))
            }) else {
                continue;
            };
            if date < cutoff.as_str() {
                drop(open(&file, false)?);
                fs::remove_file(file)?;
            } else if date < today.as_str() && name.ends_with(".log") {
                compress(&file)?
            }
        }
    }
    Ok(())
}

/// An older installation kept all service logs in a single directory.
/// Adopt it only once and keep shared lines subject to a per-row scope check.
pub(super) fn adopt(root: &Path) -> Result<()> {
    let source = root
        .parent()
        .ok_or("installation required")?
        .join("access-logs");
    let target = root.join("legacy");
    if !source.try_exists()? {
        return Ok(());
    }
    directory(root, true)?;
    directory(&source, false)?;
    if target.try_exists()? {
        directory(&target, false)?;
        return Ok(());
    }
    fs::rename(&source, target)?;
    File::open(root)?.sync_all()?;
    Ok(())
}

struct Export {
    stem: String,
    path: PathBuf,
    writer: std::io::BufWriter<File>,
    digest: sha2::Sha256,
}
impl Export {
    fn new(base: &Path, stem: String) -> Result<Self> {
        use sha2::Digest;
        let path = base.join(format!(".export-{}", random_hex::<16>()?));
        let out = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)?;
        Ok(Self {
            stem,
            path,
            writer: std::io::BufWriter::new(out),
            digest: sha2::Sha256::new(),
        })
    }
    fn finish(mut self) -> Result<()> {
        use sha2::Digest;
        self.writer.flush()?;
        self.writer.get_ref().sync_all()?;
        let hash = format!("{:x}", self.digest.finalize_reset());
        let target = self
            .path
            .with_file_name(format!("{}-legacy-{hash}.log", self.stem));
        if target.try_exists()? {
            let mut input = open(&target, false)?;
            let mut existing = sha2::Sha256::new();
            std::io::copy(&mut input, &mut existing)?;
            if hash != format!("{:x}", existing.finalize()) {
                return Err("duplicate log export".into());
            }
        } else {
            fs::rename(&self.path, target)?;
        }
        Ok(())
    }
}
impl Drop for Export {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}
/// Stream the obsolete table into deterministic files. A crash or I/O error
/// leaves the table intact. Only retire it once the directory is durable.
pub(super) fn export(db: &rusqlite::Connection, root: &Path) -> Result<()> {
    use sha2::Digest;
    if !db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='access_events' AND type='table' AND sql LIKE 'CREATE TABLE %')",[],|row|row.get::<_,bool>(0))?{return Ok(())}
    directory(root, true)?;
    let legacy = root.join("legacy");
    directory(&legacy, true)?;
    {
        let mut stmt = db.prepare(
            "SELECT at,scope,ip,method,status,bytes FROM access_events ORDER BY at/86400,scope,id",
        )?;
        let mut rows = stmt.query([])?;
        let mut latest: Option<Export> = None;
        while let Some(row) = rows.next()? {
            let at = row.get::<_, i64>(0)?;
            let scope = row.get_ref(1)?.as_str()?;
            if !super::search::service(scope) {
                return Err("invalid legacy access scope".into());
            }
            let ip = crate::access::address(row.get_ref(2)?.as_str()?)?;
            let method = row.get_ref(3)?.as_str()?;
            if !(2..=12).contains(&method.len()) || !method.bytes().all(|b| b.is_ascii_uppercase())
            {
                return Err("invalid legacy method".into());
            }
            let status = row.get::<_, u16>(4)?;
            let bytes = row.get::<_, u64>(5)?;
            if status > 999 {
                return Err("invalid legacy status".into());
            }
            let line = format!("{} {scope} {ip} {method} {status} {bytes}\n", stamp(at)?);
            let stem = format!("{}-{}", day(at)?, scope.replace(':', "-"));
            if latest.as_ref().is_none_or(|f| f.stem != stem) {
                if let Some(old) = latest.take() {
                    old.finish()?;
                }
                latest = Some(Export::new(&legacy, stem)?);
            }
            let file = latest.as_mut().unwrap();
            file.writer.write_all(line.as_bytes())?;
            file.digest.update(line.as_bytes());
        }
        if let Some(old) = latest {
            old.finish()?
        }
    }
    File::open(&legacy)?.sync_all()?;
    db.execute("DROP TABLE access_events", [])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn legacy_export_is_repeatable_and_failure_keeps_table() -> Result<()> {
        let root = std::env::temp_dir().join(format!("log-{}", random_hex::<12>()?));
        directory(&root, true)?;
        let db = rusqlite::Connection::open_in_memory()?;
        let seed="CREATE TABLE access_events(id INTEGER PRIMARY KEY,at INTEGER,scope TEXT,ip TEXT,method TEXT,status INTEGER,bytes INTEGER);
            INSERT INTO access_events VALUES(1,1800000000,'hosts:3','192.0.2.1','GET',200,42)";
        db.execute_batch(seed)?;
        let target = root.join("logs");
        std::os::unix::fs::symlink(&root, &target)?;
        assert!(export(&db, &target).is_err());
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM access_events", [], |row| row
                .get::<_, i64>(0))?,
            1
        );
        fs::remove_file(&target)?;
        for i in 0..2 {
            if i == 1 {
                db.execute_batch(seed)?;
            }
            export(&db, &target)?;
            let logs = paths(&target.join("legacy"))?;
            assert_eq!(logs.len(), 1);
            let lines = tail(&logs[0], u64::MAX, 5000)?.rows;
            assert_eq!(lines.len(), 1);
            assert!(lines[0].1.ends_with(" hosts:3 192.0.2.1 GET 200 42"));
            assert!(dated(logs[0].file_name().unwrap().to_str().unwrap(), true).is_some());
        }
        assert!(dated("2026-01-02-other.log", false).is_none());
        fs::remove_dir_all(&root)?;
        Ok(())
    }
}

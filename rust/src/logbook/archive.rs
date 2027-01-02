//! Keep service IDs in the folder names so that renames and historical
//! searches never broaden a manager's scope. All paths originate locally.
use super::{Result, Value, day, stamp};
use crate::store::managed::random_hex;
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use std::{
    collections::BTreeMap,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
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
        "admin" => "management/access",
        "management" => "management/management",
        "public" => "public/public",
        "relay" => "relay/relay",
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
    if !st.is_dir() {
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
    if !st.is_file() || st.nlink() != 1 {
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

pub(super) fn render(
    row: &Value,
    labels: &BTreeMap<String, String>,
    buf: &mut String,
    time: &str,
) -> Result<()> {
    use std::fmt::Write as _;
    let scope = row["scope"].as_str().ok_or("missing scope")?;
    if scope == "errors" {
        buf.push_str(time);
        for k in [
            "severity", "service", "category", "detail", "phase", "hint", "message",
        ] {
            buf.push_str("  ");
            buf.push_str(row[k].as_str().filter(|v| !v.is_empty()).unwrap_or("-"));
        }
        buf.push('\n');
        return Ok(());
    }
    if matches!(scope, "public" | "management" | "relay" | "acme" | "audit") {
        if let Some(text) = row["message"]
            .as_str()
            .filter(|v| !v.chars().any(char::is_control))
        {
            writeln!(buf, "{time}  {text}")?;
        }
        return Ok(());
    }
    let Some(ip) = row["ip"].as_str() else {
        return Ok(());
    };
    let method = row["method"].as_str().unwrap_or("OTHER");
    let country = row["country"].as_str().unwrap_or("ZZ");
    if scope == "tls_rejected" {
        let name = row["sni"]
            .as_str()
            .filter(|name| super::receiver::visible_name(name))
            .unwrap_or("/");
        writeln!(
            buf,
            "{time} TLS rejected {country} {ip}  No matching HTTPS host (SNI missing or unrecognized) sni={name}"
        )?;
        return Ok(());
    }
    let label = match scope {
        "admin" => "management",
        _ => match labels.get(scope) {
            Some(label) => label,
            None => return Ok(()),
        },
    };
    buf.push_str(time);
    if let Some(value) = row["scheme"].as_str() {
        buf.push(' ');
        buf.push_str(value)
    }
    write!(
        buf,
        " {label} {country} {ip} {method} {} {}",
        row["status"], row["bytes"]
    )?;
    for (k, prefix) in [
        ("source", " "),
        ("reason", " reason="),
        ("block", " reason="),
        ("filter", " filter="),
        ("url", " "),
        ("requested_host", " host="),
    ] {
        if let Some(s) = row[k].as_str().filter(|s| !s.is_empty()) {
            buf.push_str(prefix);
            buf.push_str(s)
        }
    }
    buf.push('\n');
    Ok(())
}
const PART_BYTES: u64 = 64 * 1024 * 1024;

fn write_part(file: &Path, date: &str, service: bool, content: &[u8], max: u64) -> Result<()> {
    if content.len() as u64 > max {
        return Err("oversized log batch".into());
    }
    let mut out = open(file, true)?;
    let meta = out.metadata()?;
    if meta.len().saturating_add(content.len() as u64) > max {
        let stem = file
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or("invalid log name")?;
        let base = if service {
            format!("{stem}-{date}")
        } else {
            stem.to_owned()
        };
        let part = file.with_file_name(format!(
            "{base}-part-{:020}{:09}{:020}.log",
            meta.mtime(),
            meta.mtime_nsec(),
            meta.ino()
        ));
        if part.try_exists()? || part.with_extension("log.gz").try_exists()? {
            return Err("log part exists".into());
        }
        drop(out);
        fs::rename(file, part)?;
        out = open(file, true)?;
    }
    out.write_all(content)?;
    Ok(())
}

impl Quota {
    pub(super) fn append(
        &mut self,
        rows: &[Value],
        labels: &BTreeMap<String, String>,
        limit: u64,
    ) -> Result<()> {
        let mut output: BTreeMap<(&str, i64), String> = BTreeMap::new();
        let mut time = super::Timestamp::default();
        for row in rows {
            let at = row["at"].as_i64().ok_or("invalid event")?;
            let scope = row["scope"].as_str().ok_or("missing scope")?;
            let buf = output.entry((scope, at.div_euclid(86400))).or_default();
            render(row, labels, buf, time.get(at)?)?;
        }
        let incoming = output.values().map(|s| s.len() as u64).sum::<u64>();
        if incoming == 0 {
            return Ok(());
        }
        let root = Path::new(ROOT);
        let guard = File::open(root)?;
        guard.lock()?;
        if self.limit != limit || self.remaining < incoming {
            self.remaining = reclaim(
                root,
                limit
                    .checked_sub(incoming)
                    .ok_or("log batch exceeds quota")?,
            )? + incoming;
            self.limit = limit;
        }
        self.remaining -= incoming;
        for ((scope, date), content) in output {
            if content.is_empty() {
                continue;
            }
            let label = labels.get(scope).map(String::as_str).unwrap_or("");
            let date = day(date * 86400)?;
            let file = path(scope, label, &date)?;
            write_part(
                &file,
                &date,
                source(scope).is_some(),
                content.as_bytes(),
                PART_BYTES,
            )?;
        }
        Ok(())
    }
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
        // The active path gets reused on a size split. Keep the previous
        // cursor attached to its original inode, including after gzip.
        let stem = base.trim_end_matches(".log");
        if let Some((prefix, stamp)) = stem.rsplit_once("-part-")
            && stamp.len() == 49
            && numeric(stamp)
        {
            return crate::management::account::hash(&format!("{prefix}:{}", &stamp[29..]));
        }
        if !name.ends_with(".gz")
            && let Ok(meta) = self.path.symlink_metadata()
        {
            return crate::management::account::hash(&format!("{stem}:{:020}", meta.ino()));
        }
        crate::management::account::hash(&base)
    }
}
pub(super) fn files(
    kind: &str,
    allowed: &std::collections::BTreeSet<String>,
    unrestricted: bool,
    live_day: Option<&str>,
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
            if let Some(today) = live_day
                && !current
                && !name.strip_prefix('-').is_some_and(|s| s.starts_with(today))
            {
                continue;
            }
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
        if allowed.contains("admin") {
            let folder = root.join("management");
            collect(&folder, "access", "admin")?;
            // Older versions interleaved console HTTP requests with Rust notices.
            collect(&folder, "management", "management")?;
        }
        for kind in ["hosts", "streams"] {
            if !unrestricted && !allowed.iter().any(|s| s.starts_with(kind)) {
                continue;
            }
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
                && live_day.is_none_or(|today| date == today)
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
// Scan plain logs backwards in bounded chunks. A filtered page can read
// further back, but a full page never needs the rest of a large file.
// Compressed files have to be decoded forwards, once per window.
pub(super) struct Window {
    pub end: u64,
    pub next: u64,
    file: Option<File>,
    data: Vec<u8>,
    begin: u64,
    pos: usize,
}
impl Window {
    fn refill(&mut self, budget: &mut usize) -> Result<bool> {
        if self.next == 0 || *budget < 16384 {
            return Ok(false);
        }
        let Some(file) = &mut self.file else {
            return Ok(false);
        };
        let len = self.next.min((*budget).min(65536) as u64) as usize;
        let begin = self.next - len as u64;
        file.seek(SeekFrom::Start(begin))?;
        self.data.resize(len, 0);
        file.read_exact(&mut self.data)?;
        *budget -= len;
        if begin == 0 {
            self.file = None;
        }
        self.reset(begin);
        Ok(true)
    }
    fn reset(&mut self, begin: u64) {
        self.begin = begin;
        self.pos = self
            .data
            .iter()
            .rposition(|b| *b == b'\n')
            .map_or(0, |i| i + 1);
        // Include the line straddling a chunk boundary in the next read.
        // Overlong records cannot keep the cursor from making progress.
        self.next = if begin == 0 {
            0
        } else {
            begin
                + self
                    .data
                    .iter()
                    .take(10000)
                    .position(|b| *b == b'\n')
                    .map_or(0, |i| i + 1) as u64
        };
    }
    pub fn next_line(&mut self, budget: &mut usize) -> Result<Option<(u64, String)>> {
        loop {
            if self.pos == 0 || self.begin + self.pos as u64 <= self.next {
                if !self.refill(budget)? {
                    return Ok(None);
                }
                continue;
            }
            let end = self.pos - 1;
            self.pos = self.data[..end]
                .iter()
                .rposition(|b| *b == b'\n')
                .map_or(0, |i| i + 1);
            if self.pos == 0 && self.begin != 0 {
                continue;
            }
            if end - self.pos < 10000
                && let Ok(text) = std::str::from_utf8(&self.data[self.pos..end])
            {
                return Ok(Some((self.begin + self.pos as u64, text.trim_end().into())));
            }
        }
    }
}
pub(super) fn tail(path: &Path, end: u64, budget: &mut usize) -> Result<Window> {
    let mut file = open(path, false)?;
    let len = file.metadata()?.len();
    let mut window = Window {
        end: end.min(len),
        next: end.min(len),
        file: None,
        data: Vec::new(),
        begin: 0,
        pos: 0,
    };
    if path.extension().is_none_or(|e| e != "gz") {
        window.file = Some(file);
        window.refill(budget)?;
        return Ok(window);
    }
    if len < 8 {
        return Err("truncated log".into());
    }
    file.seek(SeekFrom::End(-4))?;
    let mut raw = [0; 4];
    file.read_exact(&mut raw)?;
    window.end = end.min(u32::from_le_bytes(raw) as u64);
    let begin = window.end.saturating_sub(*budget as u64);
    if begin > 128 * 1024 * 1024 {
        return Err("oversized compressed log".into());
    }
    file.rewind()?;
    let mut decoder = GzDecoder::new(file);
    std::io::copy(&mut (&mut decoder).take(begin), &mut std::io::sink())?;
    let len = (window.end - begin) as usize;
    window.data.resize(len, 0);
    decoder.read_exact(&mut window.data)?;
    *budget -= len;
    window.reset(begin);
    Ok(window)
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
fn folders(root: &Path, today: Option<&str>) -> Result<Vec<(PathBuf, String)>> {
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
        "admin",
        "management",
        "public",
        "relay",
    ] {
        let (folder, stem) = source(kind).unwrap().split_once('/').unwrap();
        let p = root.join(folder);
        let file = p.join(format!("{stem}.log"));
        if p.try_exists()? {
            directory(&p, false)?;
            if let Some(date) = today
                && file.try_exists()?
            {
                seal(&file, date)?
            }
            folders.push((p, stem.into()))
        }
    }
    folders.push((root.join("legacy"), String::new()));
    Ok(folders)
}

// Only the log receiver appends. Cache its remaining byte budget across
// batches, then recount after compression, a limit change or a full budget.
#[derive(Default)]
pub(super) struct Quota {
    limit: u64,
    remaining: u64,
}

fn reclaim(root: &Path, limit: u64) -> Result<u64> {
    let mut total = 0u64;
    let mut parts = Vec::new();
    for (folder, stem) in folders(root, None)? {
        for file in paths(&folder)? {
            let Some(name) = file.file_name().and_then(|v| v.to_str()) else {
                continue;
            };
            let date = if stem.is_empty() {
                dated(name, true)
            } else {
                name.strip_prefix(&stem)
                    .and_then(|s| s.strip_prefix('-'))
                    .and_then(|s| dated(s, false))
            };
            let current = !stem.is_empty() && name.strip_suffix(".log") == Some(stem.as_str());
            if date.is_none() && !current {
                continue;
            }
            let meta = file.symlink_metadata()?;
            if !meta.is_file() || meta.nlink() != 1 {
                continue;
            }
            total = total.checked_add(meta.len()).ok_or("log size overflow")?;
            if meta.len() == 0 {
                continue;
            }
            let date = match date {
                Some(d) => d.to_owned(),
                None => day(meta.mtime())?,
            };
            let closed = name.contains("-part-") || name.ends_with(".gz") || stem.is_empty();
            parts.push((
                date,
                !closed,
                meta.mtime(),
                meta.mtime_nsec(),
                file,
                meta.len(),
            ));
        }
    }
    if total > limit {
        parts.sort_unstable();
        for (_, _, _, _, path, len) in parts {
            if total <= limit {
                break;
            }
            // The writer holds no file across batches. Recheck the file
            // before removing it and never follow a link out of the archive.
            if open(&path, false)?.metadata()?.len() != len {
                return Err("log changed".into());
            }
            fs::remove_file(path)?;
            total -= len;
        }
    }
    Ok(limit.saturating_sub(total))
}

pub fn maintain(at: i64, retention: i64, limit: u64) -> Result<()> {
    let root = Path::new(ROOT);
    if !root.try_exists()? {
        return Ok(());
    }
    directory(root, false)?;
    let today = day(at)?;
    let cutoff = day(at - 86400 * retention)?;
    let folders = folders(root, Some(&today))?;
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
    let guard = File::open(root)?;
    guard.lock()?;
    reclaim(root, limit)?;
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
    fn split_and_reclaim_only_known_logs() -> Result<()> {
        let root = std::env::temp_dir().join(format!("log-{}", random_hex::<12>()?));
        let folder = root.join("nginx");
        directory(&root, true)?;
        directory(&folder, true)?;
        let current = folder.join("error.log");
        let today = day(crate::store::managed::now())?;
        let unknown = folder.join("other.log");
        fs::write(&unknown, b"keep")?;
        let active = LogFile {
            day: today.clone(),
            scope: "errors".into(),
            path: current.clone(),
            current: true,
        };
        write_part(&current, &today, true, b"text\n", 8)?;
        let key = active.key();
        write_part(&current, &today, true, b"text\n", 8)?;
        let part = paths(&folder)?
            .into_iter()
            .find(|p| p.to_string_lossy().contains("-part-"))
            .unwrap();
        let closed = LogFile {
            path: part,
            current: false,
            ..active.clone()
        };
        assert_eq!(key, closed.key());
        assert_ne!(key, active.key());
        write_part(&current, &today, true, b"text\n", 8)?;
        assert_eq!(paths(&folder)?.len(), 4);
        assert_eq!(reclaim(&root, 10)?, 0);
        assert_eq!(paths(&folder)?.len(), 3);
        assert_eq!(fs::read(current)?, b"text\n");
        assert_eq!(fs::read(unknown)?, b"keep");
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn reverse_windows_keep_boundaries_and_skip_incomplete_lines() -> Result<()> {
        let path = std::env::temp_dir().join(format!("log-{}.log", random_hex::<12>()?));
        let mut lines = Vec::new();
        let mut data = Vec::new();
        for i in 0..2350 {
            let line = format!("{i} {}", "example".repeat(i % 31));
            data.extend_from_slice(line.as_bytes());
            data.push(b'\n');
            lines.push(line.trim_end().to_owned());
            if i == 400 {
                data.extend_from_slice(&[b'x'; 10001]);
                data.extend_from_slice(b"\n\xff\n");
            }
        }
        data.extend_from_slice(b"incomplete");
        fs::write(&path, data)?;
        lines.reverse();
        for compressed in [false, true] {
            if compressed {
                compress(&path)?;
            }
            let file = if compressed {
                path.with_extension("log.gz")
            } else {
                path.clone()
            };
            for limit in [65536, 4 * 1024 * 1024] {
                let mut end = u64::MAX;
                let mut found = Vec::new();
                while end > 0 {
                    let mut budget = limit;
                    let mut window = tail(&file, end, &mut budget)?;
                    while let Some((_, line)) = window.next_line(&mut budget)? {
                        found.push(line)
                    }
                    assert!(window.next < end);
                    end = window.next;
                }
                assert_eq!(found.len(), lines.len());
                for (got, expected) in found.iter().zip(&lines) {
                    assert_eq!(got, expected);
                }
            }
        }
        fs::remove_file(path.with_extension("log.gz"))?;
        Ok(())
    }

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
            let mut budget = 65536;
            let mut rows = tail(&logs[0], u64::MAX, &mut budget)?;
            assert!(
                rows.next_line(&mut budget)?
                    .unwrap()
                    .1
                    .ends_with(" hosts:3 192.0.2.1 GET 200 42")
            );
            assert!(rows.next_line(&mut budget)?.is_none());
            assert!(dated(logs[0].file_name().unwrap().to_str().unwrap(), true).is_some());
        }
        assert!(dated("2026-01-02-other.log", false).is_none());
        fs::remove_dir_all(&root)?;
        Ok(())
    }
}

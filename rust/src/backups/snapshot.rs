//! Version 1 archives are interchangeable with the Ruby backup utility.
//! ZIP entry names never choose output paths. The verified manifest defines
//! the tree, and the only supported symlinks are published last.
use super::*;
use rusqlite::{Connection, OpenFlags};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::os::unix::fs::symlink;
use zip::{CompressionMethod, ZipArchive, ZipWriter, write::SimpleFileOptions};

const SKIP: &[&str] = &[
    ".offline.lock",
    ".backups.lock",
    ".ysnp-restore",
    "backups",
    "run",
    "nginx",
    "nginx-run",
    "acme",
    "logs",
    "access-logs",
    "gate.sqlite-shm",
    "gate.sqlite",
    "gate.sqlite-wal",
    "gate.sqlite-journal",
];
const MAX_MANIFEST: u64 = 16 * 1024 * 1024;
const MAX_BYTES: u64 = 16 * 1024 * 1024 * 1024;
type Entries = BTreeMap<String, (String, Option<String>)>;
#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    entries: Entries,
}
fn safe(path: &str) -> Result<()> {
    if path.len() > 4000
        || path.contains(['\\', '\0'])
        || path.split('/').count() > 128
        || path
            .split('/')
            .any(|s| matches!(s, "" | "." | "..") || s.len() > 255)
    {
        return Err("unsafe snapshot path".into());
    }
    Ok(())
}
fn hex(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f'))
}
fn link(path: &str, target: &str) -> bool {
    path.strip_prefix("certificates/").is_some_and(|label| {
        (label == "management" || (!label.is_empty() && label.bytes().all(|b| b.is_ascii_digit())))
            && target
                .strip_prefix(&format!(".versions/{label}/"))
                .is_some_and(|s| hex(s, 32))
    })
}
fn transfer(
    reader: impl Read,
    mut writer: impl Write,
    size: u64,
    budget: &mut u64,
) -> Result<String> {
    *budget = budget.checked_sub(size).ok_or("snapshot is too large")?;
    let mut sha = Sha256::new();
    let mut data = [0; 65536];
    let mut input = reader.take(size + 1);
    let mut count = 0;
    loop {
        let n = input.read(&mut data)?;
        if n == 0 {
            break;
        }
        count += n as u64;
        if count > size {
            return Err("file larger than declared".into());
        }
        sha.update(&data[..n]);
        writer.write_all(&data[..n])?;
    }
    data.fill(0);
    if count != size {
        return Err("incomplete snapshot".into());
    }
    Ok(format!("{:x}", sha.finalize()))
}
fn scan(
    root: &Path,
    rel: &str,
    copy: Option<&Path>,
    live: bool,
    budget: &mut u64,
    entries: &mut Entries,
) -> Result<()> {
    let base = root.join(rel);
    if !base.symlink_metadata()?.is_dir() {
        return Err("unexpected snapshot directory".into());
    }
    for item in base.read_dir()? {
        let item = item?;
        let name = item
            .file_name()
            .into_string()
            .map_err(|_| "invalid filename")?;
        if rel.is_empty() && live && SKIP.contains(&name.as_str()) {
            continue;
        }
        let path = if rel.is_empty() {
            name
        } else {
            format!("{rel}/{name}")
        };
        safe(&path)?;
        if entries.len() >= 200000 {
            return Err("too many snapshot entries".into());
        }
        let source = item.path();
        let kind = item.file_type()?;
        let value = if kind.is_dir() {
            if let Some(dest) = copy {
                mkdir(&dest.join(&path))?
            }
            scan(root, &path, copy, live, budget, entries)?;
            ("dir".to_owned(), None)
        } else if kind.is_file() {
            let file = regular(&source)?;
            let n = file.metadata()?.len();
            let sha = if let Some(dest) = copy {
                transfer(file, create(&dest.join(&path))?, n, budget)?
            } else {
                transfer(file, io::sink(), n, budget)?
            };
            ("file".to_owned(), Some(sha))
        } else if kind.is_symlink() {
            let target = fs::read_link(&source)?
                .into_os_string()
                .into_string()
                .map_err(|_| "unknown link")?;
            if !link(&path, &target) {
                return Err("unsafe certificate link".into());
            }
            ("link".to_owned(), Some(target))
        } else {
            return Err("unexpected file type".into());
        };
        entries.insert(path, value);
    }
    Ok(())
}
fn links(entries: &Entries, dest: &Path) -> Result<()> {
    for (name, (kind, value)) in entries {
        if kind == "link" {
            let target = value.as_deref().ok_or("missing link")?;
            if !link(name, target) {
                return Err("unsafe snapshot link".into());
            }
            symlink(target, dest.join(name))?;
        }
    }
    Ok(())
}
fn tree(root: &Path, copy: Option<&Path>, live: bool) -> Result<Manifest> {
    let mut entries = Entries::new();
    let mut budget = MAX_BYTES;
    scan(root, "", copy, live, &mut budget, &mut entries)?;
    if let Some(dest) = copy {
        links(&entries, dest)?;
    }
    Ok(Manifest {
        version: 1,
        entries,
    })
}
fn encoded(manifest: &Manifest) -> Result<Vec<u8>> {
    let data = serde_json::to_vec(manifest)?;
    if data.len() > MAX_MANIFEST as usize {
        return Err("manifest is too large".into());
    }
    Ok(data)
}
fn parse(bytes: &[u8]) -> Result<Manifest> {
    if bytes.len() > MAX_MANIFEST as usize {
        return Err("manifest is too large".into());
    }
    let index: Manifest = serde_json::from_slice(bytes)?;
    if index.version != 1 || index.entries.len() > 200000 {
        return Err("unknown snapshot format".into());
    }
    for (path, (kind, field)) in &index.entries {
        safe(path)?;
        if let Some((parent, _)) = path.rsplit_once('/')
            && index.entries.get(parent).is_none_or(|(t, _)| t != "dir")
        {
            return Err("snapshot path is outside a regular directory".into());
        }
        match (kind.as_str(), field.as_deref()) {
            ("dir", None) => {}
            ("file", Some(s)) if hex(s, 64) => {}
            ("link", Some(target)) if link(path, target) => {}
            _ => return Err("invalid snapshot entry".into()),
        }
    }
    Ok(index)
}
pub(super) fn write_manifest(root: &Path) -> Result<()> {
    let index = tree(&root.join("files"), None, false)?;
    write_file(&root.join("manifest.json"), &encoded(&index)?)
}
pub(super) fn materialize(src: &Path, dest: Option<&Path>) -> Result<()> {
    if src.extension().is_some_and(|s| s == "zip") {
        return unpack(src, dest);
    }
    if !src.symlink_metadata()?.is_dir() {
        return Err("not a snapshot".into());
    }
    let mut raw = vec![];
    regular(&src.join("manifest.json"))?
        .take(MAX_MANIFEST + 1)
        .read_to_end(&mut raw)?;
    if parse(&raw)? != tree(&src.join("files"), dest, false)? {
        return Err("snapshot checksum mismatch".into());
    }
    Ok(())
}
fn unpack(src: &Path, dest: Option<&Path>) -> Result<()> {
    let mut archive = ZipArchive::new(regular(src)?)?;
    let mut bytes = Vec::new();
    {
        let header = archive.by_name("manifest.json")?;
        if !header.is_file() || header.encrypted() || header.size() > MAX_MANIFEST {
            return Err("invalid header".into());
        }
        let n = header.size();
        header.take(n + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 != n {
            return Err("truncated manifest".into());
        }
    }
    let index = parse(&bytes)?;
    let mut budget = MAX_BYTES;
    let mut count = 1;
    for (path, (kind, field)) in &index.entries {
        match kind.as_str() {
            "dir" => {
                if let Some(target) = dest {
                    mkdir(&target.join(path))?
                }
            }
            "link" => (),
            "file" => {
                let name = format!("files/{path}");
                let entry = archive.by_name(&name)?;
                if entry.name()? != name || !entry.is_file() || entry.encrypted() {
                    return Err("invalid file entry".into());
                }
                let n = entry.size();
                let hash = if let Some(target) = dest {
                    transfer(entry, create(&target.join(path))?, n, &mut budget)?
                } else {
                    transfer(entry, io::sink(), n, &mut budget)?
                };
                if field.as_ref() != Some(&hash) {
                    return Err("snapshot checksum mismatch".into());
                }
                count += 1;
            }
            _ => unreachable!(),
        }
    }
    if archive.len() != count {
        return Err("unexpected ZIP entries".into());
    }
    if let Some(dest) = dest {
        links(&index.entries, dest)?;
    }
    Ok(())
}
fn pack(staging: &Path, out: &Path, index: &Manifest) -> Result<()> {
    let file = create(out)?;
    let mut archive = ZipWriter::new(io::BufWriter::with_capacity(64 * 1024, file));
    let options = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .compression_level(Some(1))
        .unix_permissions(0o600);
    archive.start_file("manifest.json", options)?;
    archive.write_all(&encoded(index)?)?;
    let mut remaining = MAX_BYTES;
    for (name, (kind, field)) in &index.entries {
        if kind != "file" {
            continue;
        }
        let f = regular(&staging.join(name))?;
        let size = f.metadata()?.len();
        archive.start_file(
            format!("files/{name}"),
            options.large_file(size >= u32::MAX as u64),
        )?;
        if transfer(f, &mut archive, size, &mut remaining)?
            != *field.as_deref().ok_or("missing digest")?
        {
            return Err("snapshot changed".into());
        }
    }
    let mut writer = archive.finish()?;
    writer.flush()?;
    writer.get_ref().sync_all()?;
    Ok(())
}

fn connect(path: &Path, write: bool) -> Result<Connection> {
    if regular(path)?.metadata()?.len() == 0 {
        return Err("empty database".into());
    }
    let flags = if write {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    } else {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    };
    let conn = Connection::open_with_flags(path, flags | OpenFlags::SQLITE_OPEN_NOFOLLOW)?;
    conn.busy_timeout(std::time::Duration::from_secs(3))?;
    conn.execute_batch(
        "PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-512;",
    )?;
    Ok(conn)
}
pub(super) fn prepare(files: &Path, require_admin: bool) -> Result<()> {
    let key = regular(&files.join("master.key"))?;
    if key.metadata()?.len() != 32 {
        return Err("invalid snapshot key".into());
    }
    let mut bytes = [0; 32];
    (&key).read_exact(&mut bytes)?;
    let secrets = crate::store::Secrets::new(&bytes)?;
    bytes.fill(0);
    let path = files.join("gate.sqlite");
    let db = connect(&path, true)?;
    let settings = managed::get(&db, "settings", 1)?;
    if secrets.decrypt(settings["check"].as_str().ok_or("missing key check")?)? != b"gate" {
        return Err("snapshot key mismatch".into());
    }
    if require_admin
        && !managed::all(&db, "users")?.iter().any(|u| {
            crate::management::administrator(u)
                && u["password_hash"]
                    .as_str()
                    .is_some_and(crate::basic::usable)
        })
    {
        return Err("snapshot has no enabled administrator".into());
    }
    db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA secure_delete=ON; BEGIN IMMEDIATE;")?;
    for table in ["identities", "form_keys", "leases", "api_tokens"] {
        if db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?)",
            [table],
            |r| r.get::<_, bool>(0),
        )? {
            db.execute_batch(&format!("DELETE FROM {table}"))?;
        }
    }
    db.execute_batch("COMMIT; VACUUM;")?;
    if db.query_row("PRAGMA integrity_check", [], |row| row.get::<_, String>(0))? != "ok" {
        return Err("database integrity failure".into());
    }
    drop(db);
    regular(&path)?.sync_all()?;
    Ok(())
}
fn copy_live(data: &Path, lease: &Lease, dest: &Path) -> Result<Manifest> {
    let source = connect(&data.join("gate.sqlite"), false)?;
    source.execute_batch("PRAGMA query_only=ON; BEGIN;")?;
    let mut index = {
        let mut guards = vec![];
        let certs = data.join("certificates");
        if exists(&certs)? {
            owned(&certs)?;
            for name in ["renewal", "management", "root"] {
                guards.push(lock(&certs.join(format!(".{name}.lock")))?);
            }
        }
        // Pin the read transaction while the writer reservation still protects
        // all non-SQLite files. WAL writers can resume during the page copy.
        lease.write(data, |_, _| {
            source.query_row("SELECT 1 FROM records LIMIT 1", [], |_| Ok(()))?;
            tree(data, Some(dest), true)
        })?
    };
    let path = dest.join("gate.sqlite");
    create(&path)?;
    {
        let mut dst = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_NOFOLLOW | OpenFlags::SQLITE_OPEN_READ_WRITE,
        )?;
        let backup = rusqlite::backup::Backup::new(&source, &mut dst)?;
        backup.run_to_completion(512, std::time::Duration::from_millis(1), None)?;
    }
    source.execute_batch("COMMIT;")?;
    prepare(dest, false)?;
    let file = regular(&path)?;
    let size = file.metadata()?.len();
    let mut remaining = MAX_BYTES;
    let sha = transfer(file, io::sink(), size, &mut remaining)?;
    index
        .entries
        .insert("gate.sqlite".into(), ("file".into(), Some(sha)));
    Ok(index)
}
pub(super) fn make(data: &Path, lease: &Lease, location: &Path) -> Result<()> {
    if exists(location)? {
        return Err("backup destination exists".into());
    }
    let parent = location.parent().ok_or("missing destination")?;
    let work = Temporary::new(parent, "snapshot")?;
    let folder = work.0.join("backup");
    mkdir(&folder)?;
    let files = folder.join("files");
    mkdir(&files)?;
    let index = copy_live(data, lease, &files)?;
    if location.extension().is_some_and(|s| s == "zip") {
        let path = work.0.join("snapshot.zip");
        pack(&files, &path, &index)?;
        // Read the finished archive through the same verifier as the manual
        // Verify action. Publish only that verified inode, never a partial ZIP.
        verified_publish(&path, location)?;
    } else {
        write_file(&folder.join("manifest.json"), &encoded(&index)?)?;
        verified_publish(&folder, location)?;
    }
    File::open(parent)?.sync_all()?;
    Ok(())
}
pub(super) fn verified_publish(source: &Path, location: &Path) -> Result<()> {
    materialize(source, None)?;
    publish(source, location)
}

pub(super) fn restore_empty(data: &Path, src: &Path) -> Result<()> {
    for item in data.read_dir()? {
        if item?.file_name() != ".offline.lock" {
            return Err("offline restore requires empty data directory".into());
        }
    }
    let stage = Temporary::new(data, "restore")?;
    materialize(src, Some(&stage.0))?;
    prepare(&stage.0, false)?;
    let mut names = stage
        .0
        .read_dir()?
        .map(|entry| entry.map(|e| e.file_name()))
        .collect::<io::Result<Vec<_>>>()?;
    names.sort_by_key(|s| s == "gate.sqlite");
    for name in &names {
        if matches!(
            name.to_str(),
            Some(
                ".offline.lock"
                    | ".ysnp-restore"
                    | ".backups.lock"
                    | "gate.sqlite-shm"
                    | "gate.sqlite-wal"
                    | "gate.sqlite-journal"
            )
        ) || exists(&data.join(name))?
        {
            return Err("reserved installation path".into());
        }
    }
    for name in names {
        publish(&stage.0.join(&name), &data.join(name))?;
    }
    File::open(data)?.sync_all()?;
    Ok(())
}

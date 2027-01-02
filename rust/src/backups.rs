//! Installation backups. A browser never uploads a path or receives a master
//! key. Snapshots can be moved by the operator using an offline archive.
use crate::{
    Result,
    store::managed::{self, Lease, audit, now, save},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    ffi::CString,
    fs::{self, File},
    io::{self, Read, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};
mod restore;
mod snapshot;
pub use restore::{activate, confirm, pending};
pub const RIGHTS: u64 = 2 | 4 | 8 | 16 | 32 | 128 | 256 | 4096 | 8192 | 16384;
pub const INTERVAL: i64 = 3600;
const STAGE: &str = ".ysnp-restore";
fn mkdir(p: &Path) -> Result<()> {
    Ok(fs::DirBuilder::new().mode(0o700).create(p)?)
}
fn exists(p: &Path) -> Result<bool> {
    match p.symlink_metadata() {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}
fn owned(p: &Path) -> Result<()> {
    let st = p.symlink_metadata()?;
    if !st.is_dir() || st.mode() & 0o022 != 0 {
        return Err("untrusted directory".into());
    }
    Ok(())
}
fn create(p: &Path) -> Result<File> {
    Ok(File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(p)?)
}
fn regular(p: &Path) -> Result<File> {
    let f = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)?;
    let st = f.metadata()?;
    if !st.is_file() || st.nlink() != 1 {
        return Err("regular files without hard links required".into());
    }
    Ok(f)
}
fn write_file(p: &Path, data: &[u8]) -> Result<()> {
    let mut f = create(p)?;
    f.write_all(data)?;
    Ok(f.sync_all()?)
}
fn publish(from: &Path, to: &Path) -> Result<()> {
    let from = CString::new(from.as_os_str().as_bytes())?;
    let to = CString::new(to.as_os_str().as_bytes())?;
    if unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    } != 0
    {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}
fn random() -> Result<String> {
    use argon2::password_hash::rand_core::{OsRng, RngCore};
    let mut bytes = [0; 6];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| "randomness unavailable")?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}
struct Temporary(PathBuf);
impl Temporary {
    fn new(parent: &Path, label: &str) -> Result<Self> {
        let path = parent.join(format!(".{label}-{}", random()?));
        mkdir(&path)?;
        Ok(Self(path))
    }
}
impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
// A killed process never reaches Drop. Its folder can hold the master key in
// plain text, while neither the console nor retention knows about it.
fn leftover(name: &str) -> bool {
    ["snapshot", "prepare", "finished"].iter().any(|label| {
        name.strip_prefix('.')
            .and_then(|s| s.strip_prefix(label))
            .and_then(|s| s.strip_prefix('-'))
            .is_some_and(|tag| {
                tag.len() == 12 && tag.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            })
    })
}
/// Call with the backup lock held, and never while a restore is pending.
fn sweep(dir: &Path) -> Result<()> {
    let mut failed = false;
    for item in dir.read_dir()? {
        let item = item?;
        if item.file_name().to_str().is_some_and(leftover)
            && item.path().symlink_metadata()?.is_dir()
        {
            failed |= fs::remove_dir_all(item.path()).is_err();
        }
    }
    if failed {
        return Err("could not remove an interrupted backup".into());
    }
    Ok(())
}
fn recover(data: &Path) -> Result<()> {
    let _guard = lock(&data.join(".backups.lock"))?;
    if !pending(data)? && exists(&data.join("backups"))? {
        sweep(&root(data)?)?;
    }
    Ok(())
}
/// Keep the result until the restart. It excludes every backup operation.
pub fn reserve(data: &Path) -> Result<File> {
    lock(&data.join(".backups.lock"))
}
#[derive(Debug)]
struct Busy;
impl std::fmt::Display for Busy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("another backup or certificate operation is active")
    }
}
impl std::error::Error for Busy {}
fn lock(p: &Path) -> Result<File> {
    let f = File::options()
        .read(true)
        .write(true)
        .mode(0o600)
        .create(true)
        .truncate(false)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)?;
    let st = f.metadata()?;
    if !st.is_file() || st.nlink() != 1 {
        return Err("unsafe backup lock".into());
    }
    f.try_lock().map_err(|_| Busy)?;
    Ok(f)
}
fn root(data: &Path) -> Result<PathBuf> {
    let dir = data.join("backups");
    if !exists(&dir)? {
        mkdir(&dir)?
    }
    let handle = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(&dir)?;
    let meta = handle.metadata()?;
    // This directory may itself be a host bind. Validate the opened inode
    // without modifying an existing mode, ACL or owner.
    let current = dir.symlink_metadata()?;
    if !current.is_dir() || current.ino() != meta.ino() || current.dev() != meta.dev() {
        return Err("untrusted backup mount".into());
    }
    Ok(dir)
}
fn info(name: &str) -> Option<(i64, &str)> {
    let stem = name.strip_suffix(".zip").unwrap_or(name);
    let mut parts = stem.split('-');
    let date = parts.next()?;
    let kind = parts.next()?;
    let tag = parts.next()?;
    if parts.next().is_some()
        || !matches!(kind, "manual" | "scheduled")
        || tag.len() != 12
        || !tag.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f'))
        || date.len() != 16
        || !date.is_ascii()
        || &date[8..9] != "T"
        || !date.ends_with('Z')
        || !date[..8]
            .bytes()
            .chain(date[9..15].bytes())
            .all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let day = time::Date::from_calendar_date(
        date[..4].parse().ok()?,
        time::Month::try_from(date[4..6].parse::<u8>().ok()?).ok()?,
        date[6..8].parse().ok()?,
    )
    .ok()?;
    Some((
        day.with_hms(
            date[9..11].parse().ok()?,
            date[11..13].parse().ok()?,
            date[13..15].parse().ok()?,
        )
        .ok()?
        .assume_utc()
        .unix_timestamp(),
        kind,
    ))
}
// A timestamp describes a specific file. Keep a previous check separate if
// metadata changed, including when a volume was moved or remounted.
// Restore never relies on this display metadata. It always reads the archive.
fn version(m: &fs::Metadata) -> Value {
    json!([
        m.ino(),
        m.len(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec()
    ])
}
fn receipt(dir: &Path, name: &str) -> Result<Value> {
    let m = dir.join(name).symlink_metadata()?;
    Ok(json!({"at": now(), "file":version(&m)}))
}
fn remember(row: &mut Value, name: &str, check: &Value) {
    if !row["checks"].is_object() {
        row["checks"] = json!({});
    }
    row["checks"][name] = check.clone();
    row["verified"] = json!(name);
    row["verified_at"] = check["at"].clone();
}
fn forget(row: &mut Value, name: &str) {
    if let Some(checks) = row["checks"].as_object_mut() {
        checks.remove(name);
    }
    if row["verified"] == name {
        row["verified"] = Value::Null;
        row["verified_at"] = Value::Null;
    }
}

fn entries(dir: &Path, schedule: &Value) -> Result<Vec<Value>> {
    let mut list = vec![];
    for item in dir.read_dir()? {
        let item = item?;
        let Ok(name) = item.file_name().into_string() else {
            continue;
        };
        let Some((created, kind)) = info(&name) else {
            continue;
        };
        let meta = item.path().symlink_metadata()?;
        if if name.ends_with(".zip") {
            meta.is_file() && meta.nlink() == 1
        } else {
            meta.is_dir()
        } {
            let check = &schedule["checks"][&name];
            let (checked, previous) = if check.is_null() && schedule["verified"] == name {
                // Older installations kept only the most recent check, without
                // a file identity. Preserve its original freshness constraint.
                let at = schedule["verified_at"].as_i64();
                (
                    at.filter(|t| *t >= meta.ctime()),
                    at.filter(|t| *t < meta.ctime()),
                )
            } else if check["file"] == version(&meta) {
                (check["at"].as_i64(), None)
            } else {
                (None, check["at"].as_i64())
            };
            list.push(json!({"name":name,"created":created,"type":kind,
                "bytes":meta.is_file().then_some(meta.len()),"verified_at":checked, "previous_check_at":previous}));
        }
    }
    list.sort_unstable_by(|a, b| b["name"].as_str().cmp(&a["name"].as_str()));
    Ok(list)
}
fn interval(value: &str) -> Result<i64> {
    match value {
        "off" => Ok(0),
        "hourly" => Ok(INTERVAL),
        "daily" => Ok(86400),
        "weekly" => Ok(604800),
        _ => Err("invalid backup schedule".into()),
    }
}
fn policy(db: &rusqlite::Connection) -> Result<Value> {
    Ok(managed::all(db, "backup_policy")?
        .into_iter()
        .next()
        .unwrap_or(json!({"interval":"off","keep":7})))
}
fn make(data: &Path, lease: &Lease, dir: &Path, kind: &str, at: i64) -> Result<String> {
    let t = time::OffsetDateTime::from_unix_timestamp(at)?;
    let stamp = t.format(time::macros::format_description!(
        "[year][month][day]T[hour][minute][second]Z"
    ))?;
    let name = format!("{stamp}-{kind}-{}.zip", random()?);
    if info(&name).is_none() {
        return Err("invalid snapshot date".into());
    }
    snapshot::make(data, lease, &dir.join(&name))?;
    Ok(name)
}
fn remove(dir: &Path, name: &str) -> Result<()> {
    info(name).ok_or("invalid backup")?;
    let path = dir.join(name);
    if name.ends_with(".zip") {
        regular(&path)?;
        fs::remove_file(path)?;
    } else {
        owned(&path)?;
        regular(&path.join("manifest.json"))?;
        if !path.join("files").symlink_metadata()?.is_dir() {
            return Err("missing backup files".into());
        }
        fs::remove_dir_all(path)?;
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    List {},
    Schedule {
        interval: String,
        keep: u16,
        ack: bool,
    },
    Create {},
    Verify {
        name: String,
    },
    Delete {
        name: String,
        ack: bool,
    },
    Restore {
        name: String,
        ack: bool,
        ack_access: bool,
    },
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub actor: String,
    pub command: Command,
}
pub const REQUEST_LIMIT: usize = 2048;

fn worker(fd: i32) -> Result<Lease> {
    use std::os::fd::FromRawFd;
    if fd < 3 || unsafe { libc::geteuid() != 0 || libc::fcntl(fd, libc::F_GETFD) < 0 } {
        return Err("private supervisor role required".into());
    }
    let data = Path::new("/data");
    let lease = Lease::from_file(data, unsafe { File::from_raw_fd(fd) })?;
    unsafe {
        libc::umask(0o077);
    }
    crate::isolation::landlock(&[("/data", RIGHTS)])?;
    drop(crate::isolation::exec_gate()?);
    Ok(lease)
}

/// Process one bounded request over anonymous pipes. Only the immutable
/// supervisor runs this code. A client cannot supply paths or raw archives.
pub fn operation(fd: i32) -> Result<()> {
    let lease = worker(fd)?;
    let mut raw = Vec::new();
    io::stdin()
        .take(REQUEST_LIMIT as u64 + 1)
        .read_to_end(&mut raw)?;
    if raw.len() > REQUEST_LIMIT {
        return Err("invalid snapshot request".into());
    }
    let request: Request = serde_json::from_slice(&raw).map_err(|_| "invalid snapshot request")?;
    if request.actor.is_empty()
        || request.actor.len() > 256
        || request.actor.chars().any(char::is_control)
    {
        return Err("invalid administrator".into());
    }
    let answer = perform(Path::new("/data"), &lease, &request.actor, request.command)?;
    let body = serde_json::to_vec(&answer)?;
    if body.len() > crate::REPLY_LIMIT {
        return Err("oversized snapshot list".into());
    }
    Ok(io::stdout().write_all(&body)?)
}
fn perform(data: &Path, lease: &Lease, actor: &str, command: Command) -> Result<Value> {
    lease.read(data, |db, _| managed::admin(db, actor))?;
    let _guard = lock(&data.join(".backups.lock"))?;
    let dir = root(data)?;
    let blocked = pending(data)?;
    if matches!(command, Command::List {}) {
        let settings = lease.read(data, |db, _| policy(db))?;
        let items = entries(&dir, &settings)?;
        // Project only UI metadata. Do not send internal receipt fields or
        // arbitrary values from restored settings down the management pipe.
        let mut visible = json!({});
        for k in [
            "interval",
            "keep",
            "next",
            "failure",
            "verified",
            "verified_at",
        ] {
            visible[k] = settings[k].clone();
        }
        return Ok(json!({"policy":visible,"entries":items,"pending":blocked}));
    }
    if blocked {
        return Err("restore pending".into());
    }
    // A folder that cannot be removed must not block backups or a restore.
    if sweep(&dir).is_err() {
        eprintln!("An interrupted backup could not be removed. Check /data/backups.");
    }
    if let Command::Verify { name } | Command::Delete { name, .. } | Command::Restore { name, .. } =
        &command
    {
        if info(name).is_none()
            || !entries(&dir, &Value::Null)?
                .iter()
                .any(|e| e["name"] == *name)
        {
            return Err("select an existing backup".into());
        }
    }
    let at = now();
    let (name, checked, message) = match command {
        Command::List {} => unreachable!(),
        Command::Schedule {
            interval: frequency,
            keep,
            ack: true,
        } => {
            if !(1..=100).contains(&keep) {
                return Err("keep 1 to 100 scheduled snapshots".into());
            }
            let period = interval(&frequency)?;
            return lease.write(data, |db, _| {
                managed::admin(db, actor)?;
                let mut row = policy(db)?;
                row["interval"] = json!(frequency);
                row["keep"] = json!(keep);
                row["failure"] = Value::Null;
                row["next"] = json!((period > 0).then_some(at + period));
                save(db, "backup_policy", &mut row)?;
                audit(
                    db,
                    actor,
                    &format!("Changed backup schedule to {frequency}"),
                    "admin",
                )?;
                Ok(json!({"ok":true}))
            });
        }
        Command::Create {} => {
            let name = make(data, lease, &dir, "manual", at)?;
            let checked = receipt(&dir, &name)?;
            let message = format!("Created and verified backup {name}");
            (name, Some(checked), message)
        }
        Command::Verify { name } => {
            let before = receipt(&dir, &name)?;
            let result = snapshot::materialize(&dir.join(&name), None);
            let current = receipt(&dir, &name)?;
            if result.is_err() || before["file"] != current["file"] {
                lease.write(data, |db, _| {
                    managed::admin(db, actor)?;
                    let mut row = policy(db)?;
                    forget(&mut row, &name);
                    save(db, "backup_policy", &mut row)?;
                    audit(
                        db,
                        actor,
                        &format!("Backup verification failed for {name}"),
                        "admin",
                    )
                })?;
                return Err("backup verification failed".into());
            }
            let message = format!("Verified backup {name}");
            (name, Some(current), message)
        }
        Command::Delete { name, ack: true } => {
            remove(&dir, &name)?;
            let message = format!("Deleted backup {name}");
            (name, None, message)
        }
        Command::Restore {
            name,
            ack: true,
            ack_access: true,
        } => {
            let safety = restore::stage(data, lease, &dir, &name, actor)?;
            if data == Path::new("/data") {
                if let Err(e) = crate::activation::restart(b'R') {
                    restore::discard(data)?;
                    return Err(e);
                }
            }
            return Ok(json!({"ok":true,"restart":true,"safety":safety}));
        }
        Command::Restore { .. } | Command::Delete { .. } | Command::Schedule { .. } => {
            return Err("confirm the backup operation".into());
        }
    };
    lease.write(data, |db, _| {
        managed::admin(db, actor)?;
        let mut row = policy(db)?;
        if let Some(check) = checked {
            remember(&mut row, &name, &check);
        } else {
            forget(&mut row, &name);
        }
        save(db, "backup_policy", &mut row)?;
        audit(db, actor, &message, "admin")
    })?;
    Ok(json!({"ok":true}))
}
fn due(schedule: &Value, at: i64) -> bool {
    schedule["interval"] != "off"
        && schedule["next"].as_i64().is_some_and(|t| t <= at)
        && schedule["failure"]
            .as_i64()
            .is_none_or(|t| t.saturating_add(INTERVAL) <= at)
}
pub fn tick(data: &Path, lease: &Lease, at: i64) -> Result<()> {
    if !lease.read(data, |db, _| Ok(due(&policy(db)?, at)))? {
        return Ok(());
    }
    let _guard = lock(&data.join(".backups.lock"))?;
    let mut row = lease.read(data, |db, _| policy(db))?;
    if pending(data)? || !due(&row, at) {
        return Ok(());
    }
    let mut run = || -> Result<(String, i64)> {
        let dir = root(data)?;
        let previous = row["next"]
            .as_i64()
            .filter(|n| *n >= 0)
            .ok_or("missing next date")?;
        let keep = row["keep"]
            .as_u64()
            .filter(|v| (1..=100).contains(v))
            .ok_or("invalid retention")? as usize;
        let period = interval(row["interval"].as_str().ok_or("missing backup schedule")?)?;
        let next = previous + ((at - previous) / period + 1) * period;
        let name = make(data, lease, &dir, "scheduled", at)?;
        let checked = receipt(&dir, &name)?;
        remember(&mut row, &name, &checked);
        // Keep the new verified archive even when the host clock moved back.
        for item in entries(&dir, &row)?
            .iter()
            .filter(|item| item["type"] == "scheduled" && item["name"] != name)
            .skip(keep - 1)
        {
            if let Some(old) = item["name"].as_str() {
                remove(&dir, old)?;
                forget(&mut row, old);
            }
        }
        Ok((name, next))
    };
    let message = match run() {
        Ok((name, next)) => {
            row["next"] = json!(next);
            row["failure"] = Value::Null;
            format!("Created and verified backup {name}")
        }
        Err(e) if e.is::<Busy>() => return Ok(()),
        Err(_) => {
            row["failure"] = json!(at);
            "Scheduled backup failed".into()
        }
    };
    lease.write(data, |db, _| {
        save(db, "backup_policy", &mut row)?;
        audit(db, "scheduler", &message, "admin")
    })
}
pub fn offline(data: &Path, command: &str, path: &Path) -> Result<()> {
    let parent = path.parent().ok_or("invalid backup destination")?;
    if !path.is_absolute()
        || data.canonicalize()? != data
        || parent.canonicalize()? != parent
        || path.starts_with(data)
        || data.starts_with(path)
        || path.file_name().is_none()
        || path.symlink_metadata().is_ok_and(|st| st.is_symlink())
    {
        return Err("select absolute, separate installation and backup paths without links".into());
    }
    let lease = Lease::acquire(data)?;
    if pending(data)? {
        return Err("restore pending".into());
    }
    match command {
        "create" => snapshot::make(data, &lease, path),
        "restore" => snapshot::restore_empty(data, path),
        "verify" => snapshot::materialize(path, None),
        _ => Err("use backup create, verify or restore followed by an absolute path".into()),
    }
}

/// The supervisor's scheduling process shares its lifetime installation lock.
/// Its only clock is the existing hourly retention and backup interval.
pub fn serve(fd: i32) -> Result<()> {
    let data = Path::new("/data");
    let lease = worker(fd)?;
    loop {
        let at = std::time::Instant::now();
        if crate::logbook::retention(&lease).is_err() {
            eprintln!("Log retention could not finish. Check storage.")
        }
        if let Err(e) = recover(data)
            && !e.is::<Busy>()
        {
            eprintln!("An interrupted backup could not be removed. Check /data/backups.")
        }
        if let Err(e) = tick(data, &lease, now())
            && !e.is::<Busy>()
        {
            eprintln!("Scheduled backup could not finish. Check storage.")
        }
        std::thread::sleep(
            std::time::Duration::from_secs(INTERVAL as u64).saturating_sub(at.elapsed()),
        );
    }
}
#[cfg(test)]
mod tests;

//! Atomic publication keeps the certificate and key in one directory.
//! Only 'live' is shared with the route compiler. Keys and accounts never
//! enter filenames, subprocess arguments or diagnostics.
use super::*;
use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::PathBuf,
};

pub(super) fn path(dir: &Path) -> PathBuf {
    dir.join("certificates")
}
pub(super) fn live(dir: &Path, label: &str) -> PathBuf {
    path(dir).join("live").join(label)
}
fn exists(p: &Path) -> Result<bool> {
    match p.symlink_metadata() {
        Ok(meta) if !meta.is_symlink() => Ok(true),
        Ok(_) => Err("unexpected certificate link".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}
fn directory(p: &Path) -> Result<()> {
    let meta = p.symlink_metadata()?;
    if !meta.is_dir() || meta.mode() & 0o022 != 0 {
        return Err("unsafe certificate directory".into());
    }
    Ok(())
}
pub(super) fn init(dir: &Path) -> Result<()> {
    for p in [path(dir), path(dir).join("live")] {
        if !exists(&p)? {
            fs::DirBuilder::new().mode(0o700).create(&p)?;
        }
        directory(&p)?;
    }
    Ok(())
}
pub(super) fn lock(dir: &Path, label: &str) -> Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path(dir).join(format!(".{label}.lock")))?;
    let st = f.metadata()?;
    if !st.is_file() || st.nlink() != 1 || st.mode() & 0o022 != 0 {
        return Err("untrusted certificate lock".into());
    }
    f.try_lock().map_err(|_| "certificate worker busy")?;
    Ok(f)
}
fn read(p: &Path, limit: u64, private: bool) -> Result<Vec<u8>> {
    let f = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)?;
    let meta = f.metadata()?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.mode() & if private { 0o077 } else { 0o022 } != 0
        || !(1..=limit).contains(&meta.len())
    {
        return Err("invalid certificate file".into());
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    f.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != meta.len() {
        return Err("certificate file changed".into());
    }
    Ok(bytes)
}
fn create(p: &Path, content: &[u8]) -> Result<()> {
    let mut file = File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(p)?;
    file.write_all(content)?;
    file.sync_all()?;
    Ok(())
}
pub(super) fn secret(dir: &Path, label: &str, key: &Secrets) -> Result<Option<Value>> {
    let p = path(dir).join(label);
    if !exists(&p)? {
        return Ok(None);
    }
    // Account files on existing mounts can be readable or executable by
    // others (e.g. 0755). Only these authenticated ciphertexts may use the
    // relaxed read mask. No extra write access, links or plaintext keys.
    let account = label
        .strip_prefix("account-")
        .and_then(|s| s.strip_suffix(".json"))
        .is_some_and(|id| id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()));
    let data = read(&p, 128 * 1024, !account)?;
    let mut bytes = key.decrypt(std::str::from_utf8(&data)?)?;
    let result = serde_json::from_slice(&bytes);
    bytes.fill(0);
    Ok(Some(result?))
}
pub(super) fn save_secret(dir: &Path, label: &str, key: &Secrets, value: &Value) -> Result<()> {
    let dest = path(dir).join(label);
    let temp = path(dir).join(format!(".account-{}", random_hex::<16>()?));
    let bytes = key.encrypt(&serde_json::to_vec(value)?)?;
    create(&temp, bytes.as_bytes())?;
    if let Err(e) = fs::rename(&temp, dest) {
        let _ = fs::remove_file(temp);
        return Err(e.into());
    }
    File::open(path(dir))?.sync_all()?;
    Ok(())
}
fn material(folder: &Path) -> Result<Material> {
    directory(folder)?;
    let fullchain = String::from_utf8(read(&folder.join("fullchain.pem"), 524288, false)?)?;
    let private_key = String::from_utf8(read(&folder.join("privkey.pem"), 65536, true)?)?;
    Ok(Material {
        fullchain,
        private_key,
    })
}
pub(super) fn pair(dir: &Path, label: &str) -> Result<Material> {
    directory(&path(dir))?;
    directory(&path(dir).join("live"))?;
    material(&live(dir, label))
}
pub(super) fn has_pair(dir: &Path, label: &str) -> Result<bool> {
    exists(&live(dir, label))
}
fn swap(left: &Path, right: &Path) -> Result<()> {
    let a = CString::new(left.as_os_str().as_bytes())?;
    let b = CString::new(right.as_os_str().as_bytes())?;
    if unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            a.as_ptr(),
            libc::AT_FDCWD,
            b.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}
fn remove(folder: &Path) -> Result<()> {
    directory(folder)?;
    for item in ["privkey.pem", "fullchain.pem"] {
        match fs::remove_file(folder.join(item)) {
            Ok(()) => (),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
    }
    fs::remove_dir(folder)?;
    Ok(())
}
enum Change {
    Created(PathBuf),
    Replaced(PathBuf, PathBuf),
    Retired(PathBuf, PathBuf),
}
#[derive(Default)]
pub(super) struct Changes(Vec<Change>);
impl Changes {
    pub fn publish(&mut self, dir: &Path, label: &str, items: &Material) -> Result<()> {
        let target = live(dir, label);
        let stage = path(dir).join(format!(".new-{}", random_hex::<16>()?));
        fs::DirBuilder::new().mode(0o700).create(&stage)?;
        let result = (|| -> Result<()> {
            create(&stage.join("fullchain.pem"), items.fullchain.as_bytes())?;
            create(&stage.join("privkey.pem"), items.private_key.as_bytes())?;
            File::open(&stage)?.sync_all()?;
            if exists(&target)? {
                directory(&target)?;
                swap(&target, &stage)?;
                self.0.push(Change::Replaced(target, stage.clone()));
            } else {
                fs::rename(&stage, &target)?;
                self.0.push(Change::Created(target));
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = remove(&stage);
        }
        result?;
        File::open(path(dir).join("live"))?.sync_all()?;
        Ok(())
    }
    pub fn retire(&mut self, dir: &Path, label: &str) -> Result<()> {
        let dest = live(dir, label);
        if exists(&dest)? {
            directory(&dest)?;
            let temp = path(dir).join(format!(".retired-{}", random_hex::<16>()?));
            fs::rename(&dest, &temp)?;
            self.0.push(Change::Retired(dest, temp));
        }
        Ok(())
    }
    pub fn commit(mut self) {
        for change in self.0.drain(..) {
            if let Change::Replaced(_, old) | Change::Retired(_, old) = change
                && remove(&old).is_err()
            {
                eprintln!("Certificate archive cleanup required");
            }
        }
    }
}
impl Drop for Changes {
    fn drop(&mut self) {
        for change in self.0.drain(..).rev() {
            let restored = match change {
                Change::Created(target) => remove(&target),
                Change::Replaced(target, stage) => {
                    swap(&target, &stage).and_then(|_| remove(&stage))
                }
                Change::Retired(target, stage) => fs::rename(stage, target).map_err(Into::into),
            };
            if restored.is_err() {
                eprintln!("Certificate rollback requires operator review");
            }
        }
    }
}

/// Upgrade both Ruby layouts without moving account keys or evaluating paths
/// from the database. Numbered links are kept until activation succeeds.
pub(super) fn migrate(dir: &Path, label: &str, old: &str) -> Result<()> {
    let base = path(dir);
    let target = live(dir, label);
    let previous = base.join(label);
    let link = base.join(old);
    if previous != link && exists(&previous)?
        || previous == link && previous.symlink_metadata().is_ok_and(|s| s.is_dir())
    {
        directory(&previous)?;
        if exists(&target)? || previous.read_dir()?.count() != 2 {
            return Err("conflicting legacy pair".into());
        }
        material(&previous)?;
        fs::rename(&previous, &target)?;
    }
    if link.symlink_metadata().is_ok_and(|m| m.is_symlink()) {
        let rel = fs::read_link(&link)?;
        let prefix = format!(".versions/{old}/");
        let suffix = rel
            .to_str()
            .and_then(|s| s.strip_prefix(&prefix))
            .ok_or("unsafe legacy link")?;
        if suffix.len() != 32 || !suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("unsafe legacy version".into());
        }
        directory(&base.join(".versions"))?;
        directory(&base.join(".versions").join(old))?;
        let data = material(&base.join(rel))?;
        if exists(&target)? {
            let current = material(&target)?;
            if data.fullchain != current.fullchain || data.private_key != current.private_key {
                return Err("conflicting legacy pair".into());
            }
        } else {
            let mut changes = Changes::default();
            changes.publish(dir, label, &data)?;
            changes.commit();
        }
    }
    Ok(())
}

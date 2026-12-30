// Keep only the signed packages. Verify and extract them in a private tmpfs
// on every activation. Never install packages or run scripts from an APK.
use sha2::{Digest, Sha256};
use std::{
    fs, io,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    process::{Command, Stdio},
};
use ysnp::Result;
const ROOT: &str = "/var/lib/ysnp-updates";
const REPO: &str = "https://download.angie.software/angie/alpine/v3.24/main";
const KEYS: &str = "/vendor-keys";
const APK: &str = "/sbin/apk";
const FILES: [(&str, &str); 2] = [
    ("angie", "/usr/sbin/angie-debug"),
    (
        "angie-module-headers-more",
        "/usr/lib/angie/modules/ngx_http_headers_more_filter_module-debug.so",
    ),
];

pub(super) fn number(v: &str) -> Result<[u32; 4]> {
    let (main, r) = v.split_once("-r").ok_or("missing release")?;
    let fields = main.split('.').chain([r]).collect::<Vec<_>>();
    if fields.len() != 4 {
        return Err("invalid version".into());
    }
    let mut out = [0; 4];
    for (field, slot) in fields.into_iter().zip(&mut out) {
        if field.len() > 8
            || !field.bytes().all(|b| b.is_ascii_digit())
            || (field.len() > 1 && field.starts_with('0'))
        {
            return Err("invalid version".into());
        }
        *slot = field.parse()?;
    }
    Ok(out)
}

fn private(p: &Path) -> Result<()> {
    let st = p.symlink_metadata()?;
    if !st.is_dir() || st.uid() != 0 || st.mode() & 0o7777 != 0o700 || p.canonicalize()? != p {
        return Err("unsafe update directory".into());
    }
    Ok(())
}

fn check_key(dir: &Path) -> Result<()> {
    let path = dir.join("angie-signing.rsa");
    let info = path.symlink_metadata()?;
    if !info.is_file()
        || info.len() != 800
        || fs::read_dir(dir)?.count() != 1
        || format!("{:x}", Sha256::digest(fs::read(path)?))
            != "180802f4ce816e61d9f9e325566b10f4e6c175215dddcb1aaf2185c4ab01e376"
    {
        return Err("untrusted Angie signing key directory".into());
    }
    Ok(())
}

fn apk(work: &Path, online: bool, args: &[&str]) -> Result<Vec<u8>> {
    let mut c = Command::new(APK);
    c.env_clear().current_dir(work).stdin(Stdio::null()).args([
        "--no-cache",
        "--keys-dir",
        KEYS,
        "--repositories-file",
        "/dev/null",
        "--timeout",
        "30",
    ]);
    if online {
        c.args(["--repository", REPO]);
    } else {
        c.arg("--no-network");
    }
    let out = c.args(args).output()?;
    if !out.status.success() || out.stdout.len() > 65536 {
        return Err("Angie package operation failed".into());
    }
    Ok(out.stdout)
}

fn metadata(data: &[u8], name: &str, version: &str) -> Result<()> {
    let doc: serde_json::Value = serde_json::from_slice(data)?;
    let records = doc["packages"]
        .as_array()
        .ok_or("package metadata missing")?;
    if records.len() != 1
        || records[0]["name"] != name
        || records[0]["arch"] != std::env::consts::ARCH
        || records[0]["version"] != version
    {
        return Err("Angie package identity mismatch".into());
    }
    Ok(())
}

fn elf(bytes: &[u8]) -> Result<()> {
    let machine = if cfg!(target_arch = "aarch64") {
        183
    } else {
        62
    };
    if bytes.len() < 64
        || &bytes[..7] != b"\x7fELF\x02\x01\x01"
        || !matches!(bytes[16], 2 | 3)
        || bytes[17..20] != [0, machine, 0]
    {
        return Err("wrong ELF architecture".into());
    }
    Ok(())
}

fn stage_pair(tmp: &Path, version: &str, source: Option<&Path>) -> Result<()> {
    use std::io::{Read, Write};
    let out = tmp.join("ready");
    fs::DirBuilder::new().mode(0o700).create(&out)?;
    for folder in ["sbin", "modules", "meta"] {
        fs::create_dir(out.join(folder))?;
        fs::set_permissions(out.join(folder), fs::Permissions::from_mode(0o755))?;
    }
    if let Some(archives) = source {
        private(archives)?;
        for (name, _) in FILES {
            let file = format!("{name}-{version}.apk");
            let path = archives.join(&file);
            let meta = path.symlink_metadata()?;
            if !meta.is_file()
                || meta.nlink() != 1
                || meta.uid() != 0
                || meta.len() > 32 * 1024 * 1024
                || meta.mode() & 0o077 != 0
            {
                return Err("untrusted Angie archive".into());
            }
            fs::copy(path, tmp.join(file))?;
        }
    } else {
        apk(
            tmp,
            true,
            &[
                "fetch",
                "--from",
                "none",
                "--output",
                ".",
                "angie",
                "angie-module-headers-more",
            ],
        )?;
    }
    let mut baseline = String::new();
    for (name, file) in FILES {
        let pkg = format!("{name}-{version}.apk");
        let archive = tmp.join(&pkg);
        let info = archive.symlink_metadata()?;
        if !info.is_file() || info.len() > 32 * 1024 * 1024 {
            return Err("invalid package".into());
        }
        apk(tmp, false, &["verify", &pkg])?;
        // Use apk-tools itself to transcribe signed v2 metadata into JSON.
        let index = format!("{name}.adb");
        apk(tmp, false, &["mkndx", "--output", &index, &pkg])?;
        metadata(
            &apk(tmp, false, &["adbdump", "--format", "json", &index])?,
            name,
            version,
        )?;
        let extracted = tmp.join(name);
        fs::create_dir(&extracted)?;
        apk(
            tmp,
            false,
            &["extract", "--no-chown", "--destination", name, &pkg],
        )?;
        let source = extracted.join(&file[1..]);
        if source.canonicalize()? != source {
            return Err("unexpected package link".into());
        }
        let input = fs::File::options()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(&source)?;
        let meta = input.metadata()?;
        if !meta.is_file() || meta.nlink() != 1 || meta.len() > 32 * 1024 * 1024 {
            return Err("invalid package payload".into());
        }
        let mut bytes = Vec::new();
        input.take(meta.len()).read_to_end(&mut bytes)?;
        elf(&bytes)?;
        let mut dest = fs::File::options()
            .write(true)
            .create_new(true)
            .mode(0o555)
            .open(
                out.join(if name == "angie" { "sbin" } else { "modules" })
                    .join(source.file_name().unwrap()),
            )?;
        dest.set_permissions(fs::Permissions::from_mode(0o555))?;
        dest.write_all(&bytes)?;
        dest.sync_all()?;
        baseline.push_str(&format!("{:x}  {file}\n", Sha256::digest(&bytes)));
    }
    for (name, data) in [
        ("angie.sha256", baseline),
        ("angie.version", format!("{version}\n")),
    ] {
        let path = out.join("meta").join(name);
        fs::write(&path, data)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o444))?;
        fs::File::open(path)?.sync_all()?;
    }
    for folder in ["sbin", "modules", "meta"] {
        fs::File::open(out.join(folder))?.sync_all()?;
    }
    fs::File::open(out)?.sync_all()?;
    Ok(())
}

pub(super) fn newer(candidate: &str, current: &str) -> bool {
    matches!((number(candidate),number(current)),(Ok(next),Ok(installed)) if next>installed&&next[..2]==installed[..2])
}
pub(super) fn latest() -> Result<String> {
    check_key(Path::new(KEYS))?;
    let installed = fs::read_to_string("/etc/ysnp/angie.version")?;
    let floor = number(installed.trim())?;
    let index = apk(
        Path::new("/run/ysnp-patch"),
        true,
        &["list", "--available", "angie", "angie-module-headers-more"],
    )?;
    let table = std::str::from_utf8(&index)?
        .lines()
        .filter_map(|line| line.split_ascii_whitespace().next())
        .collect::<Vec<_>>();
    table
        .iter()
        .filter_map(|row| row.strip_prefix("angie-"))
        .filter_map(|v| Some((number(v).ok()?, v)))
        .filter(|(n, v)| {
            n[..2] == floor[..2]
                && table
                    .iter()
                    .any(|r| r.strip_prefix("angie-module-headers-more-") == Some(v))
        })
        .max_by_key(|(n, _)| *n)
        .map(|(_, version)| version.to_owned())
        .ok_or_else(|| "no matching Angie pair".into())
}
struct Temporary(std::path::PathBuf);
impl Temporary {
    fn new() -> Result<Self> {
        let dir = Path::new("/run/ysnp-patch");
        private(dir)?;
        let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statfs(c"/run/ysnp-patch".as_ptr(), &mut stat) } != 0
            || i128::from(stat.f_type) != i128::from(libc::TMPFS_MAGIC)
        {
            return Err("private Angie verification tmpfs required".into());
        }
        let path = dir.join(ysnp::store::managed::random_hex::<12>()?);
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}
impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn verified(version: &str) -> Result<Temporary> {
    check_key(Path::new(KEYS))?;
    if !newer(
        version,
        fs::read_to_string("/etc/ysnp/angie.version")?.trim(),
    ) {
        return Err("select a newer patch".into());
    }
    private(Path::new(ROOT))?;
    let root = Path::new(ROOT).join("angie");
    private(&root)?;
    let temp = Temporary::new()?;
    stage_pair(&temp.0, version, Some(&root.join(version)))?;
    Ok(temp)
}
pub(super) fn verify_pair(version: &str) -> Result<()> {
    let _temp = verified(version)?;
    Ok(())
}
pub(super) fn stage(version: &str) -> Result<()> {
    let candidate = number(version)?;
    let current = fs::read_to_string("/etc/ysnp/angie.version")?;
    if !newer(version, current.trim())
        || candidate <= number(current.trim())?.max(number("1.12.8-r0")?)
    {
        return Err("newer Angie release required".into());
    }
    if unsafe { libc::geteuid() } != 0 {
        return Err("root required".into());
    }
    check_key(Path::new(KEYS))?;
    private(Path::new(ROOT))?;
    let base = Path::new(ROOT).join("angie");
    match fs::DirBuilder::new().mode(0o700).create(&base) {
        Err(err) if err.kind() != io::ErrorKind::AlreadyExists => return Err(err.into()),
        _ => private(&base)?,
    }
    let dir = fs::File::open(&base)?;
    use std::os::fd::AsRawFd;
    if unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err("another Angie update is running".into());
    }
    if base.join(version).try_exists()? {
        return verify_pair(version);
    }
    for item in fs::read_dir(&base)? {
        let name = item?.file_name();
        if let Some(value) = name.to_str()
            && !value.starts_with('.')
            && number(value)? >= candidate
        {
            return Err("already staged or older Angie release".into());
        }
    }
    let temp = Temporary::new()?;
    stage_pair(&temp.0, version, None)?;
    let work = base.join(format!(
        ".stage-{}",
        ysnp::store::managed::random_hex::<10>()?
    ));
    fs::DirBuilder::new().mode(0o700).create(&work)?;
    let result = (|| -> Result<()> {
        for (name, _) in FILES {
            let file = format!("{name}-{version}.apk");
            let dest = work.join(&file);
            fs::copy(temp.0.join(&file), &dest)?;
            fs::set_permissions(&dest, fs::Permissions::from_mode(0o600))?;
            fs::File::open(dest)?.sync_all()?;
        }
        fs::File::open(&work)?.sync_all()?;
        fs::rename(&work, base.join(version))?;
        dir.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(work);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_wrong_key_and_linked_update_roots() -> Result<()> {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("ysnp-apk-test-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let key = dir.join("angie-signing.rsa");
        fs::write(&key, [0; 800])?;
        assert!(check_key(&dir).is_err());
        let link = dir.join("link");
        symlink(&dir, &link)?;
        assert!(private(&link).is_err());
        fs::remove_dir_all(&dir)?;
        Ok(())
    }
    #[test]
    fn strict_versions() {
        for value in [
            "../1.2.3-r1",
            "1.2-r0",
            "1.02.3-r0",
            "1.2.3-r0/../",
            "1.2.3-r0\n",
            "+1.2.3-r0",
            "1.2.3-r0-r0",
        ] {
            assert!(number(value).is_err());
        }
        assert!(number("1.12.10-r0").unwrap() > number("1.12.9-r9").unwrap());
    }
    #[test]
    fn package_and_architecture() {
        let meta=serde_json::json!({"packages":[{"name":"angie","version":"1.12.9-r0","arch":std::env::consts::ARCH}]}).to_string();
        assert!(metadata(meta.as_bytes(), "angie", "1.12.9-r0").is_ok());
        assert!(metadata(meta.as_bytes(), "other", "1.12.9-r0").is_err());
        assert!(metadata(meta.as_bytes(), "angie", "1.12.8-r0").is_err());
        let mut b = [0; 64];
        b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        b[16] = 3;
        b[18] = if cfg!(target_arch = "aarch64") {
            183
        } else {
            62
        };
        assert!(elf(&b).is_ok());
        b[18] ^= 1;
        assert!(elf(&b).is_err());
        assert!(elf(&b[..8]).is_err());
    }
}

use ysnp::engine::Slot;
#[derive(Clone)]
pub(crate) struct Engine {
    pub version: String,
    slot: Slot,
    baseline: Option<String>,
}
impl Engine {
    pub(crate) fn configure(&self, command: &mut Command) {
        let Some(expected) = &self.baseline else {
            return;
        };
        command
            .env(
                "YSNP_ENGINE_SLOT",
                if self.slot == Slot::A { "a" } else { "b" },
            )
            .env("YSNP_ENGINE_DIGEST", expected);
    }
    pub(crate) fn unused(&self) -> Slot {
        if self.slot == Slot::A {
            Slot::B
        } else {
            Slot::A
        }
    }
    pub(crate) fn remove(&self) {
        if self.slot != Slot::Image {
            let _ = fs::remove_dir_all(slot_dir(self.slot));
        }
    }
}
fn slot_dir(slot: Slot) -> &'static Path {
    if slot == Slot::A {
        Path::new("/opt/angie/run/engine/a")
    } else {
        Path::new("/opt/angie/run/engine/b")
    }
}
pub(crate) fn activate(version: Option<&str>, slot: Slot) -> Result<Engine> {
    let bundled = fs::read_to_string("/etc/ysnp/angie.version")?
        .trim()
        .to_owned();
    let floor = number(&bundled)?;
    if floor < number("1.12.8-r0")? {
        return Err("unsupported image baseline".into());
    }
    let Some(version) = version.filter(|s| newer(s, &bundled)) else {
        return Ok(Engine {
            version: bundled,
            slot: Slot::Image,
            baseline: None,
        });
    };
    let temp = verified(version)?;
    let dir = slot_dir(slot);
    let meta = dir.parent().unwrap().symlink_metadata()?;
    if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 || slot == Slot::Image {
        return Err("invalid engine slot".into());
    }
    if dir.try_exists()? {
        fs::remove_dir_all(dir)?
    }
    fs::DirBuilder::new().mode(0o700).create(dir)?;
    let ready = temp.0.join("ready");
    for (source, target) in [
        ("sbin/angie-debug", "angie-debug"),
        (
            "modules/ngx_http_headers_more_filter_module-debug.so",
            "headers.so",
        ),
    ] {
        let dest = dir.join(target);
        fs::copy(ready.join(source), &dest)?;
        fs::set_permissions(dest, fs::Permissions::from_mode(0o555))?;
    }
    let baseline = fs::read_to_string(ready.join("meta/angie.sha256"))?;
    ysnp::engine::Baseline::parse(&baseline)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o555))?;
    Ok(Engine {
        version: version.into(),
        slot,
        baseline: Some(baseline),
    })
}

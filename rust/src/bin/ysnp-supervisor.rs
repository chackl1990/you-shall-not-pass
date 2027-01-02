// This binary is the immutable trust anchor in the image. Stage signed
// binaries outside Angie's root and reverify before every activation.
#[path = "ysnp-supervisor/apk.rs"]
mod apk;
#[path = "ysnp-supervisor/broker.rs"]
mod broker;
#[path = "ysnp-supervisor/github.rs"]
mod github;
#[path = "ysnp-supervisor/guard.rs"]
mod guard;
#[path = "ysnp-supervisor/releases.rs"]
mod releases;
#[path = "ysnp-supervisor/runtime.rs"]
mod runtime;
#[path = "ysnp-supervisor/update_sandbox.rs"]
mod update_sandbox;
use ed25519_dalek::{Signature, VerifyingKey, pkcs8::DecodePublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::{collections::BTreeMap, fs, path::Path};
use ysnp::Result;
const KEY: &str = include_str!("../../../dockerbuild/update-signing.pub");
const REPO: &str = "chackl1990/you-shall-not-pass";
const FILES: &[&str] = &[
    "ysnp-management",
    "ysnp-supervisor",
    "ysnp-relay",
    "ysnp-public",
    "ysnp-certificates",
];
#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Manifest {
    repository: String,
    commit: String,
    architecture: String,
    tag: String,
    prerelease: bool,
    files: BTreeMap<String, String>,
}
fn open(path: &Path, max: u64) -> Result<fs::File> {
    let file = fs::File::options()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)?;
    let st = file.metadata()?;
    if !st.is_file() || st.len() == 0 || st.len() > max {
        return Err("invalid release file".into());
    }
    Ok(file)
}

fn manifest(path: &Path, commit: &str, tag: &str, prerelease: bool) -> Result<Manifest> {
    if !github::valid_tag(tag)
        || commit.len() != 40
        || !commit
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err("expected full lowercase Git SHA".into());
    }
    let mut files = BTreeMap::new();
    for &name in FILES {
        let mut file = open(&path.join(name), 64 << 20)?;
        let mut sha = Sha256::new();
        let mut header = [0; 20];
        file.read_exact(&mut header)?;
        let arch = if cfg!(target_arch = "aarch64") {
            183
        } else {
            62
        };
        if !header.starts_with(b"\x7fELF\x02\x01")
            || !matches!(header[16..18], [2 | 3, 0])
            || header[18..20] != [arch, 0]
        {
            return Err("wrong binary architecture or type".into());
        }
        sha.update(header);
        std::io::copy(&mut file, &mut sha)?;
        files.insert(name.to_string(), format!("{:x}", sha.finalize()));
    }
    Ok(Manifest {
        repository: REPO.to_string(),
        commit: commit.to_string(),
        architecture: std::env::consts::ARCH.to_string(),
        tag: tag.into(),
        prerelease,
        files,
    })
}

fn signed_metadata(path: &Path, key: &VerifyingKey) -> Result<Manifest> {
    let mut bytes = Vec::new();
    open(&path.join("manifest.json"), 65536)?
        .take(65537)
        .read_to_end(&mut bytes)?;
    let mut sig = Vec::new();
    open(&path.join("manifest.sig"), 64)?
        .take(65)
        .read_to_end(&mut sig)?;
    signed_bytes(&bytes, &sig, key)
}
fn signed_bytes(bytes: &[u8], sig: &[u8], key: &VerifyingKey) -> Result<Manifest> {
    if bytes.is_empty() || bytes.len() > 65536 {
        return Err("invalid signed metadata length".into());
    }
    key.verify_strict(bytes, &Signature::from_slice(sig)?)?;
    let signed: Manifest = serde_json::from_slice(bytes)?;
    if signed.repository != REPO
        || signed.architecture != std::env::consts::ARCH
        || !github::valid_tag(&signed.tag)
        || !releases::commit_id(&signed.commit)
        || signed.files.len() != FILES.len()
        || !FILES.iter().all(|n| {
            signed.files.get(*n).is_some_and(|hash| {
                hash.len() == 64
                    && hash
                        .bytes()
                        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            })
        })
    {
        return Err("untrusted release metadata".into());
    }
    Ok(signed)
}

fn verify(path: &Path, commit: &str, key: &VerifyingKey) -> Result<()> {
    let signed = signed_metadata(path, key)?;
    if signed != manifest(path, commit, &signed.tag, signed.prerelease)? {
        return Err("release target or binary mismatch".into());
    }
    Ok(())
}

// Only unlink known package files. Never recursively delete an update
// directory, which might also contain an operator's backup.
fn remove_package(dir: &Path, names: impl IntoIterator<Item = impl AsRef<Path>>) -> Result<()> {
    for name in names {
        match fs::remove_file(dir.join(name)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            result => result?,
        }
    }
    match fs::remove_dir(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::DirectoryNotEmpty => (),
        result => result?,
    }
    Ok(())
}

// An offline Compose invocation starts a new PID namespace and does not
// inherit the live supervisor's rules. Confine it before the signed CLI runs.
// File descriptors for the terminal are already open.
fn operator_policy(binary: Option<&Path>, args: &[String]) -> Result<()> {
    const READ: u64 = 4;
    const TREE: u64 = READ | 8;
    let mut paths = vec![];
    if let Some(binary) = binary {
        paths.push((binary.to_str().ok_or("invalid application path")?, READ | 1));
    }
    let data = std::env::var("DATA").unwrap_or_else(|_| "/data".into());
    let directory = |name: &str| -> Result<()> {
        let path = Path::new(name);
        if !path.is_absolute()
            || path.parent().is_none()
            || path.canonicalize()? != path
            || !path.is_dir()
        {
            return Err("select an absolute directory without links".into());
        }
        Ok(())
    };
    match args.first().map(String::as_str) {
        None | Some("help" | "--help" | "-h") => (),
        Some("healthcheck") => paths.push(("/proc", TREE)),
        Some("isolation") => {
            paths.push(("/etc/ysnp/angie.sha256", READ));
            paths.push(("/etc/ysnp/angie.version", READ));
        }
        Some("check-store") => paths.push(("/data", TREE)),
        Some(op) => {
            let preview = op == "migrate" && args.get(1).is_some_and(|s| s == "preview");
            if !preview {
                directory(&data)?;
                paths.push((&data, ysnp::backups::RIGHTS));
            }
            if matches!(op, "migration" | "migrate") {
                directory("/migration")?;
                paths.push(("/migration", TREE));
            }
            if let [cmd, action, archive] = args
                && cmd == "backup"
            {
                let path = Path::new(archive);
                let parent = path
                    .parent()
                    .and_then(Path::to_str)
                    .ok_or("invalid backup path")?;
                directory(parent)?;
                match action.as_str() {
                    "create" => paths.push((parent, ysnp::backups::RIGHTS)),
                    "verify" | "restore" => {
                        let st = path.symlink_metadata()?;
                        if !st.is_file() && !st.is_dir() {
                            return Err("invalid backup source".into());
                        }
                        paths.push((archive, if st.is_dir() { TREE } else { READ }));
                    }
                    _ => (),
                }
            }
        }
    }
    ysnp::isolation::landlock(&paths)
}

fn offline_backup(args: &[String]) -> Result<()> {
    let [_, action, name] = args else {
        return Err("Usage: backup create|verify|restore /backup/ARCHIVE.zip".into());
    };
    if !matches!(action.as_str(), "create" | "verify" | "restore") {
        return Err("unknown backup action".into());
    }
    unsafe {
        libc::umask(0o077);
    }
    operator_policy(None, args)?;
    drop(ysnp::isolation::exec_gate()?);
    let data = std::env::var("DATA").unwrap_or_else(|_| "/data".into());
    ysnp::backups::offline(Path::new(&data), action, Path::new(name))?;
    println!("Backup verified. Store snapshots privately. They contain credentials and keys.");
    Ok(())
}

fn operator(binary: &Path, args: &[String]) -> Result<()> {
    use std::{
        os::unix::{fs::MetadataExt, process::CommandExt},
        process::Command,
    };
    use ysnp::store::managed::Lease;
    let op = args.first().map_or("", String::as_str);
    // Keep old Compose invocations working, without executing Management.
    if op == "backup" {
        return offline_backup(args);
    }
    unsafe {
        libc::umask(0o077);
    }
    operator_policy(Some(binary), args)?;
    let mut child = Command::new(binary);
    child.args(args).env_remove("YSNP_OPERATOR_FD");
    let migration = matches!(op, "migration" | "migrate");
    let preview = op == "migrate" && args.get(1).is_some_and(|s| s == "preview");
    if preview
        || matches!(
            op,
            "" | "help" | "--help" | "-h" | "isolation" | "healthcheck"
        )
    {
        return Err(child.exec().into());
    }
    let check = op == "check-store";
    let data = if check {
        "/data".to_owned()
    } else {
        std::env::var("DATA").unwrap_or_else(|_| "/data".into())
    };
    let dir = Path::new(&data);
    // Keep a passive WAL connection alive until the offline operator exits.
    // The operator gets individual files, never a recursive grant on /data.
    let lease = (!check).then(|| Lease::acquire(dir)).transpose()?;
    let mut paths = vec![(binary.to_str().ok_or("invalid application path")?, 1 | 4)];
    let _journal = if let Some(lock) = lease.as_ref() {
        lock.check(dir)?;
        if migration {
            paths.push(("/migration", 4 | 8));
            if args.get(1).is_some_and(|s| s == "import") {
                ysnp::certificates::prepare(dir)?;
            }
        }
        let fd = lock.fd();
        child.env("YSNP_OPERATOR_FD", fd.to_string());
        unsafe {
            child.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        Some(lock.journal(dir)?)
    } else {
        None
    };
    let files = [
        "gate.sqlite",
        "gate.sqlite-wal",
        "gate.sqlite-shm",
        "master.key",
        "certificates",
    ]
    .map(|s| dir.join(s));
    for path in &files {
        let certs = path.ends_with("certificates");
        if certs && !migration {
            continue;
        }
        let rights = match path.symlink_metadata() {
            Ok(m) if certs && m.is_dir() => ysnp::certificates::renewal::FILES,
            Ok(m) if !certs && m.is_file() && m.nlink() == 1 => {
                if check || path.ends_with("master.key") {
                    4
                } else {
                    2 | 4 | 16384
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            _ => return Err("invalid installation file".into()),
        };
        paths.push((path.to_str().ok_or("invalid data file")?, rights));
    }
    let policy = ysnp::isolation::ruleset(&paths)?;
    unsafe {
        child.pre_exec(move || policy.enforce());
    }
    if !child.status()?.success() {
        return Err("offline operation failed".into());
    }
    Ok(())
}

fn main() -> Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    match args.as_slice() {
        [op, fd] if op == "snapshots" => ysnp::backups::serve(fd.parse()?),
        [op, fd] if op == "backup-operation" => ysnp::backups::operation(fd.parse()?),
        [op, rest @ ..] if op == "launch" && rest.first().is_some_and(|s| s == "backup") => {
            offline_backup(rest)
        }
        [op, ..] if op == "backup" => offline_backup(&args),
        [op] if op == "check" => guard::run(true),
        [op] if op == "run" => guard::run(false),
        [op, mode] if op == "launch" && matches!(mode.as_str(), "run" | "check") => {
            ysnp::isolation::supervisor()?;
            releases::command(&args, &VerifyingKey::from_public_key_pem(KEY)?)
        }
        [op, bin, rest @ ..]
            if op == "launch"
                && matches!(
                    bin.as_str(),
                    "ysnp-management" | "/usr/local/bin/ysnp-management"
                ) =>
        {
            if rest.first().is_some_and(|s| {
                !matches!(
                    s.as_str(),
                    "help"
                        | "-h"
                        | "--help"
                        | "isolation"
                        | "healthcheck"
                        | "backup"
                        | "status"
                        | "migration"
                        | "migrate"
                        | "unlock"
                        | "unblock"
                        | "reset-password"
                        | "reset-management"
                        | "check-store"
                )
            }) {
                return Err("unknown operator command".into());
            }
            let binary = releases::maintenance::application()?.join("ysnp-management");
            operator(&binary, rest)
        }
        [op] if op == "fetch-release" => github::fetch(),
        [op, ops @ ..] if op == "update" => update(ops),
        _ => Err("Usage: ysnp-supervisor launch run|check, run, check or update COMMAND".into()),
    }
}

fn update(args: &[String]) -> Result<()> {
    match args {
        [op, ..] if op == "launch" => Err("invalid update operation".into()),
        [op, rev, tag, kind]
            if op == "manifest" && matches!(kind.as_str(), "release" | "prerelease") =>
        {
            // Only enforce this while packaging. An installed supervisor
            // must still verify signed application updates of other versions.
            if tag != ysnp::APP_VERSION {
                return Err("release tag does not match the application version".into());
            }
            std::io::stdout().write_all(&serde_json::to_vec(&manifest(
                Path::new("/release"),
                rev,
                tag,
                kind == "prerelease",
            )?)?)?;
            Ok(())
        }
        [op, rev] if op == "verify" => verify(
            Path::new("/release"),
            rev,
            &VerifyingKey::from_public_key_pem(KEY)?,
        ),
        _ => {
            // docker compose exec starts outside the running PID 1's domain.
            if matches!(
                args.first().map(String::as_str),
                Some("watch" | "check" | "configure" | "stage" | "angie")
            ) {
                if update_sandbox::coordinator().is_err() {
                    if args == ["watch"] {
                        eprintln!(
                            "Update sandbox unavailable. Update the container on the Docker host."
                        );
                        loop {
                            std::thread::park();
                        }
                    }
                    return Err(
                        "Update sandbox unavailable. Update the container on the Docker host."
                            .into(),
                    );
                }
            } else {
                ysnp::isolation::supervisor()?;
            }
            releases::command(args, &VerifyingKey::from_public_key_pem(KEY)?)
        }
    }
}
#[test]
fn signed_release() -> Result<()> {
    use ed25519_dalek::{Signer, SigningKey};
    let root = std::env::temp_dir().join(format!("ysnp-supervisor-{}", std::process::id()));
    fs::create_dir(&root)?;
    let key = SigningKey::from_bytes(&[17; 32]);
    for name in FILES {
        fs::copy(std::env::current_exe()?, root.join(name))?;
    }
    let sha = "a".repeat(40);
    let mut signed = manifest(&root, &sha, "v2.0.0", false)?;
    let sign = |m: &Manifest| -> Result<()> {
        let bytes = serde_json::to_vec(m)?;
        fs::write(root.join("manifest.json"), &bytes)?;
        fs::write(root.join("manifest.sig"), key.sign(&bytes).to_bytes())?;
        Ok(())
    };
    sign(&signed)?;
    let check = || verify(&root, &sha, &key.verifying_key());
    check()?;
    assert!(verify(&root, &sha, &VerifyingKey::from_public_key_pem(KEY)?).is_err());
    assert!(verify(&root, &"b".repeat(40), &key.verifying_key()).is_err());
    signed.repository = "another/project".into();
    sign(&signed)?;
    assert!(check().is_err());
    signed.repository = REPO.into();
    signed.architecture = "wrong".into();
    sign(&signed)?;
    assert!(check().is_err());
    signed.architecture = std::env::consts::ARCH.into();
    sign(&signed)?;
    fs::OpenOptions::new()
        .append(true)
        .open(root.join(FILES[0]))?
        .write_all(b"changed")?;
    assert!(check().is_err());
    fs::remove_file(root.join(FILES[0]))?;
    std::os::unix::fs::symlink(root.join(FILES[1]), root.join(FILES[0]))?;
    assert!(check().is_err());
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn packaging_rejects_a_tag_for_a_different_version() {
    let args = ["manifest", &"a".repeat(40), "v999.999.999", "prerelease"].map(String::from);
    assert_eq!(
        update(&args).unwrap_err().to_string(),
        "release tag does not match the application version"
    );
}

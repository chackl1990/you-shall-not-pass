//! Exercise the public offline CLI in a separate process, like the original
//! operator tests. Neither setup nor an invalid argument should open the site.
use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use ysnp::{
    Result,
    store::managed::{self, Lease},
};

struct Site(PathBuf);
impl Site {
    fn new() -> Result<Self> {
        let path = std::env::temp_dir()
            .canonicalize()?
            .join(format!("ysnp-cli-{}", managed::random_hex::<12>()?));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
    fn invoke(&self, data: &Path, args: &[&str]) -> Result<Output> {
        assert!(data.starts_with(&self.0));
        Ok(Command::new(env!("CARGO_BIN_EXE_ysnp-management"))
            .env_clear()
            .env("DATA", data)
            .stdin(Stdio::null())
            .args(args)
            .output()?)
    }
}
impl Drop for Site {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn operator_rejects_bad_arguments_and_active_sites() -> Result<()> {
    let site = Site::new()?;
    let data = site.0.join("data");
    fs::DirBuilder::new().mode(0o700).create(&data)?;
    // The operator owns the mount's ACLs. The service must not chmod it.
    fs::set_permissions(&data, fs::Permissions::from_mode(0o775))?;
    let run = |args: &[&str]| site.invoke(&data, args);
    let help = run(&[])?;
    assert!(help.status.success());
    assert_eq!(help.stdout, run(&["--help"])?.stdout);
    for args in [
        &["../bin/start"][..],
        &["setup-token", "extra"],
        &["healthcheck", "extra"],
        &["unlock", "1"],
        &["unblock", "1"],
        &["reset-password", "owner", "private-input", "--confirm"],
        &["reset-management"],
        &["backup", "delete", "x"],
        &["migration", "execute"],
    ] {
        let result = run(args)?;
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&result.stderr).contains("private-input"));
    }
    assert!(data.read_dir()?.next().is_none());
    let lease = Lease::acquire(&data)?;
    lease.initialize(&data)?;
    assert_eq!(data.metadata()?.mode() & 0o777, 0o775);
    assert_eq!(data.join("master.key").metadata()?.mode() & 0o077, 0);
    let archive = site.0.join("private copy.zip");
    let file = archive.to_str().ok_or("invalid test path")?;
    // The Management binary no longer accepts any backup command. Exercise
    // the supervisor's offline operation here, independent of host Landlock.
    assert_eq!(run(&["backup", "create", file])?.status.code(), Some(2));
    let backup = |dir: &Path, action| ysnp::backups::offline(dir, action, &archive);
    assert!(
        backup(&data, "create")
            .unwrap_err()
            .to_string()
            .contains("Stop YouShallNotPass")
    );
    for args in [&["status"][..], &["migration", "preview"]] {
        let result = run(args)?;
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("Stop YouShallNotPass"));
    }
    assert!(!archive.exists());
    lease.write(&data, |db, _| {
        managed::save(
            db,
            "users",
            &mut json!({"username":"owner","admin":true,"enabled":true}),
        )?;
        Ok(())
    })?;
    drop(lease);
    let before = run(&["status"])?;
    assert!(before.status.success());
    let status: Value = serde_json::from_slice(&before.stdout)?;
    assert_eq!(status["administrators"], json!(["owner"]));
    assert!(
        !run(&["reset-password", "owner", "--confirm"])?
            .status
            .success()
    );
    backup(&data, "create")?;
    backup(&data, "verify")?;
    assert!(backup(&data, "restore").is_err());
    let restored = site.0.join("restored");
    fs::DirBuilder::new().mode(0o700).create(&restored)?;
    backup(&restored, "restore")?;
    assert_eq!(site.invoke(&restored, &["status"])?.stdout, before.stdout);
    Ok(())
}

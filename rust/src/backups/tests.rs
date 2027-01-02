//! Same snapshot, scheduler and interrupted-restore cases as the Ruby suite.
use super::*;
struct Site(PathBuf, Lease);
impl Drop for Site {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
impl Site {
    fn new() -> Result<Self> {
        let path = std::env::temp_dir().join(format!("ysnp-backup-{}", random()?));
        mkdir(&path)?;
        let lease = Lease::acquire(&path)?;
        let site = Self(path, lease);
        site.1.initialize(&site.0)?;
        site.1.write(&site.0,|db,_|{
            for (name,admin) in [("admin",true),("manager",false)]{
                save(db,"users",&mut json!({"username":name,"admin":admin,"enabled":true,
                "password_hash":crate::identity::hash_password("snapshot-test-password")?}))?;
            }
            db.execute("INSERT INTO identities(verifier,scope,fingerprint,step) VALUES('session','admin','test','full')",[])?;
            save(db,"hosts",&mut json!({"name":"before"}))?;
            Ok(())
        })?;
        Ok(site)
    }
    fn run(&self, command: Command) -> Result<Value> {
        perform(&self.0, &self.1, "admin", command)
    }
    fn make(&self) -> Result<String> {
        self.run(Command::Create {})?;
        Ok(self.run(Command::List {})?["entries"][0]["name"]
            .as_str()
            .ok_or("missing snapshot")?
            .into())
    }
    fn update(&self) -> Result<()> {
        self.1.write(&self.0, |db, _| {
            let mut service = managed::all(db, "hosts")?.remove(0);
            service["name"] = json!("after");
            save(db, "hosts", &mut service)?;
            Ok(())
        })
    }
    fn state(&self, expected: &str, sessions: i64) -> Result<()> {
        self.1.read(&self.0, |db, _| {
            assert_eq!(managed::all(db, "hosts")?[0]["name"], expected);
            assert_eq!(
                db.query_row("SELECT COUNT(*) FROM identities", [], |row| row
                    .get::<_, i64>(0))?,
                sessions
            );
            Ok(())
        })
    }
}
#[test]
fn restores_checked_data_only_and_rolls_back_an_incomplete_start() -> Result<()> {
    let s = Site::new()?;
    let name = s.make()?;
    let list = s.run(Command::List {})?;
    assert_eq!(list["policy"]["verified"], name);
    assert!(list["entries"][0]["verified_at"].is_i64());
    assert!(list["policy"].get("checks").is_none());
    s.update()?;
    s.run(Command::Verify { name: name.clone() })?;
    s.state("after", 1)?;
    assert!(
        s.run(Command::Restore {
            name: name.clone(),
            ack: true,
            ack_access: false
        })
        .is_err()
    );
    assert!(
        s.run(Command::Restore {
            ack_access: true,
            name: name.clone(),
            ack: false
        })
        .is_err()
    );
    assert!(
        perform(
            &s.0,
            &s.1,
            "manager",
            Command::Restore {
                ack_access: true,
                name: name.clone(),
                ack: true
            }
        )
        .is_err()
    );
    s.run(Command::Restore {
        ack_access: true,
        name: name.clone(),
        ack: true,
    })?;
    assert_eq!(
        s.run(Command::List {})?["entries"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert!(
        s.run(Command::List {})?["entries"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["verified_at"].is_number())
    );
    assert!(s.run(Command::Delete { name, ack: true }).is_err());
    s.state("after", 1)?;
    let _trial = activate(&s.0, &s.1)?.ok_or("missing trial")?;
    s.state("before", 0)?;
    let failed = activate(&s.0, &s.1)?.ok_or("missing rollback")?;
    confirm(&s.0, &s.1, failed)?;
    s.state("after", 1)?;
    assert!(!pending(&s.0)?);
    Ok(())
}
#[test]
fn modified_archives_and_expired_confirmation_are_not_activated() -> Result<()> {
    let s = Site::new()?;
    let name = s.make()?;
    s.update()?;
    s.run(Command::Restore {
        ack_access: true,
        name: name.clone(),
        ack: true,
    })?;
    fs::write(s.0.join(STAGE).join("files/master.key"), b"damaged")?;
    let trial = activate(&s.0, &s.1)?.ok_or("missing trial")?;
    confirm(&s.0, &s.1, trial)?;
    s.state("after", 1)?;
    fs::write(root(&s.0)?.join(&name), b"broken")?;
    assert!(s.run(Command::Verify { name: name.clone() }).is_err());
    let list = s.run(Command::List {})?;
    assert!(
        list["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["name"] == name && e["verified_at"].is_null())
    );
    assert!(
        s.run(Command::Delete {
            name: "../gate.sqlite".into(),
            ack: true
        })
        .is_err()
    );
    assert!(
        s.run(Command::Schedule {
            interval: "daily".into(),
            keep: 0,
            ack: true
        })
        .is_err()
    );
    Ok(())
}
#[test]
fn verification_distinguishes_a_replaced_file() -> Result<()> {
    let s = Site::new()?;
    let name = s.make()?;
    let list = s.run(Command::List {})?;
    let at = &list["entries"][0]["verified_at"];
    assert!(at.is_i64());
    let dir = root(&s.0)?;
    let path = dir.join(&name);
    let copy = dir.join(".copy");
    fs::copy(&path, &copy)?;
    fs::rename(copy, path)?;
    let stale = s.run(Command::List {})?;
    assert!(stale["entries"][0]["verified_at"].is_null());
    assert_eq!(stale["entries"][0]["previous_check_at"], *at);
    s.run(Command::Verify { name })?;
    let verified = s.run(Command::List {})?;
    assert!(verified["entries"][0]["verified_at"].is_i64());
    assert!(verified["entries"][0]["previous_check_at"].is_null());
    Ok(())
}
#[test]
fn deletion_and_schedule_require_acknowledgement_at_the_supervisor() -> Result<()> {
    let site = Site::new()?;
    let name = site.make()?;
    let before = site.run(Command::List {})?;
    assert!(
        site.run(Command::Delete {
            name: name.clone(),
            ack: false
        })
        .is_err()
    );
    assert!(
        site.run(Command::Schedule {
            interval: "daily".into(),
            keep: 1,
            ack: false
        })
        .is_err()
    );
    assert_eq!(site.run(Command::List {})?, before);
    site.run(Command::Delete { name, ack: true })?;
    assert_eq!(site.run(Command::List {})?["entries"], json!([]));
    Ok(())
}

#[test]
fn scheduled_retention_spares_manual_snapshots_and_skips_busy_jobs() -> Result<()> {
    let s = Site::new()?;
    let manual = s.make()?;
    s.run(Command::Schedule {
        interval: "hourly".into(),
        keep: 1,
        ack: true,
    })?;
    let due = s.run(Command::List {})?["policy"]["next"].as_i64().unwrap();
    mkdir(&s.0.join("certificates"))?;
    let busy = lock(&s.0.join("certificates/.renewal.lock"))?;
    tick(&s.0, &s.1, due)?;
    assert_eq!(
        s.run(Command::List {})?["entries"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    drop(busy);
    tick(&s.0, &s.1, due + 15)?;
    tick(&s.0, &s.1, due + 2 * INTERVAL)?;
    let list = s.run(Command::List {})?;
    assert_eq!(list["policy"]["next"], due + 3 * INTERVAL);
    assert_eq!(list["entries"].as_array().unwrap().len(), 2);
    assert_eq!(list["entries"][1]["name"], manual);
    assert!(
        list["entries"]
            .as_array()
            .unwrap()
            .iter()
            .all(|entry| entry["verified_at"].is_number())
    );
    assert_eq!(list["entries"][0]["name"], list["policy"]["verified"]);
    Ok(())
}
#[test]
fn offline_folder_roundtrip_preserves_only_permitted_certificate_links() -> Result<()> {
    let s = Site::new()?;
    let work = Temporary::new(&std::env::temp_dir(), "ysnp-offline")?;
    let archive = work.0.join("folder");
    let dest = work.0.join("new");
    mkdir(&dest)?;
    assert!(offline(&s.0, "create", &archive).is_err());
    let certs = s.0.join("certificates");
    mkdir(&certs)?;
    let link = format!(".versions/11/{}", "a".repeat(32));
    std::os::unix::fs::symlink(&link, certs.join("11"))?;
    snapshot::make(&s.0, &s.1, &archive)?;
    offline(&dest, "restore", &archive)?;
    assert_eq!(
        fs::read_link(dest.join("certificates/11"))?,
        Path::new(&link)
    );
    assert!(offline(&dest, "restore", &archive).is_err());
    std::os::unix::fs::symlink("/etc", certs.join("outside"))?;
    assert!(s.run(Command::Create {}).is_err());
    Ok(())
}

#[test]
fn failed_verification_never_publishes_or_replaces_a_snapshot() -> Result<()> {
    let dir = Temporary::new(&std::env::temp_dir(), "ysnp-verify")?;
    let first = dir.0.join("first.zip");
    let staged = dir.0.join("staged.zip");
    let next = dir.0.join("next.zip");
    write_file(&first, b"old snapshot")?;
    write_file(&staged, b"broken zip")?;
    assert!(snapshot::verified_publish(&staged, &next).is_err());
    assert!(!next.try_exists()?);
    assert_eq!(fs::read(first)?, b"old snapshot");
    let site = Site::new()?;
    assert!(perform(&site.0, &site.1, "manager", Command::List {}).is_err());
    assert!(perform(&site.0, &site.1, "manager", Command::Create {}).is_err());
    assert!(
        serde_json::from_str::<Request>(
            r#"{"actor":"admin","command":{"op":"create","path":"/tmp"}}"#
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn interrupted_work_is_removed_without_touching_other_entries() -> Result<()> {
    let s = Site::new()?;
    let kept = s.make()?;
    let dir = s.0.join("backups");
    let outside = s.0.join("outside");
    mkdir(&outside)?;
    write_file(&outside.join("file"), b"keep")?;
    let leave = || -> Result<Vec<PathBuf>> {
        ["snapshot", "prepare", "finished"]
            .iter()
            .map(|label| {
                // Forgetting the guard is what SIGKILL does to a real job.
                let work = Temporary::new(&dir, label)?;
                let path = work.0.clone();
                mkdir(&path.join("files"))?;
                write_file(&path.join("files/master.key"), b"secret")?;
                std::os::unix::fs::symlink(&outside, path.join("files/link"))?;
                std::mem::forget(work);
                Ok(path)
            })
            .collect()
    };
    let other = [
        ".snapshot-0123456789AB",
        ".snapshot-0123456789abc",
        ".other-0123456789ab",
        "snapshot-0123456789ab",
    ];
    for name in other {
        mkdir(&dir.join(name))?;
    }
    let link = dir.join(".snapshot-0123456789ab");
    std::os::unix::fs::symlink(&outside, &link)?;

    let paths = leave()?;
    // An active job owns the lock. A pending restore still needs its folder.
    let busy = reserve(&s.0)?;
    assert!(recover(&s.0).is_err_and(|e| e.is::<Busy>()));
    drop(busy);
    mkdir(&s.0.join(STAGE))?;
    recover(&s.0)?;
    assert!(paths.iter().all(|p| p.exists()));
    fs::remove_dir(s.0.join(STAGE))?;
    recover(&s.0)?;
    assert!(paths.iter().all(|p| !p.exists()));
    // A console operation also cleans up, without waiting for the next hour.
    let paths = leave()?;
    s.run(Command::Verify { name: kept.clone() })?;
    assert!(paths.iter().all(|p| !p.exists()));

    assert!(dir.join(kept).is_file() && outside.join("file").is_file());
    assert!(link.symlink_metadata()?.is_symlink());
    assert!(other.iter().all(|name| dir.join(name).is_dir()));
    Ok(())
}

//! Restoration is an offline operation even when requested in the GUI.
//! An interrupted trial must be rolled back before reopening gate.sqlite.
use super::*;
const CONTENT: &[&str] = &[
    "master.key",
    "certificates",
    "country.mmdb",
    "country.ipdeny",
    "geoip",
    "providers",
    "gate.sqlite",
];
const MANAGED: &[&str] = &[
    "master.key",
    "certificates",
    "country.mmdb",
    "country.ipdeny",
    "geoip",
    "providers",
    "gate.sqlite-wal",
    "gate.sqlite-shm",
    "gate.sqlite-journal",
    "nginx",
    "nginx-run",
    "acme",
    "run",
    "gate.sqlite",
];
pub fn pending(data: &Path) -> Result<bool> {
    exists(&data.join(STAGE))
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trial {
    snapshot: String,
    safety: String,
    actor: String,
    #[serde(default)]
    safety_check: Option<Value>,
    #[serde(default)]
    source_check: Option<Value>,
    #[serde(default, skip_serializing)]
    failed: bool,
}
fn metadata<T: serde::de::DeserializeOwned>(p: &Path) -> Result<T> {
    let f = regular(p)?;
    if f.metadata()?.len() > 8192 {
        return Err("invalid restore metadata".into());
    }
    Ok(serde_json::from_reader(f)?)
}
pub(super) fn stage(
    data: &Path,
    lease: &Lease,
    dir: &Path,
    name: &str,
    actor: &str,
) -> Result<String> {
    if pending(data)? || info(name).is_none() {
        return Err("invalid restore".into());
    }
    let work = Temporary::new(dir, "prepare")?;
    let staging = work.0.join("restore");
    mkdir(&staging)?;
    let files = staging.join("files");
    mkdir(&files)?;
    let before = receipt(dir, name)?;
    snapshot::materialize(&dir.join(name), Some(&files))?;
    let source_check = receipt(dir, name)?;
    if before["file"] != source_check["file"] {
        return Err("snapshot changed during restore".into());
    }
    snapshot::prepare(&files, true)?;
    snapshot::write_manifest(&staging)?;
    // Snapshot the running installation only after verifying the candidate.
    let safety = make(data, lease, dir, "manual", now())?;
    let trial = Trial {
        snapshot: name.into(),
        safety: safety.clone(),
        actor: actor.into(),
        safety_check: Some(receipt(dir, &safety)?),
        source_check: Some(source_check),
        failed: false,
    };
    write_file(&staging.join("request.json"), &serde_json::to_vec(&trial)?)?;
    lease.write(data, |db, _| {
        managed::admin(db, actor)?;
        record_checks(db, &trial)?;
        audit(
            db,
            actor,
            &format!("Requested restore of {name}. Safety snapshot {safety}."),
            "admin",
        )
    })?;
    File::open(&staging)?.sync_all()?;
    publish(&staging, &data.join(STAGE))?;
    File::open(data)?.sync_all()?;
    Ok(safety)
}
pub(super) fn discard(data: &Path) -> Result<()> {
    let work = Temporary::new(&root(data)?, "finished")?;
    publish(&data.join(STAGE), &work.0.join("restore"))?;
    File::open(data)?.sync_all()?;
    Ok(())
}
fn rollback(data: &Path, previous: &Path) -> Result<()> {
    owned(previous)?;
    let original: Vec<String> = metadata(&data.join(STAGE).join("original.json"))?;
    if original
        .iter()
        .any(|name| !MANAGED.contains(&name.as_str()))
    {
        return Err("invalid rollback set".into());
    }
    for &name in MANAGED {
        let saved = previous.join(name);
        let used = original.iter().any(|s| s == name);
        if used && !exists(&saved)? {
            continue;
        }
        let live = data.join(name);
        if exists(&live)? {
            if live.symlink_metadata()?.is_dir() {
                fs::remove_dir_all(&live)?
            } else {
                fs::remove_file(&live)?
            }
        }
        if used {
            publish(&saved, &live)?;
        }
    }
    discard(data)
}
fn install(data: &Path, job: &Path, previous: &Path) -> Result<()> {
    snapshot::materialize(job, None)?;
    let files = job.join("files");
    regular(&files.join("master.key"))?;
    regular(&files.join("gate.sqlite"))?;
    let mut original = vec![];
    for &name in MANAGED {
        if exists(&data.join(name))? {
            original.push(name)
        }
    }
    write_file(&job.join("original.json"), &serde_json::to_vec(&original)?)?;
    mkdir(previous)?;
    File::open(job)?.sync_all()?;
    for name in original {
        publish(&data.join(name), &previous.join(name))?;
    }
    File::open(previous)?.sync_all()?;
    for name in CONTENT {
        let source = files.join(name);
        if exists(&source)? {
            publish(&source, &data.join(name))?;
        }
    }
    File::open(data)?.sync_all()?;
    Ok(())
}
pub fn activate(data: &Path, _lease: &Lease) -> Result<Option<Trial>> {
    if !pending(data)? {
        return Ok(None);
    }
    let job = data.join(STAGE);
    owned(&job)?;
    let stage = job.symlink_metadata()?;
    if stage.uid() != unsafe { libc::geteuid() } || stage.mode() & 0o077 != 0 {
        return Err("private restore directory required".into());
    }
    let mut trial: Trial = metadata(&job.join("request.json"))?;
    if info(&trial.snapshot).is_none()
        || info(&trial.safety).is_none()
        || trial.actor.len() > 256
        || trial.actor.chars().any(char::is_control)
        || trial.failed
    {
        return Err("invalid restore request".into());
    }
    let previous = job.join("previous");
    if exists(&previous)? || install(data, &job, &previous).is_err() {
        if exists(&previous)? {
            rollback(data, &previous)?
        } else {
            discard(data)?
        }
        trial.failed = true;
    }
    Ok(Some(trial))
}
fn record_checks(db: &rusqlite::Connection, trial: &Trial) -> Result<()> {
    let mut row = policy(db)?;
    for (name, check) in [
        (&trial.snapshot, &trial.source_check),
        (&trial.safety, &trial.safety_check),
    ] {
        if let Some(check) = check {
            remember(&mut row, name, check);
        }
    }
    save(db, "backup_policy", &mut row)?;
    Ok(())
}
pub fn confirm(data: &Path, lease: &Lease, trial: Trial) -> Result<()> {
    let status = if trial.failed {
        "Rolled back failed restore of"
    } else {
        "Restored"
    };
    lease.write(data, |db, _| {
        record_checks(db, &trial)?;
        audit(
            db,
            &trial.actor,
            &format!(
                "{status} {}. Safety snapshot {}.",
                trial.snapshot, trial.safety
            ),
            "admin",
        )
    })?;
    if !trial.failed {
        discard(data)?;
    }
    Ok(())
}

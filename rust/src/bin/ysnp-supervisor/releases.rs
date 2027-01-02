use super::*;
#[path = "maintenance.rs"]
pub(super) mod maintenance;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

use std::path::PathBuf;

const ROOT: &str = "/var/lib/ysnp-updates";
const STOCK: &str = "/usr/local/bin";
pub(super) fn commit_id(s: &str) -> bool {
    s.len() == 40
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    #[serde(default)]
    channel: Channel,
    selected: Option<String>,
    previous: Option<String>,
    // Independent of the selected slot. A rollback must not lower this mark.
    marker: Option<Marker>,
    #[serde(default)]
    info: maintenance::Details,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Marker {
    commit: String,
    version: Option<semver::Version>,
}

// This supervisor always comes from the read-only image, even while the
// workers run a patch. Its package version is fixed at build time.
fn covered_by_image(version: &semver::Version) -> bool {
    let bundled = semver::Version::parse(env!("CARGO_PKG_VERSION")).expect("Cargo version");
    !version.cmp_precedence(&bundled).is_gt()
}

impl State {
    fn marked(&self) -> Option<&str> {
        self.marker.as_ref().map(|m| m.commit.as_str())
    }

    fn permits(&self, commit: &str, tag: &str) -> bool {
        if self.selected.as_deref() == Some(commit) {
            return false;
        }
        // An unrelated interruption also ends a trial. Permit an explicit
        // second attempt at exactly that release, but never an older one.
        let retry = self.info.retry.as_deref() == Some(commit);
        let marked = self.marked() == Some(commit);
        if marked && !retry {
            return false;
        }
        let Some(candidate) = github::version(tag) else {
            return true; // Legacy tags still require a strict Git descendant.
        };
        !covered_by_image(&candidate)
            && self
                .marker
                .as_ref()
                .and_then(|m| m.version.as_ref())
                .is_none_or(|floor| {
                    let order = candidate.cmp_precedence(floor);
                    order.is_gt() || marked && order.is_eq()
                })
    }

    fn mark(&mut self, manifest: &Manifest) {
        self.marker = Some(Marker {
            commit: manifest.commit.clone(),
            version: github::version(&manifest.tag)
                .or_else(|| self.marker.as_ref()?.version.clone()),
        });
        self.info.retry = None;
        self.info.clear();
    }
}

#[derive(Debug, Default, Serialize, Deserialize, PartialEq, Clone)]
#[serde(rename_all = "lowercase")]
enum Channel {
    #[default]
    Release,
    Prerelease,
    // Read old selection files without accepting this as an update source.
    #[serde(rename = "main", skip_serializing)]
    RetiredMain,
    Custom(String),
}

impl Channel {
    fn parse(args: &[String]) -> Result<Self> {
        match args {
            [s] if s == "release" => Ok(Self::Release),
            [s] if s == "prerelease" => Ok(Self::Prerelease),
            [s, t] if s == "custom" && github::valid_tag(t) => Ok(Self::Custom(t.clone())),
            _ => Err("Choose release, prerelease or custom TAG".into()),
        }
    }
    fn args(&self) -> Result<(&str, Option<&str>)> {
        match self {
            Self::Release => Ok(("release", None)),
            Self::Prerelease => Ok(("prerelease", None)),
            Self::Custom(tag) if github::valid_tag(tag) => Ok(("custom", Some(tag))),
            _ => Err("invalid release tag".into()),
        }
    }
}
fn read(root: &Path) -> Result<State> {
    load(root, false)
}
fn load(root: &Path, persist_migration: bool) -> Result<State> {
    let file = root.join("selection.json");
    if !file.try_exists()? {
        return Ok(State::default());
    }
    let mut st: State = serde_json::from_reader(open(&file, 16384)?)?;
    for id in [st.selected.as_deref(), st.previous.as_deref(), st.marked()]
        .into_iter()
        .flatten()
    {
        if !commit_id(id) {
            return Err("invalid update selection".into());
        }
    }
    st.info.validate()?;
    if st.channel == Channel::RetiredMain {
        st.channel = Channel::Release;
        st.info.clear();
        // Only a normal launch holds the selection lock and requests a
        // durable migration. Status and preflight must remain read-only.
        if persist_migration {
            save(root, &st)?;
        }
    }
    st.channel.args()?;
    Ok(st)
}
fn save(root: &Path, st: &State) -> Result<()> {
    let temp = root.join("selection.next");
    if temp.try_exists()? {
        fs::remove_file(&temp)?;
    }
    let mut fd = fs::File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    fd.write_all(&serde_json::to_vec(st)?)?;
    fd.sync_all()?;
    fs::rename(temp, root.join("selection.json"))?;
    fs::File::open(root)?.sync_all()?;
    Ok(())
}
fn release_dir(root: &Path, id: &str) -> Result<PathBuf> {
    if !commit_id(id) {
        return Err("invalid release id".into());
    }
    let path = root.join(id);
    if !path.symlink_metadata()?.is_dir() {
        return Err("unsafe release directory".into());
    }
    Ok(path)
}

// Only retire a slot on evidence from its own signed manifest. The marker
// may refer to a different release after rollback. An unreadable slot is
// still subject to full verification if selected for execution.
fn superseded(root: &Path, id: Option<&str>, key: &VerifyingKey) -> Option<Manifest> {
    let id = id?;
    let signed = signed_metadata(&release_dir(root, id).ok()?, key).ok()?;
    (signed.commit == id
        && github::version(&signed.tag)
            .as_ref()
            .is_some_and(covered_by_image))
    .then_some(signed)
}

// Include unused slots left by older supervisors and manual resets. Never
// follow links, remove an unrecognized directory or touch a retained slot.
fn prune_applications(root: &Path, key: &VerifyingKey, state: &State) -> Result<()> {
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(id) = name.to_str().filter(|id| commit_id(id)) else {
            continue;
        };
        if state.selected.as_deref() == Some(id) || state.previous.as_deref() == Some(id) {
            continue;
        }
        if superseded(root, Some(id), key).is_some() {
            let files = FILES
                .iter()
                .copied()
                .chain(["manifest.sig", "manifest.json"]);
            remove_package(&entry.path(), files)?;
        }
    }
    Ok(())
}

fn selected(root: &Path, id: Option<&str>, key: &VerifyingKey) -> Result<PathBuf> {
    let Some(id) = id else {
        return Ok(STOCK.into());
    };
    let path = release_dir(root, id)?;
    verify(&path, id, key)?;
    Ok(path)
}

#[cfg(test)]
fn prepare(
    root: &Path,
    key: &VerifyingKey,
    tag: &str,
    pre: bool,
    fetch: impl FnMut(&str, &mut dyn Write, u64) -> Result<()>,
) -> Result<()> {
    prepare_verified(root, key, tag, pre, None, fetch)
}
fn prepare_verified(
    root: &Path,
    key: &VerifyingKey,
    tag: &str,
    pre: bool,
    expected: Option<&Manifest>,
    mut fetch: impl FnMut(&str, &mut dyn Write, u64) -> Result<()>,
) -> Result<()> {
    if !github::valid_tag(tag) {
        return Err("invalid release tag".into());
    }
    let stage = root.join(".downloading");
    if stage.try_exists()? {
        fs::remove_dir_all(&stage)?;
    }
    fs::DirBuilder::new().mode(0o700).create(&stage)?;
    let result = (|| -> Result<()> {
        let mut download = |name: &str, max: u64| -> Result<()> {
            let mut out = fs::File::options()
                .write(true)
                .mode(0o600)
                .create_new(true)
                .open(stage.join(name))?;
            fetch(name, &mut out, max)?;
            out.sync_all()?;
            Ok(())
        };
        download("manifest.json", 65536)?;
        download("manifest.sig", 64)?;
        let signed = signed_metadata(&stage, key)?;
        if signed.tag != tag
            || signed.prerelease != pre
            || expected.is_some_and(|value| value != &signed)
        {
            return Err("release channel or tag mismatch".into());
        }
        let mut st = read(root)?;
        if !st.permits(&signed.commit, &signed.tag) {
            return Err("a newer application release is required".into());
        }
        let id = &signed.commit;
        let target = root.join(id);
        if target.try_exists()? {
            selected(root, Some(id), key)?;
            if signed_metadata(&target, key)?.files != signed.files {
                return Err("conflicting release for commit".into());
            }
        } else {
            for name in FILES {
                download(name, 64 << 20)?;
            }
            verify(&stage, id, key)?;
            for name in FILES {
                fs::set_permissions(stage.join(name), fs::Permissions::from_mode(0o555))?;
            }
            fs::File::open(&stage)?.sync_all()?;
            fs::rename(&stage, target)?;
        }
        st.previous = st.selected.replace(id.clone());
        st.mark(&signed);
        st.info.application_pending = true;
        save(root, &st)?;
        println!("Verified {tag} ({id}). Activation requires a restart.");
        Ok(())
    })();
    let _ = fs::remove_dir_all(&stage);
    result
}
fn rollback(root: &Path, key: &VerifyingKey) -> Result<()> {
    let mut st = read(root)?;
    selected(root, st.previous.as_deref(), key)?;
    std::mem::swap(&mut st.selected, &mut st.previous);
    st.info.clear();
    st.info.application_pending = true;
    save(root, &st)?;
    maintenance::publish(&st)
}
pub(super) fn command(args: &[String], key: &VerifyingKey) -> Result<()> {
    let root = Path::new(ROOT);
    let meta = root.symlink_metadata()?;
    if !meta.is_dir()
        || meta.uid() != 0
        || meta.mode() & 0o077 != 0
        || unsafe { libc::geteuid() } != 0
    {
        return Err("private root-owned update directory required".into());
    }
    if matches!(args,[op] if op=="status"||op=="details") {
        let state = read(root)?;
        if args[0] == "status" {
            println!(
                r#"{{"channel":{},"selected":{},"previous":{}}}"#,
                serde_json::to_string(&state.channel)?,
                serde_json::to_string(&state.selected)?,
                serde_json::to_string(&state.previous)?
            );
        } else {
            println!("{}", maintenance::view(root, &state)?);
        }
        return Ok(());
    }
    if args == ["watch"] {
        return maintenance::watch(root, key);
    }
    if let [op, service] = args
        && op == "restart"
    {
        return maintenance::restart(service, key);
    }
    let lock = fs::File::open(root)?;
    lock.try_lock()?;
    match args {
        [op] if op == "rollback" => rollback(root, key)?,
        [op, mode] if op == "launch" && matches!(mode.as_str(), "run" | "check") => {
            let dir = maintenance::startup(root, key, mode, &apk::bundled_version()?)?;
            drop(lock);
            return super::runtime::launch(&dir, mode);
        }
        [op, rest @ ..] if op == "channel" => {
            let mut state = read(root)?;
            state.channel = Channel::parse(rest)?;
            state.info.clear();
            save(root, &state)?;
            maintenance::publish(&state)?;
            println!("Channel saved. Run check or stage separately.");
        }
        [op, rest @ ..]
            if matches!(
                op.as_str(),
                "check" | "stage" | "interval" | "configure" | "angie"
            ) =>
        {
            maintenance::change(root, key, op, rest)?
        }
        _ => return Err("Use channel, check, stage, status, rollback or angie VERSION".into()),
    }
    Ok(())
}

#[test]
fn only_complete_signed_sets_can_change_selection() -> Result<()> {
    use ed25519_dalek::{Signer, SigningKey};
    let root = std::env::temp_dir().join(format!("ysnp-stage-{}", std::process::id()));
    fs::create_dir(&root)?;
    let source = root.join("fixtures");
    fs::create_dir(&source)?;
    for name in FILES {
        fs::copy(std::env::current_exe()?, source.join(name))?;
    }
    let key = SigningKey::from_bytes(&[33; 32]);
    let public = key.verifying_key();
    let stable = "b".repeat(40);
    let next = "c".repeat(40);
    let stage = |id: &str, tag: &str, pre: bool, corrupt: &str| -> Result<()> {
        let text = serde_json::to_vec(&manifest(&source, id, tag, pre)?)?;
        let sig = key.sign(&text).to_bytes();
        prepare(&root, &public, tag, pre, |name, out, _| {
            match name {
                "manifest.json" => out.write_all(&text)?,
                "manifest.sig" => out.write_all(&sig)?,
                _ => {
                    std::io::copy(&mut fs::File::open(source.join(name))?, out)?;
                }
            }
            if name == corrupt {
                out.write_all(b"corruption")?;
            }
            Ok(())
        })
    };
    stage(&stable, "v1", false, "")?;
    for (id, tag) in [(&stable, "v2"), (&next, "v1.0.0+other"), (&next, "v0.9.9")] {
        assert!(stage(id, tag, false, "").is_err());
        assert_eq!(read(&root)?.marked(), Some(stable.as_str()));
        assert!(!root.join(&next).exists());
    }
    for bad in ["manifest.sig", "ysnp-relay"] {
        assert!(stage(&next, "v2-rc", true, bad).is_err());
        assert_eq!(read(&root)?.selected.as_ref(), Some(&stable));
        assert_eq!(read(&root)?.marked(), Some(stable.as_str()));
        assert!(!root.join(".downloading").exists());
    }
    stage(&next, "v2-rc", true, "")?;
    let st = read(&root)?;
    assert_eq!(st.selected.as_ref(), Some(&next));
    assert_eq!(st.previous.as_ref(), Some(&stable));
    rollback(&root, &public)?;
    let st = read(&root)?;
    assert_eq!(st.selected.as_ref(), Some(&stable));
    assert_eq!(st.marked(), Some(next.as_str()));
    assert!(stage(&"d".repeat(40), "v1.9", false, "").is_err());
    assert!(stage(&next, "v2-rc", true, "").is_err());
    let bin = root.join(&next).join(FILES[0]);
    fs::remove_file(&bin)?;
    assert!(rollback(&root, &public).is_err());
    assert_eq!(read(&root)?.selected.as_ref(), Some(&stable));
    fs::remove_dir_all(&root)?;
    Ok(())
}

#[test]
fn retired_channel_drops_cached_target_and_preserves_installed_versions() -> Result<()> {
    let dir = std::env::temp_dir().join(format!("ysnp-retired-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let file = dir.join("selection.json");
    let old = serde_json::json!({
        "channel":"main","selected":"a".repeat(40),"previous":"b".repeat(40),
        "marker":{"commit":"a".repeat(40),"version":"1.0.0"},
        "info":{"hours":12,"checked":42,"candidate":{
            "commit":"c".repeat(40),"tag":"v1.1.0","prerelease":false
        }}
    });
    let bytes = serde_json::to_vec(&old)?;
    fs::File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&file)?
        .write_all(&bytes)?;
    assert_eq!(read(&dir)?.channel, Channel::Release);
    assert_eq!(fs::read(&file)?, bytes);
    let state = load(&dir, true)?;
    let saved: serde_json::Value = serde_json::from_slice(&fs::read(file)?)?;
    assert_eq!(saved["channel"], "release");
    assert_eq!(saved["info"]["hours"], 12);
    assert!(saved["info"]["candidate"].is_null() && saved["info"]["checked"].is_null());
    for k in ["selected", "previous", "marker"] {
        assert_eq!(saved[k], old[k]);
    }
    assert_eq!(read(&dir)?.channel, state.channel);
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn channels_persist_without_selecting_code() -> Result<()> {
    let dir = std::env::temp_dir().join(format!("ysnp-channel-{}", std::process::id()));
    fs::create_dir(&dir)?;
    assert_eq!(read(&dir)?.channel, Channel::Release);
    for parts in [
        &["prerelease"][..],
        &["custom", "v1.2.3-rc.2"],
        &["release"],
    ] {
        let c = Channel::parse(&parts.iter().map(|s| s.to_string()).collect::<Vec<_>>())?;
        let state = State {
            channel: c,
            ..Default::default()
        };
        save(&dir, &state)?;
        assert_eq!(read(&dir)?.channel, state.channel);
        assert!(read(&dir)?.selected.is_none());
    }
    for parts in [
        vec!["main".into()],
        vec!["main".into(), "bad".into()],
        vec!["custom".into()],
        vec!["custom".into(), "../branch".into()],
    ] {
        assert!(Channel::parse(&parts).is_err());
    }
    fs::remove_dir_all(dir)?;
    Ok(())
}

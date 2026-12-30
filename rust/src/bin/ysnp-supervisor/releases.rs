use super::*;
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
}

#[derive(Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Channel {
    #[default]
    Release,
    Prerelease,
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
    let file = root.join("selection.json");
    if !file.try_exists()? {
        return Ok(State::default());
    }
    let st: State = serde_json::from_reader(open(&file, 512)?)?;
    for id in [&st.selected, &st.previous].into_iter().flatten() {
        if !commit_id(id) {
            return Err("invalid update selection".into());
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
fn selected(root: &Path, id: Option<&str>, key: &VerifyingKey) -> Result<PathBuf> {
    let Some(id) = id else {
        return Ok(STOCK.into());
    };
    if !commit_id(id) {
        return Err("invalid release id".into());
    }
    let path = root.join(id);
    if !path.symlink_metadata()?.is_dir() {
        return Err("unsafe release directory".into());
    }
    verify(&path, id, key)?;
    Ok(path)
}

fn prepare(
    root: &Path,
    key: &VerifyingKey,
    tag: &str,
    pre: bool,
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
        if signed.tag != tag || signed.prerelease != pre {
            return Err("release channel or tag mismatch".into());
        }
        let mut st = read(root)?;
        let id = signed.commit;
        let target = root.join(&id);
        if target.try_exists()? {
            selected(root, Some(&id), key)?;
            if signed_metadata(&target, key)?.files != signed.files {
                return Err("conflicting release for commit".into());
            }
        } else {
            for name in FILES {
                download(name, 64 << 20)?;
            }
            verify(&stage, &id, key)?;
            for name in FILES {
                fs::set_permissions(stage.join(name), fs::Permissions::from_mode(0o555))?;
            }
            fs::File::open(&stage)?.sync_all()?;
            fs::rename(&stage, target)?;
        }
        if st.selected.as_deref() != Some(&id) {
            st.previous = st.selected.replace(id.clone());
            save(root, &st)?;
        }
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
    save(root, &st)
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
    let lock = fs::File::open(root)?;
    lock.try_lock()?;
    match args {
        [op] if op == "status" => println!("{}", serde_json::to_string(&read(root)?)?),
        [op] if op == "rollback" => rollback(root, key)?,
        [op, mode] if op == "launch" && matches!(mode.as_str(), "run" | "check") => {
            let st = read(root)?;
            let dir = selected(root, st.selected.as_deref(), key)?;
            drop(lock);
            return super::runtime::launch(&dir, mode);
        }
        [op, rest @ ..] if op == "channel" => {
            let mut state = read(root)?;
            state.channel = Channel::parse(rest)?;
            save(root, &state)?;
            println!("Channel saved. Run check or stage separately.");
        }
        [op, rest @ ..] if matches!(op.as_str(), "check" | "stage") => {
            let source = if rest.is_empty() {
                read(root)?.channel
            } else {
                Channel::parse(rest)?
            };
            let (channel, custom) = source.args()?;
            let repo = github::Github::new()?;
            let (tag, pre) = repo.resolve(channel, custom)?;
            if op == "check" {
                println!("Published tag: {tag}. Staging requires signed assets.");
            } else {
                prepare(root, key, &tag, pre, |name, out, max| {
                    repo.asset(&tag, name, out, max)
                })?;
            }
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
    for bad in ["manifest.sig", "ysnp-relay"] {
        assert!(stage(&next, "v2-rc", true, bad).is_err());
        assert_eq!(read(&root)?.selected.as_ref(), Some(&stable));
        assert!(!root.join(".downloading").exists());
    }
    stage(&next, "v2-rc", true, "")?;
    let st = read(&root)?;
    assert_eq!(st.selected.as_ref(), Some(&next));
    assert_eq!(st.previous.as_ref(), Some(&stable));
    rollback(&root, &public)?;
    assert_eq!(read(&root)?.selected.as_ref(), Some(&stable));
    let bin = root.join(&next).join(FILES[0]);
    fs::remove_file(&bin)?;
    assert!(rollback(&root, &public).is_err());
    assert_eq!(read(&root)?.selected.as_ref(), Some(&stable));
    fs::remove_dir_all(&root)?;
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
        vec!["custom".into()],
        vec!["custom".into(), "../branch".into()],
    ] {
        assert!(Channel::parse(&parts).is_err());
    }
    fs::remove_dir_all(dir)?;
    Ok(())
}

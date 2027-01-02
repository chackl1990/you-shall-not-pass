use super::*;
use ed25519_dalek::{Signer, SigningKey};
use std::os::unix::fs::symlink;

const ENGINE: &str = "1.12.10-r1";

fn fixture() -> Result<(PathBuf, SigningKey)> {
    let root = std::env::temp_dir().join(format!("ysnp-clean-{}", managed::random_hex::<12>()?));
    fs::DirBuilder::new().mode(0o700).create(&root)?;
    Ok((root, SigningKey::from_bytes(&[37; 32])))
}

fn package(root: &Path, key: &SigningKey, id: &str, tag: &str) -> Result<String> {
    let id = id.repeat(40);
    let dir = root.join(&id);
    fs::create_dir(&dir)?;
    let mut elf = [0; 20];
    elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
    elf[16] = 3;
    elf[18] = if cfg!(target_arch = "aarch64") {
        183
    } else {
        62
    };
    for file in FILES {
        fs::write(dir.join(file), elf)?;
    }
    let bytes = serde_json::to_vec(&manifest(&dir, &id, tag, true)?)?;
    fs::write(dir.join("manifest.sig"), key.sign(&bytes).to_bytes())?;
    fs::write(dir.join("manifest.json"), bytes)?;
    Ok(id)
}

fn pair(root: &Path, version: &str) -> Result<PathBuf> {
    let dir = root.join("angie").join(version);
    fs::create_dir_all(&dir)?;
    for name in ["angie", "angie-module-headers-more"] {
        fs::write(dir.join(format!("{name}-{version}.apk")), b"test archive")?;
    }
    Ok(dir)
}

#[test]
fn check_is_read_only_and_boot_retires_covered_updates_and_rollbacks() -> Result<()> {
    let (root, key) = fixture()?;
    let public = key.verifying_key();
    let old = package(&root, &key, "a", "v0.1.5")?;
    let equal = package(&root, &key, "b", ysnp::APP_VERSION)?;
    let past = pair(&root, "1.12.9-r9")?;
    let same = pair(&root, ENGINE)?;
    let mut state = State {
        channel: Channel::Prerelease,
        selected: Some(old.clone()),
        previous: Some(equal.clone()),
        marker: Some(Marker {
            commit: "c".repeat(40),
            version: github::version("v5"),
        }),
        ..Default::default()
    };
    state.info.hours = Some(12);
    state.info.checked = Some(42);
    state.info.application_pending = true;
    state.info.engine_selected = Some(ENGINE.into());
    state.info.engine_previous = Some("1.12.9-r9".into());
    state.info.engine_pending = true;
    save(&root, &state)?;
    let file = root.join("selection.json");
    let original = fs::read(&file)?;
    assert_eq!(startup(&root, &public, "check", ENGINE)?, Path::new(STOCK));
    assert_eq!(fs::read(&file)?, original);
    assert!(root.join(&old).exists() && same.exists());
    assert_eq!(startup(&root, &public, "run", ENGINE)?, Path::new(STOCK));
    let st = read(&root)?;
    assert!(st.selected.is_none() && st.previous.is_none());
    assert!(st.info.engine_selected.is_none() && st.info.engine_previous.is_none());
    assert!(!info_requires_trial(&st.info) && !st.info.application_trial && !st.info.engine_trial);
    assert!(!st.info.reverted && st.info.checked.is_none());
    assert_eq!(st.info.hours(), 12);
    assert_eq!(st.channel, Channel::Prerelease);
    assert_eq!(st.marked(), state.marked());
    assert!(!st.permits(&"d".repeat(40), "v4"));
    assert!(!root.join(old).exists() && !root.join(equal).exists());
    assert!(!past.exists() && !same.exists());
    let after = fs::read(&file)?;
    startup(&root, &public, "run", ENGINE)?;
    assert_eq!(fs::read(file)?, after);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn equal_application_returns_to_image_without_resetting_newer_angie() -> Result<()> {
    let (root, key) = fixture()?;
    let id = package(&root, &key, "e", ysnp::APP_VERSION)?;
    let engine = pair(&root, "1.12.10-r2")?;
    let mut state = State {
        selected: Some(id.clone()),
        ..Default::default()
    };
    state.info.engine_selected = Some("1.12.10-r2".into());
    save(&root, &state)?;
    assert_eq!(
        startup(&root, &key.verifying_key(), "run", ENGINE)?,
        Path::new(STOCK)
    );
    let st = read(&root)?;
    assert!(st.selected.is_none() && !root.join(&id).exists());
    assert_eq!(st.marked(), Some(id.as_str()));
    assert_eq!(st.info.engine_selected.as_deref(), Some("1.12.10-r2"));
    assert!(engine.join("angie-1.12.10-r2.apk").exists());
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn newer_trials_keep_their_packages_and_fall_back_to_the_image() -> Result<()> {
    let (root, key) = fixture()?;
    let public = key.verifying_key();
    let newer = package(&root, &key, "a", "v99.0.0-rc.2")?;
    let older = package(&root, &key, "b", ysnp::APP_VERSION)?;
    let patch = pair(&root, "1.12.10-r2")?;
    let mut state = State {
        selected: Some(newer.clone()),
        previous: Some(older.clone()),
        ..Default::default()
    };
    state.info.application_pending = true;
    state.info.engine_selected = Some("1.12.10-r2".into());
    state.info.engine_previous = Some(ENGINE.into());
    state.info.engine_pending = true;
    save(&root, &state)?;
    assert_eq!(startup(&root, &public, "run", ENGINE)?, root.join(&newer));
    let st = read(&root)?;
    assert!(st.info.application_trial && st.info.engine_trial);
    assert!(st.previous.is_none() && st.info.engine_previous.is_none());
    assert!(!root.join(older).exists());
    assert_eq!(st.info.engine_selected.as_deref(), Some("1.12.10-r2"));
    // No ready() between launches means this trial failed.
    assert_eq!(startup(&root, &public, "run", ENGINE)?, Path::new(STOCK));
    assert!(read(&root)?.info.reverted);
    assert!(root.join(newer).exists() && patch.exists());
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn cleanup_after_manual_reset_only_removes_known_package_files() -> Result<()> {
    let (root, key) = fixture()?;
    let public = key.verifying_key();
    let stale = package(&root, &key, "a", &format!("{}+build", ysnp::APP_VERSION))?;
    let legacy = package(&root, &key, "b", "legacy")?;
    let corrupt = package(&root, &key, "c", ysnp::APP_VERSION)?;
    fs::write(root.join(&corrupt).join("manifest.sig"), [0; 64])?;
    fs::write(root.join(&stale).join("backup"), b"keep")?;
    let external = root.join("private");
    fs::create_dir(&external)?;
    fs::write(external.join("angie-1.12.8-r0.apk"), b"keep")?;
    symlink(&external, root.join("angie"))?;
    assert_eq!(startup(&root, &public, "run", ENGINE)?, Path::new(STOCK));
    assert!(external.join("angie-1.12.8-r0.apk").exists());
    assert!(!root.join(&stale).join(FILES[0]).exists());
    assert!(root.join(stale).join("backup").exists());
    assert!(root.join(legacy).join(FILES[0]).exists());
    assert!(!root.join("selection.json").exists());
    let st = State {
        selected: Some(corrupt.clone()),
        ..Default::default()
    };
    save(&root, &st)?;
    assert!(startup(&root, &public, "run", ENGINE).is_err());
    assert!(root.join(corrupt).join(FILES[0]).exists());
    assert!(!st.permits(&"d".repeat(40), ysnp::APP_VERSION));
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn an_interrupted_trial_can_be_prepared_again_but_never_downgraded() -> Result<()> {
    let (root, key) = fixture()?;
    let public = key.verifying_key();
    let id = package(&root, &key, "a", "v99.0.0")?;
    let release = signed_metadata(&root.join(&id), &public)?;
    let older = "b".repeat(40);
    let running = "c".repeat(40);
    let stage = |release: &Manifest| {
        prepare_verified(
            &root,
            &public,
            &release.tag,
            release.prerelease,
            Some(release),
            |name, out, _| Ok(out.write_all(&fs::read(root.join(&release.commit).join(name))?)?),
        )
    };
    save(&root, &State::default())?;
    stage(&release)?;
    assert!(stage(&release).is_err());
    assert_eq!(startup(&root, &public, "run", ENGINE)?, root.join(&id));
    // Power fails before ready(). The next start returns to the image.
    assert_eq!(startup(&root, &public, "run", ENGINE)?, Path::new(STOCK));
    let st = read(&root)?;
    assert!(st.info.reverted && st.selected.is_none());
    assert_eq!(st.marked(), Some(id.as_str()));
    assert!(st.permits(&id, "v99.0.0"));
    assert!(newer(&st, &running, &release, |base, target| {
        assert_eq!((base, target), (running.as_str(), id.as_str()));
        Ok(true)
    })?);
    // Neither older nor differently built releases gain anything.
    assert!(!st.permits(&older, "v98.0.0") && !st.permits(&older, "v99.0.0"));
    assert!(!st.permits(&id, ysnp::APP_VERSION));
    // A lower tag on the same commit must not lower the recorded version.
    assert!(!st.permits(&id, "v98.0.0"));
    // A damaged package is rejected again before it can be selected.
    let binary = root.join(&id).join(FILES[0]);
    let original = fs::read(&binary)?;
    fs::write(&binary, b"damaged")?;
    assert!(stage(&release).is_err() && read(&root)?.selected.is_none());
    fs::write(&binary, original)?;
    stage(&release)?;
    let st = read(&root)?;
    assert_eq!(st.selected.as_deref(), Some(id.as_str()));
    assert!(st.info.application_pending && st.info.retry.is_none());
    // A deliberate rollback still requires a newer release.
    rollback_marks(&root, &public, &id)?;
    fs::remove_dir_all(root)?;
    Ok(())
}

fn rollback_marks(root: &Path, key: &VerifyingKey, id: &str) -> Result<()> {
    let mut st = read(root)?;
    st.info.application_pending = false;
    save(root, &st)?;
    let _ = rollback(root, key);
    assert!(!read(root)?.permits(id, "v99.0.0"));
    Ok(())
}

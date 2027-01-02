//! Selection is durable. The running process and the public version
//! projection live only on the private job tmpfs. No endpoint or download
//! path is taken from SQLite, the web form or release metadata.
use super::*;
use serde_json::{Value, json};
use std::os::unix::net::UnixDatagram;
use std::time::Duration;
use ysnp::store::managed::{self, now};
const RUNNING: &str = "/run/ysnp-jobs/running.json";
const VERSION: &str = "/run/ysnp-jobs/update.json";
const WAKE: &str = "/run/ysnp-jobs/updates";
const JOBS: &str = "/run/ysnp-jobs";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Candidate {
    commit: String,
    tag: String,
    prerelease: bool,
    // Older cached candidates have no comparison base and must be rechecked.
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    marker: Option<String>,
}
#[derive(Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Details {
    hours: Option<u16>,
    checked: Option<i64>,
    candidate: Option<Candidate>,
    quota: github::Quota,
    failed: bool,
    engine_latest: Option<String>,
    engine_failed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    engine_issue: Option<apk::CheckIssue>,
    engine_selected: Option<String>,
    engine_previous: Option<String>,
    pub(super) application_pending: bool,
    engine_pending: bool,
    application_trial: bool,
    engine_trial: bool,
    reverted: bool,
    // The release of an application trial that never became ready.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) retry: Option<String>,
}
impl Details {
    fn hours(&self) -> u16 {
        self.hours.unwrap_or(6)
    }
    pub(super) fn validate(&self) -> Result<()> {
        if !(1..=168).contains(&self.hours())
            || self.candidate.as_ref().is_some_and(|c| {
                !commit_id(&c.commit)
                    || !github::valid_tag(&c.tag)
                    || c.from.as_deref().is_some_and(|id| !commit_id(id))
                    || c.marker.as_deref().is_some_and(|id| !commit_id(id))
            })
            || self.retry.as_deref().is_some_and(|id| !commit_id(id))
        {
            return Err("invalid update preferences".into());
        }
        for version in [
            &self.engine_selected,
            &self.engine_previous,
            &self.engine_latest,
        ]
        .into_iter()
        .flatten()
        {
            apk::number(version)?;
        }
        Ok(())
    }
    pub(super) fn clear(&mut self) {
        self.candidate = None;
        self.checked = None;
        self.failed = false;
    }
    fn retire_engine(&mut self, bundled: [u32; 4]) -> bool {
        let covered = |s: &str| apk::number(s).is_ok_and(|v| v <= bundled);
        let mut changed = false;
        if self.engine_previous.as_deref().is_some_and(covered) {
            self.engine_previous = None;
            changed = true;
        }
        if self.engine_selected.as_deref().is_some_and(covered) {
            self.engine_selected = None;
            self.engine_pending = false;
            self.engine_trial = false;
            changed = true;
        }
        if changed && self.engine_latest.as_deref().is_some_and(covered) {
            self.engine_latest = None;
        }
        changed
    }
}
fn temp(path: &str, view: &Value) -> Result<()> {
    if !Path::new(JOBS).is_dir() {
        return Ok(());
    }
    let next = format!("{path}.{}.tmp", std::process::id());
    let mut file = fs::File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&next)?;
    serde_json::to_writer(&mut file, view)?;
    fs::rename(next, path)?;
    Ok(())
}
fn active() -> Value {
    open(Path::new(RUNNING), 2048)
        .ok()
        .and_then(|f| serde_json::from_reader(f).ok())
        .unwrap_or_else(|| json!({}))
}
fn candidate<'a>(st: &'a State, active: &Value) -> Option<&'a Candidate> {
    let running = active["current"].as_str()?;
    st.info.candidate.as_ref().filter(|c| {
        !st.info.application_pending
            && !st.info.application_trial
            && !st.info.failed
            && c.from.as_deref() == Some(running)
            && c.marker.as_deref() == st.marked()
            && c.commit != running
            && st.permits(&c.commit, &c.tag)
    })
}

fn current(st: &State, active: &Value) -> Value {
    let latest = candidate(st, active).map(|c| c.commit.as_str());
    let available = st
        .info
        .checked
        .filter(|_| !st.info.failed)
        .map(|_| latest.is_some());
    json!({"current":active["current"],"latest":latest,"update_available":available,
        "angie":active["angie"],"angie_latest":st.info.engine_latest,
        "restart_required":st.info.application_pending||st.info.engine_pending})
}
pub(super) fn publish(st: &State) -> Result<()> {
    temp(VERSION, &current(st, &active()))
}
pub(super) fn view(root: &Path, st: &State) -> Result<Value> {
    let running = active();
    let active = current(st, &running);
    let target = candidate(st, &running);
    let pending = st.info.engine_pending;
    let busy = fs::File::open(root)?.try_lock().is_err();
    let token = Path::new(github::SECRET).symlink_metadata().is_ok();
    let certificates = ysnp::certificates::activity().unwrap_or(b'B');
    let next = st.info.engine_latest.as_deref().is_some_and(|s| {
        apk::newer(
            s,
            st.info
                .engine_selected
                .as_deref()
                .or_else(|| active["angie"].as_str())
                .unwrap_or(""),
        )
    });
    Ok(
        json!({"channel":st.channel,"interval_hours":st.info.hours(),"selected":st.selected,"previous":st.previous,
        "checked":st.info.checked,"failed":st.info.failed,"github":st.info.quota,"token":token,
        "active":active,"target":target,"staged":st.info.application_pending,
        "angie_staged":pending,"angie_selected":st.info.engine_selected,"angie_available":next,
        "angie_failed":st.info.engine_failed,"angie_issue":st.info.engine_issue.map(apk::CheckIssue::message),
        "reverted":st.info.reverted,"busy":busy,"certificate_busy":certificates!=b'I',"restarting":certificates==b'R'}),
    )
}

// Called with the update lock held. Check mode must use the same image
// baseline without changing a selection or removing anything on disk.
pub(super) fn startup(
    root: &Path,
    key: &VerifyingKey,
    mode: &str,
    engine_version: &str,
) -> Result<PathBuf> {
    let run = mode == "run";
    let mut state = load(root, run)?;
    let bundled = apk::number(engine_version)?;
    let mut changed = false;
    if run {
        // Never restore a rollback slot already covered by this image.
        if superseded(root, state.previous.as_deref(), key).is_some() {
            state.previous = None;
            changed = true;
        }
        let info = &mut state.info;
        if info.application_trial {
            selected(root, state.previous.as_deref(), key)?;
            info.retry = state.selected.take();
            state.selected = state.previous.take();
            info.application_pending = false;
            info.application_trial = false;
            info.reverted = true;
            changed = true;
        }
        if info.engine_trial {
            info.engine_selected = info.engine_previous.take();
            info.engine_pending = false;
            info.engine_trial = false;
            info.reverted = true;
            changed = true;
        }
        changed |= info.retire_engine(bundled);
    }
    if let Some(signed) = superseded(root, state.selected.as_deref(), key) {
        if state.marker.is_none() {
            state.mark(&signed);
        }
        state.selected = None;
        state.info.application_pending = false;
        state.info.application_trial = false;
        state.info.clear();
        changed = true;
    }
    if run && info_requires_trial(&state.info) {
        state.info.application_trial = state.info.application_pending;
        state.info.engine_trial = state.info.engine_pending;
        changed = true;
    }
    if run && changed {
        save(root, &state)?;
    }
    let dir = selected(root, state.selected.as_deref(), key)?;
    if run {
        // Commit the new selection before deleting any old package. A
        // cleanup failure must not stop a healthy image from starting.
        if prune_applications(root, key, &state).is_err() {
            eprintln!("Could not finish cleaning up superseded application updates.");
        }
        if apk::prune(&root.join("angie"), bundled).is_err() {
            eprintln!("Could not finish cleaning up superseded Angie updates.");
        }
    }
    Ok(dir)
}
fn info_requires_trial(info: &Details) -> bool {
    info.application_pending || info.engine_pending
}
pub(crate) fn trial_pending() -> Result<bool> {
    let info = read(Path::new(ROOT))?.info;
    Ok(info.application_trial || info.engine_trial)
}
pub(in crate::releases) fn lock(root: &Path) -> Result<fs::File> {
    let file = fs::File::open(root)?;
    file.try_lock()?;
    Ok(file)
}
pub(crate) fn engine(slot: ysnp::engine::Slot) -> Result<apk::Engine> {
    let st = read(Path::new(ROOT))?;
    apk::activate(st.info.engine_selected.as_deref(), slot)
}
pub(crate) fn ready(
    directory: &Path,
    version: &str,
    lease: Option<&managed::Lease>,
    restoring: bool,
) -> Result<()> {
    let root = Path::new(ROOT);
    let _guard = lock(root)?;
    let mut st = read(root)?;
    let bundled = directory == Path::new(STOCK);
    let commit = if bundled {
        std::env::var("GATE_REVISION")
            .ok()
            .filter(|s| commit_id(s))
            .or_else(|| {
                fs::read_to_string("/etc/ysnp/revision")
                    .ok()
                    .map(|s| s.trim().into())
                    .filter(|s: &String| commit_id(s))
            })
    } else {
        Some(
            directory
                .file_name()
                .and_then(|s| s.to_str())
                .filter(|s| commit_id(s))
                .ok_or("invalid release directory")?
                .to_owned(),
        )
    };
    if st.selected.as_deref() != if bundled { None } else { commit.as_deref() } {
        return Err("selection changed during launch".into());
    }
    let mut changed = false;
    if let Some(lease) = lease
        && (restoring || !root.join("selection.json").try_exists()?)
    {
        let legacy = lease.read(Path::new("/data"), |db, _| {
            Ok(managed::all(db, "updates")?.into_iter().next())
        })?;
        if let Some(v) = legacy {
            st.channel = match v["source"].as_str() {
                Some("preview") => Channel::Prerelease,
                Some("custom") => Channel::Custom(
                    v["tag"]
                        .as_str()
                        .filter(|s| github::valid_tag(s))
                        .ok_or("invalid update source")?
                        .into(),
                ),
                _ => Channel::Release,
            };
            st.info.hours = v["interval_hours"]
                .as_u64()
                .filter(|n| (1..=168).contains(n))
                .map(|n| n as u16);
            st.info.clear();
            changed = true;
        }
    }
    // Migrate an existing signed installation before accepting new checks.
    // Keep the highest signed selection independent of the image version.
    if !bundled && st.marker.is_none() {
        let signed = signed_metadata(directory, &VerifyingKey::from_public_key_pem(KEY)?)?;
        if Some(&signed.commit) != commit.as_ref() {
            return Err("unconfirmed running release".into());
        }
        st.mark(&signed);
        changed = true;
    }
    temp(
        RUNNING,
        &json!({"current":commit,"angie":version,"bundled":bundled}),
    )?;
    if st.info.application_trial {
        st.info.application_pending = false;
        st.info.application_trial = false;
        st.info.retry = None;
        changed = true;
    }
    if st.info.engine_trial {
        st.info.engine_pending = false;
        st.info.engine_trial = false;
        changed = true;
    }
    if changed {
        save(root, &st)?;
    }
    publish(&st)
}

// Both selection paths (the reviewed UI and the CLI) require a strict
// descendant of the running code and, after rollback, the highest staged
// commit. A missing comparison is a failed check, never a new release.
fn newer(
    st: &State,
    running: &str,
    target: &Manifest,
    mut ahead: impl FnMut(&str, &str) -> Result<bool>,
) -> Result<bool> {
    if !commit_id(running) || st.selected.as_deref().is_some_and(|id| id != running) {
        return Err("running revision is unavailable or has changed".into());
    }
    if st.info.application_pending
        || st.info.application_trial
        || target.commit == running
        || !st.permits(&target.commit, &target.tag)
        || !ahead(running, &target.commit)?
    {
        return Ok(false);
    }
    // Only a permitted retry reaches this point with the marked release.
    if let Some(marker) = st
        .marked()
        .filter(|id| *id != running && *id != target.commit)
    {
        return ahead(marker, &target.commit);
    }
    Ok(true)
}

fn resolve(
    st: &State,
    source: &Channel,
    repo: &github::Github,
    key: &VerifyingKey,
) -> Result<Option<(Manifest, String)>> {
    let active = active();
    let running = active["current"]
        .as_str()
        .filter(|s| commit_id(s))
        .ok_or("running revision unavailable")?;
    let (channel, custom) = source.args()?;
    let target = repo.resolve(channel, custom, key)?;
    Ok(newer(st, running, &target, |a, b| repo.newer(a, b))?.then(|| (target, running.to_owned())))
}

fn probe(st: &mut State, key: &VerifyingKey) -> Result<()> {
    let at = now();
    if st.info.quota.retry.is_some_and(|until| until > at) {
        return Err("GitHub request limit reached. Wait until the retry time.".into());
    }
    let result = github::Github::new().and_then(|repo| {
        let checked = resolve(st, &st.channel, &repo, key);
        st.info.quota = repo.quota();
        checked
    });
    st.info.checked = Some(now());
    st.info.failed = result.is_err();
    st.info.candidate = result.ok().flatten().map(|(m, running)| Candidate {
        from: Some(running),
        marker: st.marked().map(str::to_owned),
        commit: m.commit,
        prerelease: m.prerelease,
        tag: m.tag,
    });
    let engine = apk::latest();
    st.info.engine_failed = engine.is_err();
    st.info.engine_issue = engine.as_ref().err().copied();
    st.info.engine_latest = engine.ok();
    Ok(())
}
fn check(root: &Path, st: &mut State, key: &VerifyingKey) -> Result<()> {
    probe(st, key)?;
    save(root, st)?;
    publish(st)?;
    if let Some(c) = &st.info.candidate {
        println!("Verified {} ({}).", c.tag, c.commit);
    } else {
        println!("No eligible signed application update could be verified.");
    }
    Ok(())
}
fn wake() {
    if let Ok(s) = UnixDatagram::unbound() {
        let _ = s.send_to(b"C", WAKE);
    }
}
pub(super) fn change(root: &Path, key: &VerifyingKey, op: &str, args: &[String]) -> Result<()> {
    let mut state = read(root)?;
    if state.info.application_trial || state.info.engine_trial {
        return Err("a release is starting".into());
    }
    match (op, args) {
        ("angie", [version]) => {
            if state.info.engine_pending {
                return Err("Angie restart required first".into());
            }
            if let Some(current) = state.info.engine_selected.as_deref()
                && !apk::newer(version, current)
            {
                return Err("select a newer patch".into());
            }
            apk::stage(version)?;
            state.info.engine_previous = state.info.engine_selected.replace(version.clone());
            state.info.engine_pending = true;
            state.info.reverted = false;
            save(root, &state)?;
            publish(&state)?;
            println!("Verified Angie {version}. Restart Angie to activate.");
        }
        ("interval", [hours]) => {
            let hours = hours.parse::<u16>()?;
            if !(1..=168).contains(&hours) {
                return Err("select one to 168 hours".into());
            }
            state.info.hours = Some(hours);
            save(root, &state)?;
            publish(&state)?;
            wake();
            println!("Update check interval saved ({hours} hours).");
        }
        ("configure", [hours, source @ ..]) => {
            let hours = hours.parse::<u16>()?;
            if !(1..=168).contains(&hours) {
                return Err("select one to 168 hours".into());
            }
            if state.info.application_pending {
                return Err("application restart required first".into());
            }
            state.channel = Channel::parse(source)?;
            state.info.hours = Some(hours);
            state.info.clear();
            save(root, &state)?;
            publish(&state)?;
            check(root, &mut state, key)?;
            wake();
        }
        ("check", args) => {
            if !args.is_empty() {
                state.channel = Channel::parse(args)?;
                state.info.clear();
            }
            check(root, &mut state, key)?;
            wake();
        }
        ("stage", args) => {
            if state.info.application_pending {
                return Err("application restart required first".into());
            }
            if state.info.quota.retry.is_some_and(|at| at > now()) {
                return Err("wait for quota reset".into());
            }
            let reviewed = if let [sha] = args
                && commit_id(sha)
            {
                Some(
                    candidate(&state, &active())
                        .filter(|v| v.commit == *sha)
                        .ok_or("recheck the update")?,
                )
            } else {
                None
            };
            let source = if args.is_empty() || reviewed.is_some() {
                state.channel.clone()
            } else {
                Channel::parse(args)?
            };
            let github = github::Github::new()?;
            let result = (|| -> Result<()> {
                let (target, _) = resolve(&state, &source, &github, key)?
                    .ok_or("a newer application release is required")?;
                if reviewed.is_some_and(|v| {
                    v.commit != target.commit
                        || v.tag != target.tag
                        || v.prerelease != target.prerelease
                }) {
                    return Err("target changed, check again".into());
                }
                prepare_verified(
                    root,
                    key,
                    &target.tag,
                    target.prerelease,
                    Some(&target),
                    |name, out, max| github.asset(&target.tag, name, out, max),
                )
            })();
            let mut active = read(root)?;
            active.info.quota = github.quota();
            if result.is_err() {
                active.info.candidate = None;
                active.info.failed = true;
            } else {
                active.info.reverted = false;
            }
            save(root, &active)?;
            publish(&active)?;
            result?;
        }
        _ => return Err("unknown update request".into()),
    }
    Ok(())
}

pub(super) fn watch(root: &Path, key: &VerifyingKey) -> Result<()> {
    let listener = UnixDatagram::bind(WAKE)?;
    let mut first = true;
    loop {
        let at = now();
        let state = read(root)?;
        let due = state
            .info
            .checked
            .unwrap_or(0)
            .saturating_add(i64::from(state.info.hours()) * 3600);
        let mut wait = if first { 0 } else { due.saturating_sub(at) };
        if let Some(reset) = state.info.quota.retry {
            wait = wait.max(reset.saturating_sub(at))
        }
        if state.info.application_pending {
            wait = 3600
        }
        if wait <= 0 {
            wait = 60;
            // A slow remote registry must not prevent a restart, restore or
            // operator-initiated channel change. Compare the entire original
            // selection again under lock before publishing the fresh result.
            let previous = serde_json::to_vec(&state)?;
            let mut polled = state;
            if probe(&mut polled, key).is_err() {
                eprintln!("Automatic update check unavailable.");
                wait = 3600;
            } else if let Ok(_lock) = lock(root)
                && serde_json::to_vec(&read(root)?)? == previous
            {
                save(root, &polled)?;
                publish(&polled)?;
                wait = i64::from(polled.info.hours()) * 3600;
            }
        }
        first = false;
        listener.set_read_timeout(Some(Duration::from_secs(wait.clamp(1, 604800) as u64)))?;
        match listener.recv(&mut [0u8; 1]) {
            Ok(_) => (),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                ()
            }
            Err(e) => return Err(e.into()),
        }
    }
}

fn reset(root: &Path, app: bool, engine: bool) -> Result<()> {
    let mut st = read(root)?;
    if app {
        st.selected = st.previous.take();
        st.info.application_pending = false;
        st.info.application_trial = false;
    }
    if engine {
        st.info.engine_selected = st.info.engine_previous.take();
        st.info.engine_pending = false;
        st.info.engine_trial = false;
    }
    st.info.reverted = true;
    save(root, &st)?;
    publish(&st)
}

pub(crate) fn application() -> Result<PathBuf> {
    let root = Path::new(ROOT);
    let st = read(root)?;
    let dir = selected(
        root,
        st.selected.as_deref(),
        &VerifyingKey::from_public_key_pem(KEY)?,
    )?;
    Ok(dir)
}
pub(crate) fn trial_application() -> Result<()> {
    let root = Path::new(ROOT);
    let mut state = read(root)?;
    if state.info.application_pending {
        state.info.application_trial = true;
        save(root, &state)?;
    }
    Ok(())
}
pub(crate) fn engine_accepted(version: &str) -> Result<()> {
    let root = Path::new(ROOT);
    let mut state = read(root)?;
    if state.info.engine_pending {
        state.info.engine_trial = false;
        state.info.engine_pending = false;
        save(root, &state)?;
    }
    let mut running = active();
    running["angie"] = json!(version);
    temp(RUNNING, &running)?;
    publish(&state)?;
    Ok(())
}
pub(crate) fn engine_rejected() -> Result<()> {
    let root = Path::new(ROOT);
    if read(root)?.info.engine_pending {
        reset(root, false, true)?
    }
    Ok(())
}
pub(crate) fn exclusive() -> Result<fs::File> {
    lock(Path::new(ROOT))
}
pub(super) fn restart(service: &str, key: &VerifyingKey) -> Result<()> {
    let root = Path::new(ROOT);
    let op = match service {
        "app" => b'U',
        "angie" => b'N',
        "docker" => b'D',
        _ => return Err("invalid service".into()),
    };
    {
        let _lock = lock(root)?;
        let st = read(root)?;
        if op != b'N' {
            selected(root, st.selected.as_deref(), key)?;
        }
        if op != b'U'
            && let Some(version) = &st.info.engine_selected
        {
            apk::verify_pair(version)?;
        }
    }
    ysnp::activation::restart(op)?;
    println!("Restart accepted.");
    Ok(())
}

#[cfg(test)]
#[path = "cleanup_tests.rs"]
mod cleanup_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn release(id: &str, tag: &str) -> Manifest {
        Manifest {
            repository: REPO.into(),
            architecture: std::env::consts::ARCH.into(),
            commit: id.repeat(40),
            tag: tag.into(),
            prerelease: false,
            files: BTreeMap::new(),
        }
    }

    #[test]
    fn check_and_stage_require_both_current_and_highest_revision() -> Result<()> {
        let running = "a".repeat(40);
        let mut state = State::default();
        let same = release("a", "v4");
        let later = release("d", "v4");
        assert!(!newer(&state, &running, &same, |_, _| panic!())?);
        assert!(newer(&state, "unknown", &later, |_, _| panic!()).is_err());
        assert!(!newer(&state, &running, &later, |_, _| Ok(false))?);
        assert!(newer(&state, &running, &later, |_, _| Err("unavailable".into())).is_err());
        assert!(newer(&state, &running, &later, |_, _| Ok(true))?);

        state.mark(&release("b", "v3"));
        state.mark(&release("c", &format!("main-{}", "c".repeat(40))));
        // The last version survives a switch to main and a rollback to a.
        assert!(!newer(
            &state,
            &running,
            &release("d", "v2"),
            |_, _| panic!()
        )?);
        assert!(!newer(&state, &running, &later, |base, _| Ok(
            base == running
        ))?);
        let mut bases = Vec::new();
        assert!(newer(&state, &running, &later, |base, target| {
            assert_eq!(target, later.commit);
            bases.push(base.to_owned());
            Ok(true)
        })?);
        assert_eq!(bases, [running, "c".repeat(40)]);
        Ok(())
    }

    #[test]
    fn old_checks_do_not_survive_a_base_change_or_pending_activation() -> Result<()> {
        let mut state = State::default();
        let running = "a".repeat(40);
        let active = json!({"current":running});
        state.info.checked = Some(1);
        state.info.candidate = Some(serde_json::from_value(json!({
            "commit":"b".repeat(40), "tag":"v3", "prerelease":false
        }))?);
        assert_eq!(current(&state, &active)["update_available"], false);
        state.info.candidate.as_mut().unwrap().from = Some(running);
        assert_eq!(current(&state, &active)["update_available"], true);
        assert!(current(&state, &json!({"current":"c".repeat(40)}))["latest"].is_null());
        state.info.application_pending = true;
        assert!(current(&state, &active)["latest"].is_null());
        state.info.application_pending = false;
        state.marker = Some(Marker {
            commit: "d".repeat(40),
            version: github::version("v2"),
        });
        assert!(current(&state, &active)["latest"].is_null());
        Ok(())
    }
}

//! Single-threaded container init. The Angie guard runs in its own process
//! group. Only the unprivileged management service gets the broker socket.
use crate::releases::maintenance;
use std::{
    ffi::{CString, OsStr},
    fs::{self, File},
    io,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
            net::UnixStream,
            process::CommandExt,
        },
    },
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use ysnp::Result;
const RESTART_APP: i32 = -100;
#[path = "activation.rs"]
mod activation;
#[path = "telemetry.rs"]
mod telemetry;

const SERVICE: u32 = 110;
const CERTIFICATES: u32 = 112;
const RUNTIME: &str = "/run/ysnp-management";
const SIGNALS: [i32; 5] = [
    libc::SIGHUP,
    libc::SIGINT,
    libc::SIGTERM,
    libc::SIGQUIT,
    libc::SIGCHLD,
];
const GRACE: Duration = Duration::from_secs(20);

fn check(rc: i32) -> io::Result<()> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn private_runtime() -> Result<()> {
    // Compose provisions this mount. Never chown or chmod a bind mount.
    let path = CString::new(RUNTIME)?;
    let meta = fs::symlink_metadata(RUNTIME)?;
    let mut info: libc::statfs = unsafe { std::mem::zeroed() };
    let mut flags: libc::statvfs = unsafe { std::mem::zeroed() };
    check(unsafe { libc::statfs(path.as_ptr(), &mut info) })?;
    check(unsafe { libc::statvfs(path.as_ptr(), &mut flags) })?;
    let required = libc::ST_NOSUID | libc::ST_NODEV | libc::ST_NOEXEC;
    if !meta.is_dir()
        || meta.uid() != SERVICE
        || meta.gid() != SERVICE
        || meta.mode() & 0o7777 != 0o700
        || i128::from(info.f_type) != i128::from(libc::TMPFS_MAGIC)
        || flags.f_flag & (required | libc::ST_RDONLY) != required
    {
        return Err("private management tmpfs required".into());
    }
    Ok(())
}

// PID 1 needs explicit dispositions. Block before spawning and consume events
// synchronously so a child exit cannot race a flag check and a blocking wait.
extern "C" fn caught(_: i32) {}
fn block_signals() -> io::Result<libc::sigset_t> {
    let mut mask: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        check(libc::sigemptyset(&mut mask))?;
        for sig in SIGNALS {
            check(libc::sigaddset(&mut mask, sig))?;
        }
        check(libc::sigprocmask(
            libc::SIG_BLOCK,
            &mask,
            std::ptr::null_mut(),
        ))?;
        for sig in SIGNALS {
            if libc::signal(sig, caught as *const () as libc::sighandler_t) == libc::SIG_ERR {
                return Err(io::Error::last_os_error());
            }
        }
        check(libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0))?;
    }
    Ok(mask)
}

fn reset_child() -> io::Result<()> {
    unsafe {
        for sig in SIGNALS {
            if libc::signal(sig, libc::SIG_DFL) == libc::SIG_ERR {
                return Err(io::Error::last_os_error());
            }
        }
        let mut mask = std::mem::zeroed();
        check(libc::sigemptyset(&mut mask))?;
        check(libc::sigprocmask(
            libc::SIG_SETMASK,
            &mask,
            std::ptr::null_mut(),
        ))?;
    }
    Ok(())
}

fn routing(value: Option<&OsStr>) -> Result<&'static str> {
    match value.map(OsStr::as_bytes) {
        None | Some(b"0") => Ok("0"),
        Some(b"1") => Ok("1"),
        Some(b"test") => Ok("test"),
        Some(b"live") => Ok("live"),
        _ => Err("YSNP_RUST_ROUTING must be 0, 1, test or live".into()),
    }
}

// Both the guard and the gateway drop privileges after their own setup.
// No environment data or file descriptors are inherited from the launcher.
// Populated once after opening the live WAL and before launching any worker.
// The broker inherits the same sealed rules on fork. No pre-exec hook allocates.
static HELPERS: std::sync::OnceLock<ysnp::isolation::Ruleset> = std::sync::OnceLock::new();
static LISTENERS: std::sync::OnceLock<ysnp::isolation::Ruleset> = std::sync::OnceLock::new();
pub(super) fn restrict_service(command: &mut Command) {
    unsafe {
        command.pre_exec(|| {
            HELPERS
                .get()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::EPERM))?
                .enforce()
        });
    }
}

pub(super) fn root_command(dir: &Path, binary: &str, mode: &str) -> Command {
    let mut command = Command::new(dir.join(binary));
    if binary != "ysnp-supervisor" {
        restrict_service(&mut command);
    }
    command
        .env_clear()
        .arg(mode)
        .stdin(Stdio::null())
        .process_group(0);
    unsafe {
        command.pre_exec(|| {
            reset_child()?;
            check(libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0))?;
            check(libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) as i32)
        });
    }
    command
}

fn certificate_job(dir: &Path, mode: &str, lease: &ysnp::store::managed::Lease) -> Command {
    let fd = lease.fd();
    let mut command = root_command(dir, "ysnp-certificates", mode);
    command.arg(fd.to_string()).envs(ysnp::dns::endpoints());
    unsafe {
        command.pre_exec(move || check(libc::fcntl(fd, libc::F_SETFD, 0)));
    }
    command
}
fn console_profile(dir: &Path, mask: &libc::sigset_t) -> Result<File> {
    let fd = unsafe {
        libc::memfd_create(
            c"ysnp-management".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    check(fd)?;
    let raw = unsafe { File::from_raw_fd(fd) };
    // Leave descriptors 3 and 4 available for the service socket and ELF.
    let fd = unsafe { libc::fcntl(raw.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 10) };
    check(fd)?;
    let profile = unsafe { File::from_raw_fd(fd) };
    drop(raw);
    let mut helper = root_command(dir, "ysnp-management", "console-profile");
    helper.arg(fd.to_string());
    unsafe {
        helper.pre_exec(move || check(libc::fcntl(fd, libc::F_SETFD, 0)));
    }
    preflight(&mut helper, mask, "management profile rejected")?;
    check(unsafe {
        libc::fcntl(
            fd,
            libc::F_ADD_SEALS,
            libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL,
        )
    })?;
    if !(1..=8 * 1024 * 1024).contains(&profile.metadata()?.len()) {
        return Err("invalid management profile length".into());
    }
    Ok(profile)
}

enum Worker<'a> {
    Management(
        &'a UnixStream,
        &'a File,
        &'a UnixStream,
        &'a UnixStream,
        &'a [UnixStream],
    ),
    Certificates,
}

fn worker(dir: &Path, role: Worker<'_>) -> Result<i32> {
    let startup = match &role {
        Worker::Management(_, _, writer, _, _) => {
            Stdio::from(std::os::fd::OwnedFd::from(writer.try_clone()?))
        }
        _ => Stdio::null(),
    };
    let mut connections = Vec::new();
    let (binary, uid, channel) = match role {
        Worker::Management(socket, profile, _, batch, links) => {
            for link in links {
                let high = unsafe { libc::fcntl(link.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 16) };
                check(high)?;
                connections.push(unsafe { File::from_raw_fd(high) });
            }
            (
                dir.join("ysnp-management"),
                SERVICE,
                Some((socket.as_raw_fd(), profile.as_raw_fd(), batch.as_raw_fd())),
            )
        }
        Worker::Certificates => (dir.join("ysnp-certificates"), CERTIFICATES, None),
    };
    // Updated files live below a root-only directory. Open the selected ELF
    // before dropping privileges without granting traversal to the service.
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&binary)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o6022 != 0 || meta.mode() & 1 == 0 {
        return Err("unsafe worker executable".into());
    }
    let program = CString::new(binary.as_os_str().as_bytes())?;
    let descriptor = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 16) };
    check(descriptor)?;
    let executable = unsafe { File::from_raw_fd(descriptor) };
    let exe = executable.as_raw_fd();
    let mut command = Command::new(&binary);
    command
        .env_clear()
        .arg("serve")
        .stdin(startup)
        .process_group(0);
    // Management receives the two broker channels, a sealed profile, the
    // private Public links, a denial sender and the Angie-only Unix listener.
    let live = std::env::var("YSNP_RUST_ROUTING").as_deref() == Ok("live");
    // execveat below uses its own environment. Build only the
    // public link ports, before fork, without inheriting operator secrets.
    let mut published = Vec::new();
    let events = if channel.is_some() && live {
        for (name, listener) in [
            ("YSNP_METRICS_PUBLIC_PORT", 82),
            ("YSNP_HTTP_PUBLIC_PORT", 80),
            ("YSNP_HTTPS_PUBLIC_PORT", 443),
        ] {
            published.push(CString::new(format!(
                "{name}={}",
                ysnp::routes::published_port(listener)
            ))?);
        }
        let socket = ysnp::logbook::denial_channel(ysnp::logbook::ADMIN_DENIALS)?;
        let fd = unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 16) };
        check(fd)?;
        Some(unsafe { File::from_raw_fd(fd) })
    } else {
        None
    };
    let http = if channel.is_some() && live {
        let socket = ysnp::public::console_listener("http.sock")?;
        let fd = unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 16) };
        check(fd)?;
        Some(unsafe { File::from_raw_fd(fd) })
    } else {
        None
    };
    let port = if channel.is_none() {
        Some(if live { c"80" } else { c"19080" })
    } else {
        Some(if live { c"private" } else { c"preview" })
    };
    unsafe {
        command.pre_exec(move || {
            reset_child()?;
            LISTENERS
                .get()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::EPERM))?
                .enforce()?;
            let first = if let Some((fd, profile, batch)) = channel {
                libc::signal(libc::SIGUSR1, libc::SIG_IGN);
                check(libc::dup2(fd, 3))?;
                check(libc::fcntl(3, libc::F_SETFD, 0))?;
                check(libc::dup2(profile, 4))?;
                check(libc::fcntl(4, libc::F_SETFD, 0))?;
                check(libc::dup2(batch, 5))?;
                check(libc::fcntl(5, libc::F_SETFD, 0))?;
                let mut next = ysnp::console::PRIVATE_BASE;
                for link in connections.iter().chain(events.iter()).chain(http.iter()) {
                    check(libc::dup2(link.as_raw_fd(), next))?;
                    next += 1;
                }
                next as u32
            } else {
                3u32
            };
            check(libc::syscall(
                libc::SYS_close_range,
                first,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) as i32)?;
            check(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))?;
            check(libc::setgroups(0, std::ptr::null()))?;
            check(libc::setresgid(uid, uid, uid))?;
            check(libc::setresuid(uid, uid, uid))?;
            let header = [0x20080522u32, 0]; // Linux capability ABI v3
            let caps = [0u32; 6]; // effective, permitted and inheritable, low/high
            check(libc::syscall(libc::SYS_capset, header.as_ptr(), caps.as_ptr()) as i32)?;
            check(libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0))?;
            libc::umask(0o077);
            let argv = [
                program.as_ptr(),
                c"serve".as_ptr(),
                port.map_or(std::ptr::null(), |value| value.as_ptr()),
                std::ptr::null(),
            ];
            let mut env = [std::ptr::null::<libc::c_char>(); 4];
            for (slot, value) in env.iter_mut().zip(published.iter()) {
                *slot = value.as_ptr();
            }
            libc::syscall(
                libc::SYS_execveat,
                exe,
                c"".as_ptr(),
                argv.as_ptr(),
                env.as_ptr(),
                libc::AT_EMPTY_PATH,
            );
            Err(io::Error::last_os_error())
        });
    }
    Ok(command.spawn()?.id() as i32)
}

fn broker(
    dir: &Path,
    profile: &File,
    parent: UnixStream,
    client: &UnixStream,
    background: UnixStream,
    batch: &UnixStream,
    lease: Option<&ysnp::store::managed::Lease>,
) -> Result<i32> {
    let mut endpoints = ysnp::dns::endpoints();
    if telemetry::mounted() {
        endpoints.insert("YSNP_EXTERNAL_METRICS".into(), "1".into());
    }
    for k in [
        "NPM_API",
        "GATE_MANAGER_PREVIEW",
        "GATE_REVISION",
        "GATE_LATEST_REVISION",
    ] {
        if let Ok(value) = std::env::var(k)
            && value.len() <= 128
        {
            endpoints.insert(k.to_owned(), value);
        }
    }
    let pid = unsafe { libc::fork() };
    check(pid)?;
    if pid == 0 {
        // This launcher never starts threads. Run the fixed request parser in
        // a separate process so slow downloads cannot stall signal forwarding.
        unsafe {
            libc::close(client.as_raw_fd());
            libc::close(batch.as_raw_fd());
            libc::close(profile.as_raw_fd());
            if libc::setpgid(0, 0) != 0
                || libc::clearenv() != 0
                || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0
                || reset_child().is_err()
            {
                libc::_exit(125);
            }
        }
        // Keep slow, bounded diagnostic or backup operations off the channel
        // used for authorization. No additional sockets are exposed on disk.
        // An EOF on either private channel terminates this broker process.
        std::thread::scope(|scope| {
            let endpoints = &endpoints;
            scope.spawn(move || {
                let result = super::broker::serve(background, dir, lease, endpoints);
                unsafe { libc::_exit(if result.is_ok() { 0 } else { 1 }) }
            });
            let result = super::broker::serve(parent, dir, lease, endpoints);
            unsafe { libc::_exit(if result.is_ok() { 0 } else { 1 }) }
        })
    }
    Ok(pid)
}

// A failed refresh must not tear down the policy workers or Angie. The
// supervisor retains the same lease and command across individual restarts.
struct SourceWorker {
    command: Command,
    started: Instant,
    retry: Option<Instant>,
    backoff: u64,
}

impl SourceWorker {
    fn new(dir: &Path, fd: i32) -> Self {
        let mut command = root_command(dir, "ysnp-management", "sources");
        command.arg(fd.to_string());
        unsafe {
            command.pre_exec(move || check(libc::fcntl(fd, libc::F_SETFD, 0)));
        }
        Self {
            command,
            started: Instant::now(),
            retry: None,
            backoff: 1,
        }
    }

    fn lost(&mut self, now: Instant) {
        if now.duration_since(self.started) >= Duration::from_secs(60) {
            self.backoff = 1;
        }
        self.retry = Some(now + Duration::from_secs(self.backoff));
        self.backoff = (self.backoff * 2).min(60);
    }

    fn restart(&mut self, now: Instant) -> Option<i32> {
        if self.retry.is_none_or(|at| now < at) {
            return None;
        }
        self.started = now;
        let result = remove_source_socket(Path::new(ysnp::feeds::SIGNAL))
            .and_then(|()| self.command.spawn());
        match result {
            Ok(child) => {
                self.retry = None;
                Some(child.id() as i32)
            }
            Err(_) => {
                eprintln!("Source worker restart failed. Retrying.");
                self.lost(now);
                None
            }
        }
    }
}

fn remove_source_socket(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::FileTypeExt;
    match fs::symlink_metadata(path) {
        Ok(m) if m.uid() == 0 && m.nlink() == 1 && m.file_type().is_socket() => {
            fs::remove_file(path)
        }
        Ok(_) => Err(io::Error::other("unexpected source socket")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

#[derive(Default)]
struct Children {
    guard: i32,
    draining: i32,
    management: i32,
    console: i32,
    broker: i32,
    gateway: i32,
    public: i32,
    certificates: i32,
    monitoring: i32,
    renewal: i32,
    members: i32,
    sources: i32,
    source_worker: Option<SourceWorker>,
    events: i32,
    snapshots: i32,
    updates: i32,
}

fn send(pid: i32, sig: i32) {
    if pid > 0 {
        unsafe {
            libc::kill(pid, sig);
        }
    }
}
fn stop_group(pid: i32) {
    if pid > 0 {
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
    }
}

impl Children {
    fn ids(&self) -> [i32; 14] {
        [
            self.guard,
            self.management,
            self.console,
            self.broker,
            self.gateway,
            self.public,
            self.certificates,
            self.monitoring,
            self.renewal,
            self.members,
            self.sources,
            self.events,
            self.snapshots,
            self.updates,
        ]
    }
    fn check_started(&self) -> Result<()> {
        // Do not accept a trial release or restore if another owned process
        // has already exited while the management service was starting.
        // The source worker is independently recoverable and has no listener
        // or authorization channel required for readiness.
        for pid in self
            .ids()
            .into_iter()
            .filter(|pid| *pid > 0 && *pid != self.sources)
        {
            let mut status: libc::siginfo_t = unsafe { std::mem::zeroed() };
            check(unsafe {
                libc::waitid(
                    libc::P_PID,
                    pid as _,
                    &mut status,
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            })?;
            if unsafe { status.si_pid() } != 0 {
                return Err("runtime worker exited during startup".into());
            }
        }
        Ok(())
    }
    fn stop(&self, sig: i32) {
        for pid in self.ids() {
            send(pid, sig);
        }
    }
    fn remove(&mut self, pid: i32) -> bool {
        if pid <= 0 {
            return false;
        }
        // A retiring guard finishing active responses is an expected exit.
        if self.draining == pid {
            self.draining = 0;
            return false;
        }
        for entry in [
            &mut self.guard,
            &mut self.management,
            &mut self.console,
            &mut self.broker,
            &mut self.gateway,
            &mut self.public,
            &mut self.certificates,
            &mut self.monitoring,
            &mut self.renewal,
            &mut self.members,
            &mut self.sources,
            &mut self.events,
            &mut self.snapshots,
            &mut self.updates,
        ] {
            if *entry == pid {
                *entry = 0;
                return true;
            }
        }
        false
    }
    fn supervise(
        &mut self,
        mask: &libc::sigset_t,
        runtime: &activation::Runtime<'_>,
    ) -> Result<i32> {
        let mut preserved = 0;
        let mut deadline = None;
        let mut failed = false;
        loop {
            // Always drain every zombie, including adopted Angie workers.
            loop {
                let pid = unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) };
                if pid == 0 {
                    if preserved > 0 && self.ids().iter().all(|id| *id == 0) {
                        return Ok(preserved);
                    }
                    break;
                }
                if pid < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    if err.raw_os_error() != Some(libc::ECHILD) {
                        return Err(err.into());
                    }
                    return if failed || preserved > 0 {
                        Err("runtime child exited unexpectedly".into())
                    } else {
                        Ok(0)
                    };
                }
                if pid == preserved {
                    return Err("Angie stopped during the restart".into());
                }
                let public = pid == self.public;
                let source = pid == self.sources;
                if self.remove(pid) {
                    stop_group(pid);
                    if source
                        && deadline.is_none()
                        && let Some(worker) = &mut self.source_worker
                    {
                        eprintln!("Source worker stopped. Scheduling restart.");
                        worker.lost(Instant::now());
                        continue;
                    }
                    if public && deadline.is_none() {
                        runtime.public.lost();
                        continue;
                    }
                    if deadline.is_none() {
                        failed = true;
                        deadline = Some(Instant::now() + GRACE);
                        self.stop(libc::SIGTERM);
                    }
                }
            }
            let sig = runtime.event(mask, deadline, self)?;
            match sig {
                RESTART_APP if deadline.is_none() => {
                    preserved = std::mem::take(&mut self.guard);
                    deadline = Some(Instant::now() + GRACE);
                    self.stop(libc::SIGTERM);
                }
                libc::SIGHUP if deadline.is_none() => {
                    if runtime
                        .check_for(runtime.dir, &runtime.engine.borrow(), mask)
                        .is_ok()
                    {
                        send(self.guard, libc::SIGHUP);
                    }
                }
                libc::SIGTERM | libc::SIGINT | libc::SIGQUIT if deadline.is_none() => {
                    deadline = Some(Instant::now() + GRACE);
                    self.stop(if sig == libc::SIGQUIT {
                        libc::SIGTERM
                    } else {
                        sig
                    });
                }
                _ => {}
            }
        }
    }
}
fn wait_signal(mask: &libc::sigset_t, deadline: Option<Instant>) -> Result<i32> {
    loop {
        if deadline.is_some_and(|end| Instant::now() >= end) {
            return Err("runtime operation timed out".into());
        }
        let timeout = deadline.map(|end| {
            let remaining = end.saturating_duration_since(Instant::now());
            libc::timespec {
                tv_sec: remaining.as_secs() as _,
                tv_nsec: remaining.subsec_nanos() as _,
            }
        });
        let sig = unsafe {
            libc::sigtimedwait(
                mask,
                std::ptr::null_mut(),
                timeout
                    .as_ref()
                    .map_or(std::ptr::null(), std::ptr::from_ref),
            )
        };

        if sig >= 0 {
            return Ok(sig);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err.into());
        }
    }
}

// Cleanup is bounded, including when a partial launch fails or a worker hangs.
// Kill every process group first, then reap direct children and adopted workers.
fn terminate(pids: &[i32]) {
    if !pids.iter().any(|&p| p > 0) {
        return;
    }
    for &pid in pids {
        stop_group(pid);
        send(pid, libc::SIGKILL);
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    for &group in pids.iter().filter(|&&id| id > 0) {
        while Instant::now() < deadline {
            let rc = unsafe { libc::waitpid(-group, std::ptr::null_mut(), libc::WNOHANG) };
            if rc == 0 {
                std::thread::sleep(Duration::from_millis(10));
            } else if rc < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                break;
            }
        }
    }
}
impl Drop for Children {
    fn drop(&mut self) {
        terminate(&[self.draining]);
        terminate(&self.ids());
    }
}

// A rejected candidate can be retried. Signals, timeouts and process
// creation errors must never be treated as evidence against a service.
#[derive(Debug)]
struct Rejected(&'static str);
impl std::fmt::Display for Rejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Rejected {}

fn preflight(command: &mut Command, mask: &libc::sigset_t, reason: &'static str) -> Result<()> {
    let mut child = command.spawn()?;
    let pid = child.id() as i32;
    let deadline = Some(Instant::now() + GRACE);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() {
                    return Ok(());
                }
                // The leader was already reaped. Only signal its remaining group.
                stop_group(pid);
                if status.code() == Some(1) {
                    return Err(Rejected(reason).into());
                }
                return Err(reason.into());
            }
            Ok(None) => (),
            Err(e) => {
                terminate(&[pid]);
                return Err(e.into());
            }
        }
        match wait_signal(mask, deadline) {
            Ok(libc::SIGINT | libc::SIGTERM | libc::SIGQUIT) => {
                terminate(&[pid]);
                send(unsafe { libc::getpid() }, libc::SIGTERM);
                return Err("startup interrupted".into());
            }
            Ok(_) => (),
            Err(e) => {
                terminate(&[pid]);
                return Err(e);
            }
        }
    }
}

pub(super) fn launch(dir: &Path, mode: &str) -> Result<()> {
    if !dir.is_absolute() || !matches!(mode, "check" | "run") || unsafe { libc::geteuid() } != 0 {
        return Err("invalid runtime launch".into());
    }
    let routing = routing(std::env::var_os("YSNP_RUST_ROUTING").as_deref())?;
    let scrape = match std::env::var_os("YSNP_RUST_METRICS")
        .as_deref()
        .map(OsStr::as_bytes)
    {
        None | Some(b"0") => false,
        Some(b"1") => true,
        _ => return Err("YSNP_RUST_METRICS must be 0 or 1".into()),
    };
    let data = Path::new("/data");
    // Preserve the host mount as provided. Restrict only newly created files.
    unsafe {
        libc::umask(0o077);
    }
    let mut trial = None;
    let lease = if data.try_exists()? && ysnp::store::managed::writable(data)? {
        let lock = ysnp::store::managed::Lease::acquire(data)?;
        if mode == "run" {
            trial = ysnp::backups::activate(data, &lock)?;
            lock.initialize(data)?;
        }
        Some(lock)
    } else {
        None
    };
    if routing == "live" && lease.is_none() {
        return Err("live routing requires a writable data mount".into());
    }
    // Open before starting the first read-only helper and retain for the
    // service lifetime. Never pass this SQLite connection to any worker.
    let _journal = lease.as_ref().map(|lock| lock.journal(data)).transpose()?;
    if mode == "run" && lease.is_some() {
        // Only PID 1 creates installation subdirectories. Never change host
        // directory permissions or give a worker a grant on /data itself.
        ysnp::certificates::prepare(data)?;
        if routing == "live" {
            ysnp::logbook::prepare_storage()?;
            ysnp::feeds::prepare_storage()?;
        }
    }
    HELPERS
        .set(ysnp::isolation::service(true, lease.is_some())?)
        .map_err(|_| "duplicate worker policy")?;
    LISTENERS
        .set(ysnp::isolation::service(false, false)?)
        .map_err(|_| "duplicate listener policy")?;
    let mask = block_signals()?;
    let mut directory = dir.to_path_buf();
    let mut guard = 0;
    let mut engine = maintenance::engine(ysnp::engine::Slot::A)?;
    loop {
        let dir = &directory;
        if let Some(lock) = &lease
            && mode == "run"
        {
            preflight(
                &mut certificate_job(dir, "setup", lock),
                &mask,
                "certificate setup failed",
            )?;
        }
        let profile = console_profile(dir, &mask)?;
        let socket = if lease.is_some() && mode == "run" {
            Some(std::os::unix::net::UnixListener::bind(
                ysnp::activation::APPLY,
            )?)
        } else {
            None
        };
        let mut runtime = activation::Runtime {
            dir,
            routing,
            scrape,
            telemetry: telemetry::Link::default(),
            grants: std::cell::RefCell::new(None),
            public: Default::default(),
            restart_at: std::cell::Cell::new(None),
            app_restart: std::cell::Cell::new(false),
            reserved: std::cell::RefCell::new(None),
            engine: std::cell::RefCell::new(engine),
            socket,
        };
        // A restore or upgrade trial must still roll back on a failed check.
        let cold = mode == "run"
            && routing == "live"
            && guard == 0
            && trial.is_none()
            && !maintenance::trial_pending()?;
        let view = runtime.render(&mask, lease.as_ref().filter(|_| cold))?;
        if mode == "check" {
            return Ok(());
        }
        private_runtime()?;
        let mut children = Children {
            guard,
            source_worker: None,
            ..Children::default()
        };
        children.certificates = worker(dir, Worker::Certificates)?;
        if let Some(lock) = &lease
            && routing == "live"
        {
            let fd = lock.fd();
            let mut job = root_command(dir, "ysnp-management", "members");
            job.arg(fd.to_string());
            unsafe {
                job.pre_exec(move || check(libc::fcntl(fd, libc::F_SETFD, 0)));
            }
            children.members = job.spawn()?.id() as i32;
            let mut source = SourceWorker::new(dir, fd);
            children.sources = source.command.spawn()?.id() as i32;
            children.source_worker = Some(source);
            let mut events = root_command(dir, "ysnp-management", "events");
            events.arg(fd.to_string()).env("YSNP_TRAFFIC_WAKE", "1");
            unsafe {
                events.pre_exec(move || check(libc::fcntl(fd, libc::F_SETFD, 0)));
            }
            let (mut reader, writer) = UnixStream::pair()?;
            events.stdin(Stdio::from(std::os::fd::OwnedFd::from(writer)));
            children.events = events.spawn()?.id() as i32;
            drop(events);
            reader.set_read_timeout(Some(Duration::from_secs(20)))?;
            let mut ack = [0];
            std::io::Read::read_exact(&mut reader, &mut ack)
                .map_err(|_| "log service stopped before readiness")?;
            match ack {
                // Older application slots close the socket after readiness.
                [b'L'] => {}
                [b'T'] => {
                    reader.shutdown(std::net::Shutdown::Write)?;
                    reader.set_nonblocking(true)?;
                    runtime.telemetry.activity = Some(reader);
                }
                _ => return Err("log service did not start".into()),
            }
        }
        runtime.start(&mut children, view)?;
        if let Some(lock) = &lease {
            children.renewal = certificate_job(dir, "renew", lock).spawn()?.id() as i32;
        }
        let (client, parent) = UnixStream::pair()?;
        let (stream, background) = UnixStream::pair()?;
        // The client is installed at FD 5 after replacing FDs 3 and 4.
        let fd = unsafe { libc::fcntl(stream.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 10) };
        check(fd)?;
        let batch = unsafe { UnixStream::from_raw_fd(fd) };
        drop(stream);
        children.broker = broker(
            dir,
            &profile,
            parent,
            &client,
            background,
            &batch,
            lease.as_ref(),
        )?;
        let (mut startup, writer) = UnixStream::pair()?;
        // Create these after the broker fork. No other child owns either
        // end of a console link. EOF on a link is fatal to the service.
        let live = routing == "live";
        let (frontend, backend): (Vec<_>, Vec<_>) = (0..ysnp::console::channels(live))
            .map(|_| UnixStream::pair())
            .collect::<io::Result<Vec<_>>>()?
            .into_iter()
            .unzip();
        children.management = worker(
            dir,
            Worker::Management(&client, &profile, &writer, &batch, &backend),
        )?;
        drop(backend);
        children.console = ysnp::public::spawn_console(dir, &frontend, live)?.id() as i32;
        drop(frontend);
        drop(batch);
        drop(writer);
        startup.set_read_timeout(Some(Duration::from_secs(30)))?;
        let mut ack = [0u8];
        std::io::Read::read_exact(&mut startup, &mut ack)
            .map_err(|_| "management stopped before readiness")?;
        if ack != [b'M'] {
            return Err("management did not start".into());
        }
        drop(startup);
        children.check_started()?;
        maintenance::ready(
            dir,
            &runtime.engine.borrow().version,
            lease.as_ref(),
            trial.is_some(),
        )?;
        if let Some(lock) = &lease {
            ysnp::logbook::notice(ysnp::logbook::Notice::Ready);
            if guard != 0 {
                ysnp::logbook::notice(ysnp::logbook::Notice::Update);
            }
            if let Some(trial) = trial.take() {
                ysnp::backups::confirm(data, lock, trial)?;
            }
            let fd = lock.fd();
            let mut job = root_command(Path::new("/usr/local/bin"), "ysnp-supervisor", "snapshots");
            job.arg(fd.to_string());
            unsafe {
                job.pre_exec(move || check(libc::fcntl(fd, libc::F_SETFD, 0)));
            }
            children.snapshots = job.spawn()?.id() as i32;
        }
        drop(profile);
        drop(client);
        if routing == "live" {
            let mut updates =
                root_command(Path::new("/usr/local/bin"), "ysnp-supervisor", "update");
            children.updates = updates.arg("watch").spawn()?.id() as i32;
        }
        guard = children.supervise(&mask, &runtime)?;
        if guard == 0 {
            return Ok(());
        }
        engine = runtime.engine.into_inner();
        drop(runtime.socket);
        clear_sockets()?;
        let next = maintenance::application()?;
        lease
            .as_ref()
            .ok_or("installation unavailable")?
            .initialize(data)?;
        drop(runtime.reserved);
        directory = next;
    }
}

#[test]
fn source_retry_is_bounded_and_resets_after_a_stable_minute() {
    let mut worker = SourceWorker::new(Path::new("/unused"), 3);
    let mut now = worker.started;
    for seconds in [1, 2, 4, 8, 16, 32, 60, 60] {
        worker.started = now;
        worker.lost(now);
        assert!(worker.restart(now).is_none());
        assert_eq!(worker.retry, Some(now + Duration::from_secs(seconds)));
        now = worker.retry.unwrap();
    }
    worker.started = now;
    now += Duration::from_secs(60);
    worker.lost(now);
    assert_eq!(worker.retry, Some(now + Duration::from_secs(1)));
    assert!(remove_source_socket(Path::new(file!())).is_err());
}

#[test]
fn tracks_only_owned_service_processes() {
    // Synthetic IDs must never run the real shutdown handler.
    let mut children = std::mem::ManuallyDrop::new(Children {
        guard: 10,
        draining: 25,
        management: 11,
        console: 24,
        broker: 12,
        gateway: 13,
        public: 23,
        certificates: 14,
        monitoring: 16,
        renewal: 17,
        members: 18,
        sources: 19,
        source_worker: None,
        events: 20,
        snapshots: 21,
        updates: 22,
    });
    assert!(!children.remove(15));
    assert!(!children.remove(25));
    assert_eq!(children.draining, 0);
    assert_eq!(
        children.ids(),
        [10, 11, 24, 12, 13, 23, 14, 16, 17, 18, 19, 20, 21, 22]
    );
    assert!(children.remove(23));
    assert!(children.remove(16));
    assert!(children.remove(13));
    assert!(!children.remove(0));
    assert!(children.remove(14));
    assert!(children.remove(11));
    assert!(!children.remove(11));
    assert_eq!(
        (children.guard, children.management, children.broker),
        (10, 0, 12)
    );
}

#[test]
fn routing_is_disabled_by_default_and_rejects_ambiguous_values() {
    assert_eq!(routing(None).unwrap(), "0");
    assert_eq!(routing(Some(OsStr::new("test"))).unwrap(), "test");
    assert_eq!(routing(Some(OsStr::new("0"))).unwrap(), "0");
    assert_eq!(routing(Some(OsStr::new("1"))).unwrap(), "1");
    for invalid in [
        b"".as_slice(),
        b"true",
        b"01",
        b" 1",
        b"1\n",
        b"off",
        &[255],
    ] {
        assert!(routing(Some(OsStr::from_bytes(invalid))).is_err());
    }
}

// Retire files owned by non-root listeners under their original UID. After a private
// application restart, remove only sockets known to belong to stopped workers,
// with the same privileges as their owner. Keep Angie's own sockets in place.
fn clear_sockets() -> Result<()> {
    use std::os::unix::fs::FileTypeExt;
    for (uid, paths) in [
        (
            0u32,
            &[
                "/run/ysnp-jobs/apply",
                ysnp::public::PRIVATE,
                "/run/ysnp-jobs/flush",
                ysnp::logbook::ADMIN_DENIALS,
                ysnp::logbook::METRICS_DENIALS,
                "/run/ysnp-jobs/renew",
                ysnp::feeds::SIGNAL,
                "/run/ysnp-jobs/updates",
                "/run/ysnp-members/member.sock",
                "/run/ysnp-members/streams.sock",
                "/opt/angie/run/config/events.sock",
                "/opt/angie/run/config/public.sock",
                "/opt/angie/run/console/http.sock",
                "/opt/angie/run/console/auth.sock",
            ][..],
        ),
        (SERVICE, &["/run/ysnp-management/token.sock"][..]),
        (
            CERTIFICATES,
            &[
                "/run/ysnp/certificates.sock",
                "/opt/angie/run/certificates/http01.sock",
            ][..],
        ),
    ] {
        let pid = unsafe { libc::fork() };
        check(pid)?;
        if pid == 0 {
            // PID 1 remains single threaded.
            let cleaned = (|| -> Result<()> {
                if uid > 0 {
                    unsafe {
                        check(libc::setgroups(0, std::ptr::null()))?;
                        check(libc::setresgid(uid, uid, uid))?;
                        check(libc::setresuid(uid, uid, uid))?;
                    }
                }
                for p in paths {
                    match fs::symlink_metadata(p) {
                        Ok(info)
                            if info.uid() == uid
                                && info.nlink() == 1
                                && info.file_type().is_socket() =>
                        {
                            fs::remove_file(p)?
                        }
                        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                        _ => return Err("unexpected IPC file".into()),
                    }
                }
                Ok(())
            })();
            unsafe { libc::_exit(if cleaned.is_ok() { 0 } else { 1 }) }
        }
        let mut status = 0;
        check(unsafe { libc::waitpid(pid, &mut status, 0) })?;
        if status != 0 {
            return Err("could not retire application sockets".into());
        }
    }
    Ok(())
}

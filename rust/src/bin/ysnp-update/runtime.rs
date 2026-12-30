//! Single-threaded container init. The Angie guard runs in its own process
//! group. Only the unprivileged management service gets the broker socket.
use std::{
    ffi::CString,
    fs::{self, File},
    io,
    os::{
        fd::AsRawFd,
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

const SERVICE: u32 = 110;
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

fn guard(dir: &Path, mode: &str) -> Command {
    let mut command = Command::new(dir.join("ysnp-supervisor"));
    command
        .env_clear()
        .arg(mode)
        .stdin(Stdio::null())
        .process_group(0);
    unsafe {
        command.pre_exec(reset_child);
    }
    command
}

fn management(dir: &Path, channel: &UnixStream) -> Result<i32> {
    let binary = dir.join("ysnp-management");
    // Updated files live below a root-only directory. Open the selected ELF
    // before dropping privileges without granting traversal to the service.
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&binary)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o6022 != 0 || meta.mode() & 1 == 0 {
        return Err("unsafe management executable".into());
    }
    let program = CString::new(binary.as_os_str().as_bytes())?;
    let fd = channel.as_raw_fd();
    let exe = file.as_raw_fd();
    if exe <= 3 {
        return Err("conflicting management descriptors".into());
    }
    let mut command = Command::new(&binary);
    command
        .env_clear()
        .arg("serve")
        .stdin(Stdio::null())
        .process_group(0);
    // Only async-signal-safe operations between fork and exec. Descriptor 3 is
    // the sole inherited service capability. There is no shell or path fallback.
    unsafe {
        command.pre_exec(move || {
            reset_child()?;
            check(libc::dup2(fd, 3))?;
            check(libc::fcntl(3, libc::F_SETFD, 0))?;
            check(libc::syscall(
                libc::SYS_close_range,
                4u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) as i32)?;
            check(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))?;
            check(libc::setgroups(0, std::ptr::null()))?;
            check(libc::setresgid(SERVICE, SERVICE, SERVICE))?;
            check(libc::setresuid(SERVICE, SERVICE, SERVICE))?;
            let header = [0x20080522u32, 0]; // Linux capability ABI v3
            let caps = [0u32; 6]; // effective, permitted and inheritable, low/high
            check(libc::syscall(libc::SYS_capset, header.as_ptr(), caps.as_ptr()) as i32)?;
            check(libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0))?;
            libc::umask(0o077);
            let argv = [program.as_ptr(), c"serve".as_ptr(), std::ptr::null()];
            let env = [std::ptr::null::<libc::c_char>()];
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

fn broker(dir: &Path, parent: UnixStream, client: &UnixStream) -> Result<i32> {
    let pid = unsafe { libc::fork() };
    check(pid)?;
    if pid == 0 {
        // This launcher never starts threads. Run the fixed request parser in
        // a separate process so slow downloads cannot stall signal forwarding.
        unsafe {
            libc::close(client.as_raw_fd());
            if libc::setpgid(0, 0) != 0
                || libc::clearenv() != 0
                || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0
                || reset_child().is_err()
            {
                libc::_exit(125);
            }
        }
        let result = super::broker::serve(parent, dir);
        unsafe { libc::_exit(if result.is_ok() { 0 } else { 1 }) }
    }
    Ok(pid)
}

#[derive(Default)]
struct Children {
    guard: i32,
    management: i32,
    broker: i32,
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
    fn stop(&self, sig: i32) {
        send(self.guard, sig);
        send(self.management, sig);
        send(self.broker, sig);
    }
    fn remove(&mut self, pid: i32) -> bool {
        for entry in [&mut self.guard, &mut self.management, &mut self.broker] {
            if *entry == pid {
                *entry = 0;
                return true;
            }
        }
        false
    }
    fn supervise(&mut self, mask: &libc::sigset_t) -> Result<()> {
        let mut deadline = None;
        let mut failed = false;
        loop {
            // Always drain every zombie, including adopted Angie workers.
            loop {
                let pid = unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) };
                if pid == 0 {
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
                    return if failed {
                        Err("runtime child exited unexpectedly".into())
                    } else {
                        Ok(())
                    };
                }
                if self.remove(pid) {
                    stop_group(pid);
                    if deadline.is_none() {
                        failed = true;
                        deadline = Some(Instant::now() + GRACE);
                        self.stop(libc::SIGTERM);
                    }
                }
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
            match sig {
                libc::SIGHUP if deadline.is_none() => send(self.guard, libc::SIGHUP),
                libc::SIGTERM | libc::SIGINT | libc::SIGQUIT if deadline.is_none() => {
                    deadline = Some(Instant::now() + GRACE);
                    self.stop(if sig == libc::SIGQUIT {
                        libc::SIGTERM
                    } else {
                        sig
                    });
                }
                -1 => {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    if err.kind() == io::ErrorKind::WouldBlock {
                        return Err("runtime shutdown timed out".into());
                    }
                    return Err(err.into());
                }
                _ => {}
            }
        }
    }
}
impl Drop for Children {
    fn drop(&mut self) {
        // Handles partial startup and expired grace periods as well.
        for pid in [self.guard, self.management, self.broker] {
            if pid <= 0 {
                continue;
            }
            stop_group(pid);
            send(pid, libc::SIGKILL);
            while unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) } < 0
                && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted
            {}
        }
    }
}

pub(super) fn launch(dir: &Path, mode: &str) -> Result<()> {
    if !dir.is_absolute() || !matches!(mode, "check" | "run") || unsafe { libc::geteuid() } != 0 {
        return Err("invalid runtime launch".into());
    }
    let mask = block_signals()?;
    if !guard(dir, "check").status()?.success() {
        return Err("startup configuration rejected".into());
    }
    if mode == "check" {
        return Ok(());
    }
    private_runtime()?;
    let mut children = Children::default();
    children.guard = guard(dir, "run").spawn()?.id() as i32;
    // Allocate the client first so fd 3 is occupied even after the fork.
    let (client, parent) = UnixStream::pair()?;
    children.broker = broker(dir, parent, &client)?;
    children.management = management(dir, &client)?;
    drop(client);
    children.supervise(&mask)
}

#[test]
fn tracks_only_owned_service_processes() {
    // Synthetic IDs must never run the real shutdown handler.
    let mut children = std::mem::ManuallyDrop::new(Children {
        guard: 10,
        management: 11,
        broker: 12,
    });
    assert!(!children.remove(13));
    assert!(children.remove(11));
    assert!(!children.remove(11));
    assert_eq!(
        (children.guard, children.management, children.broker),
        (10, 0, 12)
    );
}

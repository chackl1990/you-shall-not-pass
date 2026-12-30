// The guard runs single threaded. After chroot the only executable visible
// is Angie and its ELF loader. No /proc, shell, package manager or app tree.
use std::sync::atomic::{AtomicI32, Ordering};
use std::{io, os::unix::process::CommandExt, process::Command};
use ysnp::{Result, isolation};
static MASTER: AtomicI32 = AtomicI32::new(0);
extern "C" fn forward(sig: libc::c_int) {
    let pid = MASTER.load(Ordering::Relaxed);
    if pid > 0 {
        unsafe {
            libc::kill(
                pid,
                if sig == libc::SIGTERM {
                    libc::SIGQUIT
                } else {
                    sig
                },
            );
        }
    }
}
const ROOT: &str = "/opt/angie";
use ysnp::engine::{Baseline, Slot};

fn check(rc: i32) -> io::Result<()> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
fn jail() -> Result<Slot> {
    let (slot, baseline) = match std::env::var("YSNP_ENGINE_SLOT") {
        Err(std::env::VarError::NotPresent) => (Slot::Image, Baseline::from_image()?),
        Ok(id) if matches!(id.as_str(), "a" | "b") && unsafe { libc::getppid() } == 1 => {
            let slot = if id == "a" { Slot::A } else { Slot::B };
            (
                slot,
                Baseline::parse(&std::env::var("YSNP_ENGINE_DIGEST")?)?,
            )
        }
        _ => return Err("invalid engine selection".into()),
    };
    let bind = std::env::var_os("YSNP_LIVE").is_some() && isolation::before_bind_as(80)?;
    let null = std::fs::File::open("/dev/null")?;
    use std::os::fd::AsRawFd;
    check(unsafe { libc::dup2(null.as_raw_fd(), libc::STDIN_FILENO) })?;
    drop(null);
    std::env::set_current_dir(ROOT)?;
    unsafe {
        check(libc::chroot(c".".as_ptr()))?;
        check(libc::chdir(c"/".as_ptr()))?;
        check(libc::setgroups(0, std::ptr::null()))?;
        check(libc::setresgid(101, 101, 101))?;
        check(libc::setresuid(100, 100, 100))?;
        isolation::bind_capability(bind)?;
        check(libc::setrlimit(
            libc::RLIMIT_CORE,
            &libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            },
        ))?;
        check(libc::prctl(
            libc::PR_SET_MDWE,
            libc::PR_MDWE_REFUSE_EXEC_GAIN as libc::c_ulong,
            0usize,
            0usize,
            0usize,
        ))?;
        check(libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0))?;
        check(libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32) as i32)?;
    }
    for p in ["/proc", "/bin/sh", "/usr/local/bin", "/data", "/sbin/apk"] {
        if std::path::Path::new(p).try_exists()? {
            return Err("unexpected file in Angie root".into());
        }
    }
    isolation::angie(slot)?;
    baseline.verify_slot(slot)?;
    Ok(slot)
}

pub(super) fn run(test: bool) -> Result<()> {
    let slot = jail()?;
    let mut cmd = Command::new(slot.paths()[0]);
    cmd.env_clear().args(["-e", "stderr", "-c", slot.config()]);
    if test {
        cmd.arg("-t");
    }
    let gate = isolation::exec_gate()?;
    let pid = unsafe { libc::fork() };
    check(pid)?;
    if pid == 0 {
        drop(gate);
        // No inherited directory descriptors, environment, arguments or user code.
        unsafe {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
        }
        let _ = cmd.exec();
        unsafe { libc::_exit(127) }
    }
    if let Err(e) = isolation::authorize_once(gate, pid) {
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            libc::waitpid(pid, std::ptr::null_mut(), 0);
        }
        return Err(e);
    }
    MASTER.store(pid, Ordering::Relaxed);
    for sig in [libc::SIGTERM, libc::SIGQUIT, libc::SIGINT, libc::SIGHUP] {
        if unsafe { libc::signal(sig, forward as *const () as libc::sighandler_t) } == libc::SIG_ERR
        {
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
            return Err("cannot forward signals".into());
        }
    }
    let mut status = 0;
    loop {
        let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
        if rc >= 0 {
            break;
        }
        if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            check(rc)?;
        }
    }
    if status != 0 {
        return Err("Angie exited unsuccessfully".into());
    }
    Ok(())
}

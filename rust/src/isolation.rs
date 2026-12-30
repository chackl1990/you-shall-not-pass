// Linux Landlock ABI 3 and seccomp probes. Run each in a fresh process.
use crate::Result;
use std::{
    fs::OpenOptions,
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    os::unix::fs::OpenOptionsExt,
};

fn checked(value: libc::c_long) -> io::Result<libc::c_long> {
    if value < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(value)
    }
}
fn no_new_privs() -> Result<()> {
    checked(unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } as _)?;
    Ok(())
}

pub fn landlock(paths: &[(&str, u64)]) -> Result<()> {
    let abi =
        checked(unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, 0usize, 0usize, 1u32) })?;
    if abi < 3 {
        return Err("Landlock ABI 3 required".into());
    }
    let mask: u64 = (1 << 15) - 1;
    let fd =
        checked(unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, &mask, 8usize, 0u32) })?;
    let rules = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    #[repr(C, packed)]
    struct PathRule {
        rights: u64,
        parent: i32,
    }
    for &(path, rights) in paths {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH)
            .open(path)?;
        let rule = PathRule {
            rights,
            parent: file.as_raw_fd(),
        };
        checked(unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                rules.as_raw_fd(),
                1u32,
                &rule,
                0u32,
            )
        })?;
    }
    no_new_privs()?;
    checked(unsafe { libc::syscall(libc::SYS_landlock_restrict_self, rules.as_raw_fd(), 0u32) })?;
    Ok(())
}

pub fn angie() -> Result<()> {
    const READ: u64 = 4 | 8;
    const TEMP: u64 = READ | 2 | 16 | 32 | 128 | 256 | 512 | 16384;
    let loader = if cfg!(target_arch = "aarch64") {
        "/lib/ld-musl-aarch64.so.1"
    } else {
        "/lib/ld-musl-x86_64.so.1"
    };
    let mut paths = vec![
        ("/usr/sbin/angie-debug", 5),
        (loader, 5),
        ("/lib", READ),
        ("/usr/lib", READ),
        ("/etc/angie", READ),
        ("/etc/ssl", READ),
        ("/var/cache/angie", TEMP),
        ("/run/ysnp", TEMP),
        ("/dev/null", 4 | 2 | 16384),
    ];
    for path in [
        "/etc/passwd",
        "/etc/group",
        "/etc/hosts",
        "/etc/resolv.conf",
        "/etc/localtime",
        "/dev/random",
        "/dev/urandom",
    ] {
        if std::path::Path::new(path).exists() {
            paths.push((path, 4))
        }
    }
    landlock(&paths)
}

pub fn probe_landlock() -> Result<()> {
    std::fs::File::open("/etc/passwd")?;
    landlock(&[("/etc/group", 4)])?;
    std::fs::File::open("/etc/group")?;
    if std::fs::File::open("/etc/passwd")
        .err()
        .and_then(|e| e.raw_os_error())
        != Some(libc::EACCES)
    {
        return Err("Landlock ineffective".into());
    }
    Ok(())
}

pub fn probe_seccomp() -> Result<()> {
    // Test an allow-list after startup. Do not apply a portal policy to Angie.
    #[cfg(target_arch = "x86_64")]
    const ARCH: u32 = 0xc000003e;
    #[cfg(target_arch = "aarch64")]
    const ARCH: u32 = 0xc00000b7;
    let ins = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
    let mut code = vec![
        ins(0x20, 0, 0, 4),
        ins(0x15, 1, 0, ARCH),
        ins(6, 0, 0, libc::SECCOMP_RET_KILL_PROCESS),
        ins(0x20, 0, 0, 0),
    ];
    for nr in [
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_close,
        libc::SYS_exit,
        libc::SYS_exit_group,
        libc::SYS_rt_sigreturn,
        libc::SYS_futex,
        libc::SYS_munmap,
        libc::SYS_sigaltstack,
    ] {
        code.push(ins(0x15, 0, 1, nr as u32));
        code.push(ins(6, 0, 0, libc::SECCOMP_RET_ALLOW));
    }
    code.push(ins(6, 0, 0, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32));
    let filter = libc::sock_fprog {
        len: code.len().try_into()?,
        filter: code.as_mut_ptr(),
    };
    std::fs::File::open("/etc/passwd")?;
    no_new_privs()?;
    let res = checked(unsafe { libc::syscall(libc::SYS_seccomp, 1u32, 1u32, &filter) })?;
    if res != 0 {
        return Err("seccomp TSYNC failed".into());
    }
    if std::fs::File::open("/etc/passwd")
        .err()
        .and_then(|e| e.raw_os_error())
        != Some(libc::EPERM)
    {
        return Err("seccomp ineffective".into());
    }
    Ok(())
}

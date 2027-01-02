//! Only a local coordinator can change selection or stage verified files.
//! Network clients enter a narrower filesystem domain before exec.
use std::{io, os::unix::process::CommandExt, path::Path, process::Command};
use ysnp::{Result, isolation};

pub(super) const FETCH_UID: u32 = 115;
const APK_UID: u32 = 116;
const BINARY: &str = "/usr/local/bin/ysnp-supervisor";
const PATCH: &str = "/run/ysnp-patch";
const RW: u64 = 2 | 4 | 8 | 16 | 32 | 128 | 256 | 8192 | 16384;

pub(super) fn coordinator() -> Result<()> {
    let mut files = vec![
        (BINARY, 5),
        ("/var/lib/ysnp-updates", RW),
        ("/run/ysnp-jobs", RW | 512),
        (PATCH, RW | 4096),
        ("/etc/ysnp", 12),
        ("/vendor-keys", 12),
        ("/sbin/apk", 5),
        ("/usr/lib", 12),
        ("/lib", 13),
        ("/dev/null", 6),
    ];
    for path in [
        "/etc/hosts",
        "/etc/resolv.conf",
        "/etc/ssl/certs/ca-certificates.crt",
        "/dev/urandom",
        super::github::SECRET,
    ] {
        if Path::new(path).try_exists()? {
            files.push((path, 4));
        }
    }
    isolation::landlock(&files)
}

pub(super) fn github() -> Result<Command> {
    let mut command = Command::new(BINARY);
    command.env_clear().current_dir("/").arg("fetch-release");
    restrict(&mut command, None)?;
    Ok(command)
}

pub(super) fn apk(command: &mut Command, work: &Path, online: bool) -> Result<()> {
    restrict(command, Some((work, online)))
}

fn restrict(command: &mut Command, apk: Option<(&Path, bool)>) -> Result<()> {
    let mut files = vec![("/dev/null", 6)];
    let uid = if let Some((work, _)) = apk {
        files.extend([
            ("/sbin/apk", 5),
            ("/lib", 13),
            ("/usr/lib", 12),
            ("/vendor-keys", 12),
            (work.to_str().ok_or("invalid scratch path")?, RW | 4096),
        ]);
        APK_UID
    } else {
        files.push((BINARY, 5));
        FETCH_UID
    };
    if !matches!(apk, Some((_, false))) {
        for path in [
            "/etc/hosts",
            "/etc/resolv.conf",
            "/etc/ssl/certs/ca-certificates.crt",
            "/dev/urandom",
        ] {
            if Path::new(path).is_file() {
                files.push((path, 4));
            }
        }
    }
    let rules = isolation::ruleset(&files)?;
    unsafe {
        command.pre_exec(move || {
            rules.enforce()?;
            let header = [0x20080522u32, 0];
            let caps = [0u32; 6];
            if libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) < 0
                || libc::setgroups(0, std::ptr::null()) != 0
                || libc::setresgid(uid, uid, uid) != 0
                || libc::setresuid(uid, uid, uid) != 0
                || libc::syscall(libc::SYS_capset, header.as_ptr(), caps.as_ptr()) != 0
                || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(())
}

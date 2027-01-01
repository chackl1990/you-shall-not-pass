// Linux Landlock ABI 3 and seccomp probes. Run each in a fresh process.
use crate::Result;
use std::{
    ffi::CString,
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

fn checked(value: libc::c_long) -> io::Result<libc::c_long> {
    if value < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(value)
    }
}
fn no_new_privs() -> io::Result<()> {
    checked(unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } as _)?;
    Ok(())
}

// Report enforcement from the process that actually installed a ruleset.
// A kernel version or the presence of the syscall alone is insufficient.
static ENFORCED: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
pub fn enforced_abi() -> Option<u32> {
    ENFORCED.get().copied()
}

pub struct Ruleset {
    fd: OwnedFd,
    abi: u32,
}
impl Ruleset {
    // All allocations and path lookups finish in the parent. The child can
    // safely install the prebuilt filter after fork and before exec.
    pub fn enforce(&self) -> io::Result<()> {
        no_new_privs()?;
        checked(unsafe {
            libc::syscall(libc::SYS_landlock_restrict_self, self.fd.as_raw_fd(), 0u32)
        })?;
        Ok(())
    }
}
pub fn landlock(paths: &[(&str, u64)]) -> Result<()> {
    let rules = ruleset(paths)?;
    rules.enforce()?;
    let _ = ENFORCED.set(rules.abi);
    Ok(())
}
pub fn ruleset(paths: &[(&str, u64)]) -> Result<Ruleset> {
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
        // A Landlock rule needs a path descriptor, never read access to
        // directory contents. OpenOptions may strip O_PATH when constructing
        // a readable File. Keep the handle opaque and close it on exec.
        let name = CString::new(path)?;
        let storage = path == "/data" || path.starts_with("/data/");
        let flags = libc::O_PATH | libc::O_CLOEXEC | if storage { libc::O_NOFOLLOW } else { 0 };
        let fd = checked(unsafe { libc::open(name.as_ptr(), flags) as _ })?;
        let file = unsafe { std::fs::File::from_raw_fd(fd as i32) };
        if storage {
            // Validate the actual object pinned by the rule. A link in place
            // of a live directory must never grant the archive tree instead.
            use std::os::unix::fs::MetadataExt;
            let meta = file.metadata()?;
            if !meta.is_dir() && !(meta.is_file() && meta.nlink() == 1) {
                return Err("untrusted storage object".into());
            }
        }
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
    Ok(Ruleset {
        fd: rules,
        abi: abi as u32,
    })
}

/// First layer on PID 1, inherited across fork, exec and reconfiguration.
/// Only packaged programs, verified releases and the Angie slots may run.
/// Each service further narrows these rights after changing its identity.
pub fn supervisor() -> Result<()> {
    let mut paths = runtime_paths()?;
    if std::path::Path::new("/data").try_exists()? {
        if !std::fs::symlink_metadata("/data")?.is_dir() {
            return Err("invalid installation directory".into());
        }
        paths.push(("/data", crate::backups::RIGHTS));
    }
    landlock(&paths)
}

const LIVE_DB: &[&str] = &[
    "/data/gate.sqlite",
    "/data/gate.sqlite-wal",
    "/data/gate.sqlite-shm",
    "/data/master.key",
];
const READ_WRITE: u64 = 2 | 4 | 16384;

// Never grant directory rights on /data. The supervisor holds a passive WAL
// connection for the entire service lifetime, including during app updates.
// SQLite can write and checkpoint the existing files without directory access.
fn data_files(writable: bool) -> Result<Vec<(&'static str, u64)>> {
    use std::{fs, os::unix::fs::MetadataExt};
    let mut paths = Vec::new();
    for &file in LIVE_DB {
        match fs::symlink_metadata(file) {
            Ok(meta) if meta.is_file() && meta.nlink() == 1 => paths.push((
                file,
                if writable && file != "/data/master.key" {
                    READ_WRITE
                } else {
                    4
                },
            )),
            Err(e) if !writable && e.kind() == io::ErrorKind::NotFound => (),
            _ => return Err("invalid installation file".into()),
        }
    }
    Ok(paths)
}
pub fn database() -> Result<Vec<(&'static str, u64)>> {
    data_files(true)
}

// Inherited before exec even by store helpers and updated binaries. The
// non-privileged HTTPS and HTTP-01 listeners need no access to live storage.
// Each helper will narrow this again to its own subset before accepting work.
pub fn service(storage: bool, writable: bool) -> Result<Ruleset> {
    let mut paths = runtime_paths()?;
    if storage {
        paths.extend(data_files(writable)?);
        for (path, rights, dir) in [
            (
                "/data/certificates",
                crate::certificates::renewal::FILES,
                true,
            ),
            ("/data/logs", crate::certificates::renewal::FILES, true),
            (crate::feeds::GEOIP, 2 | 4 | 8 | 32 | 256 | 16384, true),
            ("/data/country.mmdb", 4, false),
            ("/data/country.ipdeny", 4, false),
        ] {
            use std::{fs, os::unix::fs::MetadataExt};
            let meta = match fs::symlink_metadata(path) {
                Ok(m) => m,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            let valid = if dir {
                meta.is_dir()
            } else {
                meta.is_file() && meta.nlink() == 1
            };
            if !valid {
                return Err("invalid storage path".into());
            }
            let read = if dir { 4 | 8 } else { 4 };
            paths.push((path, if writable { rights } else { read }));
        }
    }
    ruleset(&paths)
}
fn runtime_paths() -> Result<Vec<(&'static str, u64)>> {
    use std::{fs, path::Path};
    const READ: u64 = 4;
    const LIST: u64 = READ | 8;
    const EXEC: u64 = 1;
    const WRITE: u64 = 2;
    const REGULAR: u64 = LIST | WRITE | 16 | 32 | 128 | 256 | 8192 | 16384;
    const SOCKETS: u64 = REGULAR | 512;

    let mut paths = Vec::new();
    for (path, rights) in [
        ("/usr/local/bin", LIST | EXEC),
        ("/var/lib/ysnp-updates", REGULAR | EXEC),
        ("/var/lib/ysnp-console", REGULAR),
        ("/var/lib/ysnp-gateway", REGULAR),
        ("/migration", LIST),
        ("/opt/angie", LIST),
        ("/opt/angie/lib", LIST | EXEC),
        ("/opt/angie/usr/sbin", LIST | EXEC),
        ("/opt/angie/run/engine", REGULAR | EXEC),
        ("/opt/angie/run/config", SOCKETS),
        (crate::feeds::native::DIRECTORY, REGULAR),
        ("/opt/angie/run/console", SOCKETS),
        ("/opt/angie/run/gateway", SOCKETS),
        ("/opt/angie/run/ysnp", SOCKETS),
        ("/opt/angie/run/certificates", SOCKETS),
        ("/opt/angie/var/cache/angie", REGULAR),
        ("/opt/angie/var/log/angie", REGULAR),
        ("/run/ysnp", SOCKETS),
        ("/run/ysnp-members", SOCKETS),
        ("/run/ysnp-jobs", SOCKETS),
        ("/run/ysnp-management", SOCKETS),
        ("/run/ysnp-sources", REGULAR),
        ("/run/ysnp-patch", REGULAR | 4096),
        ("/run/secrets", LIST),
        ("/etc", LIST),
        ("/vendor-keys", LIST),
        ("/lib", LIST | EXEC),
        ("/usr/lib", LIST),
        ("/sbin/apk", READ | EXEC),
        ("/proc", LIST),
        ("/sys/fs/cgroup", LIST),
        ("/dev/null", READ | WRITE),
        ("/dev/urandom", READ),
        ("/dev/random", READ),
    ] {
        match fs::symlink_metadata(Path::new(path)) {
            Ok(meta) if !meta.is_symlink() => paths.push((path, rights)),
            Ok(_) => return Err("unexpected link at container policy root".into()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(paths)
}

// Grant individual inodes only. A neighbouring backup, key or plugin must
// never become readable simply because it lives in the same directory.
pub fn angie(slot: crate::engine::Slot) -> Result<()> {
    use std::{ffi::CString, fs, os::unix::fs::MetadataExt};
    const READ: u64 = 4;
    const EXEC: u64 = 1;
    const TEMP: u64 = READ | 8 | 2 | 16 | 32 | 128 | 256 | 16384;
    let loader = if cfg!(target_arch = "aarch64") {
        "/lib/ld-musl-aarch64.so.1"
    } else {
        "/lib/ld-musl-x86_64.so.1"
    };
    let mut paths = vec![
        (slot.paths()[0], READ | EXEC),
        (loader, READ | EXEC),
        ("/usr/lib/libz.so.1", READ),
        ("/usr/lib/libcrypto.so.3", READ),
        ("/usr/lib/libssl.so.3", READ),
        ("/usr/lib/libpcre2-8.so.0", READ),
        (slot.paths()[1], READ),
        (slot.config(), READ),
        ("/etc/ssl/certs/ca-certificates.crt", READ),
        ("/etc/resolv.conf", READ),
    ];
    let flags = |name: &str| -> Result<libc::statvfs> {
        if fs::canonicalize(name)? != std::path::Path::new(name) {
            return Err("Angie paths must be canonical".into());
        }
        let path = CString::new(name)?;
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        checked(unsafe { libc::statvfs(path.as_ptr(), &mut st) } as _)?;
        Ok(st)
    };
    if flags("/")?.f_flag & libc::ST_RDONLY == 0 {
        return Err("Angie requires a read-only root".into());
    }
    for &(path, _) in &paths {
        let meta = fs::symlink_metadata(path)?;
        let mount = flags(path)?;
        if path.starts_with("/run/engine/") {
            // Verified patches occupy one sealed-by-permission slot. UID 100
            // gets no directory rights and no write access to either file.
            let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
            checked(unsafe { libc::statfs(c"/run/engine".as_ptr(), &mut stat) } as _)?;
            let dir = fs::symlink_metadata("/run/engine")?;
            let sub = fs::symlink_metadata(
                std::path::Path::new(path)
                    .parent()
                    .ok_or("missing engine directory")?,
            )?;
            let bits = libc::ST_NOSUID | libc::ST_NODEV;
            if i128::from(stat.f_type) != i128::from(libc::TMPFS_MAGIC)
                || mount.f_flag & (bits | libc::ST_NOEXEC) != bits
                || mount.f_blocks.saturating_mul(mount.f_frsize) > (72 << 20)
                || meta.nlink() != 1
                || meta.mode() & 0o7777 != 0o555
                || [dir, sub].iter().any(|d| {
                    !d.is_dir() || d.dev() != meta.dev() || d.uid() != 0 || d.mode() & 0o022 != 0
                })
            {
                return Err("untrusted Angie patch slot".into());
            }
        } else if mount.f_flag & libc::ST_RDONLY == 0 {
            return Err("writable Angie input".into());
        }
        if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err("unsafe Angie input".into());
        }
    }
    let config = gateway_dir("/run/config", 0)?;
    let mut inputs = vec![
        "/run/config/routes.conf".to_owned(),
        "/run/config/process.conf".to_owned(),
        "/run/config/streams.conf".to_owned(),
        "/run/config/gateway.pem".to_owned(),
        "/run/config/gateway.key".to_owned(),
        "/run/config/http01.conf".to_owned(),
    ];
    // Only the startup renderer can populate this root-owned tmpfs. Never
    // grant recursive read access to the directory or to the source backup.
    for entry in fs::read_dir("/run/config")? {
        let name = entry?.file_name();
        let name = name.to_str().ok_or("invalid config name")?;
        if let Some(pair) = name.strip_prefix("server-") {
            let (id, ext) = pair.split_once('.').ok_or("invalid certificate name")?;
            if !matches!(ext, "pem" | "key")
                || id.parse::<std::num::NonZeroU64>()?.to_string() != id
                || inputs.len() >= 2564
            {
                return Err("invalid certificate path".into());
            }
            inputs.push(format!("/run/config/{name}"));
        } else if matches!(name, "management.pem" | "management.key") || asset(name) {
            if inputs.len() >= 2564 {
                return Err("generated asset limit".into());
            }
            inputs.push(format!("/run/config/{name}"));
        }
    }
    for path in &inputs {
        let meta = fs::symlink_metadata(path)?;
        if !meta.is_file()
            || meta.uid() != 0
            || meta.gid() != 101
            || meta.mode() & 0o7777 != 0o440
            || meta.nlink() != 1
            || meta.dev() != config
        {
            return Err("unsafe generated Angie input".into());
        }
        paths.push((path, READ));
    }
    // Only the stream module creates local TLS endpoints. The relay can
    // connect to these sockets and cannot replace them or read key files.
    let sockets = "/run/ysnp";
    let meta = fs::symlink_metadata(sockets)?;
    let st = flags(sockets)?;
    let mut info: libc::statfs = unsafe { std::mem::zeroed() };
    checked(unsafe { libc::statfs(c"/run/ysnp".as_ptr(), &mut info) } as _)?;
    let required = libc::ST_NOEXEC | libc::ST_NOSUID | libc::ST_NODEV;
    if !meta.is_dir()
        || meta.uid() != 100
        || meta.gid() != 111
        || meta.mode() & 0o7777 != 0o2750
        || i128::from(info.f_type) != i128::from(libc::TMPFS_MAGIC)
        || st.f_flag & (required | libc::ST_RDONLY) != required
        || st.f_blocks.saturating_mul(st.f_frsize) > (1 << 20)
    {
        return Err("invalid stream socket directory".into());
    }
    paths.push((sockets, 8 | 32 | 512));
    let mut devices = vec![config, meta.dev()];
    for (name, limit) in [("/var/log/angie", 32u64), ("/var/cache/angie", 96)] {
        let st = flags(name)?;
        let mut info: libc::statfs = unsafe { std::mem::zeroed() };
        checked(unsafe { libc::statfs(CString::new(name)?.as_ptr(), &mut info) } as _)?;
        let meta = fs::symlink_metadata(name)?;
        let required = libc::ST_NOEXEC | libc::ST_NOSUID | libc::ST_NODEV;
        if i128::from(info.f_type) != i128::from(libc::TMPFS_MAGIC)
            || st.f_flag & (required | libc::ST_RDONLY) != required
            || st.f_blocks == 0
            || st.f_blocks.saturating_mul(st.f_frsize) > (limit << 20)
            || !meta.is_dir()
            || meta.uid() != 100
            || meta.gid() != 101
            || meta.mode() & 0o777 != 0o700
            || devices.contains(&meta.dev())
        {
            return Err("unsafe Angie log or buffer tmpfs".into());
        }
        devices.push(meta.dev());
        paths.push((name, TEMP));
    }
    landlock(&paths)
}

pub fn probe_landlock() -> Result<()> {
    std::fs::File::open("/etc/ysnp/angie.sha256")?;
    landlock(&[("/etc/ysnp/angie.version", 4)])?;
    std::fs::File::open("/etc/ysnp/angie.version")?;
    if std::fs::File::open("/etc/ysnp/angie.sha256")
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
    std::fs::File::open("/etc/ysnp/angie.sha256")?;
    no_new_privs()?;
    let res = checked(unsafe { libc::syscall(libc::SYS_seccomp, 1u32, 1u32, &filter) })?;
    if res != 0 {
        return Err("seccomp TSYNC failed".into());
    }
    if std::fs::File::open("/etc/ysnp/angie.sha256")
        .err()
        .and_then(|e| e.raw_os_error())
        != Some(libc::EPERM)
    {
        return Err("seccomp ineffective".into());
    }
    Ok(())
}

// A one-use listener admits the single trusted execve made by the launcher
// before it becomes Angie. No listener survives to authorize later exec calls.
// execveat is always denied. Forked workers inherit the same filter.
pub fn exec_gate() -> Result<OwnedFd> {
    #[cfg(target_arch = "x86_64")]
    const ARCH: u32 = 0xc000003e;
    #[cfg(target_arch = "aarch64")]
    const ARCH: u32 = 0xc00000b7;
    let ins = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
    let deny = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;
    let mut code = vec![
        ins(0x20, 0, 0, 4),
        ins(0x15, 1, 0, ARCH),
        ins(6, 0, 0, libc::SECCOMP_RET_KILL_PROCESS),
        ins(0x20, 0, 0, 0),
        // Reject x32, which shares the audit architecture with x86_64.
        ins(0x35, 0, 1, 0x40000000),
        ins(6, 0, 0, deny),
        ins(0x15, 0, 1, libc::SYS_execve as u32),
        ins(6, 0, 0, libc::SECCOMP_RET_USER_NOTIF),
    ];
    for nr in [
        libc::SYS_execveat,
        libc::SYS_memfd_create,
        libc::SYS_memfd_secret,
        libc::SYS_shmat,
        libc::SYS_personality,
        libc::SYS_userfaultfd,
        libc::SYS_clone3,
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_pidfd_getfd,
        libc::SYS_fsopen,
        libc::SYS_fsmount,
        libc::SYS_open_tree,
        libc::SYS_move_mount,
        libc::SYS_mount_setattr,
        libc::SYS_mount,
        libc::SYS_chroot,
        libc::SYS_setns,
        libc::SYS_unshare,
        libc::SYS_open_by_handle_at,
        libc::SYS_bpf,
        libc::SYS_io_uring_setup,
        libc::SYS_seccomp,
    ] {
        code.push(ins(0x15, 0, 1, nr as u32));
        code.push(ins(6, 0, 0, deny));
    }
    // Permit musl's file-backed ELF mappings. Never allow anonymous executable
    // mappings, namespace creation via clone, or a switch to executable memory.
    const ARG0: u32 = 16;
    const ARG2: u32 = ARG0 + 16;
    const ARG3: u32 = ARG0 + 24;
    let namespaces = libc::CLONE_NEWUSER
        | libc::CLONE_NEWNS
        | libc::CLONE_NEWPID
        | libc::CLONE_NEWCGROUP
        | libc::CLONE_NEWNET
        | libc::CLONE_NEWIPC
        | libc::CLONE_NEWUTS;
    for (nr, arg, bits) in [
        (libc::SYS_clone, ARG0, namespaces),
        (libc::SYS_mprotect, ARG2, libc::PROT_EXEC),
        (libc::SYS_pkey_mprotect, ARG2, libc::PROT_EXEC),
    ] {
        code.extend([
            ins(0x15, 0, 3, nr as u32),
            ins(0x20, 0, 0, arg),
            ins(0x45, 0, 1, bits as u32),
            ins(6, 0, 0, deny),
            ins(0x20, 0, 0, 0),
        ]);
    }
    code.extend([
        ins(0x15, 0, 5, libc::SYS_mmap as u32),
        ins(0x20, 0, 0, ARG2),
        ins(0x45, 0, 3, libc::PROT_EXEC as u32),
        ins(0x20, 0, 0, ARG3),
        ins(0x45, 0, 1, libc::MAP_ANONYMOUS as u32),
        ins(6, 0, 0, deny),
        ins(6, 0, 0, libc::SECCOMP_RET_ALLOW),
    ]);
    let filter = libc::sock_fprog {
        len: code.len().try_into()?,
        filter: code.as_mut_ptr(),
    };
    no_new_privs()?;
    let fd = checked(unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            libc::SECCOMP_FILTER_FLAG_NEW_LISTENER,
            &filter,
        )
    })?;
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}
pub fn authorize_once(listener: OwnedFd, pid: i32) -> Result<()> {
    let fd = listener.as_raw_fd();
    let mut poll = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    if unsafe { libc::poll(&mut poll, 1, 5000) } != 1 || poll.revents & libc::POLLIN == 0 {
        return Err("no exec notification".into());
    }
    let mut req: libc::seccomp_notif = unsafe { std::mem::zeroed() };
    checked(unsafe { libc::ioctl(fd, libc::SECCOMP_IOCTL_NOTIF_RECV, &mut req) } as _)?;
    if req.pid != pid as u32 || req.data.nr != libc::SYS_execve as i32 {
        return Err("unexpected exec request".into());
    }
    let resp = libc::seccomp_notif_resp {
        id: req.id,
        val: 0,
        error: 0,
        flags: libc::SECCOMP_USER_NOTIF_FLAG_CONTINUE as u32,
    };
    checked(unsafe { libc::ioctl(fd, libc::SECCOMP_IOCTL_NOTIF_SEND, &resp) } as _)?;
    drop(listener);
    Ok(())
}

/// Dedicated setgid tmpfs. The generating UID owns the directory, while
/// Angie has traversal and selected read grants, never write access.
pub fn gateway_dir(name: &str, uid: u32) -> Result<u64> {
    use std::{ffi::CString, fs, os::unix::fs::MetadataExt};
    let parent = fs::symlink_metadata(name)?;
    let path = CString::new(name)?;
    let mut info: libc::statfs = unsafe { std::mem::zeroed() };
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    checked(unsafe { libc::statfs(path.as_ptr(), &mut info) } as _)?;
    checked(unsafe { libc::statvfs(path.as_ptr(), &mut st) } as _)?;
    let required = libc::ST_NOEXEC | libc::ST_NOSUID | libc::ST_NODEV;
    if fs::canonicalize(name)? != std::path::Path::new(name)
        || !parent.is_dir()
        || parent.uid() != uid
        || parent.gid() != 101
        || parent.mode() & 0o7777 != 0o2750
        || i128::from(info.f_type) != i128::from(libc::TMPFS_MAGIC)
        || st.f_flag & (required | libc::ST_RDONLY) != required
        || st.f_blocks == 0
        || st.f_blocks.saturating_mul(st.f_frsize)
            > (if matches!(name, "/run/config" | "/opt/angie/run/config") {
                16
            } else {
                8
            } << 20)
    {
        return Err("invalid gateway tmpfs".into());
    }
    Ok(parent.dev())
}

pub fn asset(name: &str) -> bool {
    [("page-", ".html"), ("ca-", ".pem")]
        .iter()
        .any(|(prefix, suffix)| {
            name.strip_prefix(prefix)
                .and_then(|x| x.strip_suffix(suffix))
                .is_some_and(|x| {
                    x.len() == 64
                        && x.bytes()
                            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
                })
        })
}
#[test]
fn generated_asset_names_have_a_closed_alphabet() {
    let digest = "ab".repeat(32);
    assert!(asset(&format!("page-{digest}.html")));
    assert!(asset(&format!("ca-{digest}.pem")));
    for bad in ["../page-", "ca-", "page-/", "page-A", "page-../"] {
        assert!(!asset(&format!("{bad}{digest}.html")));
    }
}

// The kernel threshold can be zero on a Docker bridge. On a host network
// only the two actual listeners may retain CAP_NET_BIND_SERVICE. Set this
// before setresuid while the kernel still permits preserving capabilities.
pub fn bind_threshold() -> u32 {
    std::fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start")
        .map_or(1024, |s| s.trim().parse::<u32>().unwrap_or(1024))
}

pub fn before_bind_as(port: u16) -> Result<bool> {
    let needed = u32::from(port) < bind_threshold();
    if needed {
        checked(unsafe { libc::prctl(libc::PR_SET_KEEPCAPS, 1, 0, 0, 0) } as _)?;
    }
    Ok(needed)
}

// This is called after the UID and GID change, before executing the listener.
// Dropping the permitted set also clears the corresponding ambient bits.
pub fn bind_capability(enabled: bool) -> Result<()> {
    let cap = if enabled { 1u32 << 10 } else { 0 };
    let header = [0x20080522u32, 0];
    let sets = [cap, cap, cap, 0, 0, 0];
    unsafe {
        checked(libc::syscall(
            libc::SYS_capset,
            header.as_ptr(),
            sets.as_ptr(),
        ))?;
        if enabled {
            checked(libc::prctl(libc::PR_SET_KEEPCAPS, 0, 0, 0, 0) as _)?;
            checked(libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_RAISE, 10, 0, 0) as _)?;
        }
    }
    Ok(())
}

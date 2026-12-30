// Run in a disposable VM with the real executable at rest, before Angie
// starts. This avoids mistaking Linux ETXTBSY for effective write isolation.
#[allow(dead_code)]
#[path = "../src/bin/ysnp-supervisor/guard.rs"]
mod guard;
use std::io;

fn verify() {
    for path in [
        "/usr/local/bin",
        "/usr/local/bin/ysnp-management",
        "/usr/local/bin/ysnp-supervisor",
        "/data/master.key",
        "/bin/sh",
        "/proc/self/exe",
        "/sbin/apk",
        "/../../usr/local/bin/ysnp-relay",
    ] {
        assert_eq!(
            std::fs::metadata(path).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }
    assert!(
        std::fs::File::options()
            .write(true)
            .open("/etc/angie/ysnp.conf")
            .is_err()
    );
    let exe = "/usr/sbin/angie-debug";
    assert!(std::fs::read(exe).unwrap().starts_with(b"\x7fELF"));
    for name in [
        exe,
        "/etc/angie/ysnp.conf",
        "/usr/lib/libssl.so.3",
        "/usr/lib/angie/modules/ngx_http_headers_more_filter_module-debug.so",
    ] {
        assert!(std::fs::OpenOptions::new().write(true).open(name).is_err());
        assert!(
            std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(name)
                .is_err()
        );
        assert!(std::fs::remove_file(name).is_err());
        assert!(std::fs::rename(name, format!("{name}.moved")).is_err());
        use std::os::unix::fs::PermissionsExt;
        assert!(std::fs::set_permissions(name, std::fs::Permissions::from_mode(0o777)).is_err());
    }
    assert!(std::fs::write("/usr/sbin/alternate", b"fixture").is_err());
    assert!(std::fs::write("/etc/angie/extra", b"fixture").is_err());
    assert!(std::fs::read_dir("/etc/angie").is_err());
    assert_eq!(
        std::fs::read("/etc/angie/unrelated").unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    let path = c"/usr/sbin/angie-debug".as_ptr();
    let args = [path, std::ptr::null()];
    let env = [std::ptr::null::<libc::c_char>()];
    unsafe {
        assert_eq!(libc::getuid(), 100);
        assert_eq!(libc::getgid(), 101);
        assert_eq!(
            libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0usize, 0usize, 0usize, 0usize),
            1
        );
        assert_eq!(
            libc::prctl(libc::PR_GET_MDWE, 0usize, 0usize, 0usize, 0usize),
            1
        );
        assert_eq!(libc::execve(path, args.as_ptr(), env.as_ptr()), -1);
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::ENOSYS)
        );
        assert_eq!(
            libc::syscall(
                libc::SYS_execveat,
                libc::AT_FDCWD,
                path,
                args.as_ptr(),
                env.as_ptr(),
                0
            ),
            -1
        );
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
        assert_eq!(libc::memfd_create(c"probe".as_ptr(), 0), -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
        let flags = libc::MAP_ANONYMOUS | libc::MAP_PRIVATE;
        let rx = libc::PROT_READ | libc::PROT_EXEC;
        assert_eq!(
            libc::mmap(std::ptr::null_mut(), 4096, rx, flags, -1, 0),
            libc::MAP_FAILED
        );
        let rw = libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            flags,
            -1,
            0,
        );
        assert_ne!(rw, libc::MAP_FAILED);
        assert_eq!(libc::mprotect(rw, 4096, rx), -1);
        assert_eq!(libc::munmap(rw, 4096), 0);
        for dir in ["/var/log/angie", "/var/cache/angie"] {
            use std::os::fd::AsRawFd;
            let file = std::fs::File::options()
                .create(true)
                .truncate(true)
                .write(true)
                .read(true)
                .open(format!("{dir}/sample"))
                .unwrap();
            file.set_len(4096).unwrap();
            assert_eq!(
                libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    rx,
                    libc::MAP_PRIVATE,
                    file.as_raw_fd(),
                    0
                ),
                libc::MAP_FAILED
            );
        }
    }
}
fn main() {
    guard::jail().unwrap();
    // Simulate post-launch state. No authorization listener remains.
    drop(ysnp::isolation::exec_gate().unwrap());
    verify();
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        verify();
        unsafe { libc::_exit(0) }
    }
    let mut status = 0;
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert_eq!(status, 0);
}

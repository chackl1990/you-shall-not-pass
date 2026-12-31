//! The supervisor owns the listeners. Management sign-in and application
//! sign-in run in distinct Public instances with separate UIDs, listeners
//! and decision channels. Neither inherits a broker or storage descriptor.
use crate::Result;
use std::{
    fs::{self, File, Permissions},
    io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            fs::{FileExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
            net::{UnixListener, UnixStream},
            process::CommandExt,
        },
    },
    path::Path,
    process::{Child, Command, Stdio},
};
pub const SOCKET: &str = "/opt/angie/run/config/public.sock";
pub const PRIVATE: &str = "/run/ysnp-jobs/public";
pub const ATTACH: u64 = u64::MAX;
const UID: u32 = 113;
pub struct Socket {
    pub listener: UnixListener,
    device: u64,
    inode: u64,
}
impl Socket {
    pub fn bind() -> Result<Self> {
        let device = crate::isolation::gateway_dir("/opt/angie/run/config", 0)?;
        // Single-threaded startup only. Never unlink an existing listener.
        let old = unsafe { libc::umask(0o077) };
        let bound = UnixListener::bind(SOCKET);
        unsafe { libc::umask(old) };
        let listener = bound?;
        let meta = fs::symlink_metadata(SOCKET)?;
        if !meta.file_type().is_socket()
            || meta.dev() != device
            || meta.nlink() != 1
            || meta.uid() != 0
            || meta.gid() != 101
        {
            return Err("invalid portal socket".into());
        }
        let socket = Self {
            listener,
            device,
            inode: meta.ino(),
        };
        fs::set_permissions(SOCKET, Permissions::from_mode(0o660))?;
        Ok(socket)
    }
}
impl Drop for Socket {
    fn drop(&mut self) {
        // Only a failed root startup can unlink our own socket. Once the
        // gateway drops privileges the private tmpfs owns its lifetime.
        if unsafe { libc::geteuid() } == 0
            && fs::symlink_metadata(SOCKET).is_ok_and(|meta| {
                meta.file_type().is_socket()
                    && meta.dev() == self.device
                    && meta.ino() == self.inode
            })
        {
            let _ = fs::remove_file(SOCKET);
        }
    }
}

fn checked(n: i32) -> io::Result<i32> {
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n)
    }
}

// Reserve descriptor 3 for the shared SCGI listener and 4..12 for
// per-thread decisions. Move all sources above that range before dup2.
fn high_fd(source: &impl AsRawFd) -> io::Result<OwnedFd> {
    let n = checked(unsafe {
        libc::fcntl(
            source.as_raw_fd(),
            libc::F_DUPFD_CLOEXEC,
            4 + crate::MAX_PUBLIC_WORKERS as i32,
        )
    })?;
    Ok(unsafe { OwnedFd::from_raw_fd(n) })
}

pub fn spawn(
    dir: &Path,
    listener: &UnixListener,
    channels: &[UnixStream],
    own_group: bool,
) -> Result<Child> {
    if !(2..=crate::MAX_PUBLIC_WORKERS).contains(&channels.len()) {
        return Err("invalid number of public workers".into());
    }
    let mut inputs = vec![high_fd(listener)?];
    inputs.extend(
        channels
            .iter()
            .map(high_fd)
            .collect::<io::Result<Vec<_>>>()?,
    );
    launch(dir, inputs, own_group, None)
}

pub fn spawn_console(dir: &Path, channels: &[UnixStream], live: bool) -> Result<Child> {
    use std::net::TcpListener;
    if channels.len() != crate::console::channels(live) {
        return Err("invalid console worker count".into());
    }
    let listener = if live {
        high_fd(&console_listener("auth.sock")?)?
    } else {
        high_fd(&TcpListener::bind("0.0.0.0:8181")?)?
    };
    let mut inputs = vec![listener];
    inputs.extend(
        channels
            .iter()
            .map(high_fd)
            .collect::<io::Result<Vec<_>>>()?,
    );
    launch(dir, inputs, true, Some(live))
}

/// Supervisor creates both endpoints on the private console tmpfs. Each
/// service inherits its own descriptor and cannot replace either socket.
pub fn console_listener(name: &str) -> Result<UnixListener> {
    if !matches!(name, "auth.sock" | "http.sock") {
        return Err("invalid console listener".into());
    }
    let dir = "/opt/angie/run/console";
    let device = crate::isolation::gateway_dir(dir, 110)?;
    let path = Path::new(dir).join(name);
    let proxy = UnixListener::bind(&path)?;
    let meta = fs::symlink_metadata(&path)?;
    if !meta.file_type().is_socket()
        || meta.dev() != device
        || meta.nlink() != 1
        || meta.uid() != 0
        || meta.gid() != 101
    {
        return Err("untrusted management host socket".into());
    }
    fs::set_permissions(path, Permissions::from_mode(0o660))?;
    Ok(proxy)
}

fn launch(
    dir: &Path,
    inputs: Vec<OwnedFd>,
    own_group: bool,
    console: Option<bool>,
) -> Result<Child> {
    let uid = if console.is_some() {
        crate::console::UID
    } else {
        UID
    };
    let path = dir.join("ysnp-public");
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o6022 != 0 || meta.mode() & 1 == 0 {
        return Err("unsafe portal executable".into());
    }
    let mut magic = [0; 4];
    file.read_exact_at(&mut magic, 0)?;
    if &magic != b"\x7fELF" {
        return Err("portal ELF required".into());
    }
    let policy =
        crate::isolation::ruleset(&[(path.to_str().ok_or("invalid public binary")?, 1 | 4)])?;
    let bin = high_fd(&file)?;
    let count = std::ffi::CString::new(format!("YSNP_PORTAL_WORKERS={}", inputs.len() - 1))?;
    let parent = unsafe { libc::getpid() };
    let mut command = Command::new(path);
    command
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // Live service belongs to PID 1. Preview shares the gateway's group.
    if own_group {
        command.process_group(0);
    }
    // No pathname fallback, private snapshot handles or capabilities.
    unsafe {
        command.pre_exec(move || {
            policy.enforce()?;
            let mut mask = std::mem::zeroed();
            checked(libc::sigemptyset(&mut mask))?;
            checked(libc::sigprocmask(
                libc::SIG_SETMASK,
                &mask,
                std::ptr::null_mut(),
            ))?;
            for (index, input) in inputs.iter().enumerate() {
                checked(libc::dup2(input.as_raw_fd(), 3 + index as i32))?;
            }
            checked(libc::syscall(
                libc::SYS_close_range,
                3 + inputs.len() as u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) as i32)?;
            checked(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))?;
            checked(libc::setgroups(0, std::ptr::null()))?;
            checked(libc::setresgid(uid, uid, uid))?;
            checked(libc::setresuid(uid, uid, uid))?;
            let header = [0x20080522u32, 0];
            let caps = [0u32; 6];
            checked(libc::syscall(libc::SYS_capset, header.as_ptr(), caps.as_ptr()) as i32)?;
            // Changing uid/gid clears the death signal, so arm it last.
            checked(libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0))?;
            if libc::getppid() != parent {
                return Err(io::Error::from_raw_os_error(libc::ESRCH));
            }
            libc::umask(0o077);
            let mut argv = [
                c"ysnp-public".as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
            ];
            let mut env = [std::ptr::null(); 2];
            if let Some(live) = console {
                argv[1] = c"console".as_ptr();
                argv[2] = if live { c"auth" } else { c"8181" }.as_ptr();
            } else {
                env[0] = count.as_ptr();
            }
            libc::syscall(
                libc::SYS_execveat,
                bin.as_raw_fd(),
                c"".as_ptr(),
                argv.as_ptr(),
                env.as_ptr(),
                libc::AT_EMPTY_PATH,
            );
            Err(io::Error::last_os_error())
        });
    }
    Ok(command.spawn()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inherited_descriptors_are_private_by_default() -> Result<()> {
        let (client, _) = UnixStream::pair()?;
        let copy = high_fd(&client)?;
        assert!(copy.as_raw_fd() >= 4 + crate::MAX_PUBLIC_WORKERS as i32);
        let flags = checked(unsafe { libc::fcntl(copy.as_raw_fd(), libc::F_GETFD) })?;
        assert_ne!(flags & libc::FD_CLOEXEC, 0);
        Ok(())
    }
}

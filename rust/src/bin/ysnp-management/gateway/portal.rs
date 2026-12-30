//! The public SCGI worker inherits only a Unix listener and a framed decision
//! channel per worker. Credentials and policy lookup stay inside the gateway.
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs::{self, File, Permissions},
    io::{self, Read, Write},
    net::Shutdown,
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
    time::{Duration, Instant},
};
use ysnp::Result;

const SOCKET: &str = "/opt/angie/run/config/public.sock";
const UID: u32 = 113;
const TIMEOUT: Duration = Duration::from_secs(3);
const REQUEST: usize = 48 * 1024;
const RESPONSE: usize = 256 * 1024;
const DENY: &[u8] = b"[403,{},null]";
type Fields = BTreeMap<String, String>;

struct Socket {
    listener: UnixListener,
    device: u64,
    inode: u64,
}
impl Socket {
    fn bind() -> Result<Self> {
        let device = ysnp::isolation::gateway_dir(super::CONFIG, 0)?;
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
            4 + ysnp::MAX_PUBLIC_WORKERS as i32,
        )
    })?;
    Ok(unsafe { OwnedFd::from_raw_fd(n) })
}

fn spawn(dir: &Path, listener: &UnixListener, channels: &[UnixStream]) -> Result<Child> {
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
    let bin = high_fd(&file)?;
    let socket = high_fd(listener)?;
    let controls = channels
        .iter()
        .map(high_fd)
        .collect::<io::Result<Vec<_>>>()?;
    let count = std::ffi::CString::new(format!("YSNP_PORTAL_WORKERS={}", controls.len()))?;
    let parent = unsafe { libc::getpid() };
    let mut command = Command::new(path);
    command
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // Stay in the gateway process group supervised by PID 1. No pathname
    // fallback, no private snapshot handles, no retained capabilities.
    unsafe {
        command.pre_exec(move || {
            checked(libc::dup2(socket.as_raw_fd(), 3))?;
            for (index, control) in controls.iter().enumerate() {
                checked(libc::dup2(control.as_raw_fd(), 4 + index as i32))?;
            }
            checked(libc::syscall(
                libc::SYS_close_range,
                4 + controls.len() as u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) as i32)?;
            checked(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))?;
            checked(libc::setgroups(0, std::ptr::null()))?;
            checked(libc::setresgid(UID, UID, UID))?;
            checked(libc::setresuid(UID, UID, UID))?;
            let header = [0x20080522u32, 0];
            let caps = [0u32; 6];
            checked(libc::syscall(libc::SYS_capset, header.as_ptr(), caps.as_ptr()) as i32)?;
            // Changing uid/gid clears the death signal, so arm it last.
            checked(libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0))?;
            if libc::getppid() != parent {
                return Err(io::Error::from_raw_os_error(libc::ESRCH));
            }
            libc::umask(0o077);
            let argv = [c"ysnp-public".as_ptr(), std::ptr::null()];
            let env = [count.as_ptr(), std::ptr::null()];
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

fn read_until(channel: &mut UnixStream, mut buf: &mut [u8], end: Instant) -> Result<()> {
    while !buf.is_empty() {
        let remaining = end.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("portal request timed out".into());
        }
        channel.set_read_timeout(Some(remaining))?;
        match channel.read(buf) {
            Ok(0) => return Err("portal channel closed".into()),
            Ok(n) => buf = &mut buf[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn exchange(channel: &mut UnixStream, handler: impl FnOnce(Fields) -> Result<Value>) -> Result<()> {
    let end = Instant::now() + TIMEOUT;
    let mut length = [0; 4];
    read_until(channel, &mut length, end)?;
    let size = u32::from_be_bytes(length) as usize;
    if !(1..=REQUEST).contains(&size) {
        return Err("invalid portal request length".into());
    }
    let mut body = vec![0; size];
    read_until(channel, &mut body, end)?;
    let fields = serde_json::from_slice::<Fields>(&body).map_err(|_| "invalid portal request")?;
    let decision = handler(fields)
        .ok()
        .and_then(|v| serde_json::to_vec(&v).ok())
        .filter(|reply| reply.len() <= RESPONSE);
    let response = decision.as_deref().unwrap_or(DENY);
    channel.write_all(&(response.len() as u32).to_be_bytes())?;
    channel.write_all(response)?;
    Ok(())
}

pub(super) struct Portal {
    child: Child,
    socket: Socket,
    channels: Vec<UnixStream>,
}
impl Portal {
    pub(super) fn launch(dir: &Path) -> Result<Self> {
        if unsafe { libc::geteuid() } != 0 {
            return Err("portal startup requires root".into());
        }
        let socket = Socket::bind()?;
        let count = ysnp::public_workers()?;
        let mut channels = Vec::with_capacity(count);
        let mut workers = Vec::with_capacity(count);
        for _ in 0..count {
            let (channel, worker) = UnixStream::pair()?;
            channel.set_write_timeout(Some(TIMEOUT))?;
            channels.push(channel);
            workers.push(worker);
        }
        let child = spawn(dir, &socket.listener, &workers)?;
        drop(workers);
        let mut renderer = Self {
            child,
            socket,
            channels,
        };
        let end = Instant::now() + TIMEOUT;
        for channel in &mut renderer.channels {
            let mut ready = [0];
            read_until(channel, &mut ready, end)?;
            if ready != [b'P'] {
                return Err("public renderer did not confirm isolation".into());
            }
        }
        Ok(renderer)
    }

    pub(super) fn fds(&self) -> impl Iterator<Item = i32> + '_ {
        self.channels.iter().map(AsRawFd::as_raw_fd)
    }

    pub(super) fn request(
        &mut self,
        index: usize,
        handler: impl FnOnce(Fields) -> Result<Value>,
    ) -> Result<()> {
        exchange(&mut self.channels[index], handler)
    }
}

impl Drop for Portal {
    fn drop(&mut self) {
        // UID 111 cannot signal UID 113. Wake both accept and the private
        // channel, then wait briefly. The gateway exits on channel failure,
        // triggering PDEATHSIG even for a worker stuck serving a client.
        for channel in &self.channels {
            let _ = channel.shutdown(Shutdown::Both);
        }
        unsafe { libc::shutdown(self.socket.listener.as_raw_fd(), libc::SHUT_RDWR) };
        let _ = self.child.kill();
        let limit = Instant::now() + Duration::from_millis(250);
        while Instant::now() < limit && matches!(self.child.try_wait(), Ok(None)) {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn round_trip(handler: impl FnOnce(Fields) -> Result<Value>) -> Result<Vec<u8>> {
        let (mut client, mut channel) = UnixStream::pair()?;
        let request = br#"{"scope":"hosts:1","op":"login"}"#;
        client.write_all(&(request.len() as u32).to_be_bytes())?;
        client.write_all(request)?;
        exchange(&mut channel, handler)?;
        let mut length = [0; 4];
        client.read_exact(&mut length)?;
        let mut body = vec![0; u32::from_be_bytes(length) as usize];
        client.read_exact(&mut body)?;
        Ok(body)
    }

    #[test]
    fn portal_decision_framing_and_private_errors() -> Result<()> {
        let reply = round_trip(|fields| {
            assert_eq!(fields["scope"], "hosts:1");
            assert_eq!(fields["op"], "login");
            Ok(json!([200,{},{"page":"login"}]))
        })?;
        assert_eq!(reply, br#"[200,{},{"page":"login"}]"#);
        assert_eq!(round_trip(|_| Err("sensitive".into()))?, DENY);
        assert_eq!(
            round_trip(|_| Ok(Value::String("x".repeat(RESPONSE))))?,
            DENY
        );
        Ok(())
    }

    #[test]
    fn portal_framing_rejects_bad_input_before_dispatch() -> Result<()> {
        for (size, bytes) in [
            (0, ""),
            (REQUEST + 1, ""),
            (32, "{}"),
            (3, "{!}"),
            (7, r#"{"x":1}"#),
        ] {
            let (mut client, mut channel) = UnixStream::pair()?;
            client.write_all(&(size as u32).to_be_bytes())?;
            client.write_all(bytes.as_bytes())?;
            client.shutdown(Shutdown::Write)?;
            assert!(exchange(&mut channel, |_| panic!("unexpected dispatch")).is_err());
        }
        Ok(())
    }

    #[test]
    fn inherited_descriptors_are_private_by_default() -> Result<()> {
        let (client, _) = UnixStream::pair()?;
        let copy = high_fd(&client)?;
        assert!(copy.as_raw_fd() >= 5);
        let flags = checked(unsafe { libc::fcntl(copy.as_raw_fd(), libc::F_GETFD) })?;
        assert_ne!(flags & libc::FD_CLOEXEC, 0);
        Ok(())
    }
}

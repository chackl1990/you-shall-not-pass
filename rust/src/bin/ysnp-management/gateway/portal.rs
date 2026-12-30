//! One decision channel per SCGI thread. Credentials, sessions and
//! authorization stay in the gateway even when Public is replaced.
use serde_json::Value;
use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
    net::Shutdown,
    os::{
        fd::AsRawFd,
        unix::net::{UnixListener, UnixStream},
    },
    path::Path,
    process::Child,
    time::{Duration, Instant},
};
use ysnp::{
    Result,
    public::{self, Socket, spawn},
};

const TIMEOUT: Duration = Duration::from_secs(3);
const REQUEST: usize = 48 * 1024;
const RESPONSE: usize = 256 * 1024;
const DENY: &[u8] = b"[403,{},null]";
type Fields = BTreeMap<String, String>;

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

enum Owner {
    Preview(Child, Socket),
    Live { listener: UnixListener, parent: i32 },
}
pub(super) struct Portal {
    owner: Owner,
    channels: Vec<UnixStream>,
}
fn ready(channels: &mut [UnixStream]) -> Result<()> {
    let end = Instant::now() + Duration::from_secs(8);
    for channel in channels {
        let mut ready = [0];
        read_until(channel, &mut ready, end)?;
        if ready != [b'P'] {
            return Err("public renderer did not confirm isolation".into());
        }
    }
    Ok(())
}
impl Portal {
    pub(super) fn launch(dir: &Path, live: bool) -> Result<Self> {
        if unsafe { libc::geteuid() } != 0 {
            return Err("public startup requires root".into());
        }
        let count = ysnp::public_workers()?;
        if live {
            // Bind once as root, before the gateway drops privileges.
            // Only the supervisor can connect in the private job directory.
            let listener = UnixListener::bind(public::PRIVATE)?;
            listener.set_nonblocking(true)?;
            let parent = unsafe { libc::getppid() };
            return Ok(Self {
                owner: Owner::Live { listener, parent },
                channels: Vec::with_capacity(count),
            });
        }
        let socket = Socket::bind()?;
        let mut channels = Vec::with_capacity(count);
        let mut workers = Vec::with_capacity(count);
        for _ in 0..count {
            let (channel, worker) = UnixStream::pair()?;
            channel.set_write_timeout(Some(TIMEOUT))?;
            channels.push(channel);
            workers.push(worker);
        }
        let child = spawn(dir, &socket.listener, &workers, false)?;
        drop(workers);
        let mut renderer = Self {
            owner: Owner::Preview(child, socket),
            channels,
        };
        ready(&mut renderer.channels)?;
        Ok(renderer)
    }

    pub(super) fn detach(&mut self) -> Result<()> {
        if !matches!(self.owner, Owner::Live { .. }) {
            return Err("preview renderer stopped".into());
        }
        self.channels.clear();
        Ok(())
    }

    pub(super) fn attach(&mut self) -> Result<()> {
        let Owner::Live { listener, parent } = &self.owner else {
            return Err("live service required".into());
        };
        // One new connection per thread. Never let a restarted process
        // read a response to an earlier worker's submission.
        self.channels.clear();
        for _ in 0..ysnp::public_workers()? {
            let (channel, _) = listener.accept()?;
            let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
            let mut size = size_of::<libc::ucred>() as libc::socklen_t;
            if unsafe {
                libc::getsockopt(
                    channel.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    (&mut peer as *mut libc::ucred).cast(),
                    &mut size,
                )
            } != 0
                || size as usize != size_of::<libc::ucred>()
                || peer.uid != 0
                || peer.pid != *parent
            {
                return Err("supervisor connection required".into());
            }
            channel.set_write_timeout(Some(TIMEOUT))?;
            self.channels.push(channel);
        }
        if let Err(e) = ready(&mut self.channels) {
            self.channels.clear();
            return Err(e);
        }
        Ok(())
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
        let Owner::Preview(child, socket) = &mut self.owner else {
            return;
        };
        unsafe { libc::shutdown(socket.listener.as_raw_fd(), libc::SHUT_RDWR) };
        let _ = child.kill();
        let limit = Instant::now() + Duration::from_millis(250);
        while Instant::now() < limit && matches!(child.try_wait(), Ok(None)) {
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
}

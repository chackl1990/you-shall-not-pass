// HTTP-01 proof broker. Management owns the control channel. Angie sees only
// the read-only HTTP endpoint, with no route to create a proof or reserve work.
use serde::Deserialize;
use std::{
    collections::HashMap,
    fs, io,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    sync::Semaphore,
    time::{sleep_until, timeout},
};
use ysnp::Result;

#[path = "ysnp-certificates/http.rs"]
mod http;

const ANGIE_UID: u32 = 100;
const ANGIE_GID: u32 = 101;
const CONTROL: &str = "/run/ysnp/certificates.sock";
const DELIVERY: &str = "/opt/angie/run/certificates/http01.sock";
const TTL: Duration = Duration::from_secs(300);
const TIMEOUT: Duration = Duration::from_secs(2);
const OK: &[u8] = b"ok\n";
const BUSY: &[u8] = b"busy\n";
const INVALID: &[u8] = b"invalid\n";
type Key = (String, String);
type Shared = Arc<Mutex<Registry>>;

fn domain_valid(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && name.parse::<std::net::IpAddr>().is_err()
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn token_valid(token: &str) -> bool {
    (1..=256).contains(&token.len())
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Register {
        domain: String,
        token: String,
        proof: String,
    },
    Probe {
        domain: String,
    },
    Work {},
    ReserveRestart {},
}

#[derive(Default)]
struct Registry {
    proofs: HashMap<Key, (String, Instant)>,
    workers: usize,
    restart: bool,
    probing: bool,
}

impl Registry {
    fn lookup(&self, domain: &str, token: &str, now: Instant) -> Option<String> {
        self.proofs
            .get(&(domain.to_ascii_lowercase(), token.into()))
            .filter(|(_, end)| now < *end)
            .map(|(value, _)| value.clone())
    }
}

// One socket owns exactly one reservation. Disconnect, timeout, cancellation
// and failed writes all unwind through Drop, without polling a cleanup task.
struct Lease {
    owner: Shared,
    key: Option<Key>,
    expires: Option<Instant>,
    restart: bool,
    probing: bool,
}

impl Lease {
    fn enter(owner: &Shared, request: Request) -> std::result::Result<Self, &'static [u8]> {
        let mut state = owner.lock().unwrap();
        let restart = matches!(request, Request::ReserveRestart {});
        let probing = matches!(request, Request::Probe { .. });
        if state.restart || (restart && state.workers != 0) || (probing && state.probing) {
            return Err(BUSY);
        }
        let mut key = None;
        let mut expires = None;
        match request {
            Request::Register {
                domain,
                token,
                proof,
            } => {
                if !domain_valid(&domain)
                    || !token_valid(&token)
                    || !(1..=1024).contains(&proof.len())
                    || !proof
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                {
                    return Err(INVALID);
                }
                let id = (domain.to_ascii_lowercase(), token);
                if state.proofs.contains_key(&id) {
                    return Err(BUSY);
                }
                let deadline = Instant::now() + TTL;
                state.proofs.insert(id.clone(), (proof, deadline));
                key = Some(id);
                expires = Some(deadline);
            }
            Request::Probe { domain } if !domain_valid(&domain) => return Err(INVALID),
            _ => {}
        }
        if restart {
            state.restart = true;
        } else {
            state.workers += 1;
        }
        if probing {
            state.probing = true;
        }
        Ok(Self {
            owner: owner.clone(),
            key,
            expires,
            restart,
            probing,
        })
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        let mut state = self.owner.lock().unwrap();
        if let Some(key) = &self.key {
            state.proofs.remove(key);
        }
        if self.restart {
            state.restart = false;
        } else {
            state.workers -= 1;
        }
        if self.probing {
            state.probing = false;
        }
    }
}

async fn control(stream: UnixStream, state: Shared, port: u16) -> io::Result<()> {
    let mut socket = BufReader::with_capacity(2048, stream);
    let mut frame = Vec::new();
    timeout(
        TIMEOUT,
        (&mut socket).take(2048).read_until(b'\n', &mut frame),
    )
    .await??;
    let request = match serde_json::from_slice::<Request>(&frame) {
        Ok(req) if frame.ends_with(b"\n") => req,
        _ => return socket.get_mut().write_all(INVALID).await,
    };
    let probe = if let Request::Probe { domain } = &request {
        Some(domain.clone())
    } else {
        None
    };
    let lease = match Lease::enter(&state, request) {
        Ok(lease) => lease,
        Err(message) => return socket.get_mut().write_all(message).await,
    };
    if let Some(domain) = probe {
        let matched = matches!(
            timeout(TIMEOUT, http::probe(&state, domain, port)).await,
            Ok(Ok(true))
        );
        return socket
            .get_mut()
            .write_all(if matched { b"passed\n" } else { b"failed\n" })
            .await;
    }
    socket.get_mut().write_all(OK).await?;
    if let Some(deadline) = lease.expires {
        tokio::select! {
            _=sleep_until(deadline.into())=>{},
            _=socket.read_u8()=>{},
        }
    } else {
        let _ = socket.read_u8().await;
    }
    drop(lease);
    Ok(())
}

fn bind(path: &str, uid: u32, angie: bool) -> Result<UnixListener> {
    let parent = Path::new(path).parent().unwrap().symlink_metadata()?;
    // The supervisor prepares these directories and removes stale sockets
    // before spawn. Never unlink a path here or trust an Angie-writable parent.
    if !parent.is_dir()
        || parent.uid() != uid
        || parent.mode() & 0o022 != 0
        || (angie && (parent.gid() != ANGIE_GID || parent.mode() & 0o2010 != 0o2010))
    {
        return Err("untrusted socket directory".into());
    }
    let listener = UnixListener::bind(path)?;
    if angie && fs::symlink_metadata(path)?.gid() != ANGIE_GID {
        return Err("invalid socket group".into());
    }
    fs::set_permissions(
        path,
        fs::Permissions::from_mode(if angie { 0o660 } else { 0o600 }),
    )?;
    Ok(listener)
}

fn trusted_peer(socket: &UnixStream, expected: u32) -> bool {
    socket.peer_cred().is_ok_and(|peer| peer.uid() == expected)
}

async fn serve(
    listener: UnixListener,
    peer_uid: u32,
    state: Shared,
    port: u16,
    angie: bool,
) -> io::Result<()> {
    let slots = Arc::new(Semaphore::new(if angie { 64 } else { 32 }));
    loop {
        let (socket, _) = listener.accept().await?;
        if !trusted_peer(&socket, peer_uid) {
            continue;
        }
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let registry = state.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if angie {
                let _ = timeout(TIMEOUT, http::deliver(socket, registry)).await;
            } else {
                let _ = control(socket, registry, port).await;
            }
        });
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let port = match args.as_slice() {
        [op] if op == "serve" => 80,
        [op, port] if op == "serve" => port.parse::<std::num::NonZeroU16>()?.get(),
        _ => return Err("Usage: ysnp-certificates serve [local_http_port]".into()),
    };
    let uid = unsafe { libc::geteuid() };
    if uid == 0 || uid == ANGIE_UID {
        return Err("dedicated management UID required".into());
    }
    unsafe {
        libc::umask(0o077);
    }
    ysnp::isolation::gateway_dir("/opt/angie/run/certificates", uid)?;
    let command = bind(CONTROL, uid, false)?;
    let http = bind(DELIVERY, uid, true)?;
    ysnp::isolation::landlock(&[])?;
    drop(ysnp::isolation::exec_gate()?);
    let state: Shared = Default::default();
    tokio::try_join!(
        serve(command, uid, state.clone(), port, false),
        serve(http, ANGIE_UID, state, port, true)
    )?;
    Ok(())
}

#[cfg(test)]
#[path = "ysnp-certificates/tests.rs"]
mod tests;

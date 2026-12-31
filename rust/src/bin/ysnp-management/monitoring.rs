//! Isolated read-only sampler. The private channel carries numeric projections
//! only. Dashboard permissions are checked again by the management worker.
#[path = "monitoring/prometheus.rs"]
mod prometheus;
#[path = "monitoring/sample.rs"]
mod sample;
#[path = "monitoring/window.rs"]
pub(super) mod window;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    os::{
        fd::{AsRawFd, FromRawFd},
        linux::net::SocketAddrExt,
        unix::net::{SocketAddr, UnixListener, UnixStream},
    },
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use ysnp::{
    Result,
    access::{Decision, Policy},
    isolation,
};

pub(super) const NATIVE: &str = include_str!("monitoring/native.conf");
const DOWN: &str = r#"{"state":"unavailable"}"#;
const DISABLED: &str = r#"{"state":"disabled"}"#;
const UID: u32 = 114;
const CONSOLE: u32 = 110;
const MAX_JSON: usize = 1024 * 1024;

fn now() -> Result<i64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_secs()
        .try_into()?)
}

fn address() -> io::Result<SocketAddr> {
    SocketAddr::from_abstract_name(b"ysnp-management-monitor-v1")
}

// Abstract sockets have no filesystem ACLs. Verify both peers, including
// the server on the client side, before sending or accepting any data.
fn trusted(socket: &UnixStream, expected: u32) -> bool {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    rc == 0
        && len as usize == size_of::<libc::ucred>()
        && cred.uid == expected
        && cred.gid == expected
}

pub(super) fn dashboard() -> String {
    fn request() -> Result<String> {
        let socket = UnixStream::connect_addr(&address()?)?;
        if !trusted(&socket, UID) {
            return Err("untrusted monitor".into());
        }
        socket.set_read_timeout(Some(Duration::from_secs(2)))?;
        let mut data = String::new();
        socket
            .take((MAX_JSON + 1) as u64)
            .read_to_string(&mut data)?;
        if data.len() > MAX_JSON || !data.starts_with('{') || !data.ends_with('}') {
            return Err("invalid monitoring sample".into());
        }
        Ok(data)
    }
    request().unwrap_or_else(|_| DOWN.into())
}

fn valid_key(key: &[u8]) -> bool {
    (32..=128).contains(&key.len())
        && key
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(b))
}

// The supervisor also owns route activation. A slow preflight can delay a
// complete reply beyond the dashboard timeout. Discard that reply before
// issuing another command, particularly before verifying a scrape token.
struct Link {
    channel: UnixStream,
    pending: bool,
}
impl Link {
    fn receive(&mut self, timeout: i32) -> Result<Option<Vec<u8>>> {
        let mut fd = libc::pollfd {
            fd: self.channel.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let available = unsafe { libc::poll(&mut fd, 1, timeout) };
        if available < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error.into());
            }
        }
        if available <= 0 {
            return Ok(None);
        }
        let mut n = [0; 4];
        self.channel.read_exact(&mut n)?;
        let len = u32::from_be_bytes(n) as usize;
        if !(1..=3 * 1024 * 1024).contains(&len) {
            return Err("invalid sample".into());
        }
        let mut bytes = vec![0; len];
        self.channel.read_exact(&mut bytes)?;
        self.pending = false;
        Ok(Some(bytes))
    }

    fn exchange(&mut self, cmd: u8, timeout: i32) -> Result<Option<Vec<u8>>> {
        if self.pending && self.receive(0)?.is_none() {
            return Ok(None);
        }
        self.channel.write_all(&[cmd])?;
        self.pending = true;
        self.receive(timeout)
    }
}
static TELEMETRY: std::sync::OnceLock<Mutex<Option<Link>>> = std::sync::OnceLock::new();
fn query(cmd: u8) -> Result<Value> {
    let mut slot = TELEMETRY
        .get()
        .ok_or("offline")?
        .lock()
        .map_err(|_| "monitor unavailable")?;
    let mut link = slot.take().ok_or("monitor disconnected")?;
    let bytes = link.exchange(cmd, 1500)?;
    *slot = Some(link);
    drop(slot);
    Ok(serde_json::from_slice(&bytes.ok_or("monitor busy")?)?)
}
struct Auth {
    policy: Policy,
    expected: [u8; 32],
    managed: bool,
    required: bool,
    forbidden: bool,
}
impl Auth {
    fn new(settings: &Value, policy: Policy, mut token: Vec<u8>, scrape: bool) -> Option<Self> {
        let managed = TELEMETRY.get().is_some();
        let required = settings["metrics_token_required"] != false;
        let ok = if managed {
            scrape && settings["monitoring_enabled"] != false && valid_key(&token)
        } else {
            scrape
                && settings["monitoring_enabled"] == true
                && settings["metrics_allow_ids"].as_array().is_some_and(|ids| {
                    !ids.is_empty() && ids.iter().all(|v| v.as_i64().is_some_and(|id| id > 0))
                })
                && settings
                    .get("trusted_proxies")
                    .is_none_or(|v| v.as_array().is_some_and(Vec::is_empty))
                && valid_key(&token)
        };
        let expected = Sha256::digest(&token).into();
        token.fill(0);
        ok.then_some(Self {
            policy,
            expected,
            managed,
            required,
            forbidden: settings["blocked_response"] == "403",
        })
    }

    fn accepts(&self, raw: &[u8]) -> bool {
        let mut headers = [httparse::EMPTY_HEADER; 32];
        let mut req = httparse::Request::new(&mut headers);
        if !matches!(req.parse(raw), Ok(httparse::Status::Complete(n)) if n == raw.len())
            || req.method != Some("GET")
            || req.path != Some("/metrics")
        {
            return false;
        }
        let mut bearer = None;
        let mut host = false;
        let mut length = false;
        for h in req.headers {
            match h.name.to_ascii_lowercase().as_str() {
                "host" if !host && !h.value.is_empty() => host = true,
                "authorization" if bearer.is_none() => bearer = Some(h.value),
                "content-length" if !length && h.value == b"0" => length = true,
                "connection"
                    if (h.value.eq_ignore_ascii_case(b"close")
                        || h.value.eq_ignore_ascii_case(b"keep-alive")) =>
                {
                    ()
                }
                "host"
                | "authorization"
                | "content-length"
                | "transfer-encoding"
                | "upgrade"
                | "expect"
                | "proxy-authorization"
                | "connection" => return false,
                _ => (),
            }
        }
        if !host {
            return false;
        }
        let mut external = None;
        if self.managed {
            match query(b'K') {
                Ok(Value::Null) if !self.required => return true,
                Ok(Value::Null) => {}
                Ok(Value::String(h)) if h.len() == 64 => external = Some(h),
                _ => return false,
            }
        }
        let Some(value) = bearer else { return false };
        if !host
            || value.len() < 7
            || !value[..7].eq_ignore_ascii_case(b"Bearer ")
            || !valid_key(&value[7..])
        {
            return false;
        }
        let hash = Sha256::digest(&value[7..]);
        if let Some(h) = external {
            let hex = format!("{hash:x}");
            return bool::from(h.as_bytes().ct_eq(hex.as_bytes()));
        }
        bool::from(self.expected.ct_eq(&hash))
    }
}

struct Sample {
    available: bool,
    dashboard: String,
    metrics: String,
    at: Instant,
}
struct Sampler {
    rolling: window::Window,
    latest: Option<Arc<Sample>>,
}
impl Sampler {
    fn new(interval: i64) -> Self {
        Self {
            rolling: window::Window::new(interval),
            latest: None,
        }
    }
}
struct Monitor {
    native: bool,
    auth: Option<Auth>,
    certificates: Vec<Value>,
    sampler: Mutex<Sampler>,
}

const SAMPLE_SECONDS: u64 = 3;

impl Monitor {
    fn read(scrape: bool) -> Result<Option<Self>> {
        let dir = Path::new("/data");
        if !dir.try_exists()? {
            return Ok(None);
        }
        // Never silently fall back to the stored token if a mounted secret
        // was requested. External rotation is not available in the preview.
        let live = TELEMETRY.get().is_some();
        let scrape = scrape
            && (live
                || (std::env::var_os("YSNP_METRICS_TOKEN_FILE").is_none()
                    && matches!(std::fs::symlink_metadata("/run/secrets/metrics_token"),Err(e) if e.kind()==io::ErrorKind::NotFound)));
        isolation::landlock(&super::snapshot_files(dir)?)?;
        let (settings, policy, key, certificates) = ysnp::store::monitoring(dir)?;
        if settings["monitoring_enabled"] == false
            || (!live && settings["monitoring_enabled"] != true)
        {
            return Ok(None);
        }
        let auth = Auth::new(&settings, policy, key, scrape);
        let native = settings.get("native_metrics").is_none_or(|v| v == true);
        Ok(Some(Self {
            native,
            auth,
            certificates,
            sampler: Mutex::new(Sampler::new(
                settings["log_interval"].as_i64().unwrap_or(30),
            )),
        }))
    }

    fn sample(&self) -> Result<Arc<Sample>> {
        let mut cache = self.sampler.lock().map_err(|_| "monitor unavailable")?;
        if let Some(old) = cache.latest.as_ref() {
            let ttl = if TELEMETRY.get().is_none() || !old.available {
                1
            } else {
                SAMPLE_SECONDS
            };
            if old.at.elapsed() < Duration::from_secs(ttl) {
                return Ok(old.clone());
            }
        }
        let value = Arc::new(sample::collect(
            now()?,
            self.native,
            self.auth.is_some(),
            &self.certificates,
            &mut cache.rolling,
        ));
        cache.latest = Some(value.clone());
        Ok(value)
    }

    fn tick(&self, listening: bool) -> Result<bool> {
        let mut cache = self.sampler.lock().map_err(|_| "monitor unavailable")?;
        if cache
            .latest
            .as_ref()
            .is_some_and(|v| v.at.elapsed() < Duration::from_secs(SAMPLE_SECONDS))
        {
            // The notification may be newer than the cached response.
            return Ok(false);
        }
        // Release potentially large summaries as soon as they expire.
        cache.latest = None;
        let at = now()?;
        Ok(cache
            .rolling
            .baseline(at, sample::idle(self.native), listening))
    }

    fn scrape(&self, mut socket: TcpStream) -> Result<()> {
        let auth = self.auth.as_ref().ok_or("metrics disabled")?;
        let ip = socket.peer_addr()?.ip().to_canonical().to_string();
        socket.set_write_timeout(Some(Duration::from_secs(2)))?;
        let decision = auth.policy.check_metrics(&ip, now()?);
        if !auth.managed && decision != Decision::Allow {
            return Ok(());
        }
        let until = Instant::now() + Duration::from_secs(1);
        let mut buf = [0; 8192];
        let mut n = 0;
        loop {
            let time = until
                .checked_duration_since(Instant::now())
                .ok_or("request timeout")?;
            socket.set_read_timeout(Some(time))?;
            let count = socket.read(&mut buf[n..])?;
            if count == 0 {
                return Ok(());
            }
            n += count;
            if buf[(n - count).saturating_sub(3)..n]
                .windows(4)
                .any(|s| s == b"\r\n\r\n")
            {
                break;
            }
        }
        // The isolated metrics port does not expose a login or dashboard.
        // Query strings on the scrape endpoint are explicitly forbidden.
        let other_path = auth.managed
            && buf[..n].split(|c| *c == b' ').nth(1).is_some_and(|path| {
                path.starts_with(b"/") && path != b"/metrics" && !path.starts_with(b"/metrics?")
            });
        let scrape = buf[..n].starts_with(b"GET /metrics HTTP/");
        let valid = decision == Decision::Allow && auth.accepts(&buf[..n]);
        buf[..n].fill(0);
        if other_path {
            socket.write_all(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\nCache-Control: no-store\r\n\r\n")?;
            return Ok(());
        }
        if scrape
            && decision != Decision::Allow
            && ysnp::logbook::close_blocked(decision, auth.forbidden)
        {
            return Ok(());
        }
        if !valid {
            socket.write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\nCache-Control: no-store\r\n\r\n")?;
            return Ok(());
        }
        let value = self.sample()?;
        write!(
            socket,
            "HTTP/1.1 200 OK\r\nConnection: close\r\nCache-Control: no-store\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\nContent-Length: {}\r\n\r\n",
            value.metrics.len()
        )?;
        socket.write_all(value.metrics.as_bytes())?;
        Ok(())
    }
}

fn isolate() -> Result<()> {
    // This final ruleset also removes the snapshot grant. No key material,
    // database descriptors or administrative control sockets are retained.
    let mut sources = vec![];
    crate::sources(&mut sources);
    isolation::landlock(&sources)?;
    let hdr = [0x20080522u32, 0];
    let caps = [0u32; 6];
    unsafe {
        if libc::setgroups(0, std::ptr::null()) != 0
            || libc::setresgid(UID, UID, UID) != 0
            || libc::setresuid(UID, UID, UID) != 0
            || libc::syscall(libc::SYS_capset, hdr.as_ptr(), caps.as_ptr()) != 0
            || libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0
        {
            return Err("monitor isolation failed".into());
        }
    }
    drop(isolation::exec_gate()?);
    Ok(())
}

// The supervisor retains a read-only copy across monitor restarts. Coalesce
// accumulated hints before probing, leaving later arrivals for the next tick.
fn drain_activity(activity: &mut Option<UnixStream>) {
    if let Some(socket) = activity {
        match socket.read(&mut [0; 4096]) {
            Ok(0) => *activity = None,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => *activity = None,
            Ok(_) => {}
        }
    }
}

pub(super) fn serve(scrape: bool) -> Result<()> {
    let live = std::env::var("YSNP_LIVE").as_deref() == Ok("1");
    let mut activity = None;
    if live {
        if let Ok(value) = std::env::var("YSNP_TRAFFIC_FD")
            && let Ok(fd) = value.parse::<i32>()
            && fd > 2
            && unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0
        {
            // Only the supervisor supplies this inherited nonblocking socket.
            activity = Some(unsafe { UnixStream::from_raw_fd(fd) });
        }
        ysnp::logbook::report_denials(ysnp::logbook::denial_channel(
            ysnp::logbook::METRICS_DENIALS,
        )?)?;
        let channel = unsafe { UnixStream::from_raw_fd(0) };
        channel.set_read_timeout(Some(Duration::from_secs(2)))?;
        channel.set_write_timeout(Some(Duration::from_secs(1)))?;
        TELEMETRY
            .set(Mutex::new(Some(Link {
                channel,
                pending: false,
            })))
            .map_err(|_| "duplicate monitor")?;
    }
    let monitor = match Monitor::read(scrape) {
        Ok(v) => v.map(Arc::new),
        Err(_) => {
            eprintln!("Monitoring disabled: snapshot or monitoring policy unavailable");
            None
        }
    };
    let listener = if (live && scrape) || monitor.as_ref().is_some_and(|m| m.auth.is_some()) {
        let dual = live && std::env::var("NRG_IPV6").as_deref() != Ok("0");
        let address = match (live, dual) {
            (true, true) => "[::]:82",
            (true, false) => "0.0.0.0:82",
            _ => "0.0.0.0:8182",
        };
        Some(TcpListener::bind(address)?)
    } else {
        None
    };
    isolate()?;
    let local = UnixListener::bind_addr(&address()?)?;
    if let Some(tcp) = listener {
        let m = monitor.clone();
        // A slow scrape must never delay the admin console. One blocking
        // listener bounds memory use without spawning a thread per client.
        std::thread::Builder::new()
            .name("metrics".into())
            .spawn(move || {
                for socket in tcp.incoming().flatten() {
                    if let Some(m)=&m{let _=m.scrape(socket);}else{
                        let mut socket=socket;
                        let _=socket.set_write_timeout(Some(Duration::from_secs(1)));
                        let _=socket.set_read_timeout(Some(Duration::from_secs(1)));
                        let _=socket.read(&mut [0;4096]);
                        let _=socket.write_all(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\nCache-Control: no-store\r\n\r\n");
                    }
                }
            })?;
    } else if scrape {
        eprintln!(
            "Metrics listener disabled: monitoring, key and explicit network restrictions required"
        );
    }
    // Establish a baseline after startup. Once current, sleep until the
    // collector reports traffic or the console asks for a full sample.
    // A legacy or disconnected collector keeps the timed polling path.
    let mut due = Instant::now() + Duration::from_secs(SAMPLE_SECONDS);
    let mut pending = true;
    loop {
        let mut timeout = -1;
        let mut wake = -1;
        if live && let Some(m) = &monitor {
            if pending && due <= Instant::now() {
                drain_activity(&mut activity);
                let sampled = m.tick(activity.is_some()).unwrap_or(false);
                pending = !sampled || activity.is_none();
                due = Instant::now() + Duration::from_secs(SAMPLE_SECONDS);
            }
            if pending {
                timeout = due.saturating_duration_since(Instant::now()).as_millis() as i32 + 1;
            } else if let Some(socket) = &activity {
                wake = socket.as_raw_fd();
            }
        }
        let mut poll = [local.as_raw_fd(), wake].map(|fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        });
        let count = unsafe { libc::poll(poll.as_mut_ptr(), poll.len() as _, timeout) };
        if count < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error.into());
        }
        if poll[1].revents != 0 {
            pending = true;
        }
        if poll[0].revents == 0 {
            continue;
        }
        let (mut socket, _) = local.accept()?;
        if !trusted(&socket, CONSOLE)
            || socket
                .set_write_timeout(Some(Duration::from_secs(1)))
                .is_err()
        {
            continue;
        }
        let sample = monitor.as_ref().and_then(|m| m.sample().ok());
        let reply = match &sample {
            Some(data) => data.dashboard.as_str(),
            None if monitor.is_none() => DISABLED,
            None => DOWN,
        };
        let _ = socket.write_all(reply.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn traffic_hints_are_coalesced_and_disconnect_restores_polling() -> Result<()> {
        let (reader, mut writer) = UnixStream::pair()?;
        reader.set_nonblocking(true)?;
        let mut activity = Some(reader);
        drain_activity(&mut activity);
        writer.write_all(b"TTTT")?;
        drain_activity(&mut activity);
        assert_eq!(
            activity
                .as_mut()
                .unwrap()
                .read(&mut [0])
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        drop(writer);
        drain_activity(&mut activity);
        assert!(activity.is_none());
        Ok(())
    }

    #[test]
    fn delayed_telemetry_never_becomes_a_later_token_reply() -> Result<()> {
        let (channel, mut peer) = UnixStream::pair()?;
        let mut link = Link {
            channel,
            pending: false,
        };
        let mut command = [0];
        assert!(link.exchange(b'S', 0)?.is_none());
        peer.read_exact(&mut command)?;
        assert_eq!(command[0], b'S');
        assert!(link.exchange(b'K', 0)?.is_none());
        ysnp::console::send(&mut peer, b"stale")?;
        assert!(link.exchange(b'K', 0)?.is_none());
        peer.read_exact(&mut command)?;
        assert_eq!(command[0], b'K');
        ysnp::console::send(&mut peer, b"expired")?;
        ysnp::console::send(&mut peer, b"current")?;
        assert_eq!(link.exchange(b'K', 1000)?.as_deref(), Some(&b"current"[..]));
        assert!(!link.pending);
        Ok(())
    }

    fn auth(settings: &Value, key: &[u8], opt_in: bool) -> Option<Auth> {
        let lists = [json!({"type":"ip","id":9,"name":"local","entries":["127.0.0.1"]})];
        let policy = Policy::compile(settings, None, "admin", &lists, &[]).ok()?;
        Auth::new(settings, policy, key.to_vec(), opt_in)
    }

    #[test]
    fn metrics_require_opt_in_saved_network_policy_and_token() {
        let settings = json!({"monitoring_enabled":true,"metrics_allow_ids":[9]});
        let key = [b'X'; 43];
        assert!(auth(&settings, &key, false).is_none());
        for v in [
            json!({}),
            json!({"monitoring_enabled":false,"metrics_allow_ids":[9]}),
            json!({"monitoring_enabled":true,"metrics_allow_ids":[]}),
            json!({"monitoring_enabled":true,"metrics_allow_ids":[9],"trusted_proxies":["127.0.0.1"]}),
        ] {
            assert!(auth(&v, &key, true).is_none());
        }
        assert!(auth(&settings, b"invalid", true).is_none());
        let access = auth(&settings, &key, true).unwrap();
        assert_eq!(
            access.policy.check_metrics("127.0.0.1", 100),
            Decision::Allow
        );
        assert_ne!(
            access.policy.check_metrics("127.0.0.2", 100),
            Decision::Allow
        );
        let token = std::str::from_utf8(&key).unwrap();
        let raw = format!(
            "GET /metrics HTTP/1.1\r\nHost: local\r\nAuthorization: Bearer {token}\r\n\r\n"
        );
        assert!(access.accepts(raw.as_bytes()));
        assert!(access.accepts(raw.replace("Bearer", "bearer").as_bytes()));
        for invalid in [
            raw.replace("GET", "HEAD"),
            raw.replace("/metrics", "/metrics?query"),
            raw.replace(token, &token.to_ascii_lowercase()),
            raw.replace("Bearer ", "Basic "),
            raw.replace("Host: local", "Host: local\r\nTransfer-Encoding: chunked"),
            raw.replace("Host: local", "Host: local\r\nContent-Length: 1"),
            raw.replace("Host: local", "Host: local\r\nAuthorization: wrong"),
            raw.replace("Host: local", "Host: local\r\nHost: another"),
            raw.replace("Authorization", "X-Forwarded-Authorization"),
            format!("{raw}{raw}"),
        ] {
            assert!(!access.accepts(invalid.as_bytes()));
        }
    }

    #[test]
    fn listener_uses_peer_ip_and_caches_one_response() -> Result<()> {
        let monitor = Monitor {
            native: false,
            auth: auth(
                &json!({"monitoring_enabled":true,"metrics_allow_ids":[9]}),
                &[b'X'; 43],
                true,
            ),
            certificates: vec![],
            sampler: Mutex::new(Sampler {
                rolling: window::Window::new(30),
                latest: Some(Arc::new(Sample {
                    available: true,
                    dashboard: "{}".into(),
                    metrics: "angie_up 1\n".into(),
                    at: Instant::now(),
                })),
            }),
        };
        let listener = TcpListener::bind("127.0.0.1:0")?;
        for valid in [false, true] {
            let mut socket = TcpStream::connect(listener.local_addr()?)?;
            let key = if valid {
                "X".repeat(43)
            } else {
                "Y".repeat(43)
            };
            write!(
                socket,
                "GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {key}\r\n\r\n"
            )?;
            monitor.scrape(listener.accept()?.0)?;
            let mut response = String::new();
            socket.read_to_string(&mut response)?;
            assert_eq!(response.starts_with("HTTP/1.1 200 "), valid);
            assert_eq!(response.contains("angie_up 1"), valid);
            assert!(!response.contains(&key));
        }
        Ok(())
    }
}

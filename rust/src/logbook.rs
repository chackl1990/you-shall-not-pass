//! Recent access events live in tmpfs, separate from the durable hourly totals.
use crate::Result;
use serde_json::Value;
use std::{
    fs::File,
    io::{ErrorKind, Read},
    os::unix::fs::OpenOptionsExt,
};
pub const EVENTS: &str = "/run/ysnp-jobs/http.log";
pub const MAX_BYTES: u64 = 4 * 1024 * 1024;
pub fn recent_http() -> Result<Vec<Value>> {
    let mut out = Vec::new();
    visit_recent(|row| {
        out.push(row);
        Ok(true)
    })?;
    Ok(out)
}
fn visit_recent(mut visit: impl FnMut(Value) -> Result<bool>) -> Result<()> {
    let file = match File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(EVENTS)
    {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if !file.metadata()?.is_file() {
        return Err("invalid log".into());
    }
    let mut data = Vec::new();
    file.take(MAX_BYTES).read_to_end(&mut data)?;
    for line in data.rsplit(|b| *b == b'\n') {
        if !line.is_empty()
            && line.len() <= 4096
            && let Ok(row) = serde_json::from_slice::<Value>(line)
            && row.is_object()
            && !visit(row)?
        {
            break;
        }
    }
    Ok(())
}

// Events go to an isolated local consumer. Sending cannot stall admission
// when monitoring is busy or disabled. Only projected stream data is sent.
pub fn stream(msg: &Value) {
    // Keep an unconnected sender. send_to resolves the current socket
    // even after an independent collector restart.
    static SENDER: std::sync::OnceLock<UnixDatagram> = std::sync::OnceLock::new();
    if SENDER.get().is_none()
        && let Ok(socket) = UnixDatagram::unbound()
        && socket.set_nonblocking(true).is_ok()
    {
        let _ = SENDER.set(socket);
    }
    if let Some(sender) = SENDER.get()
        && let Ok(data) = serde_json::to_vec(msg)
        && data.len() <= 2048
    {
        let _ = sender.send_to(&data, STREAM_SOCKET);
    }
}
const STREAM_SOCKET: &str = "/run/ysnp-members/streams.sock";
const HTTP_SOCKET: &str = "/opt/angie/run/config/events.sock";
const SIGNAL: &str = "/run/ysnp-jobs/flush";
pub const ADMIN_DENIALS: &str = "/run/ysnp-jobs/admin-denials";
pub const METRICS_DENIALS: &str = "/run/ysnp-jobs/metrics-denials";
use std::os::unix::net::UnixDatagram;
static DENIALS: std::sync::OnceLock<UnixDatagram> = std::sync::OnceLock::new();

/// Only the launcher can reach the private directory. After dropping
/// privileges the listener retains a connected, nonblocking sender.
pub fn denial_channel(path: &str) -> Result<UnixDatagram> {
    let socket = UnixDatagram::unbound()?;
    socket.connect(path)?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}
pub fn report_denials(socket: UnixDatagram) -> Result<()> {
    socket.peer_addr()?;
    DENIALS
        .set(socket)
        .map_err(|_| "duplicate event channel".into())
}

/// Only policy blocks use the configured 444/403 response. A missing
/// credential or metrics allow-list miss is an ordinary 403.
pub fn close_blocked(decision: crate::access::Decision, forbidden: bool) -> bool {
    use crate::access::{Decision::Deny, Reason};
    let reason = match decision {
        Deny(Reason::GlobalBlock) => b'G',
        Deny(Reason::HardLock) => b'H',
        _ => return false,
    };
    if let Some(socket) = DENIALS.get() {
        let _ = socket.send(&[u8::from(forbidden), reason]);
    }
    !forbidden
}
pub const METRICS: &str = "/run/ysnp-jobs/counters.json";
mod archive;
pub fn prepare_storage() -> Result<()> {
    archive::directory(std::path::Path::new(archive::ROOT), true)
}
mod config;
mod diagnostic;
mod receiver;
mod search;
pub mod victoria;
mod view;
pub use config::directives;
pub(crate) use receiver::retention;
pub use receiver::serve;
pub use view::{Position, Query, activity, history, overview_state};
pub fn reason(decision: crate::access::Decision) -> &'static str {
    use crate::access::{Decision::Deny, Reason::*};
    match decision {
        Deny(GlobalBlock) => "global_block",
        Deny(HardLock) => "hard_lock",
        Deny(DenyList) => "deny_list",
        Deny(DefaultDeny) => "default_deny",
        Deny(CloudflareRequired) => "cloudflare_required",
        Deny(SourceUnavailable) => "source_unavailable",
        _ => "",
    }
}
/// Process messages are selected from a closed vocabulary. Never forward a
/// binary's stderr, the content of an ACME error, or arbitrary request fields.
#[repr(u8)]
#[derive(Clone, Copy)]
pub enum Notice {
    Ready = b'M',
    Public = b'P',
    Relay = b'R',
    Routes = b'C',
    Engine = b'E',
    Update = b'U',
    Audit = b'A',
}
pub fn wake() {
    notice(Notice::Routes);
}
pub fn notice(event: Notice) {
    if let Ok(s) = std::os::unix::net::UnixDatagram::unbound()
        && s.set_nonblocking(true).is_ok()
    {
        let _ = s.send_to(&[event as u8], SIGNAL);
    }
}
pub fn counters() -> Value {
    let read = || -> Result<Value> {
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(METRICS)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.len() > 2 * 1024 * 1024 {
            return Err("no metrics".into());
        }
        // Snapshots are atomically replaced. Decode from the same bounded
        // file without paying the per-byte reader overhead of from_reader.
        let mut bytes = Vec::with_capacity(meta.len() as usize);
        file.take(meta.len()).read_to_end(&mut bytes)?;
        Ok(serde_json::from_slice(&bytes)?)
    };
    read().unwrap_or(Value::Null)
}
pub(super) fn day(at: i64) -> Result<String> {
    let d = time::OffsetDateTime::from_unix_timestamp(at)?;
    Ok(format!(
        "{:04}-{:02}-{:02}",
        d.year(),
        u8::from(d.month()),
        d.day()
    ))
}
pub fn stamp(at: i64) -> Result<String> {
    let d = time::OffsetDateTime::from_unix_timestamp(at)?;
    Ok(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        d.year(),
        u8::from(d.month()),
        d.day(),
        d.hour(),
        d.minute(),
        d.second()
    ))
}

// Most records in a batch share the same UTC second.
#[derive(Default)]
struct Timestamp {
    at: Option<i64>,
    text: String,
}
impl Timestamp {
    fn get(&mut self, at: i64) -> Result<&str> {
        if self.at != Some(at) {
            self.text = stamp(at)?;
            self.at = Some(at);
        }
        Ok(&self.text)
    }
}

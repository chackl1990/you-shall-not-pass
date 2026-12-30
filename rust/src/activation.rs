//! Two phase handoff for a live route change. The sender holds an IMMEDIATE
//! transaction while the supervisor renders and validates its projection.
//! A dropped connection before acknowledgement cancels publication.
use crate::{
    Result,
    store::{self, Secrets},
};
use rusqlite::Connection;
use std::{
    io::{Read, Write},
    net::Shutdown,
    os::unix::net::UnixStream,
    path::Path,
    time::Duration,
};
pub fn version() -> serde_json::Value {
    use std::{fs::OpenOptions, os::unix::fs::OpenOptionsExt};
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open("/run/ysnp-jobs/update.json")
        .ok()
        .and_then(|f| serde_json::from_reader(f.take(4096)).ok())
        .unwrap_or(serde_json::Value::Null)
}
pub const APPLY: &str = "/run/ysnp-jobs/apply";
pub const MAX_SNAPSHOT: u64 = 96 * 1024 * 1024;
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum Update {
    None,
    Services,
    Streams,
    All,
}

impl From<bool> for Update {
    fn from(change: bool) -> Self {
        if change { Self::All } else { Self::None }
    }
}

pub struct Prepared(Option<UnixStream>, Update);

impl Prepared {
    pub fn begin(dir: &Path, db: &Connection, key: &Secrets, change: Update) -> Result<Self> {
        // Standalone, offline tools never contact a different installation.
        if change == Update::None || dir != Path::new("/data") {
            return Ok(Self(None, change));
        }
        let mut view = store::gateway_from(db, key)?;
        view.stream_edit = change == Update::Streams;
        let mut channel = UnixStream::connect(APPLY)?;
        let timeout = Some(Duration::from_secs(50));
        channel.set_read_timeout(timeout)?;
        channel.set_write_timeout(timeout)?;
        let mut writer = std::io::BufWriter::with_capacity(32 * 1024, &channel);
        serde_json::to_writer(&mut writer, &view)?;
        writer.write_all(b"\n")?;
        writer.flush()?;
        drop(writer);
        let mut code = [0];
        channel.read_exact(&mut code)?;
        if code != [b'V'] {
            return Err("Angie rejected the proposed configuration".into());
        }
        Ok(Self(Some(channel), change))
    }

    pub fn finish(self, committed: bool) {
        if let Some(mut channel) = self.0 {
            // The caller must not reverse the already committed database or
            // keypair if PID 1 fails after acknowledging the validation.
            let mut answer = [0];
            // Old supervisors consume only the initial commit byte and
            // perform a full refresh. Services do not change console accounts
            // or monitoring settings. Changed files still pass angie -t.
            let reply: &[u8] = match (committed, self.1) {
                (false, _) => b"X",
                (true, Update::Services | Update::Streams) => b"AS",
                _ => b"A",
            };
            if channel.write_all(reply).is_err()
                || channel.shutdown(Shutdown::Write).is_err()
                || channel.read_exact(&mut answer).is_err()
                || answer != [b'K']
            {
                eprintln!("Activation interrupted. Supervisor recovery required.");
            }
        }
    }
}

/// A one-byte request on the private root socket never contains an executable
/// or a path. The supervisor independently checks the pending operation.
pub fn restart(operation: u8) -> Result<()> {
    if !matches!(operation, b'D' | b'R' | b'U' | b'N') {
        return Err("unsupported restart".into());
    }
    request(&[operation])
}
pub fn refresh_profile(dir: &Path) -> Result<()> {
    if dir == Path::new("/data") {
        request(b"P")?;
    }
    Ok(())
}
pub fn clear_leases(dir: &Path, id: i64) -> Result<()> {
    if id <= 0 {
        return Err("invalid stream".into());
    }
    if dir == Path::new("/data") {
        let mut command = [b'G'; 9];
        command[1..].copy_from_slice(&id.to_be_bytes());
        request(&command)?;
    }
    Ok(())
}
fn request(command: &[u8]) -> Result<()> {
    let mut channel = UnixStream::connect(APPLY)?;
    channel.set_read_timeout(Some(Duration::from_secs(90)))?;
    channel.set_write_timeout(Some(Duration::from_secs(2)))?;
    channel.write_all(command)?;
    channel.shutdown(Shutdown::Write)?;
    let mut answer = [0];
    channel.read_exact(&mut answer)?;
    if answer != [b'K'] {
        return Err("supervisor declined the request".into());
    }
    Ok(())
}

//! Recent access events live in tmpfs, separate from the durable hourly totals.
use crate::Result;
use serde_json::Value;
use std::{
    fs::File,
    io::{BufRead, BufReader, ErrorKind, Read},
    os::unix::fs::OpenOptionsExt,
};
pub const EVENTS: &str = "/run/ysnp-jobs/http.log";
pub const MAX_BYTES: u64 = 4 * 1024 * 1024;
pub fn recent_http() -> Result<Vec<Value>> {
    let file = match File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(EVENTS)
    {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(e.into()),
    };
    if !file.metadata()?.is_file() {
        return Err("invalid log".into());
    }
    let mut out = Vec::new();
    for line in BufReader::new(file.take(MAX_BYTES)).lines() {
        let line = line?;
        if line.len() <= 4096
            && let Ok(v) = serde_json::from_str::<Value>(&line)
            && v.is_object()
        {
            out.push(v);
        }
    }
    out.reverse();
    Ok(out)
}

// Events go to an isolated local consumer. Sending cannot stall admission
// when monitoring is busy or disabled. Only projected stream data is sent.
pub fn stream(msg: &Value) {
    use std::os::{
        linux::net::SocketAddrExt,
        unix::net::{SocketAddr, UnixDatagram},
    };
    let Ok(data) = serde_json::to_vec(msg) else {
        return;
    };
    if data.len() > 2048 {
        return;
    }
    let Ok(destination) = SocketAddr::from_abstract_name(b"ysnp-management-stream-events-v1")
    else {
        return;
    };
    let Ok(socket) = UnixDatagram::unbound() else {
        return;
    };
    if socket.set_nonblocking(true).is_ok() && socket.connect_addr(&destination).is_ok() {
        let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = size_of::<libc::ucred>() as libc::socklen_t;
        use std::os::fd::AsRawFd;
        if unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut peer as *mut libc::ucred).cast(),
                &mut len,
            )
        } == 0
            && peer.uid == 0
            && peer.pid > 1
        {
            let _ = socket.send(&data);
        }
    }
}

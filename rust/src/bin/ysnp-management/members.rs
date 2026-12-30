//! Only the gateway can reach this socket. The public SCGI renderer has
//! neither a descriptor nor traversal permission on the private mount.
use serde_json::Value;
use std::{
    fs::{self, File, Permissions},
    io::{Read, Write},
    net::Shutdown,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::{MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::Path,
    time::Duration,
};
use ysnp::{
    Result,
    management::member::{Job, Service},
    store::managed::Lease,
};
const ENDPOINT: &str = "/run/ysnp-members/member.sock";

pub(super) fn peer(channel: &UnixStream, uid: u32) -> Result<()> {
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            channel.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut len,
        )
    } != 0
        || len as usize != size_of::<libc::ucred>()
        || credentials.uid != uid
        || credentials.gid != uid
        || credentials.pid <= 1
    {
        return Err("untrusted session channel".into());
    }
    channel.set_read_timeout(Some(Duration::from_secs(3)))?;
    channel.set_write_timeout(Some(Duration::from_secs(3)))?;
    Ok(())
}
pub fn request(job: Job) -> Result<Value> {
    let mut channel = UnixStream::connect(ENDPOINT)?;
    peer(&channel, 0)?;
    // A password change verifies the old password and hashes the new one.
    // Leave room for both operations and SQLite's busy timeout, within the
    // renderer's 30 s deadline. Other calls retain the short IPC timeout.
    if matches!(job, Job::Credential { .. }) {
        channel.set_read_timeout(Some(Duration::from_secs(20)))?;
    }
    let mut input = serde_json::to_vec(&job)?;
    if input.len() > 8192 {
        return Err("oversized member request".into());
    }
    channel.write_all(&input)?;
    input.fill(0);
    channel.shutdown(Shutdown::Write)?;
    let mut raw = Vec::new();
    channel.take(4 * 1024 * 1024 + 1).read_to_end(&mut raw)?;
    if raw.len() > 4 * 1024 * 1024 {
        return Err("oversized member response".into());
    }
    serde_json::from_slice(&raw).map_err(|_| "member operation unavailable".into())
}

pub fn serve() -> Result<()> {
    let data = Path::new("/data");
    let fd = std::env::args()
        .nth(2)
        .ok_or("missing installation descriptor")?
        .parse::<i32>()?;
    if fd < 3 || unsafe { libc::geteuid() != 0 || libc::fcntl(fd, libc::F_GETFD) < 0 } {
        return Err("private session service required".into());
    }
    let lease = Lease::from_file(data, unsafe { File::from_raw_fd(fd) })?;
    let dir = fs::symlink_metadata("/run/ysnp-members")?;
    if !dir.is_dir() || dir.uid() != 0 || dir.gid() != 111 || dir.mode() & 0o7777 != 0o2710 {
        return Err("unsafe session socket directory".into());
    }
    unsafe {
        libc::umask(0o077);
    }
    let socket = UnixListener::bind(ENDPOINT)?;
    fs::set_permissions(ENDPOINT, Permissions::from_mode(0o660))?;
    let mut files = ysnp::isolation::database()?;
    files.push((ysnp::feeds::DIRECTORY, 4));
    ysnp::isolation::landlock(&files)?;
    drop(ysnp::isolation::exec_gate()?);
    let mut service = Service::default();
    for stream in socket.incoming() {
        let mut channel = stream?;
        let _ = (|| -> Result<()> {
            peer(&channel, 111)?;
            let mut raw = Vec::new();
            (&channel).take(8193).read_to_end(&mut raw)?;
            if raw.len() > 8192 {
                return Err("message too large".into());
            }
            let job = serde_json::from_slice(&raw)?;
            raw.fill(0);
            let result = service.execute(data, &lease, job)?;
            let mut writer = std::io::BufWriter::new(&mut channel);
            serde_json::to_writer(&mut writer, &result)?;
            writer.flush()?;
            Ok(())
        })();
    }
    Err("member service stopped".into())
}

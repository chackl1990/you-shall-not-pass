//! Separate application and management renderers. Only the dedicated
//! console instance inherits only the Angie auth listener in live mode. Neither process can open a socket.
#[path = "ysnp-public/console.rs"]
mod console;
#[path = "ysnp-public/pending.rs"]
mod pending;
#[path = "ysnp-public/render.rs"]
mod render;
#[path = "ysnp-public/request.rs"]
mod request;
#[path = "ysnp-public/signin.rs"]
mod signin;
use pending::Pending;
use request::{Incoming, Request};
use serde_json::Value as V;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    os::{
        fd::FromRawFd,
        unix::net::{UnixListener, UnixStream},
    },
    time::Duration,
};
use ysnp::{Result, isolation};
use zeroize::Zeroizing;

fn session_name(scope: &str) -> String {
    format!(
        "__Host-s_{}",
        &format!("{:x}", Sha256::digest(scope.as_bytes()))[..12]
    )
}
fn local_path(value: &str, prefix: &str) -> Option<String> {
    match value {
        "/" => Some("/".into()),
        "/_gate/login" | "/_gate/change" | "/_gate/verify" | "/_gate/account" | "/_gate/stream" => {
            Some(value.replacen("/_gate/", prefix, 1))
        }
        _ => None,
    }
}
fn decide(request: &Request, channel: &mut UnixStream) -> Result<V> {
    let bytes = serde_json::to_vec(&request.data)?;
    if bytes.len() > 48 * 1024 {
        return Err("oversized portal request".into());
    }
    channel.write_all(&(bytes.len() as u32).to_be_bytes())?;
    channel.write_all(&bytes)?;
    let mut length = [0; 4];
    channel.read_exact(&mut length)?;
    let size = u32::from_be_bytes(length) as usize;
    if !(1..=256 * 1024).contains(&size) {
        return Err("invalid portal response".into());
    }
    let mut bytes = vec![0; size];
    channel.read_exact(&mut bytes)?;
    Ok(serde_json::from_slice(&bytes)?)
}
const SECURITY: &str = "cache-control: no-store\r\nreferrer-policy: same-origin\r\nx-content-type-options: nosniff\r\nx-frame-options: DENY\r\ncontent-security-policy: default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'\r\n";
fn response(req: &Request, decision: &V) -> Option<String> {
    let [status, headers, result] = decision.as_array()?.as_slice() else {
        return None;
    };
    let mut status = status.as_u64()?;
    if !matches!(
        status,
        200 | 204 | 303 | 400 | 401 | 403 | 405 | 422 | 429 | 503
    ) {
        return None;
    }
    let mut extra = String::new();
    for (name, values) in headers.as_object()? {
        for value in values
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or(std::slice::from_ref(values))
        {
            let v = value.as_str()?;
            if v.chars().any(char::is_control) {
                return None;
            }
            match name.as_str() {
                "location" if status == 303 => {
                    extra.push_str(&format!("location: {}\r\n", local_path(v, req.prefix)?))
                }
                "retry-after" if !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit()) => {
                    extra.push_str(&format!("retry-after: {v}\r\n"))
                }
                "set-cookie"
                    if req.asset.is_none()
                        && v.starts_with(&format!("{}=", session_name(&req.data["scope"]))) =>
                {
                    extra.push_str(&format!("set-cookie: {v}\r\n"))
                }
                "x-gate-block"
                    if status == 403
                        && matches!(
                            v,
                            "global_block"
                                | "deny_list"
                                | "hard_lock"
                                | "cloudflare_required"
                                | "default_deny"
                        ) =>
                {
                    if req.blocks {
                        status = 460;
                        extra.push_str(&format!("x-gate-block: {v}\r\n"));
                    }
                }
                _ => return None,
            }
        }
    }
    if let Some(cookie) = &req.csrf_cookie {
        extra.push_str(&format!("set-cookie: {cookie}\r\n"));
    }
    let body = if let Some(asset) = req.asset {
        if status == 200 {
            extra.push_str(if asset.ends_with(".css") {
                "content-type: text/css\r\n"
            } else {
                "content-type: text/javascript\r\n"
            });
            render::asset(asset)?.to_owned()
        } else {
            String::new()
        }
    } else if status == 200 && result.get("page").is_some() {
        extra.push_str("content-type: text/html; charset=utf-8\r\n");
        render::page(req, result)?
    } else if let Some(data) = result.get("data") {
        extra.push_str("content-type: application/json\r\n");
        data.to_string()
    } else if result.is_null() {
        String::new()
    } else {
        return None;
    };
    Some(format!(
        "Status: {status}\r\nContent-Length: {}\r\n{SECURITY}{extra}\r\n{}",
        body.len(),
        if req.head { "" } else { &body }
    ))
}
fn reject(client: &mut UnixStream, status: u16) {
    let _ = write!(
        client,
        "Status: {status}\r\nContent-Length: 0\r\n{SECURITY}\r\n"
    );
}

fn serve(mut client: UnixStream, channel: &mut UnixStream, pending: &Pending) -> Result<()> {
    let (request, id) = match request::parse(&mut client) {
        Some(Incoming::Form(request, id)) => (request, id),
        Some(Incoming::Reply(id)) => {
            if let Some(answer) = pending.take(&id) {
                let _ = client.write_all(&answer);
            } else {
                reject(&mut client, 503);
            }
            return Ok(());
        }
        None => {
            reject(&mut client, 403);
            return Ok(());
        }
    };
    let decision = decide(&request, channel).ok();
    let Some(answer) = decision.as_ref().and_then(|d| response(&request, d)) else {
        // Never reuse a damaged channel or replay a submitted credential.
        reject(&mut client, 503);
        return Err("private portal channel failed".into());
    };
    // A public form can return HTTP 200 with a fresh encrypted form on
    // denial. Tell Angie to delay that form as well as a plain rejection.
    let failed = request.data.contains_key("_sealed")
        && decision.as_ref().is_some_and(|d| {
            d[0] == 403
                || d[0] == 401
                || d[2]["flags"]
                    .as_str()
                    .is_some_and(|flags| flags.contains('e'))
        });
    if failed {
        pending.insert(&id, Zeroizing::new(answer.into_bytes()));
        reject(&mut client, 470);
    } else {
        let _ = client.write_all(answer.as_bytes());
    }
    Ok(())
}

fn inherited(fd: i32, listener: bool) -> Result<()> {
    for (opt, want) in [
        (libc::SO_TYPE, libc::SOCK_STREAM),
        (libc::SO_DOMAIN, libc::AF_UNIX),
        (libc::SO_ACCEPTCONN, i32::from(listener)),
    ] {
        let mut got = 0i32;
        let mut size = size_of::<i32>() as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                opt,
                (&mut got as *mut i32).cast(),
                &mut size,
            )
        } != 0
            || got != want
        {
            return Err("private portal descriptors required".into());
        }
    }
    Ok(())
}

fn sandbox() -> Result<()> {
    // All workers inherited Landlock. Public needs no executable mappings.
    // Once every thread has started, remove permission to create new
    // threads, sockets, processes or file handles from the entire group.
    #[cfg(target_arch = "x86_64")]
    const ARCH: u32 = 0xc000003e;
    #[cfg(target_arch = "aarch64")]
    const ARCH: u32 = 0xc00000b7;
    let cmd = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
    let mut rules = vec![
        cmd(0x20, 0, 0, 4),
        cmd(0x15, 1, 0, ARCH),
        cmd(6, 0, 0, libc::SECCOMP_RET_KILL_PROCESS),
        cmd(0x20, 0, 0, 0),
        // mmap is needed for allocation. Check the protection argument
        // and reject any executable mapping. mprotect and exec are absent
        // from the allow-list, as is installation of additional filters.
        cmd(0x15, 0, 4, libc::SYS_mmap as u32),
        cmd(0x20, 0, 0, 32),
        cmd(0x45, 0, 1, libc::PROT_EXEC as u32),
        cmd(6, 0, 0, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32),
        cmd(6, 0, 0, libc::SECCOMP_RET_ALLOW),
    ];
    for nr in [
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_writev,
        libc::SYS_recvfrom,
        libc::SYS_sendto,
        libc::SYS_close,
        libc::SYS_accept,
        libc::SYS_accept4,
        libc::SYS_setsockopt,
        libc::SYS_getsockopt,
        libc::SYS_brk,
        libc::SYS_munmap,
        libc::SYS_madvise,
        libc::SYS_mremap,
        libc::SYS_futex,
        libc::SYS_clock_gettime,
        libc::SYS_rt_sigreturn,
        libc::SYS_sigaltstack,
        libc::SYS_getrandom,
        libc::SYS_exit,
        libc::SYS_exit_group,
        libc::SYS_getpid,
        libc::SYS_gettid,
    ] {
        rules.push(cmd(0x15, 0, 1, nr as u32));
        rules.push(cmd(6, 0, 0, libc::SECCOMP_RET_ALLOW));
    }
    rules.push(cmd(6, 0, 0, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32));
    let program = libc::sock_fprog {
        len: rules.len().try_into()?,
        filter: rules.as_mut_ptr(),
    };
    if unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            libc::SECCOMP_FILTER_FLAG_TSYNC,
            &program,
        )
    } != 0
    {
        return Err("cannot restrict portal".into());
    }
    Ok(())
}
fn main() -> Result<()> {
    match std::env::args().skip(1).collect::<Vec<_>>().as_slice() {
        [] => (),
        [role, port] if role == "console" && matches!(port.as_str(), "auth" | "8181") => {
            return console::serve(port == "auth");
        }
        _ => return Err("invalid Public service".into()),
    }
    let count = ysnp::public_workers()?;
    inherited(3, true)?;
    for fd in 4..4 + count as i32 {
        inherited(fd, false)?;
    }
    // The launcher supplies an unprivileged user distinct from Angie.
    if unsafe { libc::geteuid() } < 101
        || unsafe { libc::syscall(libc::SYS_close_range, 4u32 + count as u32, u32::MAX, 0u32) } != 0
    {
        return Err("insufficient portal isolation".into());
    }
    use std::sync::{Arc, Barrier};
    let listener = Arc::new(unsafe { UnixListener::from_raw_fd(3) });
    let mut channels = Vec::with_capacity(count);
    for fd in 4..4 + count as i32 {
        let channel = unsafe { UnixStream::from_raw_fd(fd) };
        channel.peer_addr()?;
        channel.set_read_timeout(Some(Duration::from_secs(30)))?;
        channel.set_write_timeout(Some(Duration::from_secs(5)))?;
        channels.push(channel);
    }
    // Complete per-thread inheritance before synchronizing the stricter
    // allow-list. No worker can serve a client during initialization.
    isolation::landlock(&[])?;
    let pending = Arc::new(Pending::default());
    let barrier = Arc::new(Barrier::new(count));
    let first = channels.remove(0);
    for channel in channels {
        let listener = Arc::clone(&listener);
        let barrier = Arc::clone(&barrier);
        let pending = Arc::clone(&pending);
        std::thread::Builder::new()
            .stack_size(768 * 1024)
            .spawn(move || {
                barrier.wait();
                barrier.wait();
                if worker(&listener, channel, &pending).is_err() {
                    // A failed private channel terminates the renderer. The
                    // supervisor detects the hangup and rebuilds the group.
                    unsafe { libc::_exit(1) }
                }
            })?;
    }
    barrier.wait();
    sandbox()?;
    barrier.wait();
    worker(&listener, first, &pending)
}

fn worker(listener: &UnixListener, mut channel: UnixStream, pending: &Pending) -> Result<()> {
    channel.write_all(b"P")?;
    loop {
        let (client, _) = listener.accept()?;
        let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of_val(&peer) as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                std::os::fd::AsRawFd::as_raw_fd(&client),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut peer as *mut libc::ucred).cast(),
                &mut len,
            )
        } != 0
            || peer.uid != 100
        {
            continue;
        }
        let limit = Some(Duration::from_secs(5));
        if client.set_read_timeout(limit).is_ok() && client.set_write_timeout(limit).is_ok() {
            serve(client, &mut channel, pending)?;
        }
    }
}

#[cfg(test)]
#[path = "ysnp-public/tests.rs"]
mod tests;

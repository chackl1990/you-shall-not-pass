//! For preview TLS and authenticated API requests, relay anonymous slot
//! numbers to Angie's private delay endpoint without tying up a login worker.
//! No request fields, response data or slot numbers go to the HTTP endpoint.
use std::{io, os::unix::net::UnixStream, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    task::JoinSet,
    time::timeout,
};
use ysnp::throttle::{CANCEL, DIRECT_SLOTS};

async fn release() -> io::Result<()> {
    let mut socket = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, 19081)).await?;
    socket
        .write_all(b"GET /login-delay HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await?;
    let mut status = [0; 13];
    socket.read_exact(&mut status).await?;
    if &status != b"HTTP/1.1 204 " {
        return Err(io::Error::other("unexpected delay response"));
    }
    Ok(())
}

async fn relay(link: UnixStream) -> io::Result<()> {
    let mut link = tokio::net::UnixStream::from_std(link)?;
    let mut active = JoinSet::new();
    loop {
        tokio::select! {
            slot = link.read_u8(), if active.len() < DIRECT_SLOTS => {
                let slot = slot?;
                if slot as usize >= DIRECT_SLOTS {
                    return Err(io::Error::other("invalid reply slot"));
                }
                active.spawn(async move {
                    match timeout(Duration::from_secs(10), release()).await {
                        Ok(Ok(())) => slot,
                        _ => slot | CANCEL,
                    }
                });
            }
            Some(result) = active.join_next(), if !active.is_empty() => {
                link.write_u8(result?).await?;
            }
        }
    }
}

pub(super) fn start(link: UnixStream) -> io::Result<()> {
    link.set_nonblocking(true)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    std::thread::Builder::new()
        .name("console-delay".into())
        .spawn(move || {
            if runtime.block_on(relay(link)).is_err() {
                eprintln!("Public delay channel closed.");
                unsafe { libc::_exit(1) }
            }
        })?;
    Ok(())
}

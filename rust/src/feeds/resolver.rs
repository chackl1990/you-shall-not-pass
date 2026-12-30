//! Use the local recursive resolver, query absolute names and cache the
//! answer's TTL. The connected socket pins the nameserver and the original
//! question is checked again after a truncated UDP reply is retried over TCP.
use super::*;
use domain::{
    base::{
        Message, MessageBuilder, Name,
        iana::{Class, Rcode, Rtype},
    },
    rdata::{A, Aaaa},
};
use std::{
    io::Write,
    net::{IpAddr, SocketAddr, TcpStream, UdpSocket},
    time::Duration,
};

fn query(
    server: SocketAddr,
    name: &str,
    kind: Rtype,
    timeout: Duration,
) -> Result<Vec<(IpAddr, u32)>> {
    let mut msg = MessageBuilder::new_vec();
    let mut random = [0; 2];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut random)
        .map_err(|_| "randomness unavailable")?;
    msg.header_mut().set_id(u16::from_be_bytes(random));
    msg.header_mut().set_rd(true);
    let mut q = msg.question();
    q.push((name.parse::<Name<Vec<u8>>>()?, kind, Class::IN))?;
    let request = Message::from_octets(q.finish())?;
    let socket = UdpSocket::bind(if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })?;
    socket.connect(server)?;
    socket.set_read_timeout(Some(timeout))?;
    socket.send(request.as_slice())?;
    let mut raw = vec![0; 4096];
    let len = socket.recv(&mut raw)?;
    raw.truncate(len);
    let mut response = Message::from_octets(raw)?;
    if !response.is_answer(&request) {
        return Err("unexpected answer".into());
    }
    if response.header().tc() {
        let mut tcp = TcpStream::connect_timeout(&server, timeout)?;
        tcp.set_read_timeout(Some(timeout))?;
        tcp.set_write_timeout(Some(timeout))?;
        tcp.write_all(&u16::try_from(request.as_slice().len())?.to_be_bytes())?;
        tcp.write_all(request.as_slice())?;
        let mut size = [0; 2];
        tcp.read_exact(&mut size)?;
        let mut raw = vec![0; u16::from_be_bytes(size) as usize];
        tcp.read_exact(&mut raw)?;
        response = Message::from_octets(raw)?;
    }
    if !response.is_answer(&request)
        || response.header().tc()
        || response.header().rcode() != Rcode::NOERROR
    {
        return Err("unavailable answer".into());
    }
    let canonical = response.canonical_name().ok_or("missing answer name")?;
    let mut result = Vec::new();
    if kind == Rtype::A {
        for record in response.answer()?.limit_to_in::<A>() {
            let row = record?;
            if row.owner() == &canonical {
                result.push((IpAddr::V4(row.data().addr()), row.ttl().as_secs()))
            }
        }
    } else {
        for record in response.answer()?.limit_to_in::<Aaaa>() {
            let row = record?;
            if row.owner() == &canonical {
                result.push((
                    IpAddr::V6(row.data().addr()).to_canonical(),
                    row.ttl().as_secs(),
                ))
            }
        }
    }
    Ok(result)
}
pub(super) fn resolve(name: &str) -> Result<(Vec<String>, i64)> {
    if !super::name(name) {
        return Err("invalid DNS name".into());
    }
    let config = std::fs::read_to_string("/etc/resolv.conf")?;
    let mut rows = Vec::new();
    for (i, ip) in config
        .lines()
        .filter_map(|line| {
            let mut parts = line.split_ascii_whitespace();
            if parts.next()? != "nameserver" {
                return None;
            }
            address(parts.next()?).ok()
        })
        .take(3)
        .enumerate()
    {
        let timeout = Duration::from_secs(if i == 0 { 2 } else { 3 });
        for kind in [Rtype::A, Rtype::AAAA] {
            if let Ok(answer) = query((ip, 53).into(), name, kind, timeout) {
                rows.extend(answer);
            }
        }
        if !rows.is_empty() {
            break;
        }
    }
    let ttl = rows
        .iter()
        .map(|(_, n)| *n)
        .min()
        .ok_or("empty DNS answer")?
        .max(60);
    let mut entries: Vec<_> = rows.into_iter().map(|(a, _)| a.to_string()).collect();
    entries.sort_unstable();
    entries.dedup();
    Ok((entries, ttl.into()))
}

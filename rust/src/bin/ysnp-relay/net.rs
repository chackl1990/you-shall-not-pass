//! Nonblocking sockets and bounded buffers. Management never sees payloads.
use super::{Flow, Grant, Key, Protocol, Route, Stats, TIMEOUT};
use socket2::{SockAddr, Socket, Type};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, ToSocketAddrs, UdpSocket};
use std::os::fd::{AsRawFd, RawFd};
use std::time::{Duration, Instant};

enum Public {
    Tcp(Socket),
    Udp(UdpSocket),
}
pub struct Listener {
    socket: Public,
    pub route: Route,
    target: SockAddr,
}
pub enum Connection {
    Tcp {
        client: Socket,
        backend: Socket,
        pending: bool,
        up: Pipe,
        down: Pipe,
    },
    Udp(UdpSocket),
}
#[derive(Default)]
pub struct Pipe {
    data: Vec<u8>,
    offset: usize,
    eof: bool,
}

impl Pipe {
    fn interests(&self, reverse: &Self) -> i16 {
        let read = if !self.eof && self.data.is_empty() {
            libc::POLLIN
        } else {
            0
        };
        let write = if !reverse.data.is_empty() {
            libc::POLLOUT
        } else {
            0
        };
        read | write
    }
    fn transfer(
        &mut self,
        mut from: &Socket,
        mut to: &Socket,
        read: bool,
        write: bool,
        buf: &mut [u8],
    ) -> io::Result<usize> {
        if read && !self.eof && self.data.is_empty() {
            match from.read(&mut buf[..32768]) {
                Ok(0) => {
                    self.eof = true;
                    to.shutdown(Shutdown::Write)?;
                }
                Ok(n) => {
                    // In the usual case the peer accepts the entire read. Only
                    // backpressure needs a heap buffer belonging to this flow.
                    let sent = match to.write(&buf[..n]) {
                        Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                        Ok(sent) => sent,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => 0,
                        Err(e) => return Err(e),
                    };
                    if sent < n {
                        self.data = buf[sent..n].to_vec();
                    }
                    return Ok(sent);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
        if write && !self.data.is_empty() {
            match to.write(&self.data[self.offset..]) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => {
                    self.offset += n;
                    if self.offset == self.data.len() {
                        self.data = Vec::new();
                        self.offset = 0;
                    }
                    return Ok(n);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
        Ok(0)
    }
}

impl Listener {
    pub fn bind(key: Key, route: Route) -> io::Result<Self> {
        let target = if key.0 == Protocol::Tcp && route.stream_tls {
            SockAddr::unix(route.tls_socket.as_ref().unwrap())?
        } else {
            let addr = (route.target.as_str(), route.port)
                .to_socket_addrs()?
                .next()
                .ok_or(io::ErrorKind::AddrNotAvailable)?;
            SockAddr::from(addr)
        };
        let local = SockAddr::from(key.1);
        let tcp = key.0 == Protocol::Tcp;
        let s = Socket::new(
            local.domain(),
            if tcp { Type::STREAM } else { Type::DGRAM },
            None,
        )?;
        s.set_nonblocking(true)?;
        if tcp {
            s.set_reuse_address(true)?;
        }
        if key.1.is_ipv6() {
            s.set_only_v6(true)?;
        }
        s.bind(&local)?;
        let socket = if tcp {
            s.listen(128)?;
            Public::Tcp(s)
        } else {
            Public::Udp(s.into())
        };
        Ok(Self {
            route,
            target,
            socket,
        })
    }
    pub fn fd(&self) -> RawFd {
        match &self.socket {
            Public::Tcp(s) => s.as_raw_fd(),
            Public::Udp(s) => s.as_raw_fd(),
        }
    }
    pub fn receive(&self, buf: &mut [u8]) -> io::Result<(SocketAddr, Option<Socket>, usize)> {
        match &self.socket {
            Public::Tcp(s) => {
                let (client, addr) = s.accept()?;
                client.set_nonblocking(true)?;
                Ok((
                    addr.as_socket().ok_or(io::ErrorKind::InvalidInput)?,
                    Some(client),
                    0,
                ))
            }
            Public::Udp(s) => {
                let (peer_len, peer) = s.recv_from(buf)?;
                Ok((peer, None, peer_len))
            }
        }
    }
    pub fn connect(
        &self,
        key: Key,
        peer: SocketAddr,
        client: Option<Socket>,
        grant: Grant,
    ) -> io::Result<Flow> {
        let (connection, ttl) = if let Some(client) = client {
            let backend = Socket::new(self.target.domain(), Type::STREAM, None)?;
            backend.set_nonblocking(true)?;
            let pending = match backend.connect(&self.target) {
                Ok(()) => false,
                Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => true,
                Err(e) => return Err(e),
            };
            (
                Connection::Tcp {
                    client,
                    backend,
                    pending,
                    up: Pipe::default(),
                    down: Pipe::default(),
                },
                if pending {
                    TIMEOUT
                } else {
                    Duration::from_secs(3600)
                },
            )
        } else {
            let target = self.target.as_socket().unwrap();
            let bind_ip: IpAddr = if target.is_ipv4() {
                [0; 4].into()
            } else {
                [0; 16].into()
            };
            let backend = UdpSocket::bind(SocketAddr::new(bind_ip, 0))?;
            backend.set_nonblocking(true)?;
            backend.connect(target)?;
            (Connection::Udp(backend), Duration::from_secs(60))
        };
        Ok(Flow {
            key,
            peer,
            grant,
            connection,
            deadline: Instant::now() + ttl,
        })
    }
}
impl Connection {
    pub fn pending(&self) -> bool {
        matches!(self, Self::Tcp { pending: true, .. })
    }
    pub fn backend_fd(&self) -> RawFd {
        match self {
            Self::Tcp { backend, .. } => backend.as_raw_fd(),
            Self::Udp(s) => s.as_raw_fd(),
        }
    }
    pub fn interests(&self) -> [(RawFd, i16); 2] {
        match self {
            Self::Tcp {
                client,
                backend,
                pending: false,
                up,
                down,
            } => [
                (client.as_raw_fd(), up.interests(down)),
                (backend.as_raw_fd(), down.interests(up)),
            ],
            Self::Tcp { backend, .. } => [(-1, 0), (backend.as_raw_fd(), libc::POLLOUT)],
            Self::Udp(s) => [(-1, 0), (s.as_raw_fd(), libc::POLLIN)],
        }
    }
}
impl Flow {
    pub fn forward_udp(&mut self, buf: &[u8], stats: &mut Stats) -> io::Result<()> {
        if let Connection::Udp(s) = &self.connection {
            let sent = s.send(buf)?;
            stats.upstream_bytes_total += sent as u64;
            self.deadline = Instant::now() + Duration::from_secs(60);
        }
        Ok(())
    }
    pub fn service(
        &mut self,
        listener: &Listener,
        front: i16,
        back: i16,
        buf: &mut [u8],
        stats: &mut Stats,
    ) -> io::Result<bool> {
        if self.deadline <= Instant::now() {
            return Ok(false);
        }
        let readable = |flags: i16| flags & (libc::POLLIN | libc::POLLHUP) != 0;
        let writable = |flags: i16| flags & libc::POLLOUT != 0;
        if (front | back) & (libc::POLLERR | libc::POLLNVAL) != 0 {
            return Ok(false);
        }
        match &mut self.connection {
            Connection::Tcp {
                client,
                backend,
                pending,
                up,
                down,
            } => {
                if *pending {
                    if !writable(back) || backend.take_error()?.is_some() {
                        return Ok(false);
                    }
                    *pending = false;
                    self.deadline = Instant::now() + Duration::from_secs(3600);
                    return Ok(true);
                }
                if (front & libc::POLLHUP != 0 && !down.data.is_empty() && !writable(front))
                    || (back & libc::POLLHUP != 0 && !up.data.is_empty() && !writable(back))
                {
                    return Ok(false);
                }
                let u = up.transfer(client, backend, readable(front), writable(back), buf)?;
                let d = down.transfer(backend, client, readable(back), writable(front), buf)?;
                stats.upstream_bytes_total += u as u64;
                stats.downstream_bytes_total += d as u64;
                if u + d > 0 {
                    self.deadline = Instant::now() + Duration::from_secs(3600);
                }
                Ok(!(up.eof && down.eof))
            }
            Connection::Udp(s) => {
                let n = s.recv(buf)?;
                if let Public::Udp(out) = &listener.socket {
                    stats.downstream_bytes_total += out.send_to(&buf[..n], self.peer)? as u64;
                }
                Ok(true)
            }
        }
    }
}

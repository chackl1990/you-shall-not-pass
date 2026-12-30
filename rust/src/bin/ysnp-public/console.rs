//! Public sign-in for the console. This instance is isolated from the
//! application renderer. It can accept on two inherited listeners and ask
//! the private authority about a session. It cannot open files or sockets.
use super::{inherited, sandbox, signin};
use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
    net::{IpAddr, TcpListener, TcpStream},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::net::{UnixListener, UnixStream},
    },
    sync::{Arc, Barrier, Mutex},
    time::Duration,
};
use ysnp::{Result, console::*, isolation, throttle::FailureReplies};
use zeroize::Zeroizing;
type Data = Zeroizing<Vec<u8>>;

struct Head {
    proof: Proof,
    path: String,
    read: bool,
    head: bool,
    length: usize,
    used: usize,
    bytes: Data,
}
impl Head {
    fn read(stream: &mut impl Read, peer: Option<IpAddr>) -> Result<Option<Self>> {
        let mut bytes = Zeroizing::new(vec![0; HEAD]);
        let mut used = 0;
        let end = loop {
            // Browsers can open an extra TLS connection before they have a
            // request for it. Never queue a 403 on a completely idle socket:
            // a later navigation could receive it as its own response.
            let n = match stream.read(&mut bytes[used..]) {
                Ok(0) | Err(_) if used == 0 => return Ok(None),
                result => result?,
            };
            if n == 0 {
                return Err("incomplete header".into());
            }
            let start = used.saturating_sub(3);
            used += n;
            if let Some(at) = bytes[start..used].windows(4).position(|w| w == b"\r\n\r\n") {
                break start + at + 4;
            }
        };
        let mut headers = [httparse::EMPTY_HEADER; 32];
        let mut r = httparse::Request::new(&mut headers);
        if r.parse(&bytes[..end])? != httparse::Status::Complete(end) || r.version != Some(1) {
            return Err("unsupported HTTP request".into());
        }
        let path = r.path.ok_or("missing path")?.to_owned();
        let head = r.method == Some("HEAD");
        let read = head || r.method == Some("GET");
        let mut values = BTreeMap::new();
        for field in r.headers.iter() {
            let name = field.name.to_ascii_lowercase();
            if name == "transfer-encoding"
                || values
                    .insert(name, std::str::from_utf8(field.value)?)
                    .is_some()
            {
                return Err("ambiguous request".into());
            }
        }
        let raw = values.get("content-length").copied().unwrap_or("0");
        if !raw.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid length".into());
        }
        let length = raw.parse::<usize>()?;
        if length > ysnp::OPERATION_LIMIT || (read && length != 0) || used > end + length {
            return Err("invalid request size".into());
        }
        let host = *values.get("host").ok_or("missing host")?;
        let authority = host.parse::<ureq::http::uri::Authority>()?;
        let hostname = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        if host.contains('@')
            || !ysnp::management::valid_host(&hostname, false)
            || authority.port().is_some() && authority.port_u16().is_none_or(|p| p == 0)
        {
            return Err("invalid host".into());
        }
        let mut cookies = BTreeMap::new();
        if let Some(header) = values.get("cookie") {
            for part in header.split(';') {
                let (name, value) = part.trim().split_once('=').ok_or("malformed cookie")?;
                if matches!(name, COOKIE | CSRF | LOGIN_CSRF)
                    && (value.len() != 64
                        || !value.bytes().all(|c| c.is_ascii_hexdigit())
                        || cookies.insert(name, value).is_some())
                {
                    return Err("ambiguous cookie".into());
                }
            }
        }
        let (peer, forwarded, real) = match peer {
            Some(address) => (
                address,
                values.get("x-forwarded-for").map(|v| v.to_string()),
                values.get("x-real-ip").map(|v| v.to_string()),
            ),
            None => (
                ysnp::access::address(
                    values
                        .get("x-gate-visitor")
                        .ok_or("missing Angie visitor")?,
                )?,
                None,
                None,
            ),
        };
        let proof = Proof {
            peer,
            hostname,
            forwarded,
            real,
            ticket: cookies.get(COOKIE).copied().unwrap_or_default().into(),
            csrf: cookies.get(CSRF).copied().unwrap_or_default().into(),
        };
        Ok(Some(Self {
            proof,
            path,
            read,
            head,
            length: end + length,
            used,
            bytes,
        }))
    }
}
struct Reply {
    body: Data,
    attachment: Data,
    head: bool,
    delayed: bool,
}
impl Reply {
    fn local(value: String, head: bool) -> Self {
        Self {
            body: Zeroizing::new(value.into_bytes()),
            attachment: Zeroizing::new(Vec::new()),
            head,
            delayed: false,
        }
    }
    fn write(self, stream: &mut impl Write) -> Result<()> {
        let rendered;
        let mut raw = self.body.as_slice();
        if let Some(data) = raw.strip_prefix(&[1]) {
            // Build the error page only when the server-side delay has elapsed.
            rendered = Zeroizing::new(signin::render(serde_json::from_slice(data)?)?);
            raw = rendered.as_bytes();
        }
        if self.head && !raw.is_empty() {
            let end = raw
                .windows(4)
                .position(|v| v == b"\r\n\r\n")
                .ok_or("malformed response")?
                + 4;
            stream.write_all(&raw[..end])?;
        } else {
            stream.write_all(raw)?;
            stream.write_all(&self.attachment)?;
        }
        Ok(())
    }
}
fn asset(path: &str, state: State) -> Option<String> {
    let (kind, content) = match path {
        "/login/form.css" => ("text/css", include_str!("../../../../app/public/form.css")),
        "/login/auth.js" => (
            "text/javascript",
            include_str!("../../../../app/public/auth.js"),
        ),
        "/_gate/choices.css" if state == State::Setup => {
            ("text/css", include_str!("../ysnp-management/choices.css"))
        }
        "/_gate/choices.js" if state == State::Setup => (
            "text/javascript",
            include_str!("../ysnp-management/choices.js"),
        ),
        _ => return None,
    };
    Some(format!(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nCache-Control: no-store\r\nContent-Type: {kind}; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\nContent-Length: {}\r\n\r\n{content}",
        content.len()
    ))
}
fn transact(link: &mut UnixStream, stream: &mut impl Read, peer: Option<IpAddr>) -> Result<Reply> {
    let invalid = || Reply::local(response("403 Forbidden", "", ""), false);
    let mut req = match Head::read(stream, peer) {
        Ok(Some(request)) => request,
        Ok(None) => return Ok(Reply::local(String::new(), false)),
        Err(_) => return Ok(invalid()),
    };
    link.write_all(b"P")?;
    json(link, &req.proof)?;
    let state: State = serde_json::from_slice(&frame(link, 128)?)?;
    if let Some(reply) = admission(state, &req.path, req.read, peer.is_none()) {
        return Ok(Reply::local(reply, req.head));
    }
    if req.read
        && state != State::Preview
        && let Some(data) = asset(&req.path, state)
    {
        return Ok(Reply::local(data, req.head));
    }
    // No API bearer, authorization header or request body crosses the
    // private link until Public has checked the authority's decision.
    req.bytes.resize(req.length, 0);
    if stream.read_exact(&mut req.bytes[req.used..]).is_err() {
        return Ok(invalid());
    }
    link.write_all(b"R")?;
    send(link, &req.bytes)?;
    let mut tag = [0];
    link.read_exact(&mut tag)?;
    let delayed = match tag[0] {
        b'D' => true,
        b'S' => false,
        _ => return Err("unexpected console response".into()),
    };
    let body = frame(link, MAX_RESPONSE)?;
    let attachment = frame(link, MAX_RESPONSE - body.len())?;
    Ok(Reply {
        body,
        attachment,
        head: req.head,
        delayed,
    })
}

fn handle<S: Read + Write + Send + 'static>(
    link: &mut UnixStream,
    mut stream: S,
    peer: Option<IpAddr>,
    failures: &FailureReplies,
    finish: impl FnOnce(&mut S) + Send + 'static,
) -> Result<()> {
    let reply = transact(link, &mut stream, peer)?;
    let delayed = reply.delayed;
    let write = move || {
        let _ = reply.write(&mut stream);
        finish(&mut stream);
    };
    if delayed {
        failures.defer(write);
    } else {
        write();
    }
    Ok(())
}

// Keep rustls on read/write. No ancillary-data syscalls in the Public sandbox.
struct Transport(TcpStream);
impl Read for Transport {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}
impl Write for Transport {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}
#[derive(Default)]
struct Cache {
    generation: u64,
    config: Option<Arc<rustls::ServerConfig>>,
}
impl Cache {
    fn current(&mut self, channel: &mut UnixStream) -> Result<Arc<rustls::ServerConfig>> {
        channel.write_all(b"T")?;
        channel.write_all(&self.generation.to_be_bytes())?;
        let data = frame(channel, ysnp::OPERATION_LIMIT)?;
        if !data.is_empty() {
            let identity: Identity = serde_json::from_slice(&data)?;
            if identity.generation <= self.generation {
                return Err("invalid TLS generation".into());
            }
            self.config = Some(identity.configuration()?.0);
            self.generation = identity.generation;
        }
        Ok(self.config.clone().ok_or("missing TLS identity")?)
    }
}

struct Front {
    tcp: TcpListener,
    proxy: Option<UnixListener>,
    tls: Mutex<Cache>,
    failures: FailureReplies,
}

impl Front {
    fn worker(&self, mut link: UnixStream, index: usize) -> Result<()> {
        link.write_all(b"P")?;
        if index >= DIRECT {
            let proxy = self.proxy.as_ref().ok_or("missing Angie listener")?;
            for socket in proxy.incoming().flatten() {
                let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
                let mut len = size_of::<libc::ucred>() as libc::socklen_t;
                if unsafe {
                    libc::getsockopt(
                        socket.as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_PEERCRED,
                        (&mut peer as *mut libc::ucred).cast(),
                        &mut len,
                    )
                } != 0
                    || len as usize != size_of::<libc::ucred>()
                    || peer.uid != 100
                    || peer.gid != 101
                {
                    continue;
                }
                let wait = Some(Duration::from_secs(8));
                if socket.set_read_timeout(wait).is_err() || socket.set_write_timeout(wait).is_err()
                {
                    continue;
                }
                handle(&mut link, socket, None, &self.failures, |_| {})?;
            }
            return Err("Angie listener stopped".into());
        }
        loop {
            let (socket, addr) = match self.tcp.accept() {
                Ok(value) => value,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            let wait = Some(Duration::from_secs(6));
            if socket.set_read_timeout(wait).is_err() || socket.set_write_timeout(wait).is_err() {
                continue;
            }
            let config = self
                .tls
                .lock()
                .map_err(|_| "TLS unavailable")?
                .current(&mut link)?;
            let conn = rustls::ServerConnection::new(config)?;
            let stream = rustls::StreamOwned::new(conn, Transport(socket));
            handle(
                &mut link,
                stream,
                Some(addr.ip()),
                &self.failures,
                |stream| {
                    stream.conn.send_close_notify();
                    let _ = stream.flush();
                },
            )?;
        }
    }
}

pub(super) fn serve(live: bool) -> Result<()> {
    if unsafe { libc::geteuid() } != UID
        || unsafe { libc::getegid() } != UID
        || unsafe { libc::fcntl(3, libc::F_GETFD) } < 0
    {
        return Err("private Public service required".into());
    }
    let tcp = unsafe { TcpListener::from_raw_fd(3) };
    if tcp.local_addr()?.port() != if live { 81 } else { 8181 } {
        return Err("unexpected Public listener".into());
    }
    let proxy = if live {
        inherited(4, true)?;
        Some(unsafe { UnixListener::from_raw_fd(4) })
    } else {
        None
    };
    let count = workers(live);
    let base = if live { 5 } else { 4 };
    let mut links = Vec::with_capacity(count);
    for fd in base..base + count as i32 {
        inherited(fd, false)?;
        let link = unsafe { UnixStream::from_raw_fd(fd) };
        link.peer_addr()?;
        link.set_read_timeout(Some(Duration::from_secs(1260)))?;
        link.set_write_timeout(Some(Duration::from_secs(10)))?;
        links.push(link);
    }
    if unsafe {
        libc::syscall(
            libc::SYS_close_range,
            base as u32 + count as u32,
            u32::MAX,
            0u32,
        )
    } != 0
    {
        return Err("incomplete Public isolation".into());
    }
    isolation::landlock(&[])?;
    let server = Arc::new(Front {
        tcp,
        proxy,
        tls: Mutex::new(Cache::default()),
        failures: FailureReplies::start()?,
    });
    let barrier = Arc::new(Barrier::new(count));
    let first = links.remove(0);
    for (i, link) in links.into_iter().enumerate() {
        let server = server.clone();
        let barrier = barrier.clone();
        std::thread::Builder::new()
            .name("public-console".into())
            .stack_size(1024 * 1024)
            .spawn(move || {
                barrier.wait();
                barrier.wait();
                if server.worker(link, i + 1).is_err() {
                    unsafe { libc::_exit(1) }
                }
            })?;
    }
    barrier.wait();
    sandbox()?;
    barrier.wait();
    server.worker(first, 0)
}

#[test]
fn public_withholds_anonymous_api_headers_and_bodies() -> Result<()> {
    let (mut link, mut authority) = UnixStream::pair()?;
    let worker = std::thread::spawn(move || {
        let mut tag = [0];
        authority.read_exact(&mut tag).unwrap();
        assert_eq!(&tag, b"P");
        let fields = frame(&mut authority, 8192).unwrap();
        let data = std::str::from_utf8(&fields).unwrap();
        for input in [
            "authorization",
            "demo-bearer",
            "demo-secret",
            "/api",
            "demo-member",
        ] {
            assert!(!data.contains(input));
        }
        let proof: Proof = serde_json::from_slice(&fields).unwrap();
        assert_eq!(proof.peer.to_string(), "192.0.2.3");
        json(&mut authority, &State::Guest).unwrap();
        assert_eq!(authority.read(&mut tag).unwrap(), 0);
    });
    let wire=b"POST /api/tokens HTTP/1.1\r\nHost: console.test\r\nAuthorization: Bearer demo-bearer\r\nX-Gate-Visitor: 192.0.2.4\r\nCookie: app=demo-member\r\nContent-Length: 11\r\n\r\ndemo-secret";
    let reply = transact(&mut link, &mut wire.as_slice(), Some("192.0.2.3".parse()?))?;
    assert!(reply.body.starts_with(b"HTTP/1.1 404"));
    assert!(reply.body.ends_with(b"\r\n\r\n"));
    drop(link);
    worker.join().unwrap();
    Ok(())
}
#[test]
fn late_sign_in_page_cannot_replace_the_session_nonce() -> Result<()> {
    let view = Page::Login {
        csrf: "demo".into(),
        form: "test".into(),
        verify: false,
        managed: true,
        remember: false,
        enrollment: None,
        failed: false,
        delay: None,
    };
    let text = signin::render(view)?;
    assert!(text.contains(&format!("Set-Cookie: {LOGIN_CSRF}=demo;")));
    assert!(!text.contains(&format!("Set-Cookie: {CSRF}=")));
    Ok(())
}

#[test]
fn an_unused_preconnection_sends_no_http_reply() -> Result<()> {
    let (mut link, _authority) = UnixStream::pair()?;
    let peer = Some("192.0.2.3".parse()?);
    assert!(
        transact(&mut link, &mut std::io::empty(), peer)?
            .body
            .is_empty()
    );
    let mut partial = b"GET / HTTP/1.1".as_slice();
    assert!(
        transact(&mut link, &mut partial, peer)?
            .body
            .starts_with(b"HTTP/1.1 403")
    );
    Ok(())
}

//! Public renders sign-in and setup forms and authorizes Angie subrequests.
//! Only the isolated preview owns a TCP listener.
use super::{Pending, inherited, sandbox, signin};
use std::{
    io::{self, Read, Write},
    net::{IpAddr, TcpListener, TcpStream},
    os::{
        fd::FromRawFd,
        unix::net::{UnixListener, UnixStream},
    },
    sync::{Arc, Barrier, Mutex},
    time::Duration,
};
use ysnp::{Result, console::*, isolation, throttle::FailureReplies};
use zeroize::Zeroizing;
type Data = Zeroizing<Vec<u8>>;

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
// A failed check can only choose a fixed denial or one of the local
// sign-in views. Never echo a browser-provided value in a control header.
fn authorize(link: &mut UnixStream, check: &Head, state: State) -> Result<Reply> {
    let (method, uri) = check.probe.as_ref().ok_or("missing auth request")?;
    let read = matches!(method.as_str(), "GET" | "HEAD");
    if let Some(deny) = denial(state, uri, read, check.via_host) {
        let header = format!("X-Ysnp-Deny: {}\r\n", deny.name());
        return Ok(Reply::local(response("403 Forbidden", &header, ""), false));
    }
    if public_form(state, uri, read) {
        return Ok(Reply::local(response("401 Unauthorized", "", ""), false));
    }
    let reject = || Reply::local(response("403 Forbidden", "", ""), false);
    if !matches!(state, State::Signed | State::ChangePassword) {
        return Ok(reject());
    }
    let mut random = Zeroizing::new([0u8; 32]);
    if ysnp::tls_provider()
        .secure_random
        .fill(&mut *random)
        .is_err()
    {
        return Ok(reject());
    }
    let mut key = Zeroizing::new(String::with_capacity(64));
    for byte in random.iter() {
        use std::fmt::Write as _;
        write!(&mut *key, "{byte:02x}")?;
    }
    let grant = Grant::bind(&key, &check.proof, check.via_host, method, uri)?;
    link.write_all(b"K")?;
    json(link, &grant)?;
    let mut ready = [0];
    link.read_exact(&mut ready)?;
    if ready != [b'K'] {
        return Ok(reject());
    }
    let header = Zeroizing::new(format!("X-Ysnp-Key: {}\r\n", key.as_str()));
    Ok(Reply::local(response("200 OK", &header, ""), false))
}

fn transact(
    link: &mut UnixStream,
    stream: &mut impl Read,
    peer: Option<IpAddr>,
    pending: &Pending,
) -> Result<Reply> {
    let invalid = || Reply::local(response("403 Forbidden", "", ""), false);
    let mut req = match Head::read(stream, peer) {
        Ok(Some(request)) => request,
        Ok(None) => return Ok(Reply::local(String::new(), false)),
        Err(_) => return Ok(invalid()),
    };
    if let Some(id) = &req.reply_id {
        return Ok(match pending.take(id) {
            Some(body) => Reply {
                body,
                attachment: Zeroizing::new(Vec::new()),
                head: false,
                delayed: false,
            },
            None => Reply::local(response("503 Service Unavailable", "", ""), false),
        });
    }
    if peer.is_none() && req.key.is_some() {
        return Ok(invalid());
    }
    link.write_all(b"P")?;
    json(link, &(req.via_host, &req.proof))?;
    let state: State = serde_json::from_slice(&frame(link, 128)?)?;
    if req.probe.is_some() {
        return authorize(link, &req, state);
    }
    if let Some(reply) = admission(state, &req.path, req.read, req.via_host) {
        return Ok(Reply::local(reply, req.head));
    }
    if peer.is_none() && (!public_form(state, &req.path, req.read) || req.length > HEAD + 32768) {
        return Ok(invalid());
    }
    if req.read
        && state != State::Preview
        && let Some(data) = asset(&req.path, state)
    {
        return Ok(Reply::local(data, req.head));
    }
    // In production only the admitted login and setup forms use this channel.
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
    if delayed && peer.is_none() {
        if let Some(id) = &req.request_id
            && attachment.is_empty()
        {
            pending.insert(id, body);
        }
        return Ok(Reply::local(response("470 Login Failed", "", ""), false));
    }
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
    front: &Front,
    finish: impl FnOnce(&mut S) + Send + 'static,
) -> Result<()> {
    let reply = transact(link, &mut stream, peer, &front.pending)?;
    let delayed = reply.delayed;
    let write = move || {
        let _ = reply.write(&mut stream);
        finish(&mut stream);
    };
    if delayed {
        front
            .failures
            .as_ref()
            .ok_or("missing preview timer")?
            .defer(write);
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
    tcp: Option<TcpListener>,
    proxy: Option<UnixListener>,
    tls: Mutex<Cache>,
    failures: Option<FailureReplies>,
    pending: Pending,
}

impl Front {
    fn worker(&self, mut link: UnixStream) -> Result<()> {
        link.write_all(b"P")?;
        if let Some(proxy) = &self.proxy {
            for socket in proxy.incoming().flatten() {
                if !angie_peer(&socket) {
                    continue;
                }
                let wait = Some(Duration::from_secs(8));
                if socket.set_read_timeout(wait).is_err() || socket.set_write_timeout(wait).is_err()
                {
                    continue;
                }
                handle(&mut link, socket, None, self, |_| {})?;
            }
            return Err("Angie listener stopped".into());
        }
        loop {
            let (socket, addr) = match self
                .tcp
                .as_ref()
                .ok_or("missing preview listener")?
                .accept()
            {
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
            handle(&mut link, stream, Some(addr.ip()), self, |stream| {
                stream.conn.send_close_notify();
                let _ = stream.flush();
            })?;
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
    let (tcp, proxy) = if live {
        inherited(3, true)?;
        (None, Some(unsafe { UnixListener::from_raw_fd(3) }))
    } else {
        let tcp = unsafe { TcpListener::from_raw_fd(3) };
        if tcp.local_addr()?.port() != 8181 {
            return Err("unexpected preview listener".into());
        }
        (Some(tcp), None)
    };
    let count = workers(live);
    let base = 4;
    let mut links = Vec::with_capacity(channels(live));
    for fd in base..base + channels(live) as i32 {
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
            base as u32 + channels(live) as u32,
            u32::MAX,
            0u32,
        )
    } != 0
    {
        return Err("incomplete Public isolation".into());
    }
    isolation::landlock(&[])?;
    let failures = if live {
        None
    } else {
        let delay = links.pop().ok_or("missing delay channel")?;
        delay.set_read_timeout(None)?;
        Some(FailureReplies::start(delay)?)
    };
    let server = Arc::new(Front {
        tcp,
        proxy,
        tls: Mutex::new(Cache::default()),
        failures,
        pending: Pending::default(),
    });
    let barrier = Arc::new(Barrier::new(count));
    let first = links.remove(0);
    for link in links {
        let server = server.clone();
        let barrier = barrier.clone();
        std::thread::Builder::new()
            .name("public-console".into())
            .stack_size(1024 * 1024)
            .spawn(move || {
                barrier.wait();
                barrier.wait();
                if server.worker(link).is_err() {
                    unsafe { libc::_exit(1) }
                }
            })?;
    }
    barrier.wait();
    sandbox()?;
    barrier.wait();
    server.worker(first)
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
        let (_, proof): (bool, Proof) = serde_json::from_slice(&fields).unwrap();
        assert_eq!(proof.peer.to_string(), "192.0.2.3");
        json(&mut authority, &State::Guest).unwrap();
        assert_eq!(authority.read(&mut tag).unwrap(), 0);
    });
    let wire=b"POST /api/tokens HTTP/1.1\r\nHost: console.test\r\nAuthorization: Bearer demo-bearer\r\nX-Gate-Visitor: 192.0.2.4\r\nCookie: app=demo-member\r\nContent-Length: 11\r\n\r\ndemo-secret";
    let reply = transact(
        &mut link,
        &mut wire.as_slice(),
        Some("192.0.2.3".parse()?),
        &Pending::default(),
    )?;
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
        transact(&mut link, &mut std::io::empty(), peer, &Pending::default())?
            .body
            .is_empty()
    );
    let mut partial = b"GET / HTTP/1.1".as_slice();
    assert!(
        transact(&mut link, &mut partial, peer, &Pending::default())?
            .body
            .starts_with(b"HTTP/1.1 403")
    );
    Ok(())
}

#[test]
fn public_issues_a_key_only_after_private_session_approval() -> Result<()> {
    for state in [State::Guest, State::Factor, State::Signed] {
        let (mut link, mut authority) = UnixStream::pair()?;
        let worker = std::thread::spawn(move || {
            let mut tag = [0];
            authority.read_exact(&mut tag).unwrap();
            assert_eq!(tag, [b'P']);
            let fields = frame(&mut authority, 8192).unwrap();
            let (via, proof): (bool, Proof) = serde_json::from_slice(&fields).unwrap();
            assert!(via);
            json(&mut authority, &state).unwrap();
            if state != State::Signed {
                assert_eq!(authority.read(&mut tag).unwrap(), 0);
                return None;
            }
            authority.read_exact(&mut tag).unwrap();
            assert_eq!(tag, [b'K']);
            let grant: Grant =
                serde_json::from_slice(&frame(&mut authority, 512).unwrap()).unwrap();
            authority.write_all(b"K").unwrap();
            Some((proof, grant))
        });
        let mut wire=b"GET /check HTTP/1.1\r\nHost: console.example.org\r\nX-Gate-Visitor: 192.0.2.3\r\nX-Ysnp-Entry: host\r\nX-Ysnp-Method: GET\r\nX-Ysnp-Uri: /monitoring/live\r\n\r\n".as_slice();
        let reply = transact(&mut link, &mut wire, None, &Pending::default())?;
        drop(link);
        let value = std::str::from_utf8(&reply.body)?;
        let key = value
            .lines()
            .find_map(|line| line.strip_prefix("X-Ysnp-Key: "));
        if let Some((proof, grant)) = worker.join().unwrap() {
            let check = Grant::bind(
                key.ok_or("missing key")?,
                &proof,
                true,
                "GET",
                "/monitoring/live",
            )?;
            assert!(check.id == grant.id && check.scope == grant.scope);
        } else {
            assert!(key.is_none() && value.starts_with("HTTP/1.1 403 "));
        }
    }
    Ok(())
}

#[test]
fn proxied_failure_is_only_available_to_angies_internal_lookup() -> Result<()> {
    let pending = Pending::default();
    let (mut link, mut authority) = UnixStream::pair()?;
    let id = "d".repeat(32);
    let page = Page::Login {
        csrf: "a".repeat(64),
        form: "b".repeat(104),
        verify: false,
        managed: true,
        remember: false,
        enrollment: None,
        failed: true,
        delay: Some(3),
    };
    json(&mut authority, &State::Guest)?;
    authority.write_all(b"D")?;
    send(&mut authority, page.message()?.as_bytes())?;
    send(&mut authority, &[])?;
    let post = format!(
        "POST /login HTTP/1.1\r\nHost: console.test\r\nX-Gate-Visitor: 192.0.2.1\r\nX-Ysnp-Entry: host\r\nX-Gate-Request-Id: {id}\r\nContent-Length: 0\r\n\r\n"
    );
    let reply = transact(&mut link, &mut post.as_bytes(), None, &pending)?;
    assert!(!reply.delayed && reply.body.starts_with(b"HTTP/1.1 470 "));
    let get = format!(
        "GET /login HTTP/1.1\r\nHost: console.test\r\nX-Ysnp-Entry: host\r\nX-Gate-Visitor: 192.0.2.1\r\nX-Gate-Reply: {id}\r\n\r\n"
    );
    let direct = Head::read(&mut get.as_bytes(), Some("192.0.2.1".parse()?))?;
    assert!(direct.unwrap().reply_id.is_none());
    drop(authority);
    let reply = transact(&mut link, &mut get.as_bytes(), None, &pending)?;
    assert!(!reply.delayed);
    let mut bytes = vec![];
    reply.write(&mut bytes)?;
    let text = String::from_utf8(bytes)?;
    assert!(text.starts_with("HTTP/1.1 403 ") && text.contains("Retry-After: 3"));
    assert!(text.contains("Access denied") && text.contains(LOGIN_CSRF));
    let replay = transact(&mut link, &mut get.as_bytes(), None, &pending)?;
    assert!(replay.body.starts_with(b"HTTP/1.1 503 "));
    Ok(())
}

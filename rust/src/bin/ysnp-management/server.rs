// Local preview console. No general HTTP router, forwarded identities, remote
// sessions or filesystem access outside the private console lock database.
use super::ui;
use argon2::password_hash::rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::TcpListener,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::net::{UnixListener, UnixStream},
    },
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use ysnp::{
    Result,
    throttle::{FormLimits, Stage},
};

const SOCKET: &str = "/run/ysnp-management/token.sock";
const COOKIE: &str = "__Host-ysnp_updates";
const CSRF: &str = "__Host-ysnp_csrf";
const CODE_TTL: Duration = Duration::from_secs(600);
const SESSION_TTL: Duration = Duration::from_secs(900);
fn random() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    format!("{:x}", Sha256::digest(bytes))
}
fn valid(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit())
}
fn equal(a: &str, b: &str) -> bool {
    valid(a) && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

#[derive(Default)]
struct Access {
    limits: FormLimits,
    code: Option<([u8; 32], Instant)>,
    session: Option<(String, String, Instant)>,
}
impl Access {
    fn issue(&mut self) -> String {
        let token = random();
        self.code = Some((Sha256::digest(token.as_bytes()).into(), Instant::now()));
        token
    }
    fn consume(&mut self, value: &str) -> bool {
        if !valid(value) {
            return false;
        }
        let hash: [u8; 32] = Sha256::digest(value.as_bytes()).into();
        let ok = self
            .code
            .as_ref()
            .is_some_and(|(key, start)| start.elapsed() < CODE_TTL && bool::from(key.ct_eq(&hash)));
        if ok {
            self.code = None;
        }
        ok
    }
    fn signed_in(&self, cookie: &str, csrf: &str) -> bool {
        self.session.as_ref().is_some_and(|(id, nonce, start)| {
            start.elapsed() < SESSION_TTL && equal(cookie, id) && equal(nonce, csrf)
        })
    }
}
pub(super) fn token() -> Result<()> {
    let s = UnixStream::connect(SOCKET)?;
    s.set_read_timeout(Some(Duration::from_secs(3)))?;
    let mut buf = String::new();
    s.take(65).read_to_string(&mut buf)?;
    if !valid(&buf) {
        return Err("token service unavailable".into());
    }
    println!("{buf}");
    Ok(())
}
fn tokens(listener: UnixListener, state: Arc<Mutex<Access>>) {
    for mut stream in listener.incoming().flatten() {
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of_val(&cred) as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        } == 0
            && matches!(cred.uid, 0 | 110)
        {
            let code = state.lock().unwrap().issue();
            let _ = stream.write_all(code.as_bytes());
        }
    }
}

struct Request {
    path: String,
    post: bool,
    cookies: BTreeMap<String, String>,
    form: BTreeMap<String, String>,
}
fn decode(s: &str) -> Result<String> {
    // Tokens, enumerations and release tags have no whitespace.
    let mut out = String::new();
    let mut b = s.bytes();
    while let Some(c) = b.next() {
        let c = if c == b'%' {
            let pair = [
                b.next().ok_or("short escape")?,
                b.next().ok_or("short escape")?,
            ];
            u8::from_str_radix(std::str::from_utf8(&pair)?, 16)?
        } else {
            if c == b'+' {
                return Err("unexpected space".into());
            }
            c
        };
        if !c.is_ascii_alphanumeric() && !b"-_.+".contains(&c) {
            return Err("invalid form value".into());
        }
        out.push(c as char);
    }
    Ok(out)
}
fn request(input: &mut impl Read) -> Result<Request> {
    let mut bytes = [0u8; 8192];
    let mut used = 0;
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let header_end = loop {
        let n = input.read(&mut bytes[used..])?;
        if n == 0 {
            return Err("missing headers".into());
        }
        used += n;
        if let Some(i) = bytes[..used].windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let mut req = httparse::Request::new(&mut headers);
    if !req.parse(&bytes[..header_end])?.is_complete() || req.version != Some(1) {
        return Err("invalid request".into());
    }
    let path = req.path.ok_or("path")?.to_owned();
    let post = match (req.method, path.as_str()) {
        (Some("GET"), "/" | "/updates" | "/inventory") => false,
        (Some("POST"), "/login" | "/logout" | "/updates") => true,
        _ => return Err("unknown request".into()),
    };
    let mut h = BTreeMap::new();
    for field in req.headers.iter() {
        let key = field.name.to_ascii_lowercase();
        if key == "transfer-encoding" || h.insert(key, std::str::from_utf8(field.value)?).is_some()
        {
            return Err("unsupported framing".into());
        }
    }
    let host = *h.get("host").ok_or("host")?;
    if !matches!(host, "127.0.0.1:8181" | "localhost:8181") {
        return Err("untrusted host".into());
    }
    let length = h
        .get("content-length")
        .copied()
        .unwrap_or("0")
        .parse::<usize>()?;
    if length > 1024
        || used - header_end > length
        || (!post && length != 0)
        || (post
            && (h.get("origin").copied() != Some(format!("https://{host}").as_str())
                || h.get("content-type").copied() != Some("application/x-www-form-urlencoded")))
    {
        return Err("invalid request origin or length".into());
    }
    let mut cookies = BTreeMap::new();
    if let Some(cookie) = h.get("cookie") {
        for pair in cookie.split(';') {
            let (name, value) = pair.trim().split_once('=').ok_or("cookie")?;
            if matches!(name, COOKIE | CSRF)
                && (!valid(value) || cookies.insert(name.into(), value.into()).is_some())
            {
                return Err("invalid cookie".into());
            }
        }
    }
    let mut body = vec![0; length];
    body[..used - header_end].copy_from_slice(&bytes[header_end..used]);
    input.read_exact(&mut body[used - header_end..])?;
    let mut form = BTreeMap::new();
    if post {
        for field in std::str::from_utf8(&body)?.split('&') {
            let (k, v) = field.split_once('=').ok_or("malformed form")?;
            if !matches!(
                k,
                "token" | "_csrf" | "action" | "channel" | "tag" | "confirm"
            ) || form.insert(k.into(), decode(v)?).is_some()
            {
                return Err("unknown or duplicate field".into());
            }
        }
    }
    Ok(Request {
        post,
        path,
        cookies,
        form,
    })
}

struct Console {
    locks: Mutex<super::locks::Locks>,
    access: Arc<Mutex<Access>>,
    control: Mutex<UnixStream>,
}
fn response(status: &str, headers: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nConnection: close\r\nCache-Control: no-store\r\nContent-Type: text/html; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'\r\n{headers}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
}
fn cookie(name: &str, value: &str) -> String {
    let ttl = if value.is_empty() {
        0
    } else {
        SESSION_TTL.as_secs()
    };
    format!(
        "Set-Cookie: {name}={value}; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age={ttl}\r\n"
    )
}
impl Console {
    fn call(&self, args: &[&str]) -> Result<String> {
        let mut s = self.control.try_lock().map_err(|_| "busy")?;
        let msg = serde_json::to_vec(args)?;
        if msg.len() > 512 {
            return Err("invalid message".into());
        }
        s.write_all(&(msg.len() as u32).to_be_bytes())?;
        s.write_all(&msg)?;
        let mut size = [0; 4];
        s.read_exact(&mut size)?;
        let n = u32::from_be_bytes(size) as usize;
        let limit = if args == ["inventory"] {
            96 * 1024
        } else {
            2048
        };
        if !(1..=limit).contains(&n) {
            return Err("control reply too large".into());
        }
        let mut out = vec![0; n];
        s.read_exact(&mut out)?;
        Ok(String::from_utf8(out)?)
    }
    fn handle(&self, r: Request, peer: std::net::IpAddr) -> Result<String> {
        let get = |name: &str| r.form.get(name).map(String::as_str).unwrap_or("");
        let id = r.cookies.get(COOKIE).map(String::as_str).unwrap_or("");
        let csrf = r.cookies.get(CSRF).map(String::as_str).unwrap_or("");
        if r.post && !equal(csrf, get("_csrf")) {
            return Err("csrf".into());
        }
        let mut state = self.access.lock().map_err(|_| "session unavailable")?;
        let login = r.path == "/login";
        let confirmation =
            r.post && r.path == "/updates" && matches!(get("action"), "stage" | "channel");
        if login || (confirmation && state.signed_in(id, csrf)) {
            let stage = if login {
                Stage::Otp
            } else {
                Stage::Confirmation
            };
            let wait = state.limits.wait("admin", peer, None, stage);
            let accepted = if wait.is_some() {
                false
            } else {
                let verified = if login {
                    r.form.len() == 2 && state.consume(get("token"))
                } else {
                    state.consume(get("confirm"))
                };
                self.locks
                    .lock()
                    .map_err(|_| "lock database unavailable")?
                    .attempt(peer, verified)?
            };
            if !accepted {
                let seconds = wait
                    .unwrap_or_else(|| state.limits.record_failure("admin", peer, None, stage, 5));
                drop(state);
                let mut headers = format!("Retry-After: {seconds}\r\n");
                let status = if wait.is_some() {
                    "429 Too Many Requests"
                } else {
                    "403 Forbidden"
                };
                let message = format!(
                    "Sign-in or confirmation failed. Wait {seconds} seconds before retrying."
                );
                let body = if login {
                    let nonce = random();
                    headers.push_str(&cookie(CSRF, &nonce));
                    ui::login(&nonce, &message)
                } else {
                    ui::page(csrf, &self.call(&["status"])?, &message)
                };
                return Ok(response(status, &headers, &body));
            }
        }
        if login {
            let (id, nonce) = (random(), random());
            let headers = format!(
                "Location: /updates\r\n{}{}",
                cookie(COOKIE, &id),
                cookie(CSRF, &nonce)
            );
            state.session = Some((id, nonce, Instant::now()));
            return Ok(response("303 See Other", &headers, ""));
        }
        if !state.signed_in(id, csrf) {
            let nonce = random();
            let message = if r.post {
                "Sign-in failed or expired."
            } else {
                ""
            };
            return Ok(response(
                if r.post { "403 Forbidden" } else { "200 OK" },
                &cookie(CSRF, &nonce),
                &ui::login(&nonce, message),
            ));
        }
        if r.path == "/inventory" {
            drop(state);
            let inventory = self.call(&["inventory"]).unwrap_or_default();
            return Ok(response("200 OK", "", &ui::inventory(csrf, &inventory)));
        }
        if r.path == "/logout" {
            state.session = None;
            return Ok(response(
                "303 See Other",
                &format!("Location: /\r\n{}{}", cookie(COOKIE, ""), cookie(CSRF, "")),
                "",
            ));
        }
        let mut args = vec![];
        if r.post {
            if r.path != "/updates" {
                return Err("route".into());
            }
            let op = get("action");
            match op {
                "channel" => {
                    let channel = get("channel");
                    args.extend(["channel", channel]);
                    match channel {
                        "release" | "prerelease" => (),
                        "custom" if ysnp::valid_tag(get("tag")) => args.push(get("tag")),
                        _ => {
                            drop(state);
                            return Ok(response(
                                "400 Bad Request",
                                "",
                                &ui::page(
                                    csrf,
                                    &self.call(&["status"])?,
                                    "Enter a valid release tag, such as v1.2.3, and generate a fresh code.",
                                ),
                            ));
                        }
                    }
                }
                "stage" | "check" => args.push(op),
                _ => return Err("unknown action".into()),
            }
        }
        drop(state);
        let message = if args.is_empty() {
            String::new()
        } else {
            self.call(&args)?
        };
        let status = self.call(&["status"])?;
        Ok(response("200 OK", "", &ui::page(csrf, &status, &message)))
    }
}

pub(super) fn serve() -> Result<()> {
    if unsafe { libc::geteuid() } != 110 || unsafe { libc::fcntl(3, libc::F_GETFD) } < 0 {
        return Err("unprivileged service and private channel required".into());
    }
    let control = unsafe { UnixStream::from_raw_fd(3) };
    control.peer_addr()?;
    control.set_read_timeout(Some(Duration::from_secs(1250)))?;
    let tcp = TcpListener::bind("0.0.0.0:8181")?;
    let identity =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])?;
    std::fs::write("/run/ysnp-management/local.der", identity.cert.der())?;
    eprintln!(
        "Local TLS certificate SHA-256 {:x}",
        Sha256::digest(identity.cert.der())
    );
    let tls = Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![identity.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der())
                    .into(),
            )?,
    );
    let listener = UnixListener::bind(SOCKET)?;
    let state = Arc::new(Mutex::new(Access::default()));
    let console = Arc::new(Console {
        access: state.clone(),
        locks: Mutex::new(super::console_store()?),
        control: Mutex::new(control),
    });
    std::thread::Builder::new()
        .name("console-tokens".into())
        .spawn(move || tokens(listener, state))?;
    let work = move |listener: TcpListener| {
        for socket in listener.incoming().flatten() {
            let timeout = Some(Duration::from_secs(6));
            if socket.set_read_timeout(timeout).is_err()
                || socket.set_write_timeout(timeout).is_err()
            {
                continue;
            }
            let Ok(tls) = rustls::ServerConnection::new(tls.clone()) else {
                continue;
            };
            let Ok(peer) = socket.peer_addr() else {
                continue;
            };
            let mut stream = rustls::StreamOwned::new(tls, socket);
            let output = request(&mut stream)
                .and_then(|r| console.handle(r, peer.ip()))
                .unwrap_or_else(|_| response("403 Forbidden", "", ""));
            let _ = stream.write_all(output.as_bytes());
            stream.conn.send_close_notify();
            let _ = stream.flush();
        }
    };
    for _ in 0..3 {
        let w = work.clone();
        let listener = tcp.try_clone()?;
        std::thread::Builder::new().spawn(move || w(listener))?;
    }
    work(tcp);
    Err("console stopped".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn one_use_and_expiry() {
        let mut a = Access::default();
        let code = a.issue();
        assert!(a.consume(&code));
        assert!(!a.consume(&code));
        let code = a.issue();
        a.code.as_mut().unwrap().1 -= CODE_TTL;
        assert!(!a.consume(&code));
        let (id, csrf) = (random(), random());
        a.session = Some((id.clone(), csrf.clone(), Instant::now()));
        assert!(a.signed_in(&id, &csrf));
        assert!(!a.signed_in(&id, &random()));
        a.session.as_mut().unwrap().2 -= SESSION_TTL;
        assert!(!a.signed_in(&id, &csrf));
    }
    #[test]
    fn exact_origin_and_framing() {
        let msg = "POST /updates HTTP/1.1\r\nHost: localhost:8181\r\nOrigin: https://localhost:8181\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 12\r\n\r\naction=check";
        assert!(request(&mut msg.as_bytes()).is_ok());
        for bad in [
            msg.replace("https://", "http://"),
            msg.replace("Origin:", "X-Origin:"),
            msg.replace("localhost", "localhost.invalid"),
            msg.replace(
                "Content-Length: 12",
                "Content-Length: 12\r\nContent-Length: 12",
            ),
            msg.replace(
                "Content-Length",
                "Transfer-Encoding: chunked\r\nContent-Length",
            ),
            msg.replace("12\r\n\r\naction=check", "21\r\n\r\naction=check&action=x"),
        ] {
            assert!(request(&mut bad.as_bytes()).is_err())
        }
    }
}

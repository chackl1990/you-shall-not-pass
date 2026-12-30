//! Exercise the real HTTPS browser login in the disposable loopback VM.
//! No external DNS, redirects, real credentials or client-side trust bypass.
use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{Aead, Payload},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::{
    agreement, hkdf, hmac,
    rand::{SecureRandom, SystemRandom},
};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, StreamOwned,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use serde_json::{Value, json};
use socket2::{Domain, Socket, Type};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use ysnp::Result;

const LOGIN: &str = "/_gate/login";
const VERIFY: &str = "/_gate/verify";
const PASSWORD: &[u8] = br#"{"password":"LocalGateway_12345"}"#;
// Independent disposable VM seeds, decoded from RFC 6238's SHA-1 example
// and JBSWY3DPEHPK3PXP respectively. Reusing the first would trigger replay checks.
const SECOND_FACTOR: &[u8] = b"12345678901234567890";
const CODE_ONLY: &[u8] = b"Hello!\xde\xad\xbe\xef";
const TIMEOUT: Duration = Duration::from_secs(20);
const MARKER: &str = "gui-upstream-ok";
const LIMIT: usize = 32768;

fn local(port: u16) -> SocketAddr {
    (Ipv4Addr::LOCALHOST, port).into()
}

fn headers(input: &mut impl BufRead) -> Result<Vec<u8>> {
    let mut raw = Vec::new();
    while raw.len() < LIMIT {
        let n = (&mut *input)
            .take((LIMIT - raw.len()) as u64)
            .read_until(b'\n', &mut raw)?;
        if n == 0 {
            break;
        }
        if raw.ends_with(b"\r\n\r\n") {
            return Ok(raw);
        }
    }
    Err("invalid HTTP header block".into())
}

fn serve(socket: TcpStream, number: usize) -> Result<()> {
    socket.set_read_timeout(Some(TIMEOUT))?;
    socket.set_write_timeout(Some(TIMEOUT))?;
    let mut reader = BufReader::new(socket);
    let bytes = headers(&mut reader)?;
    let mut entries = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut entries);
    if !req.parse(&bytes)?.is_complete() || req.method != Some("GET") || req.path != Some("/") {
        return Err("unexpected backend request".into());
    }
    // The first request contains only portal cookies. The second mixes in
    // application state and untrusted headers that must never reach us.
    if req.headers.iter().any(|h| {
        h.name.eq_ignore_ascii_case("Authorization")
            || h.name.to_ascii_lowercase().starts_with("x-gate-")
    }) {
        return Err("private headers reached upstream".into());
    }
    let mut cookies = Vec::new();
    for header in req
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("Cookie"))
    {
        cookies.extend(std::str::from_utf8(header.value)?.split(';').map(str::trim));
    }
    cookies.sort_unstable();
    match number {
        1 if cookies.is_empty() => (),
        2 if cookies == ["__Host-app=synthetic", "theme=dark"] => (),
        _ => return Err("unexpected application cookies".into()),
    }
    write!(
        reader.get_mut(),
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{MARKER}",
        MARKER.len()
    )?;
    Ok(())
}

fn backend() -> Result<Arc<AtomicUsize>> {
    // The password and two-factor VM tests run back-to-back on this port.
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None)?;
    socket.set_reuse_address(true)?;
    socket.bind(&local(20005).into())?;
    socket.listen(8)?;
    let server: TcpListener = socket.into();
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = hits.clone();
    thread::spawn(move || {
        for socket in server.incoming().flatten() {
            let number = seen.fetch_add(1, Ordering::SeqCst) + 1;
            if serve(socket, number).is_err() {
                eprintln!("Unexpected GUI backend request or private headers");
                return;
            }
        }
    });
    Ok(hits)
}

struct Reply {
    code: u16,
    location: Option<String>,
    set_cookie: Vec<String>,
    body: String,
}

impl Reply {
    fn redirect(&self, path: &str) -> bool {
        self.code == 303 && self.location.as_deref() == Some(path)
    }

    fn session(&self) -> Result<&str> {
        let session = self.cookie("__Host-s_")?;
        let (name, token) = session.split_once('=').ok_or("invalid session cookie")?;
        if !hex(&name["__Host-s_".len()..], 12)
            || token.len() != 43
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        {
            return Err("invalid session format".into());
        }
        Ok(session)
    }

    fn cookie(&self, prefix: &str) -> Result<&str> {
        let mut found = self.set_cookie.iter().filter(|v| v.starts_with(prefix));
        let raw = found.next().ok_or("missing browser cookie")?;
        let mut fields = raw.split(';');
        let pair = fields.next().ok_or("invalid browser cookie")?;
        let attrs: Vec<String> = fields.map(|s| s.trim().to_ascii_lowercase()).collect();
        if found.next().is_some()
            || !["secure", "httponly", "path=/", "samesite=strict"]
                .iter()
                .all(|required| attrs.iter().any(|v| v == required))
            || attrs.iter().any(|v| v.starts_with("domain="))
        {
            return Err("missing browser cookie protections".into());
        }
        Ok(pair)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Password,
    TwoFactor,
    CodeOnly,
}

struct Browser {
    tls: Arc<ClientConfig>,
    host: &'static str,
    origin: String,
    mode: Mode,
}

impl Browser {
    fn new(mode: Mode) -> Result<Self> {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from_pem_file(
            "/opt/angie/run/config/gateway.pem",
        )?)?;
        let host = match mode {
            Mode::Password => "gui.test",
            Mode::TwoFactor => "otp.test",
            Mode::CodeOnly => "code.test",
        };
        Ok(Self {
            mode,
            host,
            origin: format!("https://{host}:19443"),
            tls: Arc::new(
                ClientConfig::builder()
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            ),
        })
    }

    fn request(
        &self,
        path: &str,
        cookies: &str,
        form: Option<&str>,
        csrf: Option<&str>,
    ) -> Result<Reply> {
        self.send(path, cookies, form, csrf, false)
    }

    fn send(
        &self,
        path: &str,
        cookies: &str,
        form: Option<&str>,
        csrf: Option<&str>,
        spoof: bool,
    ) -> Result<Reply> {
        let socket = TcpStream::connect_timeout(&local(19443), TIMEOUT)?;
        socket.set_read_timeout(Some(TIMEOUT))?;
        socket.set_write_timeout(Some(TIMEOUT))?;
        let tls = ClientConnection::new(self.tls.clone(), ServerName::try_from(self.host)?)?;
        let mut client = StreamOwned::new(tls, socket);
        let method = if form.is_some() { "POST" } else { "GET" };
        let mut request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}:19443\r\nConnection: close\r\n",
            self.host
        );
        if !cookies.is_empty() {
            request.push_str(&format!("Cookie: {cookies}\r\n"));
        }
        if spoof {
            request
                .push_str("X-Gate-Cookie: injected=reject\r\nAuthorization: Bearer synthetic\r\n");
        }
        if let Some(token) = csrf {
            request.push_str(&format!("X-CSRF-Token: {token}\r\n"));
        }
        if let Some(body) = form {
            request.push_str(&format!("Origin: {}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n", self.origin, body.len()));
        }
        request.push_str("\r\n");
        request.push_str(form.unwrap_or_default());
        client.write_all(request.as_bytes())?;
        client.flush()?;
        let mut reader = BufReader::new(client);
        let raw = headers(&mut reader)?;
        let mut entries = [httparse::EMPTY_HEADER; 64];
        let mut http = httparse::Response::new(&mut entries);
        if !http.parse(&raw)?.is_complete() {
            return Err("incomplete response".into());
        }
        let mut reply = Reply {
            code: http.code.ok_or("missing HTTP status")?,
            location: None,
            set_cookie: Vec::new(),
            body: String::new(),
        };
        let mut len = 0;
        for header in http.headers.iter() {
            let value = std::str::from_utf8(header.value)?;
            if header.name.eq_ignore_ascii_case("Location") {
                reply.location = Some(value.strip_prefix(&self.origin).unwrap_or(value).to_owned());
            } else if header.name.eq_ignore_ascii_case("Set-Cookie") {
                reply.set_cookie.push(value.to_owned());
            } else if header.name.eq_ignore_ascii_case("Content-Length") {
                len = value.parse::<usize>()?;
            }
        }
        if len > LIMIT {
            return Err("oversized portal response".into());
        }
        if reply.code == 200 {
            let mut body = vec![0; len];
            reader.read_exact(&mut body)?;
            reply.body = String::from_utf8(body).map_err(|_| "invalid response body")?;
        }
        Ok(reply)
    }

    fn submit(&self, path: &str, cookies: &str, csrf: &str, form: &str) -> Result<Reply> {
        let challenge = self.request(
            "/_gate/challenge",
            cookies,
            Some(&format!("operation={}&_form={form}", encode(path))),
            Some(csrf),
        )?;
        if challenge.code != 200 {
            return Err(format!("secure form failed with HTTP {}", challenge.code).into());
        }
        let (username, envelope) = match (path, self.mode) {
            (LOGIN, Mode::Password | Mode::TwoFactor) => {
                ("&username=demo", seal(&challenge.body, PASSWORD)?)
            }
            (VERIFY, Mode::TwoFactor) | (LOGIN, Mode::CodeOnly) => {
                let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
                let seed = if self.mode == Mode::CodeOnly {
                    CODE_ONLY
                } else {
                    SECOND_FACTOR
                };
                let data = serde_json::to_vec(&json!({"code":totp(seed, now)}))?;
                ("", seal(&challenge.body, &data)?)
            }
            _ => return Err("unknown login step".into()),
        };
        self.request(
            path,
            cookies,
            Some(&format!(
                "_csrf={csrf}&_form={form}{username}&_sealed={}",
                encode(&envelope)
            )),
            None,
        )
    }
}

fn hex(text: &str, length: usize) -> bool {
    text.len() == length && text.bytes().all(|b| matches!(b, b'0'..=b'9'|b'a'..=b'f'))
}

fn totp(seed: &[u8], now: u64) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, seed);
    let tag = hmac::sign(&key, &(now / 30).to_be_bytes());
    let bytes = tag.as_ref();
    let offset = usize::from(bytes[19] & 15);
    let value = u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap()) & 0x7fff_ffff;
    format!("{:06}", value % 1_000_000)
}

// Match app/public/auth.js with independent one-use encrypted submissions
// for the password and, if requested, the authenticator code.
fn seal(response: &str, fields: &[u8]) -> Result<String> {
    const FAILED: &str = "invalid secure form challenge";
    const PREFIX: &str = "MCowBQYDK2VuAyEA"; // X25519 SubjectPublicKeyInfo header
    let challenge: Value = serde_json::from_str(response).map_err(|_| FAILED)?;
    let id = challenge["id"]
        .as_str()
        .filter(|s| hex(s, 64))
        .ok_or(FAILED)?;
    let encoded = challenge["public_key"]
        .as_str()
        .and_then(|s| s.strip_prefix(PREFIX))
        .ok_or(FAILED)?;
    let raw = STANDARD.decode(encoded).map_err(|_| FAILED)?;
    let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, raw);
    let rng = SystemRandom::new();
    let pair =
        agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng).map_err(|_| FAILED)?;
    let key = format!(
        "{PREFIX}{}",
        STANDARD.encode(pair.compute_public_key().map_err(|_| FAILED)?.as_ref())
    );
    let mut secret = [0; 32];
    agreement::agree_ephemeral(pair, &peer, |shared| {
        hkdf::Salt::new(hkdf::HKDF_SHA256, id.as_bytes())
            .extract(shared)
            .expand(&[b"secure form submission"], hkdf::HKDF_SHA256)?
            .fill(&mut secret)
    })
    .map_err(|_| FAILED)?
    .map_err(|_| FAILED)?;
    let mut iv = [0; 12];
    rng.fill(&mut iv).map_err(|_| FAILED)?;
    let data = Aes256Gcm::new_from_slice(&secret)
        .map_err(|_| FAILED)?
        .encrypt(
            (&iv).into(),
            Payload {
                msg: fields,
                aad: id.as_bytes(),
            },
        )
        .map_err(|_| FAILED)?;
    Ok(
        json!({"id":id,"key":key,"iv":STANDARD.encode(iv),"data":STANDARD.encode(data)})
            .to_string(),
    )
}

fn encode(text: &str) -> String {
    use std::fmt::Write as _;
    let mut result = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
            result.push(byte as char);
        } else {
            write!(result, "%{byte:02X}").unwrap();
        }
    }
    result
}

fn hidden<'a>(body: &'a str, field: &str, length: usize) -> Result<&'a str> {
    body.split_once(&format!("name=\"{field}\" value=\""))
        .and_then(|(_, s)| s.split_once('"'))
        .map(|(value, _)| value)
        .filter(|s| hex(s, length))
        .ok_or_else(|| "missing hidden login field".into())
}

fn main() -> Result<()> {
    let mode = match std::env::args_os().skip(1).collect::<Vec<_>>().as_slice() {
        [] => Mode::Password,
        [arg] if arg == "--otp" => Mode::TwoFactor,
        [arg] if arg == "--code-only" => Mode::CodeOnly,
        _ => return Err("Usage: browser_probe [--otp | --code-only]".into()),
    };
    let hits = backend()?;
    let browser = Browser::new(mode)?;
    let initial = browser.request("/", "", None, None)?;
    if !initial.redirect(LOGIN) || hits.load(Ordering::SeqCst) != 0 {
        return Err(format!("expected login redirect, received HTTP {}", initial.code).into());
    }
    let page = browser.request(LOGIN, "", None, None)?;
    if page.code != 200
        || !page.body.contains("data-sealed")
        || !page.body.contains("data-secret disabled")
        || (mode != Mode::CodeOnly && !page.body.contains(r#"name="password""#))
    {
        return Err(format!("expected sealed login page, received HTTP {}", page.code).into());
    }
    if mode == Mode::CodeOnly
        && (page.body.matches(r#"name="code""#).count() != 1
            || !page.body.contains(r#"pattern="[0-9]{6}""#)
            || !page.body.contains(r#"maxlength="6""#)
            || ["username", "password", "remember"]
                .iter()
                .any(|name| page.body.contains(&format!(r#"name="{name}""#))))
    {
        return Err("expected only a single six-digit authenticator field".into());
    }
    let csrf = hidden(&page.body, "_csrf", 64)?;
    let form = hidden(&page.body, "_form", 104)?;
    let cookie = page.cookie("__Host-csrf=")?;
    if cookie.strip_prefix("__Host-csrf=") != Some(csrf) {
        return Err("CSRF cookie mismatch".into());
    }
    let first = browser.submit(LOGIN, cookie, csrf, form)?;
    let login = if mode == Mode::TwoFactor {
        if !first.redirect(VERIFY) {
            return Err(format!("missing second-factor redirect after HTTP {}", first.code).into());
        }
        let pending = first.session()?;
        let cookies = format!("{cookie}; {pending}");
        let denied = browser.request("/", &cookies, None, None)?;
        if !denied.redirect(LOGIN) || hits.load(Ordering::SeqCst) != 0 {
            return Err("password alone admitted the client".into());
        }
        if !browser
            .request(LOGIN, &cookies, None, None)?
            .redirect(VERIFY)
        {
            return Err("pending login did not resume verification".into());
        }
        let verify = browser.request(VERIFY, &cookies, None, None)?;
        if verify.code != 200
            || !verify.body.contains("data-sealed")
            || !verify.body.contains(r#"name="code""#)
            || !verify.body.contains("data-secret disabled")
            || hidden(&verify.body, "_csrf", 64)? != csrf
        {
            return Err("missing sealed authenticator form".into());
        }
        let second = hidden(&verify.body, "_form", 104)?;
        if second == form || hits.load(Ordering::SeqCst) != 0 {
            return Err("unexpected access before second factor".into());
        }
        let verified = browser.submit(VERIFY, &cookies, csrf, second)?;
        let active = verified.session()?;
        if pending == active
            || pending.split_once('=').map(|p| p.0) != active.split_once('=').map(|p| p.0)
            || !browser.request("/", &cookies, None, None)?.redirect(LOGIN)
            || hits.load(Ordering::SeqCst) != 0
        {
            return Err("pending session was not safely replaced".into());
        }
        verified
    } else {
        first
    };
    // Ruby-compatible hosts may present a same-origin continuation link
    // instead of the direct 303 after a successful login.
    if !(login.redirect("/")
        || login.code == 200 && login.body.contains(r#"id="continue-to-host" href="/""#))
    {
        return Err(format!("login failed with HTTP {}", login.code).into());
    }
    let session = login.session()?;
    if mode == Mode::CodeOnly
        && login.set_cookie.iter().any(|v| {
            v.starts_with("__Host-s_")
                && v.split(';').any(|attr| {
                    let key = attr.trim().split('=').next().unwrap_or_default();
                    key.eq_ignore_ascii_case("Max-Age") || key.eq_ignore_ascii_case("Expires")
                })
        })
    {
        return Err("unexpected persistent code-only session".into());
    }
    let (name, _) = session.split_once('=').ok_or("invalid session cookie")?;
    let cookies = format!("{cookie}; {session}");
    let protected = browser.request("/", &cookies, None, None)?;
    if protected.code != 200 || protected.body != MARKER || hits.load(Ordering::SeqCst) != 1 {
        return Err(format!(
            "GUI authorization or cookie filtering failed with HTTP {}",
            protected.code
        )
        .into());
    }
    let mixed = format!("theme=dark; {cookie}; __Host-app=synthetic; {session}");
    let app = browser.send("/", &mixed, None, None, true)?;
    if app.code != 200 || app.body != MARKER || hits.load(Ordering::SeqCst) != 2 {
        return Err(format!("application cookie filtering failed with HTTP {}", app.code).into());
    }
    let logout = browser.request(
        "/_gate/logout",
        &cookies,
        Some(&format!("_csrf={csrf}")),
        None,
    )?;
    if !logout.redirect(LOGIN) {
        return Err(format!("logout failed with HTTP {}", logout.code).into());
    }
    if logout.cookie("__Host-s_")? != format!("{name}=")
        || !logout.set_cookie.iter().any(|line| {
            line.starts_with(name)
                && line
                    .split(';')
                    .any(|attr| attr.trim().eq_ignore_ascii_case("Max-Age=0"))
        })
    {
        return Err("logout did not expire the session cookie".into());
    }
    // Keep the old browser cookie to test server-side invalidation too.
    let after = browser.request("/", &cookies, None, None)?;
    if !after.redirect(LOGIN) || hits.load(Ordering::SeqCst) != 2 {
        return Err("logged-out session still admitted".into());
    }
    if mode == Mode::CodeOnly {
        println!("TOTP-only login, session cookie, private headers and logout passed");
    } else if mode == Mode::TwoFactor {
        println!(
            "GUI password, mandatory TOTP, session rotation, cookie filtering and logout passed"
        );
    } else {
        println!("GUI HTTPS redirect, sealed login, session, cookie filtering and logout passed");
    }
    Ok(())
}

#[test]
fn browser_submission_matches_gateway_and_cannot_be_reused() -> Result<()> {
    use ysnp::envelopes::{Binding, Forms, Stage};
    let now = 1_700_000_000;
    let csrf = "b".repeat(64);
    let binding = Binding {
        scope: "hosts:8",
        ip: Ipv4Addr::LOCALHOST.into(),
        csrf: &csrf,
        session: None,
        operation: LOGIN,
        login: Some("gui"),
    };
    let mut forms = Forms::new()?;
    let form = forms.issue(&binding, now)?;
    let challenge = forms.challenge(&binding, &form, now)?;
    let body = seal(&serde_json::to_string(&challenge)?, PASSWORD)?;
    assert!(!body.contains("LocalGateway_12345"));
    let fields = forms.open(&binding, &form, &body, Stage::Password, now)?;
    assert!(fields["password"] == "LocalGateway_12345");
    assert!(
        forms
            .open(&binding, &form, &body, Stage::Password, now)
            .is_err()
    );
    assert_eq!(encode("+/="), "%2B%2F%3D");
    Ok(())
}

#[test]
fn otp_submission_uses_the_pending_session_and_separate_operation() -> Result<()> {
    use ysnp::envelopes::{Binding, Forms, Stage};
    let now = 1_700_000_000;
    let csrf = "b".repeat(64);
    let ticket = "a".repeat(43);
    let binding = Binding {
        scope: "hosts:9",
        ip: Ipv4Addr::LOCALHOST.into(),
        csrf: &csrf,
        session: Some(&ticket),
        operation: VERIFY,
        login: Some("gui_totp"),
    };
    let mut forms = Forms::new()?;
    let form = forms.issue(&binding, now)?;
    let challenge = forms.challenge(&binding, &form, now)?;
    let code = totp(SECOND_FACTOR, 59);
    assert!(code == "287082");
    let body = seal(
        &serde_json::to_string(&challenge)?,
        &serde_json::to_vec(&json!({"code":code}))?,
    )?;
    let unbound = Binding {
        session: None,
        ..binding
    };
    assert!(
        forms
            .open(&unbound, &form, &body, Stage::Verify, now)
            .is_err()
    );
    let fields = forms.open(&binding, &form, &body, Stage::Verify, now)?;
    assert!(fields.len() == 1 && fields["code"] == code);
    Ok(())
}

#[test]
fn code_only_submission_uses_the_login_operation() -> Result<()> {
    use ysnp::envelopes::{Binding, Forms, Stage};
    let now = 1_700_000_000;
    let csrf = "c".repeat(64);
    let binding = Binding {
        scope: "hosts:10",
        ip: Ipv4Addr::LOCALHOST.into(),
        csrf: &csrf,
        session: None,
        operation: LOGIN,
        login: Some("totp"),
    };
    let mut forms = Forms::new()?;
    let form = forms.issue(&binding, now)?;
    let challenge = forms.challenge(&binding, &form, now)?;
    let code = totp(CODE_ONLY, 59);
    assert!(code == "996554");
    let body = seal(
        &serde_json::to_string(&challenge)?,
        &serde_json::to_vec(&json!({"code":code}))?,
    )?;
    let fields = forms.open(&binding, &form, &body, Stage::Otp, now)?;
    assert!(fields.len() == 1 && fields["code"] == code);
    Ok(())
}

//! Fixed, inherited socket pairs connect the console instance of Public with
//! the session authority. The ordinary application Public process gets none.
use crate::Result;
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    net::IpAddr,
    sync::Arc,
};
use zeroize::{Zeroize, Zeroizing};

#[path = "console/http.rs"]
mod http;
pub use http::{Head, angie_peer};

pub const UID: u32 = 115;
pub const PRIVATE_BASE: i32 = 6;
pub const DIRECT: usize = 4;
pub const COOKIE: &str = "__Host-ysnp_updates";
pub const CSRF: &str = "__Host-ysnp_csrf";
// A late signed-out page must never replace a newly authenticated cookie.
pub const LOGIN_CSRF: &str = "__Host-ysnp_login";
pub const HEAD: usize = 8192;
pub const MAX_RESPONSE: usize = 2 * crate::REPLY_LIMIT + HEAD;
pub fn workers(live: bool) -> usize {
    DIRECT + if live { 2 } else { 0 }
}

// Only the direct preview needs an inherited channel for delayed TLS replies.
pub fn channels(live: bool) -> usize {
    workers(live) + usize::from(!live)
}

// A header-only decision. Never include a path, API token, password,
// authenticator code or an application cookie in this projection.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    pub peer: IpAddr,
    pub hostname: String,
    pub forwarded: Option<String>,
    pub real: Option<String>,
    pub ticket: String,
    pub csrf: String,
}
#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub enum State {
    Guest,
    Factor,
    Setup,
    Signed,
    ChangePassword,
    Preview,
    Blocked,
    Close,
    WrongHost,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub id: [u8; 32],
    pub scope: [u8; 32],
}

impl Grant {
    pub fn bind(key: &str, proof: &Proof, via_host: bool, method: &str, uri: &str) -> Result<Self> {
        use sha2::{Digest, Sha256};
        if key.len() != 64 || !key.bytes().all(|c| c.is_ascii_hexdigit()) || !uri.starts_with('/') {
            return Err("invalid grant".into());
        }
        let context = Zeroizing::new(serde_json::to_vec(&(via_host, method, uri, proof))?);
        Ok(Self {
            id: Sha256::digest(key.as_bytes()).into(),
            scope: Sha256::digest(context.as_slice()).into(),
        })
    }
}

// TLS for the isolated preview only. Neither an account profile nor a signing authority
// is ever transferred. Cache snapshots use a process-local generation.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub generation: u64,
    pub certificate: String,
    pub key: String,
}
impl Drop for Identity {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}
impl Identity {
    pub fn configuration(&self) -> Result<(Arc<rustls::ServerConfig>, Vec<u8>)> {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
        let chain = CertificateDer::pem_slice_iter(self.certificate.as_bytes())
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let leaf = chain
            .first()
            .ok_or("missing management certificate")?
            .to_vec();
        let key = PrivateKeyDer::from_pem_slice(self.key.as_bytes())?;
        let config = rustls::ServerConfig::builder_with_provider(crate::tls_provider())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(chain, key)?;
        Ok((Arc::new(config), leaf))
    }
}

// Pre-authentication views are rendered by Public. The only enrollment
// secret is for a pending setup that has already proved its password.
#[derive(Deserialize, Serialize)]
#[serde(tag = "view", deny_unknown_fields)]
pub enum Page {
    Login {
        csrf: String,
        form: String,
        verify: bool,
        managed: bool,
        remember: bool,
        enrollment: Option<(String, String)>,
        failed: bool,
        delay: Option<u64>,
    },
    Setup {
        csrf: String,
        form: String,
        failed: bool,
        delay: Option<u64>,
    },
}
impl Page {
    pub fn message(self) -> Result<String> {
        Ok(format!("\x01{}", serde_json::to_string(&self)?))
    }
    pub fn failed(&self) -> bool {
        match self {
            Self::Login { failed, .. } | Self::Setup { failed, .. } => *failed,
        }
    }
}

pub fn response(status: &str, headers: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nConnection: close\r\nCache-Control: no-store\r\nContent-Type: text/html; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: same-origin\r\nContent-Security-Policy: default-src 'none'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'\r\n{headers}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

pub fn frame(input: &mut impl Read, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut length = [0; 4];
    input.read_exact(&mut length)?;
    let len = u32::from_be_bytes(length) as usize;
    if len > limit {
        return Err("invalid console frame".into());
    }
    let mut data = Zeroizing::new(vec![0; len]);
    input.read_exact(&mut data)?;
    Ok(data)
}
pub fn send(output: &mut impl Write, data: &[u8]) -> Result<()> {
    output.write_all(&u32::try_from(data.len())?.to_be_bytes())?;
    output.write_all(data)?;
    Ok(())
}
pub fn json(output: &mut impl Write, value: &impl Serialize) -> Result<()> {
    let data = Zeroizing::new(serde_json::to_vec(value)?);
    send(output, &data)
}

pub const SESSION_TTL: std::time::Duration = std::time::Duration::from_secs(900);
pub fn cookie(name: &str, value: &str) -> String {
    let ttl = if value.is_empty() {
        0
    } else {
        SESSION_TTL.as_secs()
    };
    format!(
        "Set-Cookie: {name}={value}; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age={ttl}\r\n"
    )
}

pub enum Denial {
    Hidden,
    Forbidden,
    WrongHost,
    Close,
    Login,
    Verify,
    Setup,
    Account,
}
impl Denial {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Hidden => "hidden",
            Self::Forbidden => "forbidden",
            Self::WrongHost => "wrong",
            Self::Close => "close",
            Self::Login => "login",
            Self::Verify => "verify",
            Self::Setup => "setup",
            Self::Account => "account",
        }
    }
    fn reply(self) -> String {
        let redirect = |path| response("303 See Other", &format!("Location: {path}\r\n"), "");
        match self {
            Self::Hidden => response("404 Not Found", "", ""),
            Self::Forbidden => response("403 Forbidden", "", ""),
            Self::WrongHost => response("421 Misdirected Request", "", ""),
            Self::Close => String::new(),
            Self::Login => redirect("/login"),
            Self::Verify => redirect("/_gate/verify"),
            Self::Setup => redirect("/_gate/setup"),
            Self::Account => redirect("/account"),
        }
    }
}
pub fn admission(state: State, raw: &str, read: bool, via_host: bool) -> Option<String> {
    denial(state, raw, read, via_host).map(Denial::reply)
}

// Also enforced by the session authority on the private form channel.
// Only credential forms and their assets may take this route.
pub fn public_form(state: State, raw: &str, read: bool) -> bool {
    if read && matches!(raw, "/login/form.css" | "/login/auth.js") {
        return true;
    }
    match state {
        State::Setup => {
            matches!(raw, "/_gate/setup" | "/login/challenge")
                || read && matches!(raw, "/_gate/choices.css" | "/_gate/choices.js")
        }
        State::Guest | State::Factor => matches!(
            raw,
            "/login" | "/_gate/verify" | "/login/challenge" | "/logout" | "/_gate/logout"
        ),
        _ => false,
    }
}

/// A complete browser login is mandatory even for token issuance. On an
/// Angie management host the API and first-run setup are always hidden.
pub fn denial(state: State, raw: &str, read: bool, via_host: bool) -> Option<Denial> {
    use State::*;
    let path = raw.split('?').next().unwrap_or_default();
    let hidden = || Some(Denial::Hidden);
    let forbidden = || Some(Denial::Forbidden);
    match state {
        Close => return Some(Denial::Close),
        Blocked => return forbidden(),
        WrongHost => return Some(Denial::WrongHost),
        _ => (),
    }
    if matches!(path, "/metrics" | "/favicon.ico" | "/robots.txt")
        || (via_host && (path == "/_gate/setup" || state == Setup))
    {
        return hidden();
    }
    if path == "/api" || path.starts_with("/api/") {
        return if state == Signed && !via_host {
            None
        } else {
            hidden()
        };
    }
    if matches!(state, Preview | Signed) {
        return None;
    }
    if read && matches!(raw, "/login/form.css" | "/login/auth.js") {
        return None;
    }
    if state == Setup {
        return match raw {
            "/_gate/setup" | "/login/challenge" => None,
            "/_gate/choices.css" | "/_gate/choices.js" if read => None,
            "/monitoring/live" => forbidden(),
            _ if read => Some(Denial::Setup),
            _ => forbidden(),
        };
    }
    if matches!(
        raw,
        "/login" | "/_gate/verify" | "/login/challenge" | "/logout" | "/_gate/logout"
    ) {
        return None;
    }
    if state == ChangePassword {
        return if matches!(raw, "/account" | "/_gate/account" | "/_gate/change")
            || read && path.starts_with("/_gate/")
        {
            None
        } else if read {
            Some(Denial::Account)
        } else {
            forbidden()
        };
    }
    if path == "/monitoring/live" {
        return forbidden();
    }
    if path.starts_with("/_gate/") && raw != "/_gate/login" {
        return hidden();
    }
    if !read {
        return forbidden();
    }
    Some(if state == Factor {
        Denial::Verify
    } else {
        Denial::Login
    })
}

#[test]
fn management_requires_a_completed_public_sign_in() {
    use State::*;
    for s in [Guest, Factor, ChangePassword, Setup, Preview] {
        for (path, read) in [
            ("/api", true),
            ("/api/monitoring", true),
            ("/api/v1/hosts?x", true),
            ("/api/tokens", false),
            ("/api/v1/tokens/2fa", false),
        ] {
            assert!(
                admission(s, path, read, false)
                    .unwrap()
                    .starts_with("HTTP/1.1 404")
            );
            assert!(
                admission(Signed, path, read, true)
                    .unwrap()
                    .starts_with("HTTP/1.1 404")
            );
            assert!(admission(Signed, path, read, false).is_none());
        }
    }
    for (state, path) in [
        (Guest, "/login"),
        (Factor, "/_gate/verify"),
        (ChangePassword, "/account"),
        (Setup, "/_gate/setup"),
    ] {
        assert!(
            admission(state, "/hosts", true, false)
                .unwrap()
                .contains(&format!("Location: {path}\r\n"))
        );
        assert!(admission(state, path, true, false).is_none());
        assert!(
            admission(state, "/hosts", false, false)
                .unwrap()
                .starts_with("HTTP/1.1 403")
        );
    }
    assert!(
        admission(Guest, "/_gate/tabler.min.css", true, false)
            .unwrap()
            .starts_with("HTTP/1.1 404")
    );
    assert!(
        admission(Guest, "/favicon.ico", true, false)
            .unwrap()
            .starts_with("HTTP/1.1 404")
    );
    assert!(admission(Guest, "/login/auth.js", true, true).is_none());
    assert!(admission(Signed, "/backups", true, true).is_none());
    assert!(
        admission(Setup, "/_gate/setup", true, true)
            .unwrap()
            .starts_with("HTTP/1.1 404")
    );
    assert!(
        admission(Close, "/login/form.css", true, true)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn setup_and_login_never_open_the_private_channel_for_other_operations() {
    for state in [
        State::Guest,
        State::Setup,
        State::Factor,
        State::ChangePassword,
        State::Signed,
    ] {
        for target in [
            "/",
            "/hosts",
            "/monitoring/live",
            "/api/tokens",
            "/_gate/change",
            "/login?next=/hosts",
        ] {
            assert!(!public_form(state, target, true));
            assert!(!public_form(state, target, false));
        }
    }
    for target in [
        "/login/challenge",
        "/_gate/setup",
        "/_gate/choices.js",
        "/_gate/choices.css",
    ] {
        assert!(public_form(State::Setup, target, true));
        assert!(denial(State::Setup, target, true, false).is_none());
        assert!(matches!(
            denial(State::Setup, target, true, true),
            Some(Denial::Hidden)
        ));
    }
    assert!(public_form(State::Factor, "/_gate/verify", false));
    assert!(public_form(State::Guest, "/login", false));
    assert!(!public_form(State::Signed, "/login/challenge", false));
    assert!(!public_form(State::Guest, "/_gate/setup", false));
}

#[test]
fn a_grant_is_bound_to_the_actual_request() -> Result<()> {
    let mut proof = Proof {
        peer: "192.0.2.1".parse()?,
        hostname: "console.example.org".into(),
        forwarded: None,
        real: None,
        ticket: "a".repeat(64),
        csrf: "b".repeat(64),
    };
    let key = "f".repeat(64);
    let bind = |proof: &Proof| Grant::bind(&key, proof, false, "GET", "/hosts?q=1");
    assert!(Grant::bind("", &proof, false, "GET", "/").is_err());
    let original = bind(&proof)?;
    for (entry, method, path) in [
        (true, "GET", "/hosts?q=1"),
        (false, "POST", "/hosts?q=1"),
        (false, "GET", "/hosts?q=2"),
        (false, "GET", "/hosts"),
    ] {
        assert!(original.scope != Grant::bind(&key, &proof, entry, method, path)?.scope);
    }
    proof.peer = "192.0.2.2".parse()?;
    let other = bind(&proof)?;
    assert!(original.scope != other.scope);
    proof.hostname = "other.example.org".into();
    let host = bind(&proof)?;
    assert!(other.scope != host.scope);
    proof.ticket = "d".repeat(64);
    let session = bind(&proof)?;
    assert!(host.scope != session.scope);
    proof.csrf = "e".repeat(64);
    assert!(session.scope != bind(&proof)?.scope);
    Ok(())
}

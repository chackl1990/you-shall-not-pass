//! Disposable loopback VM only. Uses the console's pinned DER and a fixture
//! administrator. Never send these sample values to a deployment.
#[path = "support/seal.rs"]
mod sealed;
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, StreamOwned,
    pki_types::{CertificateDer, ServerName},
};
use sealed::{encode, hex, hidden, seal, totp};
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    net::TcpStream,
    process::Command,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use ysnp::Result;

const CSRF: &str = "__Host-ysnp_csrf";
const SESSION: &str = "__Host-ysnp_updates";
const VERIFY: &str = "/_gate/verify";
const TIMEOUT: Duration = Duration::from_secs(30);

struct Browser(Arc<ClientConfig>);
struct Reply {
    headers: String,
    body: String,
}
impl Reply {
    fn cookie(&self, name: &str) -> Result<&str> {
        let prefix = format!("Set-Cookie: {name}=");
        let raw = self
            .headers
            .lines()
            .find_map(|s| s.strip_prefix(&prefix))
            .ok_or("missing cookie")?;
        let (token, flags) = raw.split_once(';').ok_or("missing flags")?;
        if !hex(token, 64) || !flags.contains("Secure; HttpOnly; SameSite=Strict; Path=/") {
            return Err("invalid cookie".into());
        }
        Ok(token)
    }
    fn cookies(&self) -> Result<String> {
        Ok(format!(
            "{SESSION}={}; {CSRF}={}",
            self.cookie(SESSION)?,
            self.cookie(CSRF)?
        ))
    }
}
impl Browser {
    fn request(
        &self,
        path: &str,
        cookies: &str,
        body: &str,
        header: &str,
        status: u16,
    ) -> Result<Reply> {
        let socket = TcpStream::connect_timeout(&"127.0.0.1:8181".parse()?, TIMEOUT)?;
        socket.set_read_timeout(Some(TIMEOUT))?;
        socket.set_write_timeout(Some(TIMEOUT))?;
        let tls = ClientConnection::new(self.0.clone(), ServerName::try_from("127.0.0.1")?)?;
        let mut stream = StreamOwned::new(tls, socket);
        let method = if body.is_empty() { "GET" } else { "POST" };
        let mut raw =
            format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:8181\r\nConnection: close\r\n");
        if !cookies.is_empty() {
            raw.push_str(&format!("Cookie: {cookies}\r\n"));
        }
        if !body.is_empty() {
            raw.push_str(&format!("Origin: https://127.0.0.1:8181\r\nContent-Type: application/x-www-form-urlencoded;charset=UTF-8\r\nContent-Length: {}\r\n",body.len()));
        }
        if !header.is_empty() {
            raw.push_str(&format!("X-CSRF-Token: {header}\r\n"));
        }
        raw.push_str("\r\n");
        raw.push_str(body);
        stream.write_all(raw.as_bytes())?;
        stream.flush()?;
        let mut result = String::new();
        stream.take(262144).read_to_string(&mut result)?;
        let (headers, body) = result.split_once("\r\n\r\n").ok_or("missing response")?;
        let code = headers
            .split_ascii_whitespace()
            .nth(1)
            .ok_or("missing status")?
            .parse::<u16>()?;
        if code != status
            || !headers.contains("Cache-Control: no-store")
            || !headers
                .lines()
                .any(|line| line == format!("Content-Length: {}", body.len()))
        {
            return Err(
                format!("{path} expected HTTP {status}, got {code} or invalid headers").into(),
            );
        }
        Ok(Reply {
            headers: headers.into(),
            body: body.into(),
        })
    }
    fn submit(&self, path: &str, cookies: &str, page: &Reply) -> Result<Reply> {
        let csrf = hidden(&page.body, "_csrf", 64)?;
        let form = hidden(&page.body, "_form", 104)?;
        if !page.body.contains("data-secret disabled")
            || !page.body.contains("/login/auth.js")
            || !page.headers.contains("connect-src 'self'")
        {
            return Err("missing protected form".into());
        }
        let challenge = self.request(
            "/login/challenge",
            cookies,
            &format!("operation={}&_form={form}", encode(path)),
            csrf,
            200,
        )?;
        let (name, secrets) = if path == VERIFY {
            let time = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            ("", json!({"code":totp(b"12345678901234567890",time)}))
        } else {
            (
                "&username=alice",
                json!({"password":"SyntheticAdministrator_12345"}),
            )
        };
        let payload = seal(&challenge.body, &serde_json::to_vec(&secrets)?)?;
        let body = format!(
            "_csrf={csrf}&_form={form}{name}&_sealed={}",
            encode(&payload)
        );
        self.request(path, cookies, &body, "", 303)
    }
}
fn main() -> Result<()> {
    let otp = match std::env::args_os().skip(1).collect::<Vec<_>>().as_slice() {
        [] => true,
        [arg] if arg == "--password" => false,
        _ => return Err("Use admin_probe [--password]".into()),
    };
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(std::fs::read(
        "/run/ysnp-management/local.der",
    )?))?;
    let browser = Browser(Arc::new(
        ClientConfig::builder_with_provider(ysnp::tls_provider())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ));
    let login = browser.request("/", "", "", "", 200)?;
    let csrf = login.cookie(CSRF)?;
    let cookies = format!("{CSRF}={csrf}");
    let output = Command::new("/usr/local/bin/ysnp-management")
        .arg("token")
        .output()?;
    let code = std::str::from_utf8(&output.stdout)?.trim();
    if !output.status.success() || !hex(code, 64) {
        return Err("CLI confirmation unavailable".into());
    }
    browser.request(
        "/login",
        &cookies,
        &format!("_csrf={csrf}&token={code}"),
        "",
        403,
    )?;
    let first = browser.submit("/login", &cookies, &login)?;
    let signed = if otp {
        if !first.headers.contains("Location: /_gate/verify\r\n") {
            return Err("missing authenticator step".into());
        }
        let pending = first.cookies()?;
        browser.request("/api/monitoring", &pending, "", "", 403)?;
        let verify = browser.request(VERIFY, &pending, "", "", 200)?;
        let active = browser.submit(VERIFY, &pending, &verify)?;
        if active.cookie(SESSION)? == first.cookie(SESSION)?
            || active.cookie(CSRF)? == first.cookie(CSRF)?
        {
            return Err("pending ticket was not replaced".into());
        }
        browser.request("/api/monitoring", &pending, "", "", 403)?;
        active
    } else {
        first
    };
    let active = signed.cookies()?;
    let csrf = signed.cookie(CSRF)?;
    if !signed.headers.contains("Location: /\r\n")
        || !browser
            .request("/locks", &active, "", "", 200)?
            .body
            .contains("navbar-vertical")
    {
        return Err("administrator pages unavailable".into());
    }
    let status = browser.request("/api/monitoring", &active, "", "", 200)?;
    let _: Value = serde_json::from_str(&status.body)?;
    // A nonexistent lock tests the sensitive action gate without modifying data.
    let action = format!("_csrf={csrf}&lock_id=9223372036854775807&confirm={code}");
    browser.request("/locks", &active, &action, "", 409)?;
    browser.request("/locks", &active, &action, "", 403)?;
    browser.request("/logout", &active, &format!("_csrf={csrf}"), "", 303)?;
    browser.request("/api/monitoring", &active, "", "", 403)?;
    println!(
        "Management snapshot login, factor policy, CLI confirmation, monitoring and logout passed"
    );
    Ok(())
}

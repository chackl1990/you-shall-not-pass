// Disposable local VM only. Exercises the HTTPS console with its own DER
// certificate and fresh CLI codes. No check, stage or external requests.
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, StreamOwned,
    pki_types::{CertificateDer, ServerName},
};
use std::{
    io::{Read, Write},
    net::TcpStream,
    process::Command,
    sync::Arc,
    time::Duration,
};
use ysnp::Result;

const ORIGIN: &str = "https://127.0.0.1:8181";
const CSRF: &str = "__Host-ysnp_csrf";
const SESSION: &str = "__Host-ysnp_updates";
const TIMEOUT: Duration = Duration::from_secs(15);

struct Browser(Arc<ClientConfig>);

impl Browser {
    fn request(
        &self,
        path: &str,
        cookies: &str,
        form: &str,
        origin: &str,
        expected: u16,
    ) -> Result<String> {
        let socket = TcpStream::connect_timeout(&"127.0.0.1:8181".parse()?, TIMEOUT)?;
        socket.set_read_timeout(Some(TIMEOUT))?;
        socket.set_write_timeout(Some(TIMEOUT))?;
        let tls = ClientConnection::new(self.0.clone(), ServerName::try_from("127.0.0.1")?)?;
        let mut stream = StreamOwned::new(tls, socket);
        let cookie = if cookies.is_empty() {
            String::new()
        } else {
            format!("Cookie: {cookies}\r\n")
        };
        let (method, fields) = if form.is_empty() {
            ("GET", String::new())
        } else {
            (
                "POST",
                format!(
                    "Origin: {origin}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n",
                    form.len()
                ),
            )
        };
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:8181\r\nConnection: close\r\n{cookie}{fields}\r\n{form}"
        );
        stream.write_all(request.as_bytes())?;
        stream.flush()?;
        let mut raw = String::new();
        stream.take(65536).read_to_string(&mut raw)?;
        let (head, body) = raw
            .split_once("\r\n\r\n")
            .ok_or("missing response headers")?;
        let status = head
            .split_whitespace()
            .nth(1)
            .ok_or("missing status")?
            .parse::<u16>()?;
        if status != expected {
            return Err(format!("{method} {path} expected {expected} received {status}").into());
        }
        let cache = if path.starts_with("/_gate/") {
            "Cache-Control: private, max-age=300"
        } else {
            "Cache-Control: no-store"
        };
        if !head.contains(cache)
            || !head.contains("frame-ancestors 'none'")
            || !head
                .lines()
                .any(|line| line == format!("Content-Length: {}", body.len()))
        {
            return Err("invalid or incomplete response".into());
        }
        Ok(raw)
    }
}
fn cookie<'a>(raw: &'a str, name: &str) -> Result<&'a str> {
    let prefix = format!("Set-Cookie: {name}=");
    let line = raw
        .split_once("\r\n\r\n")
        .ok_or("headers")?
        .0
        .lines()
        .find_map(|s| s.strip_prefix(&prefix))
        .ok_or("cookie missing")?;
    let (value, attrs) = line.split_once(';').ok_or("no cookie attributes")?;
    if !attrs.contains("Secure; HttpOnly; SameSite=Strict; Path=/")
        || value.len() != 64
        || !value.bytes().all(|c| c.is_ascii_hexdigit())
    {
        return Err("invalid cookie".into());
    }
    Ok(value)
}
fn token() -> Result<String> {
    let output = Command::new("/usr/local/bin/ysnp-management")
        .arg("token")
        .output()?;
    let code = std::str::from_utf8(&output.stdout)?.trim();
    if !output.status.success() || code.len() != 64 || !code.bytes().all(|c| c.is_ascii_hexdigit())
    {
        return Err("one-time code unavailable".into());
    }
    Ok(code.to_owned())
}
fn main() -> Result<()> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(std::fs::read(
        "/run/ysnp-management/local.der",
    )?))?;
    let client = Browser(Arc::new(
        ClientConfig::builder_with_provider(ysnp::tls_provider())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ));
    let anonymous = client.request("/inventory", "", "", ORIGIN, 200)?;
    assert!(!anonymous.contains("Record counts") && anonymous.contains("action=\"/login\""));
    let initial = client.request("/", "", "", ORIGIN, 200)?;
    let nonce = cookie(&initial, CSRF)?;
    assert!(
        initial.contains(r#"action="/login""#)
            && initial.contains(&format!(r#"name="_csrf" value="{nonce}""#))
    );
    let signin = format!("_csrf={nonce}&token={}", token()?);
    let initial_cookie = format!("{CSRF}={nonce}");
    let mode = std::env::args().nth(1);
    if mode.as_deref() == Some("--locked") {
        // A fresh code must still fail after the process and memory windows reset.
        client.request("/login", &initial_cookie, &signin, ORIGIN, 403)?;
        println!("Persistent console lock rejected a valid code");
        return Ok(());
    }
    let signed = client.request("/login", &initial_cookie, &signin, ORIGIN, 303)?;
    match mode.as_deref() {
        Some("--lock") => {
            // The successful sign-in cleared any old consecutive counter.
            for attempt in 1..=5 {
                if attempt > 1 {
                    std::thread::sleep(Duration::from_secs(6));
                }
                client.request("/login", &initial_cookie, &signin, ORIGIN, 403)?;
                client.request("/login", &initial_cookie, &signin, ORIGIN, 429)?;
            }
            println!("Five actual failures interleaved with blocked retries");
            return Ok(());
        }
        Some("--unlocked") => {
            println!("Fresh code accepted after targeted CLI recovery");
            return Ok(());
        }
        None => (),
        _ => return Err("unknown test mode".into()),
    }
    assert!(signed.contains("Location: /\r\n"));
    let csrf = cookie(&signed, CSRF)?;
    assert!(nonce != csrf);
    let cookies = format!("{CSRF}={csrf}; {SESSION}={}", cookie(&signed, SESSION)?);
    client.request("/login", &initial_cookie, &signin, ORIGIN, 403)?;
    let blocked = client.request("/login", &initial_cookie, &signin, ORIGIN, 429)?;
    assert!(blocked.contains("Retry-After: "));
    std::thread::sleep(Duration::from_secs(6));
    let updates = client.request("/updates", &cookies, "", ORIGIN, 200)?;
    assert!(
        updates.contains("Application updates")
            && updates.contains(r#"name="action" value="stage""#)
            && updates.contains(&format!(r#"name="_csrf" value="{csrf}""#))
    );
    println!("Console HTTPS and one-time sign-in passed");
    for _ in 0..2 {
        let saved = client.request("/inventory", &cookies, "", ORIGIN, 200)?;
        assert!(saved.contains("Read-only preview.") && saved.contains("Record counts"));
        assert!(!saved.contains("master.key") && !saved.contains("encrypted_key"));
    }
    println!("Console authenticated inventory and cached read passed");
    let report = client.request("/compatibility", &cookies, "", ORIGIN, 200)?;
    assert!(report.contains("Hosts included:") && report.contains("Streams included:"));
    assert!(!report.contains("master.key") && !report.contains("encrypted_key"));
    let theme = client.request("/_gate/gate.js", &cookies, "", ORIGIN, 200)?;
    assert!(theme.contains("nrg-mode"));
    for path in ["/", "/hosts", "/streams", "/locks", "/logs"] {
        let view = client.request(path, &cookies, "", ORIGIN, 200)?;
        assert!(view.contains("navbar-vertical") && !view.contains("master.key"));
    }
    let history = client.request("/logs", &cookies, "", ORIGIN, 200)?;
    assert!(history.contains("data-time=") && !history.contains(&signin));
    let invalid = format!("_csrf={csrf}&lock_id=1&confirm={}", token()?);
    client.request("/locks", &cookies, &invalid, ORIGIN, 409)?;
    println!("Management dashboard, migration report and theme passed");
    for tag in [".", "v1.lock", "v1..2", "v1."] {
        let form = format!(
            "_csrf={csrf}&action=channel&channel=custom&tag={tag}&confirm={}",
            token()?
        );
        let invalid = client.request("/updates", &cookies, &form, ORIGIN, 400)?;
        assert!(invalid.contains("Enter a valid release tag"));
    }
    for (channel, tag) in [
        ("prerelease", ""),
        ("custom", "v0.0.1-rc.2"),
        ("release", ""),
    ] {
        let form = format!(
            "_csrf={csrf}&action=channel&channel={channel}&tag={tag}&confirm={}",
            token()?
        );
        if channel == "prerelease" {
            client.request("/updates", &cookies, &form, "https://127.0.0.1:8182", 403)?;
            client.request(
                "/updates",
                &cookies,
                &form.replace(csrf, nonce),
                ORIGIN,
                403,
            )?;
        }
        let result = client.request("/updates", &cookies, &form, ORIGIN, 200)?;
        if !result.contains(&format!(r#"<option value="{channel}" selected>"#))
            || !result.contains(&format!(r#"name="tag" value="{tag}""#))
        {
            return Err(format!("channel not reflected in console: {channel}").into());
        }
        client.request("/updates", &cookies, &form, ORIGIN, 403)?;
        let blocked = client.request("/updates", &cookies, &form, ORIGIN, 429)?;
        assert!(blocked.contains("Retry-After: "));
        if channel != "release" {
            std::thread::sleep(Duration::from_secs(6));
        }
        println!("Console channel {channel} and replay rejection passed");
    }
    let logout = client.request("/logout", &cookies, &format!("_csrf={csrf}"), ORIGIN, 303)?;
    assert!(logout.matches("Max-Age=0").count() == 2);
    let expired = client.request("/updates", &cookies, "", ORIGIN, 200)?;
    assert!(expired.contains(r#"action="/login""#) && !expired.contains("Application updates"));
    println!("Console logout and old session rejection passed");
    Ok(())
}

#[path = "ysnp-management/server.rs"]
mod server;
#[path = "ysnp-management/ui.rs"]
mod ui;
use std::path::Path;
fn main() -> ysnp::Result<()> {
    match std::env::args().nth(1).as_deref() {
        Some("ready") => ready()?,
        Some("serve") => server::serve()?,
        Some("token") => server::token()?,
        Some("check-store") => println!(
            "Verified {} records",
            ysnp::store::inspect(Path::new("/data"))?
        ),
        Some("check-landlock") => ysnp::isolation::probe_landlock()?,
        Some("check-seccomp") => ysnp::isolation::probe_seccomp()?,
        _ => {
            return Err(
                "Use serve, ready, token, check-store, check-landlock or check-seccomp".into(),
            );
        }
    }
    Ok(())
}

// A successful process start alone does not mean either listener is ready.
// Use the current certificate from the private tmpfs. Never issue a token here.
fn ready() -> ysnp::Result<()> {
    use rustls::{
        ClientConfig, ClientConnection, RootCertStore, StreamOwned,
        pki_types::{CertificateDer, ServerName},
    };
    use std::{
        io::{Read, Write},
        net::TcpStream,
        sync::Arc,
        time::Duration,
    };
    let timeout = Duration::from_secs(2);
    let connect = |port| -> std::io::Result<TcpStream> {
        let stream = TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), timeout)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        Ok(stream)
    };
    let mut health = connect(19081)?;
    health.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut text = String::new();
    health.take(4096).read_to_string(&mut text)?;
    if !text.starts_with("HTTP/1.1 200 ") || !text.ends_with("\r\n\r\nready\n") {
        return Err("Angie is not ready".into());
    }
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(std::fs::read(
        "/run/ysnp-management/local.der",
    )?))?;
    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let client = ClientConnection::new(Arc::new(config), ServerName::try_from("127.0.0.1")?)?;
    let mut tls = StreamOwned::new(client, connect(8181)?);
    tls.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1:8181\r\nConnection: close\r\n\r\n")?;
    tls.flush()?;
    text.clear();
    tls.take(65536).read_to_string(&mut text)?;
    if !text.starts_with("HTTP/1.1 200 ") || !text.contains("action=\"/login\"") {
        return Err("management is not ready".into());
    }
    Ok(())
}

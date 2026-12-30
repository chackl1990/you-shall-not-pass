use super::{Instant, Lease, Request, Shared, domain_valid, token_valid};
use aes_gcm::aead::{OsRng, rand_core::RngCore};
use std::io;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UnixStream},
};

const PREFIX: &str = "/.well-known/acme-challenge/";
struct Lookup<'a> {
    domain: &'a str,
    token: &'a str,
    head: bool,
    passthrough: bool,
}

// Private HTTP/1.x only, one header-only proxy request per connection. The
// generator must suppress client headers and set both gate headers itself.
fn parse(raw: &[u8]) -> Option<Lookup<'_>> {
    let mut lines = std::str::from_utf8(raw)
        .ok()?
        .strip_suffix("\r\n\r\n")?
        .split("\r\n");
    let mut line = lines.next()?.split(' ');
    let head = match line.next()? {
        "GET" => false,
        "HEAD" => true,
        _ => return None,
    };
    let token = line.next()?.strip_prefix(PREFIX)?;
    if !token_valid(token)
        || !matches!(line.next()?, "HTTP/1.0" | "HTTP/1.1")
        || line.next().is_some()
    {
        return None;
    }
    let mut host = None;
    let mut passthrough = None;
    let mut scope = false;
    for header in lines {
        if !header.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
            return None;
        }
        let (key, value) = header.split_once(':')?;
        let value = value.trim_matches(' ');
        match key.to_ascii_lowercase().as_str() {
            "host" if host.is_none() && domain_valid(value) => host = Some(value),
            "x-gate-scope" if !scope && value == "acme" => scope = true,
            "x-gate-passthrough" if passthrough.is_none() => {
                passthrough = Some(match value {
                    "0" => false,
                    "1" => true,
                    _ => return None,
                })
            }
            "connection" if value.eq_ignore_ascii_case("close") => {}
            "x-gate-ip" | "x-gate-xff" | "x-gate-real" | "x-gate-cf" | "x-gate-blocks" => {}
            _ => return None,
        }
    }
    if !scope {
        return None;
    }
    Some(Lookup {
        domain: host?,
        token,
        head,
        passthrough: passthrough?,
    })
}

pub(super) async fn deliver(mut socket: UnixStream, state: Shared) -> io::Result<()> {
    let mut buf = [0u8; 8192];
    let mut len = 0;
    while len < buf.len() {
        let n = socket.read(&mut buf[len..]).await?;
        if n == 0 {
            break;
        }
        len += n;
        if buf[(len - n).saturating_sub(3)..len]
            .windows(4)
            .any(|p| p == b"\r\n\r\n")
        {
            break;
        }
    }
    let (status, body, head) = if let Some(req) = parse(&buf[..len]) {
        let value = state
            .lock()
            .unwrap()
            .lookup(req.domain, req.token, Instant::now());
        match value {
            Some(proof) => ("200 OK", proof, req.head),
            None if req.passthrough => ("461 Miss", String::new(), req.head),
            // No global policy provider yet. Never bypass it on a miss.
            None => ("403 Forbidden", String::new(), req.head),
        }
    } else {
        ("404 Not Found", String::new(), false)
    };
    let headers = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    socket.write_all(headers.as_bytes()).await?;
    if !head {
        socket.write_all(body.as_bytes()).await?;
    }
    socket.shutdown().await
}

fn random() -> io::Result<String> {
    let mut buf = [0u8; 32];
    OsRng
        .try_fill_bytes(&mut buf)
        .map_err(|_| io::Error::other("random source unavailable"))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

// Send the proof through the actual local plain HTTP listener. Do not follow
// redirects, consult DNS, trust status alone or return a raw response.
pub(super) async fn probe(state: &Shared, domain: String, port: u16) -> io::Result<bool> {
    let (token, proof) = (random()?, random()?);
    let Ok(_proof) = Lease::enter(
        state,
        Request::Register {
            domain: domain.clone(),
            token: token.clone(),
            proof: proof.clone(),
        },
    ) else {
        return Ok(false);
    };
    let mut socket = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).await?;
    let request =
        format!("GET {PREFIX}{token} HTTP/1.1\r\nHost: {domain}\r\nConnection: close\r\n\r\n");
    socket.write_all(request.as_bytes()).await?;
    let mut data = String::new();
    socket.take(8193).read_to_string(&mut data).await?;
    if data.len() > 8192 {
        return Ok(false);
    }
    let Some((headers, payload)) = data.split_once("\r\n\r\n") else {
        return Ok(false);
    };
    Ok(
        (headers.starts_with("HTTP/1.1 200 ") || headers.starts_with("HTTP/1.0 200 "))
            && payload == proof,
    )
}

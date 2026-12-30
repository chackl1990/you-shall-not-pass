//! Disposable, loopback-only VM probe. Uses synthetic accounts and a private
//! test certificate. No external connections or system-trust exceptions.
use base64::{Engine, engine::general_purpose::STANDARD};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, StreamOwned,
    pki_types::{CertificateDer, ServerName},
};
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};
use ysnp::Result;

const TIMEOUT: Duration = Duration::from_secs(20);
const MARKER: &[u8] = b"gateway-test-ok";
fn local(port: u16) -> SocketAddr {
    (Ipv4Addr::LOCALHOST, port).into()
}
fn deadlines(socket: &TcpStream) -> io::Result<()> {
    socket.set_read_timeout(Some(TIMEOUT))?;
    socket.set_write_timeout(Some(TIMEOUT))
}
fn connect(port: u16) -> io::Result<TcpStream> {
    let s = TcpStream::connect_timeout(&local(port), TIMEOUT)?;
    deadlines(&s)?;
    Ok(s)
}
fn streams() -> Result<()> {
    let tcp = TcpListener::bind(local(20001))?;
    let udp = UdpSocket::bind(local(20002))?;
    udp.set_read_timeout(Some(TIMEOUT))?;
    udp.set_write_timeout(Some(TIMEOUT))?;
    let responder = thread::spawn(move || -> io::Result<()> {
        let (mut client, _) = tcp.accept()?;
        deadlines(&client)?;
        let mut bytes = [0; 27];
        client.read_exact(&mut bytes)?;
        client.write_all(&bytes)
    });
    let datagram = thread::spawn(move || -> io::Result<()> {
        let mut bytes = [0; 1024];
        let (n, sender) = udp.recv_from(&mut bytes)?;
        udp.send_to(&bytes[..n], sender)?;
        Ok(())
    });
    let mut client = connect(20011)?;
    let sent = [0x5a; 27];
    client.write_all(&sent)?;
    let mut buf = [0; 27];
    client.read_exact(&mut buf)?;
    if sent != buf {
        return Err("TCP payload mismatch".into());
    }
    responder.join().map_err(|_| "TCP responder failed")??;
    println!("TCP relay passed");
    let client = UdpSocket::bind(local(0))?;
    client.set_read_timeout(Some(TIMEOUT))?;
    client.set_write_timeout(Some(TIMEOUT))?;
    client.connect(local(20012))?;
    client.send(b"udp\0gateway")?;
    let mut buf = [0; 64];
    let len = client.recv(&mut buf)?;
    if &buf[..len] != b"udp\0gateway" {
        return Err("UDP payload mismatch".into());
    }
    datagram.join().map_err(|_| "UDP responder failed")??;
    println!("UDP relay passed");
    Ok(())
}

fn headers(input: &mut impl BufRead) -> io::Result<Vec<String>> {
    let mut lines = Vec::new();
    let mut remaining = 16384;
    while remaining > 0 {
        let mut line = String::new();
        let n = (&mut *input).take(remaining).read_line(&mut line)?;
        if n == 0 && lines.is_empty() {
            return Ok(lines);
        }
        if !line.ends_with("\r\n") {
            break;
        }
        if n == 2 {
            return Ok(lines);
        }
        remaining -= n as u64;
        line.truncate(n - 2);
        lines.push(line);
    }
    Err(io::Error::other("invalid HTTP header block"))
}
fn backend() -> Result<Arc<AtomicUsize>> {
    let listener = TcpListener::bind(local(20003))?;
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    thread::spawn(move || {
        for socket in listener.incoming().flatten() {
            seen.fetch_add(1, Ordering::SeqCst);
            if deadlines(&socket).is_err() {
                break;
            }
            let mut socket = BufReader::new(socket);
            let Ok(lines) = headers(&mut socket) else {
                break;
            };
            if !lines
                .first()
                .is_some_and(|s| s.starts_with("GET / HTTP/1."))
            {
                break;
            }
            if lines.iter().any(|line| {
                line.split_once(':')
                    .is_some_and(|(key, _)| key.eq_ignore_ascii_case("Authorization"))
            }) {
                eprintln!("Authorization leaked to test upstream");
                break;
            }
            let conn = socket.get_mut();
            if write!(
                conn,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                MARKER.len()
            )
            .and_then(|_| conn.write_all(MARKER))
            .is_err()
            {
                break;
            }
        }
    });
    Ok(calls)
}
fn tls_client(path: &str) -> Result<Arc<ClientConfig>> {
    let pem = std::fs::read_to_string(path)?;
    let (_, cert) = pem
        .split_once("-----BEGIN CERTIFICATE-----")
        .ok_or("missing TLS certificate")?;
    let (body, _) = cert
        .split_once("-----END CERTIFICATE-----")
        .ok_or("unterminated TLS certificate")?;
    let der = STANDARD.decode(body.split_ascii_whitespace().collect::<String>())?;
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(der))?;
    Ok(Arc::new(
        ClientConfig::builder_with_provider(ysnp::tls_provider())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ))
}
fn get(mut socket: impl Read + Write, host: &str, auth: bool, expected: u16) -> Result<()> {
    let credentials = if auth {
        format!(
            "Authorization: Basic {}\r\n",
            STANDARD.encode(b"demo:LocalGateway_12345")
        )
    } else {
        String::new()
    };
    write!(
        socket,
        "GET / HTTP/1.1\r\nHost: {host}\r\n{credentials}Connection: close\r\n\r\n"
    )?;
    socket.flush()?;
    let mut response = BufReader::new(socket);
    let lines = match headers(&mut response) {
        Err(err) if expected == 403 && err.kind() == io::ErrorKind::ConnectionReset => {
            return Ok(());
        }
        result => result?,
    };
    if expected == 403 && lines.is_empty() {
        return Ok(());
    } // Angie return 444
    let code = lines
        .first()
        .and_then(|line| line.split_ascii_whitespace().nth(1))
        .ok_or("missing HTTP status")?
        .parse::<u16>()?;
    if code != expected {
        return Err(format!("{host} expected {expected}, received {code}").into());
    }
    if host == "tls.test"
        && !field(&lines, "strict-transport-security")
            .is_some_and(|v| v == "max-age=31536000; includeSubDomains")
    {
        return Err("missing or incorrect HSTS policy".into());
    }
    if host == "tls.test" && field(&lines, "alt-svc").is_some() {
        return Err("unexpected HTTP/3 advertisement".into());
    }
    if host == "basic.test"
        && expected == 401
        && !field(&lines, "www-authenticate").is_some_and(|s| s.starts_with("Basic "))
    {
        return Err("missing browser challenge".into());
    }
    if host == "basic.test"
        && expected == 200
        && !field(&lines, "alt-svc").is_some_and(|s| s.contains("h3="))
    {
        return Err("missing HTTP/3 advertisement".into());
    }
    if expected == 200 {
        let mut bytes = [0; MARKER.len()];
        response.read_exact(&mut bytes)?;
        if bytes != MARKER {
            return Err("unexpected response from backend".into());
        }
    }
    Ok(())
}
fn field<'a>(lines: &'a [String], key: &str) -> Option<&'a str> {
    lines.iter().skip(1).find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim().eq_ignore_ascii_case(key).then(|| value.trim())
    })
}

fn passthrough() -> Result<()> {
    const PATH: &str = "/.well-known/acme-challenge/demo-Test_abcdefgh1234567890";
    const PROOF: &[u8] = b"local-device-test-proof";
    let listener = TcpListener::bind(local(19082))?;
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    thread::spawn(move || {
        for socket in listener.incoming().flatten() {
            seen.fetch_add(1, Ordering::SeqCst);
            if deadlines(&socket).is_err() {
                break;
            }
            let mut socket = BufReader::new(socket);
            let Ok(lines) = headers(&mut socket) else {
                break;
            };
            if lines.first() != Some(&format!("GET {PATH} HTTP/1.1"))
                || field(&lines, "Host") != Some("proxy.test")
                || [
                    "Authorization",
                    "Cookie",
                    "X-Gate-Scope",
                    "X-Gate-Passthrough",
                ]
                .iter()
                .any(|name| field(&lines, name).is_some())
            {
                eprintln!("Unexpected device proof request");
                break;
            }
            let conn = socket.get_mut();
            if write!(conn,"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nSet-Cookie: synthetic=discard\r\nConnection: close\r\n\r\n",PROOF.len()).and_then(|_|conn.write_all(PROOF)).is_err(){
                break;
            }
        }
    });
    for (method, suffix, expected) in [
        ("GET", "", 200),
        ("GET", "?extra=1", 404),
        ("GET", "/invalid", 404),
        ("POST", "", 404),
    ] {
        let mut client = connect(19080)?;
        write!(
            client,
            "{method} {PATH}{suffix} HTTP/1.1\r\nHost: proxy.test\r\nCookie: demo=synthetic\r\nAuthorization: Bearer synthetic\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )?;
        let mut reader = BufReader::new(client);
        let lines = headers(&mut reader)?;
        let status = lines
            .first()
            .and_then(|line| line.split_ascii_whitespace().nth(1))
            .ok_or("missing challenge status")?
            .parse::<u16>()?;
        if status != expected {
            return Err(format!("challenge expected {expected}, received {status}").into());
        }
        if field(&lines, "Set-Cookie").is_some() {
            return Err("device cookie escaped challenge route".into());
        }
        if expected == 200 {
            let mut body = [0; PROOF.len()];
            reader.read_exact(&mut body)?;
            if body != PROOF {
                return Err("device challenge response mismatch".into());
            }
        }
        if calls.load(Ordering::SeqCst) != 1 {
            return Err("unexpected device challenge call count".into());
        }
    }
    println!("HTTP-01 device proof, credential filtering and rejected requests passed");
    Ok(())
}

fn websocket() -> Result<()> {
    // Fixed handshake values from the RFC 6455 example, used only in this test.
    const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
    const ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
    const TEXT: &[u8] = b"relay echo";
    let listener = TcpListener::bind(local(20004))?;
    let server = thread::spawn(move || -> io::Result<()> {
        let (socket, _) = listener.accept()?;
        deadlines(&socket)?;
        let mut reader = BufReader::new(socket);
        let lines = headers(&mut reader)?;
        if lines.first().map(String::as_str) != Some("GET /socket HTTP/1.1")
            || !field(&lines, "Connection").is_some_and(|s| s.eq_ignore_ascii_case("upgrade"))
            || !field(&lines, "Upgrade").is_some_and(|s| s.eq_ignore_ascii_case("websocket"))
            || field(&lines, "Sec-WebSocket-Key") != Some(KEY)
            || field(&lines, "Sec-WebSocket-Version") != Some("13")
        {
            return Err(io::Error::other(
                "WebSocket request was not forwarded over HTTP/1.1",
            ));
        }
        write!(
            reader.get_mut(),
            "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {ACCEPT}\r\n\r\n"
        )?;
        let mut frame = [0; 6 + TEXT.len()];
        reader.read_exact(&mut frame)?;
        if frame[..2] != [0x81, 0x80 | TEXT.len() as u8] {
            return Err(io::Error::other("invalid masked frame"));
        }
        for i in 0..TEXT.len() {
            frame[6 + i] ^= frame[2 + i % 4];
        }
        let stream = reader.get_mut();
        stream.write_all(&[0x81, TEXT.len() as u8])?;
        stream.write_all(&frame[6..])?;
        stream.write_all(&[0x88, 2, 3, 232])?; // normal close, 1000
        let mut reply = [0; 8];
        reader.read_exact(&mut reply)?;
        if reply[..2] != [0x88, 0x82] || reply[6] ^ reply[2] != 3 || reply[7] ^ reply[3] != 232 {
            return Err(io::Error::other("invalid close response"));
        }
        Ok(())
    });
    let mut client = connect(19080)?;
    write!(
        client,
        "GET /socket HTTP/1.1\r\nHost: ws.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: {KEY}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    )?;
    let mut client = BufReader::new(client);
    let response = headers(&mut client)?;
    if !response
        .first()
        .is_some_and(|s| s.starts_with("HTTP/1.1 101 "))
        || field(&response, "Sec-WebSocket-Accept") != Some(ACCEPT)
        || !field(&response, "Upgrade").is_some_and(|s| s.eq_ignore_ascii_case("websocket"))
    {
        return Err("WebSocket handshake failed".into());
    }
    let mask = [0x35, 0x45, 0x19, 0x62];
    let mut frame = vec![0x81, 0x80 | TEXT.len() as u8];
    frame.extend_from_slice(&mask);
    frame.extend(TEXT.iter().enumerate().map(|(i, b)| *b ^ mask[i % 4]));
    client.get_mut().write_all(&frame)?;
    let mut echo = [0; 2 + TEXT.len() + 4];
    client.read_exact(&mut echo)?;
    if echo[..2] != [0x81, TEXT.len() as u8]
        || &echo[2..2 + TEXT.len()] != TEXT
        || echo[2 + TEXT.len()..] != [0x88, 2, 3, 232]
    {
        return Err("WebSocket payload or close frame mismatch".into());
    }
    client
        .get_mut()
        .write_all(&[0x88, 0x82, 1, 2, 3, 4, 3 ^ 1, 232 ^ 2])?;
    server.join().map_err(|_| "WebSocket server failed")??;
    println!("HTTP/1.1 WebSocket upgrade, masked echo and close passed");
    Ok(())
}

fn main() -> Result<()> {
    streams()?;
    let calls = backend()?;
    get(connect(19080)?, "proxy.test", false, 200)?;
    get(connect(19080)?, "deny.test", false, 403)?;
    if calls.load(Ordering::SeqCst) != 1 {
        return Err("denied host reached backend".into());
    }
    println!("HTTP proxy and denial passed");
    let client = tls_client("/opt/angie/run/config/gateway.pem")?;
    for (auth, status, expected_hits) in [(false, 401, 1), (true, 200, 2)] {
        let tls = ClientConnection::new(client.clone(), ServerName::try_from("basic.test")?)?;
        get(
            StreamOwned::new(tls, connect(19443)?),
            "basic.test",
            auth,
            status,
        )?;
        if calls.load(Ordering::SeqCst) != expected_hits {
            return Err("incorrect backend admission count".into());
        }
    }
    println!("TLS Basic challenge, admission and credential stripping passed");
    passthrough()?;
    websocket()?;
    if calls.load(Ordering::SeqCst) != 2 {
        return Err("unexpected ordinary proxy request".into());
    }
    let saved = tls_client("/data/certificates/live/tls.test--12/fullchain.pem")?;
    let tls = ClientConnection::new(saved, ServerName::try_from("tls.test")?)?;
    get(
        StreamOwned::new(tls, connect(19443)?),
        "tls.test",
        false,
        200,
    )?;
    println!("Saved TLS identity, HSTS and per-host HTTP/3 advertisement passed");
    println!("gateway probe passed");
    Ok(())
}

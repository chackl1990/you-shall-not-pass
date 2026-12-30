// Disposable loopback-only VM probe. Angie listens on :19081 and forwards
// /upload (streamed) and /buffered (request buffering enabled) to :19082
// with proxy_http_version 1.1. No test payload is persisted by this probe.
use std::{
    env,
    io::{self, BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    thread,
    time::Duration,
};

const BLOCK: usize = 65_521; // uneven tail, independent of typical read boundaries
const MIB: usize = 1 << 20;
const WAIT: Duration = Duration::from_secs(20);

#[derive(Clone, Copy)]
struct Case {
    path: &'static str,
    chunked: bool,
    bytes: usize,
    seed: u8,
}

fn size(variable: &str, default: usize) -> io::Result<usize> {
    let count = match env::var(variable) {
        Ok(value) => value.parse().unwrap_or(0),
        Err(env::VarError::NotPresent) => default,
        _ => 0,
    };
    if !(1..=default).contains(&count) {
        return Err(io::Error::other(format!(
            "{variable} must be 1..={default}"
        )));
    }
    Ok(count * MIB)
}

fn pattern(seed: u8) -> Vec<u8> {
    (0..BLOCK).map(|i| (i ^ (i >> 8)) as u8 ^ seed).collect()
}

fn deadline(socket: &TcpStream) -> io::Result<()> {
    socket.set_read_timeout(Some(WAIT))?;
    socket.set_write_timeout(Some(WAIT))
}

fn post(endpoint: SocketAddr, case: Case) -> io::Result<()> {
    let mut socket = TcpStream::connect_timeout(&endpoint, WAIT)?;
    deadline(&socket)?;
    write!(
        socket,
        "POST {} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n",
        case.path
    )?;
    if case.chunked {
        socket.write_all(b"Transfer-Encoding: chunked\r\n\r\n")?;
    } else {
        write!(socket, "Content-Length: {}\r\n\r\n", case.bytes)?;
    }
    let block = pattern(case.seed);
    for offset in (0..case.bytes).step_by(BLOCK) {
        let n = BLOCK.min(case.bytes - offset);
        if case.chunked {
            write!(socket, "{n:x}\r\n")?;
        }
        socket.write_all(&block[..n])?;
        if case.chunked {
            socket.write_all(b"\r\n")?;
        }
    }
    if case.chunked {
        socket.write_all(b"0\r\n\r\n")?;
    }
    let status = line(&mut BufReader::new(socket))?;
    if !status.starts_with("HTTP/1.1 204 ") {
        return Err(io::Error::other(format!("unexpected response: {status}")));
    }
    Ok(())
}

fn line(reader: &mut impl BufRead) -> io::Result<String> {
    let mut text = String::new();
    reader.take(8192).read_line(&mut text)?;
    if !text.ends_with("\r\n") {
        return Err(io::Error::other("invalid line"));
    }
    text.truncate(text.len() - 2);
    Ok(text)
}

// Accept either framing from Angie, with independent chunk boundaries.
fn verify(reader: &mut impl BufRead, case: Case) -> io::Result<()> {
    if line(reader)? != format!("POST {} HTTP/1.1", case.path) {
        return Err(io::Error::other("wrong path, verb or protocol"));
    }
    let mut chunked = None;
    loop {
        let field = line(reader)?;
        if field.is_empty() {
            break;
        }
        let (key, value) = field
            .split_once(':')
            .ok_or_else(|| io::Error::other("invalid header"))?;
        let framing = if key.eq_ignore_ascii_case("transfer-encoding") {
            if !value.trim().eq_ignore_ascii_case("chunked") {
                return Err(io::Error::other("unsupported encoding"));
            }
            true
        } else if key.eq_ignore_ascii_case("content-length") {
            if value.trim().parse::<usize>().ok() != Some(case.bytes) {
                return Err(io::Error::other("wrong content length"));
            }
            false
        } else {
            continue;
        };
        if chunked.replace(framing).is_some() {
            return Err(io::Error::other("ambiguous framing"));
        }
    }
    let chunked = chunked.ok_or_else(|| io::Error::other("missing length"))?;
    let block = pattern(case.seed);
    let mut scratch = vec![0; BLOCK];
    let mut received = 0;
    loop {
        let mut length = if chunked {
            usize::from_str_radix(&line(reader)?, 16)
                .map_err(|_| io::Error::other("malformed chunk"))?
        } else {
            case.bytes
        };
        if length > case.bytes - received {
            return Err(io::Error::other("extra bytes"));
        }
        let last = length == 0;
        while length > 0 {
            let at = received % BLOCK;
            let n = length.min(BLOCK - at);
            reader.read_exact(&mut scratch[..n])?;
            if scratch[..n] != block[at..at + n] {
                return Err(io::Error::other(format!(
                    "payload mismatch after {received} bytes"
                )));
            }
            received += n;
            length -= n;
        }
        if !chunked {
            break;
        }
        if !line(reader)?.is_empty() {
            return Err(io::Error::other("invalid chunk terminator"));
        }
        if last {
            break;
        }
    }
    if received != case.bytes {
        return Err(io::Error::other("short body"));
    }
    Ok(())
}

fn exercise(listener: TcpListener, endpoint: SocketAddr, cases: &[Case]) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    thread::scope(|scope| {
        let client = scope.spawn(move || -> io::Result<()> {
            for &case in cases {
                post(endpoint, case)?;
                println!(
                    "verified {} {} {} bytes",
                    case.path,
                    if case.chunked { "chunked" } else { "fixed" },
                    case.bytes
                );
            }
            Ok(())
        });
        for &case in cases {
            // Do not wait forever if the proxy rejects a request before
            // opening its upstream connection (e.g. body size limit).
            let socket = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        if client.is_finished() {
                            client.join().unwrap()?;
                            return Err(io::Error::other("no request received by backend"));
                        }
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(e) => return Err(e),
                }
            };
            socket.set_nonblocking(false)?;
            deadline(&socket)?;
            let mut reader = BufReader::with_capacity(65_536, socket);
            verify(&mut reader, case)?;
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")?;
        }
        client.join().unwrap()
    })
}

fn main() -> io::Result<()> {
    let tests = [
        Case {
            path: "/upload",
            chunked: false,
            bytes: size("YSNP_FIXED_MIB", 160)?,
            seed: 13,
        },
        Case {
            path: "/upload",
            chunked: true,
            bytes: size("YSNP_CHUNKED_MIB", 16)?,
            seed: 77,
        },
        Case {
            path: "/buffered",
            chunked: false,
            bytes: size("YSNP_BUFFERED_MIB", 2)?,
            seed: 151,
        },
    ];
    exercise(
        TcpListener::bind("127.0.0.1:19082")?,
        ([127, 0, 0, 1], 19081).into(),
        &tests,
    )
}

#[test]
fn sender_and_receiver() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = listener.local_addr().unwrap();
    let case = Case {
        path: "/upload",
        chunked: false,
        bytes: 160 * MIB,
        seed: 13,
    };
    exercise(
        listener,
        endpoint,
        &[
            case,
            Case {
                chunked: true,
                bytes: 16 * MIB,
                ..case
            },
            Case {
                path: "/buffered",
                bytes: 2 * MIB,
                ..case
            },
        ],
    )
    .unwrap();
}

#[test]
fn independently_chunked_and_corrupted() {
    let case = Case {
        path: "/upload",
        chunked: true,
        bytes: BLOCK + 1,
        seed: 5,
    };
    let mut input = b"POST /upload HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n".to_vec();
    let block = pattern(case.seed);
    input.push(block[0]);
    input.extend_from_slice(format!("\r\n{BLOCK:x}\r\n").as_bytes());
    input.extend_from_slice(&block[1..]);
    input.push(block[0]);
    input.extend_from_slice(b"\r\n0\r\n\r\n");
    verify(&mut &input[..], case).unwrap();
    input[100] ^= 1;
    assert!(verify(&mut &input[..], case).is_err());
    assert!(verify(&mut &input[..90], case).is_err());
}

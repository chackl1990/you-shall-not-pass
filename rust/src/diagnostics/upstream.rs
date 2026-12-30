//! Fixed, administrator-only backend check. Requests contain no browser
//! headers, credentials, query strings or redirects. Only status codes, TLS
//! metadata and tightly scoped classifications leave this worker.
use super::{tls::Trust, *};
use crate::management::{allowed_path, valid_host};
use base64::{Engine, engine::general_purpose::STANDARD};
use rustls::pki_types::ServerName;
use std::{
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub target: String,
    pub port: u16,
    pub scheme: String,
    pub domain: String,
    pub upstream_tls_name: String,
    pub upstream_host: String,
    pub upstream_ca_pem: String,
    pub websocket_path: String,
    pub allow_invalid: bool,
}
struct Probe {
    host: String,
    path: String,
    ws: String,
    name: String,
    authority: String,
    trust: Option<Arc<Trust>>,
    port: u16,
}
const TARGET: &str = "invalid_destination_or_ca";
impl Probe {
    fn parse(input: Input) -> std::result::Result<Self, &'static str> {
        let (host, suffix) = input.target.split_once('/').unwrap_or((&input.target, ""));
        let path = format!("/{suffix}");
        let ws = if input.websocket_path.is_empty() {
            path.clone()
        } else {
            input.websocket_path
        };
        if ws.len() > 1024 || !allowed_path(&ws) {
            return Err("invalid_websocket_path");
        }
        let name = if input.upstream_tls_name.is_empty() {
            host
        } else {
            &input.upstream_tls_name
        };
        let authority = if input.upstream_host.is_empty() {
            input.domain.split('/').next().unwrap_or("")
        } else {
            &input.upstream_host
        };
        if !valid_host(host, false)
            || !valid_host(name, false)
            || !valid_host(authority, false)
            || !allowed_path(&path)
            || input.port == 0
            || input.upstream_tls_name.contains(':')
            || !matches!(input.scheme.as_str(), "http" | "https")
        {
            return Err(TARGET);
        }
        let trust = if input.scheme == "https" {
            Some(Trust::new(&input.upstream_ca_pem, input.allow_invalid).map_err(|_| TARGET)?)
        } else {
            if !input.upstream_ca_pem.trim().is_empty() {
                crate::live_certs::ca_bundle(input.upstream_ca_pem.as_bytes())
                    .map_err(|_| TARGET)?;
            }
            None
        };
        let authority = if authority.contains(':') {
            format!("[{authority}]")
        } else {
            authority.to_ascii_lowercase()
        };
        Ok(Self {
            host: host.to_ascii_lowercase(),
            name: name.to_ascii_lowercase(),
            authority,
            path,
            ws,
            port: input.port,
            trust,
        })
    }
    async fn tcp(
        &self,
        address: SocketAddr,
        websocket: bool,
        capture: Option<super::tls::Report>,
    ) -> std::result::Result<Value, &'static str> {
        let stream = timeout(Duration::from_secs(3), TcpStream::connect(address))
            .await
            .map_err(|_| "upstream_connect_timeout")?
            .map_err(|e| {
                if e.kind() == io::ErrorKind::ConnectionRefused {
                    "upstream_connection_refused"
                } else {
                    "upstream_connect_error"
                }
            })?;
        let mut io: Box<dyn Connection> = if let Some(trust) = &self.trust {
            let config = trust.config(b"http/1.1", capture).map_err(|_| TARGET)?;
            let name = ServerName::try_from(self.name.clone()).map_err(|_| TARGET)?;
            let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
            Box::new(
                timeout(Duration::from_secs(3), connector.connect(name, stream))
                    .await
                    .map_err(|_| "upstream_tls_timeout")?
                    .map_err(|_| "upstream_tls_error")?,
            )
        } else {
            Box::new(stream)
        };
        let (path, extra, expected) = if websocket {
            let mut nonce = [0u8; 16];
            use argon2::password_hash::rand_core::{OsRng, RngCore};
            OsRng.try_fill_bytes(&mut nonce).map_err(|_| TARGET)?;
            let key = STANDARD.encode(nonce);
            use sha1::{Digest, Sha1};
            let proof = STANDARD.encode(Sha1::digest(format!(
                "{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
            )));
            (
                &self.ws,
                format!(
                    "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}"
                ),
                Some(proof),
            )
        } else {
            (&self.path, "Connection: close".to_string(), None)
        };
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {}\r\n{extra}\r\n\r\n",
            self.authority
        );
        io.write_all(request.as_bytes())
            .await
            .map_err(|_| "upstream_response_error")?;
        io.flush().await.map_err(|_| "upstream_response_error")?;
        response(io.as_mut(), expected.as_deref())
            .await
            .map_err(|_| "upstream_response_error")
    }
    fn head(&self) -> Result<http::Request<()>> {
        Ok(http::Request::builder()
            .method("HEAD")
            .uri(format!("https://{}{}", self.authority, self.path))
            .body(())?)
    }
    async fn http2(&self, tls: &Arc<Trust>, dest: SocketAddr) -> Result<u16> {
        let stream = TcpStream::connect(dest).await?;
        let cfg = tls.config(b"h2", None)?;
        let socket = tokio_rustls::TlsConnector::from(Arc::new(cfg))
            .connect(ServerName::try_from(self.name.clone())?, stream)
            .await?;
        if socket.get_ref().1.alpn_protocol() != Some(b"h2") {
            return Err("no HTTP/2".into());
        }
        let (send, connection) = h2::client::Builder::new()
            .max_header_list_size(32768)
            .handshake::<_, bytes::Bytes>(socket)
            .await?;
        let driver = tokio::spawn(connection);
        let mut sender = send.ready().await?;
        let (response, _) = sender.send_request(self.head()?, true)?;
        let status = response.await?.status().as_u16();
        driver.abort();
        Ok(status)
    }
    async fn http3(&self, tls: &Arc<Trust>, dest: SocketAddr) -> Result<u16> {
        let cfg = tls.config(b"h3", None)?;
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(cfg)?;
        let bind = if dest.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let mut endpoint = quinn::Endpoint::client(bind.parse()?)?;
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
        let conn = endpoint.connect(dest, &self.name)?.await?;
        let (mut driver, mut sender) = h3::client::builder()
            .max_field_section_size(32768)
            .build::<_, _, bytes::Bytes>(h3_quinn::Connection::new(conn))
            .await?;
        let task = tokio::spawn(async move { driver.wait_idle().await });
        let mut stream = sender.send_request(self.head()?).await?;
        stream.finish().await?;
        let status = stream.recv_response().await?.status().as_u16();
        task.abort();
        endpoint.close(0u32.into(), b"");
        Ok(status)
    }
    async fn modern(&self, dest: SocketAddr, version: u8) -> Value {
        let Some(tls) = self.trust.as_ref() else {
            return failure("requires_https");
        };
        let run = async {
            if version == 3 {
                self.http3(tls, dest).await
            } else {
                self.http2(tls, dest).await
            }
        };
        match timeout(Duration::from_secs(4), run).await {
            Ok(Ok(status)) => json!({"confirmed":true,"status":status}),
            Err(_) => failure("timeout"),
            _ if version == 3 => failure("quic_failed"),
            _ => failure("no_protocol_response"),
        }
    }
    async fn run(self) -> Value {
        let addresses = timeout(
            Duration::from_secs(2),
            tokio::net::lookup_host((self.host.as_str(), self.port)),
        )
        .await;
        let Some(addr) = addresses.ok().and_then(|r| r.ok()).and_then(|mut items| {
            items.find(|a| !a.ip().is_unspecified() && !a.ip().is_multicast())
        }) else {
            return failure("upstream_dns_error");
        };
        let capture = Arc::new(Mutex::new(json!({})));
        let wait = Duration::from_secs(7);
        let (legacy, ws, h2, h3) = tokio::join!(
            timeout(wait, self.tcp(addr, false, Some(capture.clone()))),
            timeout(wait, self.tcp(addr, true, None)),
            self.modern(addr, 2),
            self.modern(addr, 3)
        );
        let mut result = capture.lock().map(|mut v| v.take()).unwrap_or(json!({}));
        let primary = legacy.unwrap_or(Err("upstream_response_timeout"));
        let ws = ws
            .unwrap_or(Err("upstream_response_timeout"))
            .unwrap_or_else(failure);
        let protocol = match primary {
            Ok(mut info) => {
                result["status"] = info["status"].clone();
                if let Some(reason) = info.as_object_mut().and_then(|obj| obj.remove("reason")) {
                    result["reason"] = reason
                }
                info
            }
            Err(reason) => {
                if result["reason"].is_null() {
                    result["reason"] = json!(reason)
                }
                json!({"reason":result["reason"]})
            }
        };
        result["host"] = json!(self.authority);
        result["protocols"] = json!({"1.1":protocol,"ws":ws,"2":h2,"3":h3});
        result
    }
}
trait Connection: AsyncRead + AsyncWrite + Unpin {}
impl<T: AsyncRead + AsyncWrite + Unpin> Connection for T {}
fn failure(reason: &str) -> Value {
    json!({"reason":reason})
}
pub(super) fn check(input: Input) -> Value {
    let probe = match Probe::parse(input) {
        Ok(p) => p,
        Err(e) => return failure(e),
    };
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
    else {
        return failure("probe_busy");
    };
    let result = runtime.block_on(probe.run());
    runtime.shutdown_background();
    result
}

async fn response(io: &mut dyn Connection, expected: Option<&str>) -> Result<Value> {
    let mut buffer = vec![0u8; 32768];
    let mut used = 0;
    let (end, status, confirmed, empty, chunked) = loop {
        let n = io.read(&mut buffer[used..]).await?;
        if n == 0 {
            return Err("no response".into());
        }
        used += n;
        let mut headers = [httparse::EMPTY_HEADER; 128];
        let mut head = httparse::Response::new(&mut headers);
        let httparse::Status::Complete(end) = head.parse(&buffer[..used])? else {
            continue;
        };
        let status = head.code.ok_or("no HTTP status")?;
        let mut confirmed = head.version == Some(1);
        let fields = |name: &str| {
            head.headers
                .iter()
                .filter(|h| h.name.eq_ignore_ascii_case(name))
                .map(|h| std::str::from_utf8(h.value).unwrap_or("").trim())
                .collect::<Vec<_>>()
        };
        if let Some(accept) = expected {
            let upgrade = fields("upgrade");
            confirmed &= status == 101
                && upgrade.len() == 1
                && upgrade[0].eq_ignore_ascii_case("websocket")
                && fields("connection")
                    .iter()
                    .flat_map(|v| v.split(','))
                    .any(|part| part.trim().eq_ignore_ascii_case("upgrade"))
                && fields("sec-websocket-accept") == [accept];
            return Ok(json!({"confirmed":confirmed,"status":status}));
        }
        let empty = fields("content-length")
            .iter()
            .any(|v| !v.is_empty() && v.bytes().all(|b| b == b'0'));
        let chunked = fields("transfer-encoding")
            .iter()
            .any(|v| v.eq_ignore_ascii_case("chunked"));
        break (end, status, confirmed, empty, chunked);
    };
    let mut result = json!({"status":status,"confirmed":confirmed});
    if status == 200 {
        let no_data = if chunked {
            let mut prefix = buffer[end..used.min(end + 66)].to_vec();
            while !prefix.windows(2).any(|p| p == b"\r\n") && prefix.len() < 66 {
                let mut bytes = [0u8; 32];
                let n = io.read(&mut bytes).await?;
                if n == 0 {
                    return Err("invalid chunk".into());
                }
                prefix.extend_from_slice(&bytes[..n]);
            }
            let digits = prefix.iter().take_while(|&&b| b == b'0').count();
            digits > 0
                && (prefix[digits..].starts_with(b"\r\n") || prefix.get(digits) == Some(&b';'))
        } else {
            empty || used == end && io.read(&mut [0u8]).await? == 0
        };
        if no_data {
            result["reason"] = json!("upstream_empty_response")
        }
    }
    Ok(result)
}

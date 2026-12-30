//! Only validated HTTPS requests reach this transport. Resolve and vet the
//! actual socket addresses in one step. Never follow an API redirect with
//! credentials or return a wire response in an error.
use super::{Call, Reply, Transport};
use crate::Result;
use std::{io::Read, net::IpAddr, time::Duration};
use ureq::{
    http::{Request, Uri},
    unversioned::{
        resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver},
        transport::{DefaultConnector, NextTimeout},
    },
};

#[derive(Debug)]
struct Public {
    panel: Option<String>,
}
impl Public {
    fn allows(&self, host: &str, ip: IpAddr) -> bool {
        if global(ip) {
            return true;
        }
        // Only a named server from operator configuration can resolve to
        // RFC1918 or unique local addresses. Never extend this grant to a
        // custom provider, an HTTP redirect or a downloaded feed.
        self.panel.as_deref() == Some(host)
            && match ip.to_canonical() {
                IpAddr::V4(v) => v.is_private(),
                IpAddr::V6(v) => v.is_unique_local(),
            }
    }
}
fn global(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(ip) => {
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_documentation()
                && !matches!(
                    ip.octets(),
                    [0, ..]
                        | [100, 64..=127, ..]
                        | [192, 0, 0, _]
                        | [192, 88, 99, _]
                        | [198, 18..=19, ..]
                        | [224..=255, ..]
                )
        }
        IpAddr::V6(ip) => {
            matches!(ip.segments()[0], 0x2000..=0x3fff)
                && !matches!(
                    ip.segments(),
                    [0x2001, 0..=0x1ff, ..]
                        | [0x2001, 0xdb8, ..]
                        | [0x2002, ..]
                        | [0x3fff, 0..=0xfff, ..]
                )
        }
    }
}

impl Resolver for Public {
    fn resolve(
        &self,
        uri: &Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> std::result::Result<ResolvedSocketAddrs, ureq::Error> {
        let addresses = DefaultResolver::default()
            .resolve(uri, config, timeout)
            .map_err(|error| match error {
                // getaddrinfo failures can arrive as I/O errors, before any
                // TCP connection. Do not copy their OS text into diagnostics.
                ureq::Error::Io(ref io)
                    if !matches!(
                        io.kind(),
                        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    ureq::Error::HostNotFound
                }
                other => other,
            })?;
        let host = uri.host().ok_or(ureq::Error::HostNotFound)?;
        if addresses.is_empty()
            || addresses
                .iter()
                .any(|a| a.port() != 443 || !self.allows(host, a.ip()))
        {
            return Err(ureq::Error::HostNotFound);
        }
        Ok(addresses)
    }
}

// This classification crosses the worker boundary. Never forward a URL,
// request header, provider response or an underlying transport error.
#[derive(Debug)]
pub(crate) enum Failure {
    Connection(&'static str),
    Status(u16),
}
impl std::fmt::Display for Failure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connection(reason) => out.write_str(reason),
            Self::Status(code) => write!(out, "HTTP {code}"),
        }
    }
}
impl std::error::Error for Failure {}
pub(crate) fn connection_error(error: ureq::Error) -> Failure {
    use ureq::Error;
    Failure::Connection(match error {
        Error::HostNotFound => "DNS lookup failed or address blocked",
        Error::Timeout(_) => "connection timed out",
        Error::Rustls(_) | Error::Tls(_) => "TLS verification or handshake failed",
        Error::Io(ref io) if io.kind() == std::io::ErrorKind::PermissionDenied => {
            "network access denied"
        }
        Error::Io(ref io) if io.kind() == std::io::ErrorKind::ConnectionRefused => {
            "connection refused"
        }
        Error::Io(ref io) if io.kind() == std::io::ErrorKind::TimedOut => "connection timed out",
        Error::Protocol(_) => "invalid HTTP response",
        _ => "HTTPS connection failed",
    })
}

pub struct Https(pub(crate) ureq::Agent);
impl Default for Https {
    fn default() -> Self {
        Self::pinned(None)
    }
}
impl Https {
    pub(super) fn pinned(panel: Option<String>) -> Self {
        crate::tls_provider();
        let config = ureq::Agent::config_builder()
            .https_only(true)
            .max_redirects(0)
            .http_status_as_error(false)
            .proxy(None)
            .max_response_header_size(32768)
            .timeout_connect(Some(Duration::from_secs(10)))
            .timeout_recv_response(Some(Duration::from_secs(20)))
            .timeout_global(Some(Duration::from_secs(35)))
            .build();
        Self(ureq::Agent::with_parts(
            config,
            DefaultConnector::new(),
            Public { panel },
        ))
    }
}
impl Transport for Https {
    fn send(&mut self, call: Call) -> Result<Reply> {
        let mut req = Request::builder()
            .method(call.method.as_str())
            .uri(call.url);
        if !call
            .headers
            .keys()
            .any(|key| key.eq_ignore_ascii_case("accept"))
        {
            req = req.header("Accept", "application/json");
        }
        for (key, value) in call.headers {
            req = req.header(key, value);
        }
        // ureq treats even an empty Vec as an explicit request body.
        // Leave bodyless operations (notably directory GET and nonce HEAD)
        // unframed. A signed POST-as-GET still has its JWS body.
        let mut reply = if call.body.is_empty() && matches!(call.method.as_str(), "GET" | "HEAD") {
            self.0.run(req.body(())?)
        } else {
            self.0.run(req.body(call.body)?)
        }
        .map_err(connection_error)?;
        let status = reply.status().as_u16();
        let mut bytes = Vec::new();
        reply
            .body_mut()
            .as_reader()
            .take(4_194_305)
            .read_to_end(&mut bytes)
            .map_err(|_| "cannot read DNS API response")?;
        if bytes.len() > 4_194_304 {
            return Err("DNS response too large".into());
        }
        Ok(Reply {
            status,
            headers: reply.into_parts().0.headers,
            body: bytes,
        })
    }
}

#[test]
fn configured_panels_do_not_grant_private_access_to_other_endpoints() {
    let host = "ns.example.test";
    let pinned = Public {
        panel: Some(host.into()),
    };
    let general = Public { panel: None };
    for value in ["192.168.10.3", "10.9.0.2", "fd00:ab::5"] {
        let ip = value.parse().unwrap();
        assert!(pinned.allows(host, ip));
        assert!(!pinned.allows("different.test", ip));
        assert!(!general.allows(host, ip));
    }
    for value in [
        "127.0.0.1",
        "::1",
        "169.254.169.254",
        "fe80::a",
        "::ffff:127.0.0.1",
    ] {
        assert!(!pinned.allows(host, value.parse().unwrap()));
    }
}

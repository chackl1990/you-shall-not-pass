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
struct Public;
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
        let addresses = DefaultResolver::default().resolve(uri, config, timeout)?;
        if addresses.is_empty() || addresses.iter().any(|a| a.port() != 443 || !global(a.ip())) {
            return Err(ureq::Error::HostNotFound);
        }
        Ok(addresses)
    }
}

pub struct Https(pub(crate) ureq::Agent);
impl Default for Https {
    fn default() -> Self {
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::ring::default_provider().install_default();
        }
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
            Public,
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
        let mut reply = self
            .0
            .run(
                req.body(call.body)
                    .map_err(|_| "invalid provider request")?,
            )
            .map_err(|_| "DNS API connection failed")?;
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

use super::{COOKIE, CSRF, HEAD, LOGIN_CSRF, Proof, Result};
use std::{
    collections::BTreeMap,
    io::Read,
    net::IpAddr,
    os::{fd::AsRawFd, unix::net::UnixStream},
};
use zeroize::Zeroizing;

pub fn angie_peer(socket: &UnixStream) -> bool {
    let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut peer as *mut libc::ucred).cast(),
            &mut len,
        )
    } != 0
        || len as usize != size_of::<libc::ucred>()
        || peer.uid != 100
        || peer.gid != 101
    {
        return false;
    }

    true
}

pub struct Head {
    pub via_host: bool,
    pub request_id: Option<String>,
    pub reply_id: Option<String>,
    pub method: String,
    pub key: Option<Zeroizing<String>>,
    pub probe: Option<(String, String)>,
    pub proof: Proof,
    pub path: String,
    pub read: bool,
    pub head: bool,
    pub length: usize,
    pub used: usize,
    pub bytes: Zeroizing<Vec<u8>>,
}
impl Head {
    pub fn read(stream: &mut impl Read, peer: Option<IpAddr>) -> Result<Option<Self>> {
        let mut bytes = Zeroizing::new(vec![0; HEAD]);
        let mut used = 0;
        let end = loop {
            // Browsers can open an extra TLS connection before they have a
            // request for it. Never queue a 403 on a completely idle socket:
            // a later navigation could receive it as its own response.
            let n = match stream.read(&mut bytes[used..]) {
                Ok(0) | Err(_) if used == 0 => return Ok(None),
                result => result?,
            };
            if n == 0 {
                return Err("incomplete header".into());
            }
            let start = used.saturating_sub(3);
            used += n;
            if let Some(at) = bytes[start..used].windows(4).position(|w| w == b"\r\n\r\n") {
                break start + at + 4;
            }
        };
        let mut headers = [httparse::EMPTY_HEADER; 32];
        let mut r = httparse::Request::new(&mut headers);
        if r.parse(&bytes[..end])? != httparse::Status::Complete(end) || r.version != Some(1) {
            return Err("unsupported HTTP request".into());
        }
        let path = r.path.ok_or("missing path")?.to_owned();
        let head = r.method == Some("HEAD");
        let read = head || r.method == Some("GET");
        let mut values = BTreeMap::new();
        for field in r.headers.iter() {
            let name = field.name.to_ascii_lowercase();
            if name == "transfer-encoding"
                || values
                    .insert(name, std::str::from_utf8(field.value)?)
                    .is_some()
            {
                return Err("ambiguous request".into());
            }
        }
        let raw = values.get("content-length").copied().unwrap_or("0");
        if !raw.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid length".into());
        }
        let length = raw.parse::<usize>()?;
        if length > crate::OPERATION_LIMIT || (read && length != 0) || used > end + length {
            return Err("invalid request size".into());
        }
        let host = *values.get("host").ok_or("missing host")?;
        let authority = host.parse::<ureq::http::uri::Authority>()?;
        let hostname = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        if host.contains('@')
            || !crate::management::valid_host(&hostname, false)
            || authority.port().is_some() && authority.port_u16().is_none_or(|p| p == 0)
        {
            return Err("invalid host".into());
        }
        let via_host = match (peer, values.get("x-ysnp-entry").copied()) {
            (Some(_), _) | (None, Some("port")) => false,
            (None, Some("host")) => true,
            _ => return Err("missing Angie entry".into()),
        };
        let method = r.method.ok_or("missing method")?.to_owned();
        let key = values
            .get("x-ysnp-key")
            .map(|v| Zeroizing::new(v.to_string()));
        let probe = match (values.get("x-ysnp-method"), values.get("x-ysnp-uri")) {
            (None, None) => None,
            (Some(m), Some(u))
                if peer.is_none()
                    && method == "GET"
                    && path == "/check"
                    && length == 0
                    && key.is_none()
                    && u.starts_with('/') =>
            {
                Some((m.to_string(), u.to_string()))
            }
            _ => return Err("invalid session check".into()),
        };
        // Only Angie may select a stored denial. Direct preview clients
        // cannot inject a lookup, even with a valid-looking request ID.
        let internal_id = |name| -> Result<Option<String>> {
            if peer.is_some() {
                return Ok(None);
            }
            match values.get(name) {
                None => Ok(None),
                Some(id) if id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit()) => {
                    Ok(Some(id.to_string()))
                }
                _ => Err("invalid internal request ID".into()),
            }
        };
        let request_id = internal_id("x-gate-request-id")?;
        let reply_id = internal_id("x-gate-reply")?;
        if reply_id.is_some()
            && (method != "GET" || request_id.is_some() || probe.is_some() || key.is_some())
        {
            return Err("invalid reply lookup".into());
        }
        let mut cookies = BTreeMap::new();
        if let Some(header) = values.get("cookie") {
            for part in header.split(';') {
                if probe.is_some() && part.trim().is_empty() {
                    continue;
                }
                let (name, value) = part.trim().split_once('=').ok_or("malformed cookie")?;
                if matches!(name, COOKIE | CSRF | LOGIN_CSRF)
                    && (value.len() != 64
                        || !value.bytes().all(|c| c.is_ascii_hexdigit())
                        || cookies.insert(name, value).is_some())
                {
                    return Err("ambiguous cookie".into());
                }
            }
        }
        let peer = match peer {
            Some(p) => p,
            None => crate::access::address(
                values
                    .get("x-gate-visitor")
                    .ok_or("missing Angie visitor")?,
            )?,
        };
        let forwarded = values.get("x-forwarded-for").map(|v| v.to_string());
        let real = values.get("x-real-ip").map(|v| v.to_string());
        if via_host && (forwarded.is_some() || real.is_some()) {
            return Err("ambiguous client address".into());
        }
        let proof = Proof {
            peer,
            hostname,
            forwarded,
            real,
            ticket: cookies.get(COOKIE).copied().unwrap_or_default().into(),
            csrf: cookies.get(CSRF).copied().unwrap_or_default().into(),
        };
        Ok(Some(Self {
            via_host,
            request_id,
            reply_id,
            method,
            key,
            probe,
            proof,
            path,
            read,
            head,
            length: end + length,
            used,
            bytes,
        }))
    }
}

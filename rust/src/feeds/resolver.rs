//! Try configured recursive resolvers in order, query absolute names and cache the
//! answer's TTL. The connected socket pins the nameserver and the original
//! question is checked again after a truncated UDP reply is retried over TCP.
use super::*;
use domain::{
    base::{
        Message, MessageBuilder, Name,
        iana::{Class, Rcode, Rtype},
    },
    rdata::{A, Aaaa},
};
use std::{
    io::Write,
    net::{IpAddr, SocketAddr, TcpStream, UdpSocket},
    time::Duration,
};

fn query(
    server: SocketAddr,
    name: &str,
    kind: Rtype,
    timeout: Duration,
) -> Result<Vec<(IpAddr, u32)>> {
    let mut msg = MessageBuilder::new_vec();
    let mut random = [0; 2];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut random)
        .map_err(|_| "randomness unavailable")?;
    msg.header_mut().set_id(u16::from_be_bytes(random));
    msg.header_mut().set_rd(true);
    let mut q = msg.question();
    q.push((name.parse::<Name<Vec<u8>>>()?, kind, Class::IN))?;
    let request = Message::from_octets(q.finish())?;
    let socket = UdpSocket::bind(if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })?;
    socket.connect(server)?;
    socket.set_read_timeout(Some(timeout))?;
    socket.send(request.as_slice())?;
    let mut raw = vec![0; 4096];
    let len = socket.recv(&mut raw)?;
    raw.truncate(len);
    let mut response = Message::from_octets(raw)?;
    if !response.is_answer(&request) {
        return Err("unexpected answer".into());
    }
    if response.header().tc() {
        let mut tcp = TcpStream::connect_timeout(&server, timeout)?;
        tcp.set_read_timeout(Some(timeout))?;
        tcp.set_write_timeout(Some(timeout))?;
        tcp.write_all(&u16::try_from(request.as_slice().len())?.to_be_bytes())?;
        tcp.write_all(request.as_slice())?;
        let mut size = [0; 2];
        tcp.read_exact(&mut size)?;
        let mut raw = vec![0; u16::from_be_bytes(size) as usize];
        tcp.read_exact(&mut raw)?;
        response = Message::from_octets(raw)?;
    }
    if !response.is_answer(&request)
        || response.header().tc()
        || response.header().rcode() != Rcode::NOERROR
    {
        return Err("unavailable answer".into());
    }
    let canonical = response.canonical_name().ok_or("missing answer name")?;
    let mut result = Vec::new();
    if kind == Rtype::A {
        for record in response.answer()?.limit_to_in::<A>() {
            let row = record?;
            if row.owner() == &canonical {
                result.push((IpAddr::V4(row.data().addr()), row.ttl().as_secs()))
            }
        }
    } else {
        for record in response.answer()?.limit_to_in::<Aaaa>() {
            let row = record?;
            if row.owner() == &canonical {
                result.push((
                    IpAddr::V6(row.data().addr()).to_canonical(),
                    row.ttl().as_secs(),
                ))
            }
        }
    }
    Ok(result)
}
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Policy {
    pub proxy: bool,
    pub grace: i64,
    // None expands the system nameservers at this position on each lookup.
    servers: Vec<Option<IpAddr>>,
}

impl Policy {
    pub fn read(settings: &Value, proxy: bool) -> Result<Self> {
        let key = if proxy {
            "proxy_dns_grace"
        } else {
            "dns_grace"
        };
        let grace = match settings.get(key) {
            None => DNS_GRACE,
            Some(v) => v
                .as_i64()
                .filter(|n| (0..=86400).contains(n))
                .ok_or("invalid DNS grace")?,
        };
        let default = json!(DNS_SERVERS);
        let configured = settings
            .get("dns_servers")
            .unwrap_or(&default)
            .as_array()
            .filter(|a| (1..=16).contains(&a.len()))
            .ok_or("expected 1 to 16 DNS servers")?;
        let mut servers = Vec::new();
        for row in configured {
            let item = match row.as_str().ok_or("invalid DNS server")? {
                "local" => None,
                value => {
                    let ip = address(value)?;
                    if ip.is_unspecified()
                        || ip.is_multicast()
                        || ip == std::net::Ipv4Addr::BROADCAST
                    {
                        return Err("invalid DNS server".into());
                    }
                    Some(ip)
                }
            };
            if servers.contains(&item) {
                return Err("duplicate DNS server".into());
            }
            servers.push(item);
        }
        Ok(Self {
            proxy,
            grace,
            servers,
        })
    }
    pub fn version(&self, entries: &str) -> String {
        // Never restore trust under a different resolver order or grace period.
        let policy = json!([self.proxy, self.grace, self.servers]);
        crate::management::account::hash(&format!("{policy}\n{entries}"))
    }
    fn addresses(&self, local: &str) -> Vec<IpAddr> {
        let mut ips = Vec::new();
        for item in &self.servers {
            if let Some(ip) = item {
                if !ips.contains(ip) {
                    ips.push(*ip);
                }
            } else {
                for ip in local
                    .lines()
                    .filter_map(|line| {
                        let mut parts = line.split_ascii_whitespace();
                        if parts.next()? != "nameserver" {
                            return None;
                        }
                        address(parts.next()?).ok()
                    })
                    .take(16)
                {
                    if !ips.contains(&ip) {
                        ips.push(ip);
                    }
                }
            }
        }
        ips
    }
    pub fn resolve(&self, name: &str) -> Result<(Vec<String>, i64)> {
        let local = if self.servers.contains(&None) {
            std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default()
        } else {
            String::new()
        };
        resolve_with(name, self.addresses(&local), query)
    }
}

fn resolve_with(
    name: &str,
    servers: Vec<IpAddr>,
    mut ask: impl FnMut(SocketAddr, &str, Rtype, Duration) -> Result<Vec<(IpAddr, u32)>>,
) -> Result<(Vec<String>, i64)> {
    if !super::name(name) {
        return Err("invalid DNS name".into());
    }
    for ip in servers {
        let mut rows = Vec::new();
        for kind in [Rtype::A, Rtype::AAAA] {
            if let Ok(answer) = ask((ip, 53).into(), name, kind, Duration::from_secs(2)) {
                rows.extend(answer);
            }
        }
        if let Some(ttl) = rows.iter().map(|(_, n)| *n).min() {
            let mut entries: Vec<_> = rows.into_iter().map(|(a, _)| a.to_string()).collect();
            entries.sort_unstable();
            entries.dedup();
            return Ok((entries, ttl.clamp(60, 86400).into()));
        }
    }
    Err("empty DNS answer".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dns_ttl_is_bounded() -> Result<()> {
        for (raw, expected) in [(0, 60), (123, 123), (u32::MAX, 86400)] {
            let (_, ttl) =
                resolve_with("edge.example", vec!["192.0.2.1".parse()?], |_, _, _, _| {
                    Ok(vec![("192.0.2.2".parse()?, raw)])
                })?;
            assert_eq!(ttl, expected);
        }
        Ok(())
    }

    #[test]
    fn defaults_local_order_and_first_usable_answer() -> Result<()> {
        let local = "search example\nnameserver 192.0.2.1\nnameserver 2001:db8::1\n";
        let policy = Policy::read(&json!({}), true)?;
        assert_eq!(policy.grace, 300);
        let servers = policy.addresses(local);
        assert_eq!(
            json!(servers),
            json!(["1.1.1.1", "8.8.8.8", "192.0.2.1", "2001:db8::1"])
        );
        let mut seen = Vec::new();
        let (entries, ttl) = resolve_with("edge.example", servers, |server, _, kind, _| {
            seen.push(server.ip());
            match seen.len() {
                1 | 2 => Err("offline".into()),
                3 | 4 => Ok(vec![]),
                5 if kind == Rtype::A => Ok(vec![("192.0.2.10".parse()?, 90)]),
                6 if kind == Rtype::AAAA => Ok(vec![("2001:db8::10".parse()?, 70)]),
                _ => panic!("unexpected resolver"),
            }
        })?;
        assert_eq!(
            json!(seen),
            json!([
                "1.1.1.1",
                "1.1.1.1",
                "8.8.8.8",
                "8.8.8.8",
                "192.0.2.1",
                "192.0.2.1"
            ])
        );
        assert_eq!(entries, ["192.0.2.10", "2001:db8::10"]);
        assert_eq!(ttl, 70);
        let custom = Policy::read(
            &json!({"dns_servers":["local","192.0.2.1","::1"],"proxy_dns_grace":0}),
            true,
        )?;
        assert_eq!(
            json!(custom.addresses(local)),
            json!(["192.0.2.1", "2001:db8::1", "::1"])
        );
        assert_eq!(custom.grace, 0);
        let single = Policy::read(&json!({"dns_servers":["::1"]}), false)?;
        assert_eq!(json!(single.addresses(local)), json!(["::1"]));
        assert!(
            resolve_with("edge.example", single.addresses(local), |_, _, _, _| Ok(
                vec![]
            ))
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn reject_invalid_resolver_settings() {
        for servers in [
            json!([]),
            json!("local"),
            json!(["local", "local"]),
            json!(["0.0.0.0"]),
            json!(["server.example"]),
            json!(["224.0.0.1"]),
            json!(["::1:bad:port"]),
            json!(["1.1.1.1", "::ffff:1.1.1.1"]),
            json!((1..=17).map(|i| format!("192.0.2.{i}")).collect::<Vec<_>>()),
        ] {
            assert!(validate_resolvers(&json!({"dns_servers":servers})).is_err());
        }
        for n in [-1, 86401] {
            assert!(validate_resolvers(&json!({"proxy_dns_grace":n})).is_err());
        }
    }
}

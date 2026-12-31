//! Single-owner stream relay. Only the inherited management channel may decide
//! admissions. A policy wake preempts both directions, including queued bytes.
#[path = "ysnp-relay/net.rs"]
mod net;
use net::{Connection, Listener};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};
use ysnp::Result;

const CAPACITY: usize = 384;
const TIMEOUT: Duration = Duration::from_secs(5);
const HOUSEKEEPING: Duration = Duration::from_millis(500);
type Revision = [u64; 2];
type Key = (Protocol, SocketAddr);
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Debug)]
#[serde(rename_all = "lowercase")]
enum Protocol {
    Tcp,
    Udp,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Route {
    id: u64,
    incoming_port: u16,
    tcp: bool,
    udp: bool,
    target: String,
    port: u16,
    stream_tls: bool,
    tls_socket: Option<String>,
    connection_limit: usize,
    client_connection_limit: usize,
}
fn valid_hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}
impl Route {
    fn validate(&self) -> Result<()> {
        if self.id == 0
            || self.incoming_port == 0
            || self.port == 0
            || (!self.tcp && !self.udp)
            || self.target.is_empty()
            || self.target.len() > 253
            || !self
                .target
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".:-".contains(&b))
            || !(1..=352).contains(&self.connection_limit)
            || !(1..=352).contains(&self.client_connection_limit)
        {
            return Err("invalid stream route".into());
        }
        match (&self.tls_socket, self.stream_tls) {
            (None, false) => Ok(()),
            (Some(p), true)
                if self.tcp
                    && ["/opt/angie/run/ysnp/tls-", "/data/nginx-run/tls-"]
                        .iter()
                        .any(|prefix| {
                            p.strip_prefix(prefix)
                                .and_then(|s| s.strip_suffix(".sock"))
                                .is_some_and(|s| valid_hex(s, 24))
                        }) =>
            {
                Ok(())
            }
            _ => Err("invalid stream TLS endpoint".into()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Grant {
    Denied,
    Open,
    Browser(String),
}
impl Grant {
    fn parse(value: Value) -> Self {
        match value {
            Value::Bool(true) => Self::Open,
            Value::String(s) if valid_hex(&s, 32) => Self::Browser(s),
            _ => Self::Denied,
        }
    }
}
#[derive(Default, Serialize, PartialEq)]
struct Stats {
    active: i64,
    opened_total: u64,
    rejected_total: u64,
    upstream_bytes_total: u64,
    downstream_bytes_total: u64,
}
struct Flow {
    key: Key,
    peer: SocketAddr,
    grant: Grant,
    connection: Connection,
    deadline: Instant,
}

fn poll(fds: &mut [libc::pollfd], ms: i32) -> io::Result<()> {
    loop {
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, ms) };
        if rc >= 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}
fn watch(fd: RawFd, events: i16) -> libc::pollfd {
    // Do not repeatedly report HUP on a temporarily backpressured half.
    libc::pollfd {
        fd: if events == 0 { -1 } else { fd },
        events,
        revents: 0,
    }
}
struct Control {
    wake: OwnedFd,
    channel: BufReader<UnixStream>,
}
impl Control {
    fn new(wake: OwnedFd, channel: UnixStream) -> io::Result<Self> {
        channel.set_read_timeout(Some(TIMEOUT))?;
        channel.set_write_timeout(Some(TIMEOUT))?;
        Ok(Self {
            wake,
            channel: BufReader::new(channel),
        })
    }
    fn ready(&self) -> io::Result<bool> {
        let mut fds = [watch(self.wake.as_raw_fd(), libc::POLLIN)];
        poll(&mut fds, 0)?;
        Ok(fds[0].revents != 0)
    }
    fn drain(&self) -> io::Result<()> {
        let mut buf = [0u8; 4096];
        while self.ready()? {
            let n =
                unsafe { libc::read(self.wake.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
        Ok(())
    }
    fn send(&mut self, data: Value) -> Result<()> {
        let mut bytes = serde_json::to_vec(&data)?;
        bytes.push(b'\n');
        self.channel.get_mut().write_all(&bytes)?;
        Ok(())
    }
    fn request(&mut self, data: Value, max: u64) -> Result<Value> {
        self.send(data)?;
        let mut bytes = Vec::new();
        (&mut self.channel)
            .take(max)
            .read_until(b'\n', &mut bytes)?;
        if bytes.last() != Some(&b'\n') {
            return Err("invalid relay reply".into());
        }
        Ok(serde_json::from_slice(&bytes)?)
    }
    fn opened(&mut self, flow: &Flow, id: u64) -> Result<()> {
        if let Grant::Browser(token) = &flow.grant {
            let mut time = unsafe { std::mem::zeroed::<libc::timespec>() };
            if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) } < 0 {
                return Err(io::Error::last_os_error().into());
            }
            let opened = time.tv_sec as f64 + (time.tv_nsec as f64) * 1e-9;
            self.send(json!([
                "open",
                flow.connection.backend_fd(),
                id,
                flow.peer.ip(),
                token,
                flow.key.0,
                flow.peer.port(),
                opened
            ]))?;
        }
        Ok(())
    }
}

use ysnp::throttle::network;
// A client cannot consume the relay by spreading flows across services.
const FLOWS_PER_NETWORK: usize = CAPACITY / 3;
#[derive(Default)]
struct Quotas {
    service: HashMap<u64, usize>,
    client: HashMap<(u64, IpAddr), usize>,
    networks: HashMap<IpAddr, usize>,
    reserved: usize,
}
impl Quotas {
    fn available(&self, route: &Route, ip: IpAddr, total: usize) -> bool {
        let used = self.service[&route.id];
        let others = self
            .reserved
            .saturating_sub(4usize.saturating_sub(used))
            .min(96);
        total < CAPACITY - others
            && used < route.connection_limit
            && self.networks.get(&network(ip)).copied().unwrap_or_default() < FLOWS_PER_NETWORK
            && self
                .client
                .get(&(route.id, network(ip)))
                .copied()
                .unwrap_or_default()
                < route.client_connection_limit
    }
    fn add(&mut self, id: u64, ip: IpAddr) {
        let used = self.service.get_mut(&id).unwrap();
        if *used < 4 {
            self.reserved -= 1;
        }
        *used += 1;
        *self.client.entry((id, network(ip))).or_default() += 1;
        *self.networks.entry(network(ip)).or_default() += 1;
    }
    fn remove(&mut self, id: u64, ip: IpAddr) {
        let used = self.service.get_mut(&id).unwrap();
        *used -= 1;
        if *used < 4 {
            self.reserved += 1;
        }
        let key = (id, network(ip));
        let total = self.networks.get_mut(&key.1).unwrap();
        *total -= 1;
        if *total == 0 {
            self.networks.remove(&key.1);
        }
        let n = self.client.get_mut(&key).unwrap();
        *n -= 1;
        if *n == 0 {
            self.client.remove(&key);
        }
    }
}

struct Relay {
    ctrl: Control,
    bind_addresses: Vec<IpAddr>,
    listeners: HashMap<Key, Listener>,
    flows: HashMap<RawFd, Flow>,
    udp: HashMap<(Key, SocketAddr), RawFd>,
    blocked: HashSet<(u64, IpAddr, Protocol)>,
    quota: Quotas,
    revision: Option<Revision>,
    refresh: bool,
    interval: Duration,
    next_check: Instant,
    next_flush: Instant,
    monitoring: bool,
    stats: [Stats; 2],
}
impl Relay {
    fn new(ctrl: Control, bind_addresses: Vec<IpAddr>) -> Self {
        Self {
            ctrl,
            bind_addresses,
            listeners: HashMap::new(),
            flows: HashMap::new(),
            udp: HashMap::new(),
            blocked: HashSet::new(),
            quota: Quotas::default(),
            revision: None,
            refresh: true,
            interval: TIMEOUT,
            next_check: Instant::now(),
            next_flush: Instant::now() + HOUSEKEEPING,
            monitoring: false,
            stats: Default::default(),
        }
    }
    fn close(&mut self, fd: RawFd) -> Result<()> {
        if let Some(flow) = self.flows.remove(&fd) {
            self.quota
                .remove(self.listeners[&flow.key].route.id, flow.peer.ip());
            self.stats[flow.key.0 as usize].active -= 1;
            if flow.key.0 == Protocol::Udp {
                self.udp.remove(&(flow.key, flow.peer));
            }
            if matches!(flow.grant, Grant::Browser(_)) && !flow.connection.pending() {
                self.ctrl.send(json!(["close", fd]))?;
            }
        }
        Ok(())
    }
    fn routes(&mut self, rows: Vec<Route>) -> Result<()> {
        let mut desired = HashMap::new();
        let mut services = HashSet::new();
        for row in rows {
            row.validate()?;
            if !services.insert(row.id) {
                return Err("duplicate stream".into());
            }
            for (p, enabled) in [(Protocol::Tcp, row.tcp), (Protocol::Udp, row.udp)] {
                if !enabled {
                    continue;
                }
                for &ip in &self.bind_addresses {
                    let key = (p, SocketAddr::new(ip, row.incoming_port));
                    if desired.insert(key, row.clone()).is_some() {
                        return Err("duplicate listener".into());
                    }
                }
            }
        }
        // Close omitted listeners and their sessions before acknowledging the pause.
        let stale = |key: &Key| desired.get(key) != Some(&self.listeners[key].route);
        let removed: Vec<_> = self
            .flows
            .iter()
            .filter(|(_, f)| stale(&f.key))
            .map(|(&fd, _)| fd)
            .collect();
        for fd in removed {
            self.close(fd)?;
        }
        self.listeners
            .retain(|key, l| desired.get(key) == Some(&l.route));
        for (key, row) in desired {
            if let std::collections::hash_map::Entry::Vacant(e) = self.listeners.entry(key) {
                e.insert(Listener::bind(key, row)?);
            }
        }
        self.quota.service.retain(|id, _| services.contains(id));
        for id in services {
            self.quota.service.entry(id).or_default();
        }
        self.quota.reserved = self
            .quota
            .service
            .values()
            .map(|&n| 4usize.saturating_sub(n))
            .sum();
        Ok(())
    }
    fn reload(&mut self) -> Result<bool> {
        self.ctrl.drain()?;
        let data = self
            .ctrl
            .request(json!(["config", self.revision]), 4 * 1024 * 1024)?;
        if data.is_null() {
            return Ok(false);
        }
        if data.as_array().is_some_and(|a| a.len() == 1) {
            let (r,): (Revision,) = serde_json::from_value(data)?;
            if self.revision.is_none_or(|old| old[0] != r[0]) {
                return Err("missing stream routes".into());
            }
            self.revision = Some(r);
        } else {
            let (r, interval, monitoring, rows): (Revision, f64, bool, Vec<Route>) =
                serde_json::from_value(data)?;
            if !(0.1..=60.).contains(&interval) {
                return Err("invalid permission check interval".into());
            }
            self.interval = Duration::from_secs_f64(interval);
            self.monitoring = monitoring;
            self.routes(rows)?;
            self.revision = Some(r);
            self.ctrl.send(json!(["applied", r]))?;
        }
        self.refresh = false;
        self.blocked.clear();
        self.next_check = Instant::now();
        Ok(true)
    }
    // A stale management response forces a fresh configuration before any
    // further network I/O. It is not a permanent denial of existing flows.
    fn grant(&mut self, id: u64, ip: IpAddr, protocol: Option<Protocol>) -> Result<Option<Grant>> {
        let response = self
            .ctrl
            .request(json!(["allow", self.revision, id, ip, protocol]), 4096)?;
        let result: Option<(Revision, Value)> = serde_json::from_value(response)?;
        if let Some((r, g)) = result
            && self.revision == Some(r)
            && !self.ctrl.ready()?
        {
            Ok(Some(Grant::parse(g)))
        } else {
            self.refresh = true;
            Ok(None)
        }
    }
    fn log(&mut self, id: u64, ip: IpAddr, p: Protocol, status: u16) -> Result<()> {
        if self.monitoring {
            self.ctrl.send(json!([
                "access",
                id,
                ip,
                if p == Protocol::Tcp { "TCP" } else { "UDP" },
                status
            ]))?;
        }
        Ok(())
    }
    fn review(&mut self) -> Result<()> {
        let now = Instant::now();
        let check = now >= self.next_check;
        if check {
            self.next_check = now + self.interval;
        }
        if self.flows.is_empty() {
            return Ok(());
        }
        let mut grants = HashMap::new();
        for fd in self.flows.keys().copied().collect::<Vec<_>>() {
            let f = &self.flows[&fd];
            if now >= f.deadline {
                self.close(fd)?;
                continue;
            }
            if !check {
                continue;
            }
            if Instant::now() >= self.next_check {
                break;
            }
            let key = f.key;
            let (id, ip) = (self.listeners[&key].route.id, f.peer.ip());
            if let std::collections::hash_map::Entry::Vacant(e) = grants.entry((id, ip)) {
                let Some(grant) = self.grant(id, ip, None)? else {
                    return Ok(());
                };
                e.insert(grant);
            }
            if grants[&(id, ip)] != self.flows[&fd].grant {
                self.log(id, ip, key.0, 403)?;
                self.close(fd)?;
            }
        }
        if check && Instant::now() >= self.next_check {
            // Never forward on a partial or expired review. Keep the listeners
            // and control channel available for independently checked new flows.
            // A broken control channel remains fatal to the relay.
            while let Some(&fd) = self.flows.keys().next() {
                self.close(fd)?;
            }
            self.next_check = Instant::now() + self.interval;
        }
        Ok(())
    }
    fn incoming(&mut self, key: Key, buf: &mut [u8]) -> Result<()> {
        let (peer, client, n) = match self.listeners[&key].receive(buf) {
            Ok(msg) => msg,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::Interrupted
                ) =>
            {
                return Ok(());
            }
            Err(e) => return Err(e.into()),
        };
        let ip = peer.ip();
        if let Some(&fd) = self.udp.get(&(key, peer)) {
            let flow = self.flows.get_mut(&fd).unwrap();
            if Instant::now() < flow.deadline {
                let mut unused = Stats::default();
                let stats = if self.monitoring {
                    &mut self.stats[1]
                } else {
                    &mut unused
                };
                if flow.forward_udp(&buf[..n], stats).is_err() {
                    self.close(fd)?;
                }
                return Ok(());
            }
            self.close(fd)?;
        }
        let route = &self.listeners[&key].route;
        let id = route.id;
        let denied = (id, ip, key.0);
        if self.blocked.contains(&denied) {
            return Ok(());
        }
        let grant = if self.quota.available(route, ip, self.flows.len()) {
            let Some(g) = self.grant(id, ip, Some(key.0))? else {
                return Ok(());
            };
            g
        } else {
            Grant::Denied
        };
        if grant == Grant::Denied {
            if self.blocked.len() < CAPACITY {
                self.blocked.insert(denied);
            }
            if self.monitoring {
                self.stats[key.0 as usize].rejected_total += 1;
            }
            self.log(id, ip, key.0, 403)?;
            return Ok(());
        }
        self.log(id, ip, key.0, 200)?;
        if self.ctrl.ready()? {
            self.refresh = true;
            return Ok(());
        }
        let Ok(mut flow) = self.listeners[&key].connect(key, peer, client, grant) else {
            return Ok(());
        };
        let fd = flow.connection.backend_fd();
        if key.0 == Protocol::Udp {
            let mut unused = Stats::default();
            let stats = if self.monitoring {
                &mut self.stats[1]
            } else {
                &mut unused
            };
            if flow.forward_udp(&buf[..n], stats).is_err() {
                return Ok(());
            }
            self.udp.insert((key, peer), fd);
        }
        if !flow.connection.pending() {
            self.ctrl.opened(&flow, id)?;
        }
        self.quota.add(id, ip);
        let stats = &mut self.stats[key.0 as usize];
        stats.active += 1;
        if self.monitoring {
            stats.opened_total += 1;
        }
        self.flows.insert(fd, flow);
        Ok(())
    }
    fn run(&mut self) -> Result<()> {
        let mut buf = vec![0u8; 65535];
        let mut polls = Vec::new();
        let mut keys = Vec::new();
        let mut clients = Vec::new();
        loop {
            if self.refresh {
                if !self.reload()? {
                    return Ok(());
                }
                if self.ctrl.ready()? {
                    self.refresh = true;
                    continue;
                }
            }
            if Instant::now() >= self.next_flush {
                self.blocked.clear();
                self.next_flush = Instant::now() + HOUSEKEEPING;
                if self.stats != [Stats::default(), Stats::default()] {
                    if self.monitoring {
                        self.ctrl
                            .send(json!(["stats",{"tcp":self.stats[0],"udp":self.stats[1]}]))?;
                    }
                    self.stats = Default::default();
                }
            }
            let now = Instant::now();
            if now >= self.next_check || self.flows.values().any(|f| f.deadline <= now) {
                self.review()?;
                if self.refresh {
                    continue;
                }
            }
            polls.clear();
            keys.clear();
            clients.clear();
            polls.push(watch(self.ctrl.wake.as_raw_fd(), libc::POLLIN));
            polls.push(watch(self.ctrl.channel.get_ref().as_raw_fd(), libc::POLLIN));
            let mut deadline = self.next_check.min(self.next_flush);
            for (&fd, flow) in &self.flows {
                clients.push(fd);
                deadline = deadline.min(flow.deadline);
                for (socket, events) in flow.connection.interests() {
                    polls.push(watch(socket, events));
                }
            }
            for (&key, l) in &self.listeners {
                keys.push(key);
                polls.push(watch(l.fd(), libc::POLLIN));
            }
            let idle = self.flows.is_empty()
                && self.blocked.is_empty()
                && self.stats == [Stats::default(), Stats::default()];
            let timeout = if idle {
                -1
            } else {
                deadline
                    .saturating_duration_since(Instant::now())
                    .as_millis() as i32
                    + 1
            };
            poll(&mut polls, timeout)?;
            if polls[1].revents != 0 {
                return Err("management channel disconnected or out of sequence".into());
            }
            if polls[0].revents != 0 {
                self.refresh = true;
                continue;
            }
            if !self.flows.is_empty() && Instant::now() >= self.next_check {
                continue;
            }
            // Handle existing sockets first. A newly admitted socket can reuse
            // a closed fd but must never receive the previous fd's events.
            for (&fd, pair) in clients.iter().zip(polls[2..].chunks_exact(2)) {
                let (front, back) = (pair[0].revents, pair[1].revents);
                if front | back == 0 {
                    continue;
                }
                let f = self.flows.get_mut(&fd).unwrap();
                let listener = &self.listeners[&f.key];
                let pending = f.connection.pending();
                let mut unused = Stats::default();
                let stats = if self.monitoring {
                    &mut self.stats[f.key.0 as usize]
                } else {
                    &mut unused
                };
                if !f
                    .service(listener, front, back, &mut buf, stats)
                    .unwrap_or(false)
                {
                    self.close(fd)?;
                } else if pending && !f.connection.pending() {
                    self.ctrl.opened(f, listener.route.id)?;
                }
            }
            for (&key, p) in keys.iter().zip(&polls[2 + 2 * clients.len()..]) {
                if p.revents == 0 {
                    continue;
                }
                if self.ctrl.ready()? {
                    self.refresh = true;
                    break;
                }
                self.incoming(key, &mut buf)?;
                if self.refresh {
                    break;
                }
            }
        }
    }
}

fn listener_addresses(local: bool, ipv6: bool) -> Vec<IpAddr> {
    if local {
        return vec![IpAddr::from([127, 0, 0, 1])];
    }
    let mut addresses = vec![IpAddr::from([0; 4])];
    if ipv6 {
        addresses.push(IpAddr::from([0; 16]));
    }
    addresses
}

#[test]
fn preview_never_binds_wildcards() {
    for ipv6 in [true, false] {
        assert_eq!(
            listener_addresses(true, ipv6),
            [IpAddr::from([127, 0, 0, 1])]
        );
    }
}

fn main() -> Result<()> {
    // The launcher owns UID separation, dropping privileges and fd assignment.
    // Refuse to run as root. No app state, credentials or scripts are needed.
    if unsafe { libc::geteuid() } == 0 {
        return Err("relay requires an unprivileged user".into());
    }
    if unsafe { libc::fcntl(3, libc::F_GETFD) } < 0
        || unsafe { libc::syscall(libc::SYS_close_range, 4u32, u32::MAX, 0u32) } < 0
    {
        return Err("invalid relay descriptors".into());
    }
    let ctrl = Control::new(unsafe { OwnedFd::from_raw_fd(0) }, unsafe {
        UnixStream::from_raw_fd(3)
    })?;
    ctrl.channel.get_ref().peer_addr()?;
    let local = match std::env::var_os("YSNP_LOOPBACK_ONLY") {
        None => false,
        Some(v) if v == "1" => true,
        Some(_) => return Err("invalid relay network mode".into()),
    };
    let bind_addresses = listener_addresses(local, std::env::var("NRG_IPV6").as_deref() != Ok("0"));
    if local {
        // The snapshot controller only accepts numeric targets.
        ysnp::isolation::landlock(&[])?;
    } else {
        let dns: Vec<_> = ["/etc/hosts", "/etc/resolv.conf"]
            .into_iter()
            .filter(|p| std::path::Path::new(p).exists())
            .map(|p| (p, 4))
            .collect();
        ysnp::isolation::landlock(&dns)?;
    }
    // Closing the listener without authorizing any exec prevents program launch.
    drop(ysnp::isolation::exec_gate()?);
    let mut relay = Relay::new(ctrl, bind_addresses);
    relay.ctrl.send(json!(["isolation", true]))?;
    relay.run()
}
#[cfg(test)]
#[path = "ysnp-relay/tests.rs"]
mod tests;

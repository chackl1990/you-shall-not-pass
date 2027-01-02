//! Browser grants are deliberately volatile. A tab heartbeat changes only
//! its own deadline. A service and IP share a generation and one 60-second
//! admission window per protocol. Existing flows recheck the generation.
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    net::IpAddr,
    os::{fd::AsRawFd, unix::net::UnixStream},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use ysnp::{Result, access::Decision, store::managed::random_hex};

type Key = [u8; 32];
type Client = (u64, IpAddr);
pub(super) type Shared = Arc<Mutex<Grants>>;
const WINDOW: Duration = Duration::from_secs(60);
const MAX_TABS: usize = 4096;
const TABS_PER_SESSION: usize = 16;
const TABS_PER_USER: usize = 64;
const TABS_PER_NETWORK: usize = 128;
const MAX_CONNECTIONS: usize = 384;

struct Service {
    restricted: bool,
    timeout: i64,
    name: String,
    port: u16,
    tcp: bool,
    udp: bool,
}
impl Service {
    fn enabled(&self, protocol: &str) -> bool {
        match protocol {
            "tcp" => self.tcp,
            "udp" => self.udp,
            _ => false,
        }
    }
}
struct Tab {
    session: Key,
    uid: i64,
    expires: i64,
    network: bool,
}
struct Group {
    generation: String,
    // Admission belongs to the stream/IP pair, including any other live tabs.
    // Pausing leaves the generation of established flows unchanged.
    paused: bool,
    tcp: Option<Instant>,
    udp: Option<Instant>,
    tabs: HashMap<Key, Tab>,
}
struct Connection {
    client: Client,
    generation: String,
    protocol: String,
    port: u16,
    start: Instant,
}
#[derive(Default)]
pub(super) struct Grants {
    services: HashMap<u64, Service>,
    groups: HashMap<Client, Group>,
    connections: HashMap<i64, Connection>,
    notify: Option<UnixStream>,
    routes: u64,
    changes: u64,
}
impl Grants {
    pub fn register(&mut self, rows: &[Value], notify: UnixStream) -> Result<()> {
        self.services = Self::services(rows)?;
        self.notify = Some(notify);
        Ok(())
    }
    fn services(rows: &[Value]) -> Result<HashMap<u64, Service>> {
        let mut services = HashMap::new();
        for row in rows
            .iter()
            .filter(|r| r["enabled"] == true && r["login"] != "none")
        {
            let id = row["id"].as_u64().ok_or("invalid stream")?;
            let timeout = row["timeout"].as_i64().unwrap_or(30);
            if !(1..=86400).contains(&timeout) {
                return Err("invalid stream timeout".into());
            }
            let port = if let Some(raw) = row["incoming_port"].as_str() {
                raw.parse()?
            } else {
                row["incoming_port"]
                    .as_u64()
                    .ok_or("invalid stream port")?
                    .try_into()?
            };
            services.insert(
                id,
                Service {
                    restricted: row["connection_mode"] == "restricted",
                    timeout,
                    name: row["name"].as_str().unwrap_or("Stream").to_owned(),
                    port,
                    tcp: row["tcp"] == true,
                    udp: row["udp"] == true,
                },
            );
        }
        Ok(services)
    }
    // Called with the grant lock held while the gateway queues a matching
    // policy. All existing relay requests now carry a stale revision.
    pub fn replace(
        &mut self,
        rows: &[Value],
        changed: &std::collections::HashSet<u64>,
    ) -> Result<()> {
        self.services = Self::services(rows)?;
        self.groups.retain(|(id, _), _| !changed.contains(id));
        self.routes = self
            .routes
            .checked_add(1)
            .ok_or("stream revision exhausted")?;
        self.notify();
        Ok(())
    }
    pub fn revision(&self) -> [u64; 2] {
        [self.routes + 1, self.changes.saturating_add(1)]
    }
    fn notify(&mut self) {
        self.changes = self.changes.saturating_add(1);
        if let Some(socket) = &self.notify {
            // A full socket already contains a wakeup. The relay always
            // requests the latest revision after draining pending bytes.
            unsafe {
                libc::send(
                    socket.as_raw_fd(),
                    b"1".as_ptr().cast(),
                    1,
                    libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                );
            }
        }
    }
    fn prune(&mut self, now: i64) {
        self.groups.retain(|_, group| {
            group.tabs.retain(|_, tab| tab.expires > now);
            !group.tabs.is_empty()
        });
    }
    /// Close all active windows for one service without invalidating tabs
    /// on unrelated streams. Every already-open flow rechecks its cohort.
    pub fn clear(&mut self, stream: u64) {
        let size = self.groups.len();
        self.groups.retain(|(id, _), _| *id != stream);
        if self.groups.len() != size {
            self.notify()
        }
    }
    pub fn revoke(&mut self, session: Key, uid: Option<i64>) {
        let mut changed = false;
        self.groups.retain(|_, group| {
            group.tabs.retain(|_, tab| {
                let remove = tab.session == session || uid.is_some_and(|n| n > 0 && n == tab.uid);
                changed |= remove;
                !remove
            });
            !group.tabs.is_empty()
        });
        if changed {
            self.notify();
        }
    }
    pub fn page(&self, id: u64, ip: IpAddr, name: Option<&str>) -> Result<Value> {
        let service = self.services.get(&id).ok_or("missing stream")?;
        let mut flags = String::new();
        if service.tcp {
            flags.push('c');
        }
        if service.udp {
            flags.push('u');
        }
        if service.restricted {
            flags.push('r');
        }
        Ok(json!([200,{},{"page":"stream","stage":"-","flags":flags,
            "values":{"ip":ip,"name":name.unwrap_or(&service.name),"port":service.port,"timeout":service.timeout}}]))
    }
    // Called after pruning, under the same lock as insertion. Count across
    // stream IDs. Network-only and code-only logins have no distinct user ID.
    fn admit_tab(&self, key: Key, session: Key, uid: i64, ip: IpAddr) -> bool {
        let network = ysnp::throttle::network(ip);
        let (mut total, mut browser, mut user, mut peer) = (0, 0, 0, 0);
        for ((_, addr), group) in &self.groups {
            if group.tabs.contains_key(&key) {
                return false;
            }
            total += group.tabs.len();
            if ysnp::throttle::network(*addr) == network {
                peer += group.tabs.len();
            }
            for tab in group.tabs.values() {
                browser += usize::from(tab.session == session);
                user += usize::from(uid > 0 && tab.uid == uid);
            }
            if total >= MAX_TABS
                || browser >= TABS_PER_SESSION
                || user >= TABS_PER_USER
                || peer >= TABS_PER_NETWORK
            {
                return false;
            }
        }
        true
    }
    pub fn touch(
        &mut self,
        browser: Browser<'_>,
        action: &str,
        token: &str,
        now: i64,
    ) -> Result<Value> {
        let Browser {
            client,
            session,
            uid,
            expires,
            network,
        } = browser;
        if token.len() != 64
            || !token
                .bytes()
                .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
        {
            return Err("invalid tab".into());
        }
        let key: Key = Sha256::digest(token).into();
        let session: Key = Sha256::digest(session).into();
        // Only admission needs global tab counts. Heartbeats and controls
        // must still reject expired tabs, even in a shared client group.
        if action == "start" {
            self.prune(now);
        } else if let Some(group) = self.groups.get_mut(&client) {
            group.tabs.retain(|_, tab| tab.expires > now);
            if group.tabs.is_empty() {
                self.groups.remove(&client);
            }
        }
        let service = self.services.get(&client.0).ok_or("missing stream")?;
        let expires = (now + service.timeout).min(expires);
        if expires <= now {
            return Err("session expired".into());
        }
        if action == "stop" {
            if let Some(group) = self.groups.get_mut(&client)
                && group.tabs.get(&key).is_some_and(|t| t.session == session)
            {
                group.tabs.remove(&key);
                if group.tabs.is_empty() {
                    self.groups.remove(&client);
                }
                self.notify();
            }
            return Ok(json!({"active":false}));
        }
        if action == "start" {
            if !self.admit_tab(key, session, uid, client.1) {
                return Err("duplicate tab or grant limit".into());
            }
            if let std::collections::hash_map::Entry::Vacant(slot) = self.groups.entry(client) {
                slot.insert(Group {
                    generation: random_hex::<16>()?,
                    paused: false,
                    tcp: None,
                    udp: None,
                    tabs: HashMap::new(),
                });
            }
            self.groups.get_mut(&client).unwrap().tabs.insert(
                key,
                Tab {
                    session,
                    uid,
                    expires,
                    network,
                },
            );
        } else {
            let group = self.groups.get_mut(&client).ok_or("missing grant")?;
            let tab = group
                .tabs
                .get_mut(&key)
                .filter(|t| t.session == session && t.network == network && t.uid == uid)
                .ok_or("tab expired")?;
            match action {
                "pulse" => (),
                "pause" => group.paused = true,
                "resume" if !service.restricted => group.paused = false,
                "renew" if service.restricted => {
                    group.paused = false;
                    let end = Instant::now() + WINDOW;
                    group.tcp = service.tcp.then_some(end);
                    group.udp = service.udp.then_some(end);
                }
                _ => return Err("invalid grant action".into()),
            }
            tab.expires = expires;
        }
        let group = &self.groups[&client];
        let stamp = Instant::now();
        let mut windows = json!({});
        for (p, end) in [("tcp", group.tcp), ("udp", group.udp)] {
            if !service.enabled(p) {
                continue;
            }
            windows[p] = if group.paused {
                json!(0)
            } else if service.restricted {
                json!(end.map(|until| {
                    until
                        .saturating_duration_since(stamp)
                        .as_millis()
                        .div_ceil(1000) as u64
                }))
            } else {
                json!("unlimited")
            };
        }
        let connections:Vec<_>=self.connections.values().filter(|c|c.client==client&&c.generation==group.generation)
            .map(|c|json!({"protocol":c.protocol,"port":c.port,"duration":stamp.saturating_duration_since(c.start).as_secs()})).collect();
        let mode = if service.restricted {
            "restricted"
        } else {
            "unrestricted"
        };
        let paused = group.paused;
        // A reopening must also evict the relay's short-lived denial cache.
        // Never rotate the generation of an already authorized flow.
        if action != "pulse" {
            self.notify();
        }
        Ok(
            json!({"active":true,"mode":mode,"paused":paused,"windows":windows,"connections":connections}),
        )
    }
    pub fn permit(
        &mut self,
        id: u64,
        ip: IpAddr,
        proto: Option<&str>,
        decision: Decision,
        now: i64,
    ) -> Value {
        let Some(service) = self.services.get(&id) else {
            return json!(false);
        };
        let Some(group) = self.groups.get_mut(&(id, ip)) else {
            return json!(false);
        };
        if matches!(decision, Decision::Deny(_))
            || !group
                .tabs
                .values()
                .any(|t| t.expires > now && t.network == (decision == Decision::Allow))
        {
            return json!(false);
        }
        if let Some(p) = proto {
            if group.paused || !service.enabled(p) {
                return json!(false);
            }
            if service.restricted {
                let end = if p == "tcp" {
                    &mut group.tcp
                } else {
                    &mut group.udp
                };
                let stamp = Instant::now();
                if stamp >= *end.get_or_insert(stamp + WINDOW) {
                    return json!(false);
                }
            }
        }
        json!(group.generation)
    }
    pub fn event(&mut self, msg: &Value) -> Result<()> {
        let fd = msg[1]
            .as_i64()
            .filter(|n| *n >= 0)
            .ok_or("invalid connection")?;
        if msg[0] == "close" {
            self.connections.remove(&fd);
            return Ok(());
        }
        if msg[0] != "open" || self.connections.len() >= MAX_CONNECTIONS {
            return Err("invalid connection event".into());
        }
        let id = msg[2].as_u64().ok_or("invalid stream id")?;
        let ip = ysnp::access::address(msg[3].as_str().ok_or("missing client")?)?;
        let Some(group) = self.groups.get(&(id, ip)) else {
            return Ok(());
        };
        if msg[4] != group.generation {
            return Ok(());
        }
        let protocol = match msg[5].as_str() {
            Some(p @ ("tcp" | "udp")) => p,
            _ => return Err("unknown protocol".into()),
        };
        let port = msg[6].as_u64().ok_or("missing port")?.try_into()?;
        self.connections.insert(
            fd,
            Connection {
                client: (id, ip),
                generation: group.generation.clone(),
                protocol: protocol.into(),
                port,
                start: Instant::now(),
            },
        );
        Ok(())
    }
}
pub(super) struct Browser<'a> {
    pub client: Client,
    pub session: &'a str,
    pub uid: i64,
    pub expires: i64,
    pub network: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pulse_cannot_revive_an_expired_tab_in_a_live_group() -> Result<()> {
        let (notice, _rx) = UnixStream::pair()?;
        let mut grants = Grants::default();
        grants.register(
            &[json!({"id":4,"login":"gui","enabled":true,"tcp":true,"incoming_port":4434})],
            notice,
        )?;
        let client = (4, "192.0.2.1".parse()?);
        let browser = || Browser {
            client,
            session: "one",
            uid: 1,
            expires: 1000,
            network: false,
        };
        let old = "a".repeat(64);
        let new = "b".repeat(64);
        grants.touch(browser(), "start", &old, 100)?;
        grants.touch(browser(), "start", &new, 115)?;
        assert!(grants.touch(browser(), "pulse", &old, 130).is_err());
        grants.touch(browser(), "pulse", &new, 130)?;
        assert_eq!(grants.groups[&client].tabs.len(), 1);
        Ok(())
    }

    #[test]
    fn grant_limits_span_streams_without_blocking_heartbeats_or_other_clients() -> Result<()> {
        let (notice, _rx) = UnixStream::pair()?;
        let mut grants = Grants::default();
        grants.register(&[4,5].map(|id|json!({"id":id,"login":"gui","enabled":true,"tcp":true,"incoming_port":4430+id})), notice)?;
        let ip = "2001:db8::1".parse()?;
        let peer = "2001:db8::2".parse()?;
        let other = "2001:db8:0:1::1".parse()?;
        let tab = |id, ip, session, uid| Browser {
            client: (id, ip),
            session,
            uid,
            expires: 1000,
            network: false,
        };
        let token = |i: usize| format!("{i:064x}");
        for i in 0..TABS_PER_SESSION {
            grants.touch(tab(4, ip, "first", 1), "start", &token(i), 100)?;
        }
        let spare = token(TABS_PER_NETWORK);
        assert!(
            grants
                .touch(tab(5, ip, "first", 1), "start", &spare, 100)
                .is_err()
        );
        grants.touch(tab(4, ip, "first", 1), "pulse", &token(0), 100)?;
        grants.touch(tab(4, ip, "first", 1), "stop", &token(0), 100)?;
        grants.touch(tab(5, ip, "first", 1), "start", &token(0), 100)?;
        for i in TABS_PER_SESSION..TABS_PER_NETWORK {
            if i == TABS_PER_USER {
                assert!(
                    grants
                        .touch(tab(5, other, "another", 1), "start", &spare, 100)
                        .is_err()
                );
            }
            let session = format!("session-{i}");
            grants.touch(
                Browser {
                    client: (4, ip),
                    session: &session,
                    uid: if i < TABS_PER_USER { 1 } else { 2 },
                    expires: 1000,
                    network: false,
                },
                "start",
                &token(i),
                100,
            )?;
        }
        assert!(
            grants
                .touch(tab(5, peer, "another", 3), "start", &spare, 100)
                .is_err()
        );
        grants.touch(tab(5, other, "another", 3), "start", &spare, 100)?;
        grants.touch(tab(5, peer, "first", 1), "start", &token(0), 131)?;
        assert_eq!(grants.groups.len(), 1);
        Ok(())
    }
    #[test]
    fn blocking_new_connections_spans_tabs_and_preserves_live_flows() -> Result<()> {
        for mode in ["restricted", "unrestricted"] {
            let (notice, _rx) = UnixStream::pair()?;
            let mut grants = Grants::default();
            grants.register(
                &[
                    json!({"id":4,"login":"gui","enabled":true,"tcp":true,"udp":true,
                "incoming_port":4433,"connection_mode":mode}),
                ],
                notice,
            )?;
            let ip = "192.0.2.3".parse()?;
            let tab = |session| Browser {
                client: (4, ip),
                session,
                uid: 3,
                expires: 1000,
                network: false,
            };
            let first = "a".repeat(64);
            let second = "b".repeat(64);
            grants.touch(tab("one"), "start", &first, 100)?;
            let generation = grants.permit(4, ip, Some("tcp"), Decision::Login, 100);
            assert!(generation.is_string());
            assert!(grants.touch(tab("other"), "pause", &first, 100).is_err());
            let paused = grants.touch(tab("one"), "pause", &first, 101)?;
            assert_eq!(paused["windows"], json!({"tcp":0,"udp":0}));
            assert_eq!(
                grants.touch(tab("two"), "start", &second, 102)?["paused"],
                true
            );
            assert_eq!(
                grants.touch(tab("one"), "pulse", &first, 105)?["paused"],
                true
            );
            for p in ["tcp", "udp"] {
                assert_eq!(grants.permit(4, ip, Some(p), Decision::Login, 105), false);
            }
            assert_eq!(grants.permit(4, ip, None, Decision::Login, 105), generation);
            let (open, wrong) = if mode == "restricted" {
                ("renew", "resume")
            } else {
                ("resume", "renew")
            };
            assert!(grants.touch(tab("two"), wrong, &second, 106).is_err());
            let active = grants.touch(tab("two"), open, &second, 106)?;
            assert_eq!(active["paused"], false);
            for p in ["tcp", "udp"] {
                assert_eq!(
                    grants.permit(4, ip, Some(p), Decision::Login, 107),
                    generation
                );
            }
            assert_eq!(grants.permit(4, ip, None, Decision::Login, 137), false);
        }
        Ok(())
    }

    #[test]
    fn a_browser_grant_is_bound_to_its_stream_and_client_for_tcp_and_udp() -> Result<()> {
        let (notice, _rx) = UnixStream::pair()?;
        let mut grants = Grants::default();
        let rows = [4, 5].map(|id| {
            json!({"id":id, "login":"gui", "enabled":true,
                   "tcp":true, "udp":true, "incoming_port":4430+id})
        });
        grants.register(&rows, notice)?;
        let ip = "192.0.2.3".parse()?;
        let other_ip = "192.0.2.4".parse()?;
        grants.touch(
            Browser {
                client: (4, ip),
                session: "tab",
                uid: 3,
                expires: 1000,
                network: false,
            },
            "start",
            &"a".repeat(64),
            100,
        )?;
        for protocol in ["tcp", "udp"] {
            let mut allowed =
                |id, peer| grants.permit(id, peer, Some(protocol), Decision::Login, 100);
            assert!(allowed(4, ip).is_string());
            assert_eq!(allowed(5, ip), false);
            assert_eq!(allowed(4, other_ip), false);
        }
        Ok(())
    }

    #[test]
    fn updating_one_listener_revokes_only_its_browser_grants() -> Result<()> {
        let (notice, _rx) = UnixStream::pair()?;
        let mut grants = Grants::default();
        let mut rows = [4, 5].map(|id| {
            json!({"id":id, "login":"gui", "enabled":true,
            "tcp":true, "incoming_port":4430+id, "connection_mode":"restricted"})
        });
        grants.register(&rows, notice)?;
        let ip = "192.0.2.3".parse()?;
        for id in [4, 5] {
            grants.touch(
                Browser {
                    client: (id, ip),
                    session: "tab",
                    uid: 3,
                    expires: 1000,
                    network: false,
                },
                "start",
                &id.to_string().repeat(64),
                100,
            )?;
        }
        let rev = grants.revision();
        let token = grants.permit(4, ip, Some("tcp"), Decision::Login, 100);
        assert!(token.is_string());
        assert!(
            grants
                .permit(5, ip, Some("tcp"), Decision::Login, 100)
                .is_string()
        );
        rows[1]["connection_mode"] = json!("unrestricted");
        grants.replace(&rows, &[5].into())?;
        assert_ne!(grants.revision()[0], rev[0]);
        assert_eq!(grants.permit(5, ip, None, Decision::Login, 101), false);
        assert_eq!(
            grants.permit(5, ip, Some("tcp"), Decision::Login, 101),
            false
        );
        assert_eq!(grants.permit(4, ip, None, Decision::Login, 101), token);
        Ok(())
    }

    #[test]
    fn only_a_manual_renewal_opens_an_expired_window() -> Result<()> {
        let (notify, _rx) = UnixStream::pair()?;
        let mut grants = Grants::default();
        grants.register(
            &[
                json!({"id":4,"login":"gui","enabled":true,"tcp":true,"udp":true,
            "incoming_port":4433,"connection_mode":"restricted"}),
            ],
            notify,
        )?;
        let ip = "192.0.2.3".parse()?;
        let tab = || Browser {
            client: (4, ip),
            session: "session",
            uid: 3,
            expires: 1000,
            network: false,
        };
        let first = "a".repeat(64);
        let second = "b".repeat(64);
        assert_eq!(
            grants.permit(4, ip, Some("tcp"), Decision::Login, 100),
            false
        );
        assert_eq!(
            grants.touch(tab(), "start", &first, 100)?["windows"]["tcp"],
            Value::Null
        );
        let generation = grants.permit(4, ip, Some("tcp"), Decision::Login, 100);
        assert!(generation.is_string());
        grants.groups.get_mut(&(4, ip)).unwrap().tcp = Some(Instant::now());
        assert_eq!(
            grants.touch(tab(), "start", &second, 104)?["windows"]["tcp"],
            0
        );
        assert_eq!(
            grants.touch(tab(), "pulse", &first, 106)?["windows"]["tcp"],
            0
        );
        assert_eq!(
            grants.permit(4, ip, Some("tcp"), Decision::Login, 106),
            false
        );
        assert_eq!(
            grants.permit(4, ip, Some("udp"), Decision::Login, 106),
            generation
        );
        assert_eq!(grants.permit(4, ip, None, Decision::Login, 106), generation);
        grants.touch(tab(), "renew", &first, 107)?;
        assert_eq!(
            grants.permit(4, ip, Some("tcp"), Decision::Login, 107),
            generation
        );
        grants.touch(tab(), "stop", &first, 108)?;
        assert_eq!(grants.permit(4, ip, None, Decision::Login, 108), generation);
        assert_eq!(grants.permit(4, ip, None, Decision::Allow, 108), false);
        assert_eq!(grants.permit(4, ip, None, Decision::Login, 135), false);
        grants.touch(tab(), "start", &first, 136)?;
        assert_ne!(grants.permit(4, ip, None, Decision::Login, 136), generation);
        grants.revoke(Sha256::digest("session").into(), None);
        assert_eq!(grants.permit(4, ip, None, Decision::Login, 137), false);
        Ok(())
    }
}

//! Volatile sign-in limits. Keep separate instances for management and portal,
//! under their respective login-state locks. Resolve the real peer first.
//! SQLite soft locks, hard locks and per-operation authorization still apply.
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    hash::Hash,
    io::Read,
    net::{IpAddr, Ipv6Addr},
    os::unix::net::UnixStream,
    sync::{Arc, Mutex, mpsc},
    time::{Duration, Instant},
};

/// Angie delays the complete failed sign-in response, including headers.
pub const FAILURE_SECONDS: u64 = 5;
pub const DIRECT_SLOTS: usize = 64;
pub const CANCEL: u8 = 0x80;

type Reply = Box<dyn FnOnce() + Send>;

/// For preview TLS and token requests, keep only the socket and reply until
/// Angie completes the corresponding delay. No request or lock is retained.
pub struct FailureReplies {
    link: UnixStream,
    slots: Arc<Mutex<[Option<Reply>; DIRECT_SLOTS]>>,
}

impl FailureReplies {
    pub fn start(mut reader: UnixStream) -> std::io::Result<Self> {
        let replies = Self {
            link: reader.try_clone()?,
            slots: Arc::new(Mutex::new(std::array::from_fn(|_| None))),
        };
        let slots = replies.slots.clone();
        // Wait for stack initialization before Public installs its filter.
        let (ready, started) = mpsc::sync_channel(0);
        std::thread::Builder::new()
            .name("login-reply".into())
            .stack_size(512 * 1024)
            .spawn(move || {
                if ready.send(()).is_err() {
                    return;
                }
                drop(ready);
                let mut byte = [0];
                while reader.read_exact(&mut byte).is_ok() {
                    let slot = (byte[0] & !CANCEL) as usize;
                    let reply = slots.lock().unwrap().get_mut(slot).and_then(Option::take);
                    if let Some(reply) = reply
                        && byte[0] & CANCEL == 0
                    {
                        reply();
                    }
                }
                slots.lock().unwrap().fill_with(|| None);
            })?;
        started.recv().map_err(std::io::Error::other)?;
        Ok(replies)
    }

    pub fn defer(&self, reply: impl FnOnce() + Send + 'static) {
        let mut slots = self.slots.lock().unwrap();
        let Some(slot) = slots.iter().position(Option::is_none) else {
            return;
        };
        // On overload or disconnect close the socket. Never wait for capacity
        // or run a potentially blocking TLS write on a request worker.
        let link = socket2::SockRef::from(&self.link);
        if matches!(
            link.send_with_flags(&[slot as u8], libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL),
            Ok(1)
        ) {
            slots[slot] = Some(Box::new(reply));
        }
    }
}

/// A longer configured cooldown or a rate limit may outlast the response.
/// Do not count the server-side hold a second time on the next form.
pub fn remaining(wait: Option<u64>, failed: bool) -> Option<u64> {
    wait.map(|seconds| {
        if failed {
            seconds.saturating_sub(FAILURE_SECONDS)
        } else {
            seconds
        }
    })
    .filter(|&seconds| seconds > 0)
}

const LIMIT: usize = 4096;
const WINDOW: Duration = Duration::from_secs(60);
const RECENT: Duration = Duration::from_secs(86_400);
const CHALLENGE: Duration = Duration::from_secs(5);
/// Correct passwords are costly to verify as well. Only someone who knows
/// the password can use up this budget of the account.
const VERIFIED: u8 = 30;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Stage {
    Password,
    Otp,
    Confirmation,
}

type DigestKey = [u8; 32];
type Account = (DigestKey, DigestKey);

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Bucket {
    Network(IpAddr),
    Service,
    Account(DigestKey),
}

// Keep one eviction record per entry even for very hot keys. Repeated reads
// must never grow a queue of stale timestamps, or scan the entire table.
struct Bounded<K, V> {
    entries: HashMap<K, (u64, V)>,
    order: BTreeMap<u64, K>,
    next: u64,
}

impl<K, V> Default for Bounded<K, V> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            order: BTreeMap::new(),
            next: 0,
        }
    }
}

impl<K: Copy + Eq + Hash, V> Bounded<K, V> {
    fn get(&self, key: &K) -> Option<&V> {
        self.entries.get(key).map(|(_, v)| v)
    }
    fn take(&mut self, key: &K) -> Option<V> {
        let (index, value) = self.entries.remove(key)?;
        self.order.remove(&index);
        Some(value)
    }
    fn put(&mut self, key: K, value: V) {
        if let Some((old, _)) = self.entries.insert(key, (self.next, value)) {
            self.order.remove(&old);
        }
        self.order.insert(self.next, key);
        self.next = self.next.wrapping_add(1);
        if self.order.len() > LIMIT {
            let (_, oldest) = self.order.pop_first().unwrap();
            self.entries.remove(&oldest);
        }
    }
}

#[derive(Default)]
pub struct FormLimits {
    clients: Bounded<IpAddr, Window>,
    deadlines: Bounded<(DigestKey, IpAddr), Instant>,
    failures: Bounded<(DigestKey, Stage, Bucket), Window>,
    successful: Bounded<Account, Vec<(IpAddr, Instant)>>,
    verified: Bounded<Account, Window>,
}

struct Window {
    until: Instant,
    count: u8,
}

/// Bucket for resource budgets only. Access decisions still use the exact IP.
pub fn network(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v) => v.into(),
        IpAddr::V6(v) => Ipv6Addr::from_bits(v.to_bits() & (u128::MAX << 64)).into(),
    }
}

fn seconds(until: Instant, now: Instant) -> u64 {
    let d = until.saturating_duration_since(now);
    d.as_secs() + u64::from(d.subsec_nanos() != 0)
}

fn account_name(name: &str) -> DigestKey {
    Sha256::digest(name.to_lowercase().as_bytes()).into()
}

impl FormLimits {
    /// Before checking credentials, return the longest remaining wait in whole
    /// seconds. A refused retry does not increase or extend any counter.
    pub fn wait(
        &mut self,
        scope: &str,
        ip: IpAddr,
        name: Option<&str>,
        stage: Stage,
    ) -> Option<u64> {
        self.at(scope, ip, name, stage, Instant::now(), None)
    }

    /// Call once after an actual failed verification. The caller still records
    /// the exact-address failure in the persistent store separately.
    pub fn record_failure(
        &mut self,
        scope: &str,
        ip: IpAddr,
        name: Option<&str>,
        stage: Stage,
        delay: u64,
    ) -> u64 {
        self.at(scope, ip, name, stage, Instant::now(), Some(delay))
            .expect("a failed check sets a cooldown")
    }

    fn at(
        &mut self,
        scope: &str,
        ip: IpAddr,
        name: Option<&str>,
        stage: Stage,
        now: Instant,
        failed: Option<u64>,
    ) -> Option<u64> {
        let net = network(ip);
        let id: DigestKey = Sha256::digest(scope.as_bytes()).into();
        let key = (id, net);
        let mut wait = 0;
        if let Some(delay) = failed {
            let delay = if stage == Stage::Otp && name.is_none() && scope != "admin" {
                5
            } else {
                delay.clamp(
                    if stage == Stage::Confirmation {
                        2
                    } else {
                        FAILURE_SECONDS
                    },
                    60,
                )
            };
            self.deadlines.put(key, now + Duration::from_secs(delay));
            wait = delay;
        } else if let Some(&until) = self.deadlines.get(&key) {
            wait = seconds(until, now);
            if wait == 0 {
                self.deadlines.take(&key);
            }
        }

        // Hash arbitrary submitted names, even if the account does not exist.
        // Never allow a known network to skip confirmation or the network and
        // service budgets. No user lookup is needed here.
        let account = name
            .filter(|s| s.len() <= 512)
            .map(account_name)
            .filter(|hash| {
                stage == Stage::Confirmation
                    || !self.successful.get(&(id, *hash)).is_some_and(|history| {
                        history
                            .iter()
                            .any(|&(address, expiry)| address == net && expiry > now)
                    })
            });
        let keys = [(Bucket::Network(net), 5), (Bucket::Service, 60)]
            .into_iter()
            .chain(account.map(|hash| (Bucket::Account(hash), 5)));
        for (bucket, limit) in keys {
            let key = (id, stage, bucket);
            let mut slot = self
                .failures
                .take(&key)
                .filter(|w| w.until > now)
                .unwrap_or(Window {
                    until: now + WINDOW,
                    count: 0,
                });
            if failed.is_some() {
                slot.count = slot.count.saturating_add(1);
            }
            if slot.count >= limit {
                wait = wait.max(seconds(slot.until, now));
            }
            if slot.count > 0 {
                self.failures.put(key, slot);
            }
        }
        (wait > 0).then_some(wait)
    }

    /// Remaining wait after too many correct passwords for one account.
    pub fn busy(&self, scope: &str, name: &str) -> Option<u64> {
        self.busy_at(scope, name, Instant::now())
    }

    fn busy_at(&self, scope: &str, name: &str, now: Instant) -> Option<u64> {
        let key = (Sha256::digest(scope.as_bytes()).into(), account_name(name));
        self.verified
            .get(&key)
            .filter(|w| w.count >= VERIFIED && w.until > now)
            .map(|w| seconds(w.until, now))
    }

    /// Call after each correct application password, before the second step.
    pub fn record_verified(&mut self, scope: &str, name: &str) {
        self.verified_at(scope, name, Instant::now());
    }

    fn verified_at(&mut self, scope: &str, name: &str, now: Instant) {
        let key = (Sha256::digest(scope.as_bytes()).into(), account_name(name));
        let mut slot = self
            .verified
            .take(&key)
            .filter(|w| w.until > now)
            .unwrap_or(Window {
                until: now + WINDOW,
                count: 0,
            });
        slot.count = slot.count.saturating_add(1);
        self.verified.put(key, slot);
    }

    /// Only call after completing all factors of a named login.
    pub fn remember_success(&mut self, scope: &str, ip: IpAddr, name: &str) {
        self.remember_at(scope, ip, name, Instant::now());
    }

    fn remember_at(&mut self, scope: &str, ip: IpAddr, name: &str, now: Instant) {
        if !(1..=512).contains(&name.len()) {
            return;
        }
        let key = (Sha256::digest(scope.as_bytes()).into(), account_name(name));
        let net = network(ip);
        let mut history = self
            .successful
            .take(&key)
            .unwrap_or_else(|| Vec::with_capacity(5));
        history.retain(|&(address, expiry)| address != net && expiry > now);
        if history.len() == 5 {
            history.remove(0);
        }
        history.push((net, now + RECENT));
        self.successful.put(key, history);
    }

    /// Challenge generation has its own five-second window.
    pub fn challenge_allowed(&mut self, ip: IpAddr) -> bool {
        self.challenge_at(ip, Instant::now())
    }

    fn challenge_at(&mut self, ip: IpAddr, now: Instant) -> bool {
        let net = network(ip);
        let mut slot = self
            .clients
            .take(&net)
            .filter(|w| w.until > now)
            .unwrap_or(Window {
                until: now + CHALLENGE,
                count: 0,
            });
        slot.count = slot.count.saturating_add(1);
        let allow = slot.count <= 12;
        self.clients.put(net, slot);
        allow
    }
}

#[cfg(test)]
mod tests {
    use super::{Stage::*, *};
    const HOST: &str = "hosts:8";
    fn ip(i: u8) -> IpAddr {
        [192, 0, 2, i].into()
    }
    fn t(start: Instant, seconds: u64) -> Instant {
        start + Duration::from_secs(seconds)
    }

    #[test]
    fn full_failure_queue_does_not_block_or_release_replies_early() {
        let (mut timer, link) = UnixStream::pair().unwrap();
        timer
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let replies = FailureReplies::start(link).unwrap();
        let (sent, received) = mpsc::channel();
        for n in 1..=200 {
            let sent = sent.clone();
            let start = Instant::now();
            replies.defer(move || {
                let _ = sent.send(n);
            });
            let elapsed = start.elapsed();
            assert!(
                elapsed < Duration::from_millis(50),
                "defer #{n} took {elapsed:?}"
            );
        }
        assert!(received.try_recv().is_err());
        let mut slots = [0; DIRECT_SLOTS];
        timer.read_exact(&mut slots).unwrap();
        // Timers can finish out of order. An unsuccessful one cancels its slot.
        use std::io::Write;
        timer
            .write_all(&[slots[1] | CANCEL, slots[2], slots[0]])
            .unwrap();
        assert_eq!(received.recv_timeout(Duration::from_secs(1)).unwrap(), 3);
        assert_eq!(received.recv_timeout(Duration::from_secs(1)).unwrap(), 1);
        assert!(received.try_recv().is_err());
    }

    #[test]
    fn fixed_windows_with_shared_cooldown_and_no_retry_extension() {
        let start = Instant::now();
        let mut f = FormLimits::default();
        for n in 0..5 {
            let at = t(start, 5 * n);
            assert_eq!(f.at(HOST, ip(1), None, Otp, at, None), None);
            assert_eq!(
                f.at(HOST, ip(1), None, Otp, at, Some(60)),
                Some(if n == 4 { 40 } else { 5 })
            );
            // The cooldown is shared with another stage even though its budget isn't.
            assert_eq!(
                f.at(
                    HOST,
                    ip(1),
                    Some("user"),
                    Password,
                    at + Duration::from_millis(4500),
                    None
                ),
                Some(1)
            );
        }
        for n in 25..60 {
            assert_eq!(
                f.at(HOST, ip(1), None, Otp, t(start, n), None),
                Some(60 - n)
            );
        }
        assert_eq!(f.at(HOST, ip(1), None, Password, t(start, 25), None), None);
        assert_eq!(f.at(HOST, ip(1), None, Otp, t(start, 60), None), None);
    }

    #[test]
    fn failed_form_does_not_repeat_the_server_wait() {
        assert_eq!(remaining(Some(5), true), None);
        assert_eq!(remaining(Some(2), true), None);
        assert_eq!(remaining(Some(8), true), Some(3));
        assert_eq!(remaining(Some(4), false), Some(4));
    }

    #[test]
    fn grouped_ipv6_mapped_ipv4_and_challenge_bursts() {
        let mut f = FormLimits::default();
        let start = Instant::now();
        let a = "2001:db8:0:1::1".parse().unwrap();
        let b = "2001:db8:0:1:ff::ffff".parse().unwrap();
        let c = "2001:db8:0:2::1".parse().unwrap();
        f.at(HOST, a, None, Password, start, Some(1));
        assert_eq!(f.at(HOST, b, None, Password, start, None), Some(5));
        assert_eq!(f.at(HOST, c, None, Password, start, None), None);
        assert_eq!(
            f.at(
                HOST,
                "::ffff:192.0.2.1".parse().unwrap(),
                None,
                Password,
                start,
                Some(61)
            ),
            Some(60)
        );
        assert_eq!(f.at(HOST, ip(1), None, Password, start, None), Some(60));
        assert_eq!(f.at(HOST, ip(2), None, Password, start, None), None);
        for _ in 0..12 {
            assert!(f.challenge_at(a, start));
        }
        assert!(!f.challenge_at(b, t(start, 4)));
        assert!(f.challenge_at(c, start));
        assert!(f.challenge_at(a, t(start, 5)));
    }

    #[test]
    fn correct_passwords_have_a_budget_per_account_and_service() {
        let mut f = FormLimits::default();
        let start = Instant::now();
        for _ in 0..VERIFIED {
            assert_eq!(f.busy_at(HOST, "alice", start), None);
            f.verified_at(HOST, "Alice", start);
        }
        assert_eq!(f.busy_at(HOST, "alice", t(start, 20)), Some(40));
        assert_eq!(f.busy_at(HOST, "bob", start), None);
        assert_eq!(f.busy_at("hosts:9", "alice", start), None);
        assert_eq!(f.busy_at(HOST, "alice", t(start, 60)), None);
        f.verified_at(HOST, "alice", t(start, 60));
        assert_eq!(f.busy_at(HOST, "alice", t(start, 60)), None);
    }

    #[test]
    fn unnamed_service_limit_applies_even_to_recent_networks() {
        let mut f = FormLimits::default();
        let start = Instant::now();
        f.remember_at(HOST, ip(90), "user", start);
        for n in 1..=60 {
            assert_eq!(f.at(HOST, ip(n), None, Password, start, None), None);
            f.at(HOST, ip(n), None, Password, start, Some(5));
        }
        assert_eq!(
            f.at(HOST, ip(90), Some("user"), Password, start, None),
            Some(60)
        );
        assert_eq!(f.at(HOST, ip(90), Some("user"), Otp, start, None), None);
        assert_eq!(
            f.at("streams:8", ip(90), Some("user"), Password, start, None),
            None
        );
        assert_eq!(
            f.at(HOST, ip(90), Some("user"), Password, t(start, 60), None),
            None
        );
    }

    #[test]
    fn success_only_exempts_matching_account_and_service_for_one_day() {
        let mut f = FormLimits::default();
        let start = Instant::now();
        let at = t(start, 86_399);
        f.remember_at(HOST, ip(1), "Alice", start);
        for stage in [Password, Otp, Confirmation] {
            for n in 10..15 {
                f.at(HOST, ip(n), Some("aLiCe"), stage, at, Some(5));
            }
            assert_eq!(f.at(HOST, ip(2), Some("ALICE"), stage, at, None), Some(60));
            assert_eq!(
                f.at(HOST, ip(1), Some("Alice"), stage, at, None),
                (stage == Confirmation).then_some(60)
            );
            assert_eq!(f.at(HOST, ip(2), Some("unknown"), stage, at, None), None);
            assert_eq!(f.at("hosts:9", ip(2), Some("alice"), stage, at, None), None);
            assert_eq!(
                f.at(HOST, ip(1), Some("alice"), stage, t(at, 1), None),
                Some(59)
            );
        }
    }

    #[test]
    fn only_five_distinct_networks_and_recent_failures_still_count_per_network() {
        let mut f = FormLimits::default();
        let start = Instant::now();
        for n in [1, 2, 3, 4, 5, 1, 1, 6] {
            f.remember_at(HOST, ip(n), "test", start);
        }
        let history = &f.successful.entries.values().next().unwrap().1;
        assert_eq!(
            history.iter().map(|(net, _)| *net).collect::<Vec<_>>(),
            [ip(3), ip(4), ip(5), ip(1), ip(6)]
        );
        for n in 0..5 {
            f.at(
                HOST,
                ip(1),
                Some("test"),
                Password,
                t(start, n * 5),
                Some(5),
            );
        }
        assert_eq!(
            f.at(HOST, ip(1), Some("test"), Password, t(start, 25), None),
            Some(35)
        );
        assert_eq!(
            f.at(HOST, ip(2), Some("test"), Password, t(start, 25), None),
            None
        );
        for n in 10..15 {
            f.at(HOST, ip(n), Some("test"), Password, t(start, 25), Some(5));
        }
        assert_eq!(
            f.at(HOST, ip(2), Some("test"), Password, t(start, 25), None),
            Some(60)
        );
        assert_eq!(
            f.at(HOST, ip(6), Some("test"), Password, t(start, 25), None),
            None
        );
    }

    #[test]
    fn unknown_names_limit_and_retry_use_longer_window() {
        let mut f = FormLimits::default();
        let start = Instant::now();
        let name = Some("unknown");
        for n in 1..=5 {
            f.at(HOST, ip(n), name, Password, start, Some(5));
        }
        for n in 0..5 {
            f.at(HOST, ip(99), None, Password, t(start, 5 * n + 5), Some(5));
        }
        assert_eq!(
            f.at(HOST, ip(99), name, Password, t(start, 30), None),
            Some(35)
        );
        assert_eq!(
            f.at(HOST, ip(98), name, Password, t(start, 30), None),
            Some(30)
        );
    }

    #[test]
    fn bounded_state_with_repeated_and_distinct_keys() {
        let mut f = FormLimits::default();
        for i in 0..LIMIT + 10 {
            let name = i.to_string();
            let addr = std::net::Ipv4Addr::from(i as u32).into();
            f.remember_success(HOST, addr, &name);
            f.record_failure(HOST, addr, Some(&name), Confirmation, 5);
            f.challenge_allowed(addr);
            f.record_verified(HOST, &name);
        }
        for _ in 0..20 {
            f.wait(HOST, ip(1), Some("test"), Confirmation);
        }
        assert_eq!(f.successful.entries.len(), LIMIT);
        assert_eq!(f.deadlines.entries.len(), LIMIT);
        assert_eq!(f.clients.entries.len(), LIMIT);
        assert_eq!(f.verified.entries.len(), LIMIT);
        assert_eq!(f.failures.entries.len(), LIMIT);
        assert_eq!(f.failures.order.len(), LIMIT);
        assert!(
            f.clients
                .get(&std::net::Ipv4Addr::UNSPECIFIED.into())
                .is_none()
        );
    }
}

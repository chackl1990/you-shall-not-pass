//! HTTP Basic clients send the same credentials for every asset on a page.
//! Remember only the fact that an identical password check just succeeded.
//! Network policy, rate limits, lock transactions and auditing run every time.
//! No passwords, Authorization headers, identities or grants are retained.
use hmac::{Hmac, Mac};
use ring::rand::{SecureRandom, SystemRandom};
use sha2::Sha256;
use std::{
    collections::HashSet,
    net::IpAddr,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const LIFETIME: Duration = Duration::from_secs(30);
const CAPACITY: usize = 512;

struct Window {
    key: Zeroizing<[u8; 32]>,
    created: Instant,
    tags: HashSet<[u8; 32]>,
}

impl Window {
    fn new(now: Instant) -> Option<Self> {
        let mut key = Zeroizing::new([0; 32]);
        SystemRandom::new().fill(&mut key[..]).ok()?;
        Some(Self {
            key,
            created: now,
            tags: HashSet::new(),
        })
    }

    fn tag(&self, path: &str, peer: IpAddr, authorization: &str) -> [u8; 32] {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key[..]).expect("fixed HMAC key");
        let ip = match peer {
            IpAddr::V4(v) => v.to_ipv6_mapped(),
            IpAddr::V6(v) => v,
        };
        mac.update(&ip.octets());
        mac.update(&(path.len() as u64).to_le_bytes());
        mac.update(path.as_bytes());
        mac.update(authorization.as_bytes());
        mac.finalize().into_bytes().into()
    }
}

#[derive(Default)]
pub(super) struct Proofs(Option<Window>);

impl Proofs {
    pub(super) fn clear(&mut self) {
        self.0 = None;
    }

    // Repeated use never extends the lifetime. Rotate the key with the
    // window, including on every policy reload or credential mutation.
    fn expire(&mut self, now: Instant) {
        if self
            .0
            .as_ref()
            .is_some_and(|w| now.duration_since(w.created) >= LIFETIME)
        {
            self.clear();
        }
    }

    pub(super) fn known(&mut self, path: &str, peer: IpAddr, auth: &str) -> bool {
        self.expire(Instant::now());
        self.0
            .as_ref()
            .is_some_and(|w| w.tags.contains(&w.tag(path, peer, auth)))
    }

    pub(super) fn remember(&mut self, path: &str, peer: IpAddr, auth: &str) {
        let now = Instant::now();
        self.expire(now);
        if self.0.is_none() {
            self.0 = Window::new(now);
        }
        // If randomness is unavailable or the budget is exhausted the
        // next request does the normal password check.
        if let Some(window) = &mut self.0
            && window.tags.len() < CAPACITY
        {
            window.tags.insert(window.tag(path, peer, auth));
        }
    }
}

#[test]
fn basic_proofs_are_ephemeral_and_scoped_to_the_request() {
    let mut cache = Proofs::default();
    let ip = IpAddr::from([192, 0, 2, 10]);
    let other = IpAddr::from([192, 0, 2, 11]);
    let path = "/hosts/1";
    assert!(!cache.known(path, ip, "one"));
    cache.remember(path, ip, "one");
    assert!(cache.known(path, ip, "one"));
    assert!(!cache.known(path, ip, "two"));
    assert!(!cache.known(path, other, "one"));
    assert!(!cache.known("/hosts/1/1", ip, "one"));
    assert!(!cache.known("/hosts/2", ip, "one"));
    cache.clear();
    assert!(!cache.known(path, ip, "one"));
    for i in 0..=CAPACITY {
        cache.remember(path, ip, &i.to_string());
    }
    assert_eq!(cache.0.as_ref().unwrap().tags.len(), CAPACITY);
    let at = cache.0.as_ref().unwrap().created;
    assert!(cache.known(path, ip, "0"));
    cache.expire(at + LIFETIME);
    assert!(!cache.known(path, ip, "0"));
}

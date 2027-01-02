//! HTTP Basic clients send the same credentials for every asset on a page.
//! Remember only the fact that an identical password check just succeeded.
//! The client address is no part of the proof. Otherwise one valid account
//! could force a costly check for every address of an IPv6 network.
//! Network policy, rate limits, lock transactions and auditing run every time.
//! No passwords, Authorization headers, identities or grants are retained.
use hmac::{Hmac, Mac};
use ring::rand::{SecureRandom, SystemRandom};
use sha2::Sha256;
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const LIFETIME: Duration = Duration::from_secs(30);
const CAPACITY: usize = 512;

struct Window {
    key: Zeroizing<[u8; 32]>,
    created: Instant,
    tags: HashMap<[u8; 32], Outcome>,
}

impl Window {
    fn new(now: Instant) -> Option<Self> {
        let mut key = Zeroizing::new([0; 32]);
        SystemRandom::new().fill(&mut key[..]).ok()?;
        Some(Self {
            key,
            created: now,
            tags: HashMap::new(),
        })
    }

    // Use the decoded pair. The header allows many spellings of one login.
    fn tag(&self, path: &str, credentials: &str) -> [u8; 32] {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key[..]).expect("fixed HMAC key");
        mac.update(&(path.len() as u64).to_le_bytes());
        mac.update(path.as_bytes());
        mac.update(credentials.as_bytes());
        mac.finalize().into_bytes().into()
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub(super) enum Outcome {
    Accepted,
    ChangeRequired,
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

    pub(super) fn lookup(&mut self, path: &str, credentials: &str) -> Option<Outcome> {
        self.expire(Instant::now());
        self.0
            .as_ref()
            .and_then(|w| w.tags.get(&w.tag(path, credentials)).copied())
    }

    pub(super) fn remember(&mut self, path: &str, credentials: &str, outcome: Outcome) {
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
            window.tags.insert(window.tag(path, credentials), outcome);
        }
    }
}

#[test]
fn basic_proofs_are_ephemeral_and_scoped_to_the_route() {
    let mut cache = Proofs::default();
    let path = "/hosts/1";
    assert!(cache.lookup(path, "one").is_none());
    cache.remember(path, "one", Outcome::Accepted);
    assert!(cache.lookup(path, "one") == Some(Outcome::Accepted));
    cache.remember(path, "forced", Outcome::ChangeRequired);
    assert!(cache.lookup(path, "forced") == Some(Outcome::ChangeRequired));
    assert!(cache.lookup(path, "two").is_none());
    assert!(cache.lookup("/hosts/1/1", "one").is_none());
    assert!(cache.lookup("/hosts/2", "one").is_none());
    cache.clear();
    assert!(cache.lookup(path, "one").is_none());
    for i in 0..=CAPACITY {
        cache.remember(path, &i.to_string(), Outcome::Accepted);
    }
    assert_eq!(cache.0.as_ref().unwrap().tags.len(), CAPACITY);
    let at = cache.0.as_ref().unwrap().created;
    assert!(cache.lookup(path, "0").is_some());
    cache.expire(at + LIFETIME);
    assert!(cache.lookup(path, "0").is_none());
}

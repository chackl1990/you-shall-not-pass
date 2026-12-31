//! Angie owns the client connection and issues a bodyless lookup after
//! auth_delay. Keep only the response, keyed by Angie's private request ID.
//! An abandoned request must not keep a slot forever.
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const LIMIT: usize = 64;
const TTL: Duration = Duration::from_secs(30);
type Body = Zeroizing<Vec<u8>>;

#[derive(Default)]
pub(super) struct Pending(Mutex<HashMap<String, (Instant, Body)>>);

impl Pending {
    pub fn insert(&self, id: &str, body: Body) {
        if id.len() != 32 || !id.bytes().all(|c| c.is_ascii_hexdigit()) {
            return;
        }
        let mut entries = self.0.lock().unwrap();
        let now = Instant::now();
        entries.retain(|_, (until, _)| *until > now);
        // Even when full, send the private delay status. A lookup without
        // a saved response fails closed after the same Angie delay.
        if entries.len() < LIMIT {
            entries.entry(id.into()).or_insert((now + TTL, body));
        }
    }

    pub fn take(&self, id: &str) -> Option<Body> {
        let (until, body) = self.0.lock().unwrap().remove(id)?;
        (Instant::now() < until).then_some(body)
    }
}

#[test]
fn pending_forms_are_bounded_single_use_and_expire() {
    let pending = Pending::default();
    let id = |i: usize| format!("{i:032x}");
    for i in 0..=LIMIT {
        pending.insert(&id(i), Zeroizing::new(vec![i as u8]));
    }
    assert!(pending.take(&id(LIMIT)).is_none());
    assert_eq!(*pending.take(&id(1)).unwrap(), vec![1]);
    assert!(pending.take(&id(1)).is_none());
    pending.0.lock().unwrap().get_mut(&id(2)).unwrap().0 = Instant::now();
    assert!(pending.take(&id(2)).is_none());
    pending.insert(&id(LIMIT), Zeroizing::new(vec![1]));
    assert!(pending.take(&id(LIMIT)).is_some());
}

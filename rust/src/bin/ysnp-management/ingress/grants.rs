//! Public registers the hash of each new key over an inherited private
//! channel. Only Angie receives the key itself. Pending keys live in RAM,
//! expire without a cleanup thread and are consumed before reading a body.
use std::{
    collections::BTreeMap,
    sync::Mutex,
    time::{Duration, Instant},
};
use ysnp::{
    Result,
    console::{Grant, State},
};

const LIFETIME: Duration = Duration::from_secs(10);
const CAPACITY: usize = 512;

#[derive(Default)]
pub struct Grants(Mutex<BTreeMap<[u8; 32], (Instant, [u8; 32], State)>>);

impl Grants {
    pub(super) fn issue(&self, grant: Grant, state: State) -> bool {
        if !matches!(state, State::Signed | State::ChangePassword) {
            return false;
        }
        let Ok(mut keys) = self.0.lock() else {
            return false;
        };
        let now = Instant::now();
        keys.retain(|_, (until, _, _)| *until > now);
        if keys.len() >= CAPACITY || keys.contains_key(&grant.id) {
            return false;
        }
        keys.insert(grant.id, (now + LIFETIME, grant.scope, state));
        true
    }

    pub(super) fn consume(&self, grant: Grant) -> Result<State> {
        let (until, scope, state) = self
            .0
            .lock()
            .map_err(|_| "grants unavailable")?
            .remove(&grant.id)
            .ok_or("missing grant")?;
        if Instant::now() >= until || scope != grant.scope {
            return Err("invalid grant".into());
        }
        Ok(state)
    }
}

#[test]
fn one_time_admission_is_bounded_and_fail_closed() {
    let keys = Grants::default();
    let grant = |n| Grant {
        id: [1; 32],
        scope: [n; 32],
    };
    for state in [
        State::Guest,
        State::Setup,
        State::Blocked,
        State::Preview,
        State::Factor,
    ] {
        assert!(!keys.issue(grant(2), state));
    }
    assert!(keys.consume(grant(2)).is_err());
    assert!(keys.issue(grant(2), State::Signed));
    assert!(!keys.issue(grant(3), State::Signed));
    assert!(keys.consume(grant(3)).is_err());
    assert!(keys.consume(grant(2)).is_err());
    assert!(keys.issue(grant(2), State::Signed));
    assert!(matches!(keys.consume(grant(2)), Ok(State::Signed)));
    assert!(keys.consume(grant(2)).is_err());
    assert!(keys.issue(grant(2), State::ChangePassword));
    keys.0.lock().unwrap().get_mut(&[1; 32]).unwrap().0 = Instant::now();
    assert!(keys.consume(grant(2)).is_err());
}

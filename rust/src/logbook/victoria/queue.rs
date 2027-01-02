//! A single sender owns all network I/O. It sleeps on a condition variable
//! when idle. A configuration change cannot send old events to a new tenant.
use super::*;
use std::collections::VecDeque;
use std::sync::{
    Arc, Condvar, Mutex,
    atomic::{AtomicU64, Ordering},
};
const LIMIT: usize = 4 * 1024 * 1024;
static LOST: AtomicU64 = AtomicU64::new(0);
static FAILURES: AtomicU64 = AtomicU64::new(0);
#[derive(Default)]
struct Pending {
    batches: VecDeque<(Vec<u8>, u64)>,
    bytes: usize,
    stop: bool,
}
impl Pending {
    fn push(&mut self, data: Vec<u8>, count: u64) {
        while self.bytes + data.len() > LIMIT || self.batches.len() >= 256 {
            let Some((old, n)) = self.batches.pop_front() else {
                Queue::lost(count);
                return;
            };
            self.bytes -= old.len();
            Queue::lost(n);
        }
        self.bytes += data.len();
        self.batches.push_back((data, count));
    }
}
#[derive(Default)]
struct Shared {
    data: Mutex<Pending>,
    ready: Condvar,
}
#[derive(Default)]
pub(in crate::logbook) struct Queue {
    last: (u64, u64),
    active: Option<(String, Client, Arc<Shared>)>,
}
impl Queue {
    pub fn active(&self) -> bool {
        self.active.is_some()
    }
    pub fn accepts(&self, category: &str) -> bool {
        self.active
            .as_ref()
            .is_some_and(|(_, client, _)| client.accepts(category))
    }
    pub fn changed(&self) -> bool {
        self.last
            != (
                LOST.load(Ordering::Relaxed),
                FAILURES.load(Ordering::Relaxed),
            )
    }
    pub fn status(&mut self) -> Value {
        self.last = (
            LOST.load(Ordering::Relaxed),
            FAILURES.load(Ordering::Relaxed),
        );
        json!({"active":self.active.is_some(),"lost":LOST.load(Ordering::Relaxed),"failures":FAILURES.load(Ordering::Relaxed)})
    }
    pub fn lost(n: u64) {
        LOST.fetch_add(n, Ordering::Relaxed);
    }
    pub fn configure(&mut self, cfg: Option<&(String, Client)>) {
        if self.active.as_ref().map(|a| &a.0) == cfg.map(|a| &a.0) {
            return;
        }
        self.close();
        let Some((id, client)) = cfg else { return };
        let state = Arc::new(Shared::default());
        let shared = state.clone();
        let worker = client.clone();
        if std::thread::Builder::new()
            .name("victoria-logs".into())
            .spawn(move || send(shared, worker))
            .is_ok()
        {
            self.active = Some((id.clone(), client.clone(), state));
        } else {
            FAILURES.fetch_add(1, Ordering::Relaxed);
        }
    }
    fn close(&mut self) {
        if let Some((_, _, s)) = self.active.take()
            && let Ok(mut q) = s.data.lock()
        {
            q.stop = true;
            Self::lost(q.batches.drain(..).map(|(_, n)| n).sum());
            s.ready.notify_one();
        }
    }
    pub fn submit(&self, batch: &[Value], labels: &BTreeMap<String, String>) {
        let Some((_, client, state)) = &self.active else {
            return;
        };
        let enqueue = |data, n| {
            if let Ok(mut q) = state.data.lock() {
                let wake = q.batches.is_empty();
                q.push(data, n);
                if wake {
                    state.ready.notify_one();
                }
            } else {
                Self::lost(n)
            }
        };
        let mut bytes = Vec::new();
        let mut count = 0;
        let mut msg = String::new();
        let mut time = crate::logbook::Timestamp::default();
        for row in batch {
            let start = bytes.len();
            match client.write_event(row, labels, &mut bytes, &mut msg, &mut time) {
                Ok(true) => {
                    count += 1;
                    if bytes.len() >= 256 * 1024 || count == 256 {
                        enqueue(std::mem::take(&mut bytes), count);
                        count = 0;
                    }
                }
                Ok(false) => (),
                Err(_) => {
                    bytes.truncate(start);
                    Self::lost(1)
                }
            }
        }
        if count > 0 {
            enqueue(bytes, count)
        }
    }
}
impl Drop for Queue {
    fn drop(&mut self) {
        self.close()
    }
}
fn send(shared: Arc<Shared>, client: Client) {
    loop {
        let (bytes, n) = {
            let Ok(q) = shared.data.lock() else { return };
            let Ok(mut q) = shared
                .ready
                .wait_while(q, |q| !q.stop && q.batches.is_empty())
            else {
                return;
            };
            if q.stop {
                return;
            }
            let Some(batch) = q.batches.pop_front() else {
                continue;
            };
            q.bytes -= batch.0.len();
            batch
        };
        for retry in 0..3 {
            if client.send(&bytes).is_ok() {
                break;
            }
            FAILURES.fetch_add(1, Ordering::Relaxed);
            if retry == 2 {
                Queue::lost(n);
                break;
            }
            let Ok(q) = shared.data.lock() else { return };
            let Ok((q, _)) =
                shared
                    .ready
                    .wait_timeout_while(q, Duration::from_secs(1 << retry), |q| !q.stop)
            else {
                return;
            };
            if q.stop {
                Queue::lost(n);
                return;
            }
        }
    }
}

#[test]
fn sender_memory_and_batch_count_are_bounded() {
    let mut q = Pending::default();
    q.push(vec![1; LIMIT], 100);
    q.push(vec![2], 1);
    assert_eq!(q.bytes, 1);
    for _ in 0..300 {
        q.push(vec![3], 1);
    }
    assert_eq!(q.bytes, 256);
    assert_eq!(q.batches.len(), 256);
    assert_eq!(q.batches.front().unwrap().0, [3]);
}

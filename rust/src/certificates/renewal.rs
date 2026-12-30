//! One coalescing worker, time-based retries, no database polling. Network
//! operations happen outside transactions. Every completion rechecks the
//! certificate generation and the order state under the installation lease.
pub use super::acme::reserve_restart;
use super::*;
use std::{
    io,
    os::unix::net::UnixDatagram,
    time::{Duration as Wait, Instant},
};

const SIGNAL: &str = "/run/ysnp-jobs/renew";
pub const FILES: u64 = 2 | 4 | 8 | 16 | 32 | 128 | 256 | 8192 | 16384;
pub const SQLITE: u64 = 2 | 4 | 8 | 32 | 256 | 16384;
const HOUR: Wait = Wait::from_secs(3600);

pub fn wake(manual: bool) -> Result<()> {
    let signal = UnixDatagram::unbound()?;
    signal.set_nonblocking(true)?;
    match signal.send_to(if manual { b"m" } else { b"w" }, SIGNAL) {
        Ok(1) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
        _ => Err("certificate worker unavailable".into()),
    }
}
pub(super) fn due(row: &Value, at: i64) -> bool {
    active(row)
        && row["type"] != "import"
        && (row["status"] != "ready" || row["renew_at"].as_i64().unwrap_or(0) <= at)
}
pub(super) fn event(db: &Connection, id: Option<i64>, message: &str) -> Result<()> {
    save(
        db,
        "certificate_events",
        &mut json!({"at":now(),"certificate_id":id,"message":message}),
    )?;
    db.execute("DELETE FROM records WHERE kind='certificate_events' AND id < (SELECT id FROM records WHERE kind='certificate_events' ORDER BY id DESC LIMIT 1 OFFSET 99)",[])?;
    Ok(())
}
// Record only method and environment. API replies, TXT records and
// credentials are never part of a certificate event.
fn request_event(db: &Connection, row: &Value, message: &'static str) -> Result<()> {
    let method = if row["dns_provider"].as_str().is_some_and(|s| !s.is_empty()) {
        "DNS-01"
    } else {
        "HTTP-01"
    };
    let target = if row["staging"] == true {
        "staging"
    } else {
        "production"
    };
    event(
        db,
        row["id"].as_i64(),
        &format!("{method} · {target} · {message}"),
    )
}
pub(super) fn deferred(db: &Connection, row: &Value) -> Result<()> {
    request_event(
        db,
        row,
        "Request skipped because Let's Encrypt requests are switched off. Queued for later.",
    )
}
fn current(db: &Connection, original: &Value) -> Result<Value> {
    let id = original["id"].as_i64().ok_or("missing certificate")?;
    let row = get(db, KIND, id)?;
    if row["generation"] != original["generation"] || row["status"] != original["status"] {
        return Err("certificate order changed".into());
    }
    Ok(row)
}

struct Worker<'a> {
    dir: &'a Path,
    lease: &'a Lease,
    socket: UnixDatagram,
    manual: bool,
    pending: bool,
}
impl Worker<'_> {
    fn wait(&mut self, timeout: Wait) -> Result<()> {
        if timeout.is_zero() {
            return Ok(());
        }
        self.socket.set_read_timeout(Some(timeout))?;
        let mut msg = [0; 2];
        match self.socket.recv(&mut msg) {
            Ok(1) => {
                self.manual |= msg[0] == b'm';
                self.pending = true;
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                ()
            }
            _ => return Err("invalid certificate signal".into()),
        }
        Ok(())
    }
    fn wait_dns(&mut self, row: &Value) -> Result<()> {
        let start = Instant::now();
        self.lease.write(self.dir, |db, _| {
            event(
                db,
                row["id"].as_i64(),
                "TXT record created. Waiting for DNS propagation.",
            )
        })?;
        loop {
            let record = self.lease.read(self.dir, |db, _| current(db, row))?;
            let seconds = record["propagation"].as_u64().unwrap_or(60);
            if seconds > 900 {
                return Err("invalid propagation time".into());
            }
            let left = Wait::from_secs(seconds).saturating_sub(start.elapsed());
            if left.is_zero() {
                return Ok(());
            }
            self.wait(left)?;
        }
    }
    fn start(&self, row: &Value) -> Result<Option<(Value, Secrets)>> {
        self.lease.write(self.dir, |db, key| {
            let mut row = current(db, row)?;
            if row["type"] == "acme" {
                if get(db, "settings", 1)?["acme_enabled"] != true {
                    if row["deferred"] != true && row["status"] != "revoking" {
                        row["deferred"] = json!(true);
                        save(db, KIND, &mut row)?;
                        deferred(db, &row)?;
                    }
                    return Ok(None);
                }
                if row["status"] != "revoking" && !due(&row, now()) {
                    return Ok(None);
                }
                if row["deferred"] == true {
                    row.as_object_mut().unwrap().remove("deferred");
                    row["next_attempt"] = json!(0);
                    save(db, KIND, &mut row)?;
                }
                request_event(
                    db,
                    &row,
                    if row["status"] == "revoking" {
                        "Starting revocation."
                    } else {
                        "Starting certificate order."
                    },
                )?;
            }
            Ok(Some((row, key.clone())))
        })
    }

    fn load(&mut self, row: &Value, key: &Secrets) -> Result<Material> {
        match row["type"].as_str() {
            Some("acme") => {
                let account = if row["dns_provider"].as_str().is_none_or(str::is_empty) {
                    None
                } else {
                    Some(
                        self.lease
                            .read(self.dir, |db, key| dns::Account::load(db, key, row))
                            .map_err(acme::stage("DNS-01 provider configuration"))?,
                    )
                };
                let dir = self.dir;
                acme::order(dir, key, row, account.as_ref(), || self.wait_dns(row))
            }
            Some("internal" | "self_signed") => {
                generate(self.dir, key, &domains(row)?, row["type"] == "internal")
            }
            _ => Err("unsupported renewal".into()),
        }
    }
    fn tick(&mut self, check: bool, manual: bool) -> Result<(bool, Option<i64>)> {
        let _lock = files::lock(self.dir, "renewal")?;
        let mut changes = Changes::default();
        let mut changed = if check {
            self.lease.publish(self.dir, |db, key| {
                let settings = get(db, "settings", 1)?;
                let kind = if manual { "Manual" } else { "Scheduled" };
                let threshold = divisor(&settings);
                let state = if settings["acme_enabled"] == true {
                    "enabled"
                } else {
                    "paused"
                };
                event(
                    db,
                    None,
                    &format!(
                        "{kind} certificate check · requests {state} · threshold 1/{threshold}"
                    ),
                )?;
                let renewed = management(self.dir, &settings, key, &mut changes)?;
                Ok((renewed, renewed))
            })?
        } else {
            false
        };
        changes.commit();
        let mut retry: Option<i64> = None;
        let mut schedule = |at: i64| retry = Some(retry.map_or(at, |n| n.min(at)));
        let rows = self.lease.read(self.dir, |db, _| all(db, KIND))?;
        for initial in rows {
            let at = now();
            let revoking = initial["status"] == "revoking" && initial["type"] == "acme";
            if !revoking {
                if !due(&initial, at)
                    || (!check && initial["status"] == "ready" && initial["deferred"] != true)
                {
                    continue;
                }
                let next = initial["next_attempt"].as_i64().unwrap_or(0);
                if initial["deferred"] != true && next > at {
                    schedule(next);
                    continue;
                }
            }
            let _reservation = acme::work()?;
            let Some((mut row, key)) = self.start(&initial)? else {
                continue;
            };
            let id = row["id"].as_i64();
            if revoking {
                let failure = acme::revoke(self.dir, &key, &row)
                    .map_err(acme::stage("ACME revocation"))
                    .err()
                    .map(|e| acme::revocation_message(e.as_ref()));
                self.lease.write(self.dir, |db, _| {
                    let mut row = current(db, &row)?;
                    if let Some(message) = &failure {
                        row["status"] = json!("revoke_failed");
                        row["error"] = json!(message);
                        row["diagnostic_version"] = json!(1);
                    } else {
                        row["status"] = json!("revoked");
                        row["revoked_at"] = json!(now());
                        clear_failure(&mut row);
                    }
                    save(db, KIND, &mut row)?;
                    event(db, id, failure.as_deref().unwrap_or("Certificate revoked."))
                })?;
                continue;
            }
            let result: Result<()> = self.load(&row, &key).and_then(|material| {
                let mut changes = Changes::default();
                self.lease
                    .publish(self.dir, |db, _| {
                        current(db, &row)?;
                        install(self.dir, db, &mut changes, &mut row, material)?;
                        event(db, id, "Certificate installed.")?;
                        Ok(((), assignments(db, id.ok_or("certificate ID missing")?)?.0))
                    })
                    .map_err(acme::stage("Certificate verification or installation"))?;
                changes.commit();
                Ok(())
            });
            let Err(cause) = result else {
                changed = true;
                continue;
            };
            let error = acme::failure_message(cause.as_ref());
            self.lease.write(self.dir, |db, _| {
                let Ok(mut current) = current(db, &initial) else {
                    return Ok(());
                };
                let failures = current["failures"].as_u64().unwrap_or(0).saturating_add(1);
                let next = now() + (300i64 << (failures - 1).min(8)).min(43200);
                current["failures"] = json!(failures);
                current["next_attempt"] = json!(next);
                current["status"] = json!("error");
                current["error"] = json!(error);
                if current["type"] == "acme" {
                    current["diagnostic_version"] = json!(1);
                }
                save(db, KIND, &mut current)?;
                schedule(next);
                event(db, id, &error)
            })?;
        }
        if check {
            self.lease.write(self.dir, |db, _| {
                event(db, None, "Certificate check completed.")
            })?;
        }
        Ok((changed, retry))
    }
}

pub fn serve(dir: &Path, lease: &Lease) -> Result<()> {
    let socket = UnixDatagram::bind(SIGNAL)?;
    let mut worker = Worker {
        dir,
        lease,
        socket,
        manual: false,
        pending: true,
    };
    let marker = files::path(dir).join(".certificate-check.lock");
    let left = marker
        .symlink_metadata()
        .ok()
        .filter(|m| m.is_file())
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.elapsed().ok())
        .map(|d| HOUR.saturating_sub(d))
        .unwrap_or_default();
    let mut next = Instant::now() + left;
    loop {
        let scheduled = Instant::now() >= next;
        let manual = std::mem::take(&mut worker.manual);
        worker.pending = false;
        let delay = match worker.tick(scheduled || manual, manual) {
            Ok((_changed, retry)) => {
                if scheduled {
                    next = Instant::now() + HOUR;
                    if let Ok(f) = files::lock(dir, "certificate-check") {
                        let _ = f.set_modified(std::time::SystemTime::now());
                    }
                }
                let left = next.saturating_duration_since(Instant::now());
                retry
                    .map(|ts| Wait::from_secs((ts - now()).max(1) as u64).min(left))
                    .unwrap_or(left)
            }
            Err(_) => {
                worker.manual |= manual;
                eprintln!("Certificate check deferred");
                Wait::from_secs(300)
            }
        };
        if !worker.pending {
            worker.wait(delay)?;
        }
    }
}

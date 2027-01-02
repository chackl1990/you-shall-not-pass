//! Writable application sign-in paths. The endpoint, role and second step
//! are derived from the active service and the browser's expiring ticket.
use super::super::Host;
use super::*;
use crate::members::request;
use ysnp::{
    basic::{Accounts, Candidate},
    identity::new_factor,
    management::member::{Credential, Job, Ticket},
};

fn account<'a>(checks: &'a Checks, path: &str) -> Result<&'a Accounts> {
    checks
        .hosts
        .get(path)
        .and_then(|h| h.accounts.as_ref())
        .ok_or_else(|| "unknown service".into())
}
impl Browser {
    pub(in crate::gateway) fn resume(&mut self, hosts: &HashMap<String, Host>) -> Result<()> {
        self.live = true;
        let mut retries = 0;
        let response = loop {
            match request(Job::Resume) {
                Ok(raw) => break raw,
                Err(_) if retries < 50 => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                    retries += 1;
                }
                Err(e) => return Err(e),
            }
        };
        let now = ysnp::store::managed::now();
        for row in serde_json::from_value::<Vec<Ticket>>(response)?
            .into_iter()
            .take(MAX_SESSIONS)
        {
            if row.expires <= now
                || row.token.len() != 64
                || !row.token.bytes().all(|v| v.is_ascii_hexdigit())
            {
                continue;
            }
            let Some(host) = hosts.get(&format!("/{}", row.scope.replace(':', "/"))) else {
                continue;
            };
            if host.session_name.is_none()
                || host.scope != row.scope
                || host.policy.skip_otp(&row.ip.to_string(), now) != row.skip_otp
                || host
                    .accounts
                    .as_ref()
                    .and_then(|a| a.candidate(row.uid, &row.name))
                    .is_none_or(|m| m.forced)
            {
                continue;
            }
            let mut key = [0; 32];
            for (i, pair) in row.token.as_bytes().chunks_exact(2).enumerate() {
                key[i] = u8::from_str_radix(std::str::from_utf8(pair)?, 16)?;
            }
            self.expiry.insert((row.expires, key));
            self.sessions.insert(
                key,
                Session {
                    scope: row.scope,
                    uid: row.uid,
                    ip: row.ip,
                    name: row.name,
                    issued: now,
                    expires: row.expires,
                },
            );
        }
        Ok(())
    }
    fn invalidate(&mut self, uid: i64) -> Result<()> {
        if uid <= 0 {
            return Err("invalid member".into());
        }
        self.sessions.retain(|key, s| {
            if s.uid == uid {
                self.expiry.remove(&(s.expires, *key));
                false
            } else {
                true
            }
        });
        self.pending.retain(|key, p| {
            if p.identity.uid == uid {
                self.deadlines.remove(&(p.identity.expires, *key));
                false
            } else {
                true
            }
        });
        self.grants
            .lock()
            .map_err(|_| "grants unavailable")?
            .revoke([0; 32], Some(uid));
        Ok(())
    }
    #[allow(clippy::too_many_arguments)]
    fn step(
        &mut self,
        b: &Binding<'_>,
        id: i64,
        name: &str,
        remember: bool,
        enroll: Option<String>,
        change: bool,
        now: i64,
    ) -> Result<Value> {
        let ticket = Pending {
            identity: Session {
                scope: b.scope.into(),
                ip: b.ip,
                issued: now,
                expires: now + VERIFY_TTL,
                uid: id,
                name: name.into(),
            },
            csrf: Sha256::digest(b.csrf).into(),
            remember,
            change,
            enroll,
        };
        let token = self.issue_pending(ticket, now)?;
        let location = if change { CHANGE } else { VERIFY };
        Ok(json!([303,{"set-cookie":cookie(b.scope,&token,None),"location":location},null]))
    }
    fn second(
        &self,
        b: &Binding<'_>,
        now: i64,
        pending: Option<&Pending>,
        delay: Option<u64>,
        error: bool,
    ) -> Result<Value> {
        let changing = b.operation == CHANGE;
        let secret = pending.and_then(|t| t.enroll.as_ref());
        let title = if changing {
            "Change password"
        } else if secret.is_some() {
            "Set up your authenticator"
        } else {
            "Two-step verification"
        };
        let stage = if changing { "change" } else { "verify" };
        let mut flags = String::new();
        let mut values = json!({"title":title,"form":self.forms.issue(b,now)?});
        let mut headers = json!({});
        if b.login == Some("basic") {
            flags.push('b')
        }
        if let (Some(key), Some(t)) = (secret, pending) {
            flags.push('q');
            values["secret"] = json!(key);
            values["label"] = json!(t.identity.name);
        }
        if error {
            flags.push('e');
            values["error"] = json!(if changing {
                "Check your credentials and choose a different password with matching entries."
            } else {
                "Access denied. Check your credentials."
            });
        }
        if let Some(wait) = ysnp::throttle::remaining(delay, error) {
            flags.push('d');
            values["delay"] = json!(wait.to_string());
            headers["retry-after"] = json!(wait.to_string());
        }
        Ok(json!([200,headers,{"page":"auth","stage":stage,"flags":flags,"values":values}]))
    }
}

fn update(
    checks: &mut Checks,
    scope: &str,
    name: &str,
    m: &Candidate,
    op: Credential,
) -> Result<Value> {
    let change = !matches!(op, Credential::Verify { .. });
    // Clear before dispatch. A credential update may commit even if the
    // private reply is lost. No old proof may survive that point.
    if change {
        checks.proofs.clear();
    }
    let outcome = request(Job::Credential {
        scope: scope.into(),
        uid: m.id,
        stamp: m.stamp.clone(),
        op,
    })
    .and_then(|reply| {
        if reply["ok"] == true && change {
            checks.browser.invalidate(m.id)?;
            for account in checks
                .hosts
                .values_mut()
                .filter_map(|h| h.accounts.as_mut())
            {
                account.refresh(m.id, name, &reply)?;
            }
        }
        Ok(reply)
    });
    if change && outcome.is_err() {
        // The worker may have committed before its reply was lost. Drop the
        // old verifier and tickets until the next authoritative snapshot.
        for account in checks
            .hosts
            .values_mut()
            .filter_map(|h| h.accounts.as_mut())
        {
            account.suspend(m.id, name);
        }
        checks.browser.invalidate(m.id)?;
    }
    outcome
}

#[allow(clippy::too_many_arguments)]
fn attempt(
    checks: &mut Checks,
    path: &str,
    ip: IpAddr,
    stage: Limit,
    name: &str,
    verified: bool,
    now: i64,
) -> Result<bool> {
    let scope = checks
        .hosts
        .get(path)
        .ok_or("missing account")?
        .scope
        .clone();
    record(
        &scope,
        ip,
        Some(name),
        stage,
        verified,
        None,
        now,
        &mut checks.locks.0,
        &mut checks.limits,
        checks.browser.delay,
    )
}
#[allow(clippy::too_many_arguments)]
pub(super) fn record(
    scope: &str,
    ip: IpAddr,
    name: Option<&str>,
    stage: Limit,
    verified: bool,
    code: Option<String>,
    now: i64,
    db: &rusqlite::Connection,
    limits: &mut ysnp::throttle::FormLimits,
    delay: u64,
) -> Result<bool> {
    let reply = request(Job::Attempt {
        scope: scope.into(),
        ip,
        verified,
        code,
    })?;
    if reply["locked"] == true {
        db.execute(
            "INSERT INTO records(kind,payload,updated) VALUES('locks',?,?)",
            (
                json!({"scope":scope,"type":"soft","rule":ip,"automatic":true,"at":now})
                    .to_string(),
                now,
            ),
        )?;
    }
    let accepted = reply["ok"] == true;
    if accepted {
        if let Some(name) = name {
            limits.remember_success(scope, ip, name);
        }
    } else {
        limits.record_failure(scope, ip, name, stage, delay);
    }
    Ok(accepted)
}
// A submission that reached Forms::open has already passed admission and
// the retry check. Charge it once, even when no credential can be decoded.
pub(super) fn invalid_form(
    checks: &mut Checks,
    binding: &Binding<'_>,
    name: Option<&str>,
    stage: Limit,
    now: i64,
) -> Result<Value> {
    let (scope, ip) = (binding.scope, binding.ip);
    let delay = checks.browser.delay;
    if checks.browser.live {
        record(
            scope,
            ip,
            name,
            stage,
            false,
            None,
            now,
            &checks.locks.0,
            &mut checks.limits,
            delay,
        )?;
    } else {
        let path = format!("/{}", scope.replace(':', "/"));
        let accounts = checks
            .hosts
            .get(&path)
            .and_then(|h| h.accounts.as_ref())
            .ok_or("unknown service")?;
        accounts.finish(
            name,
            false,
            stage,
            &mut checks.limits,
            &mut checks.locks.0,
            ip,
            now,
            delay,
        )?;
    }
    Ok(denied(None))
}

fn rehash(
    checks: &mut Checks,
    path: &str,
    name: &str,
    m: &Candidate,
    password: &str,
) -> Result<()> {
    if m.legacy && password.len() <= 72 && path.matches('/').count() == 2 {
        let scope = checks.hosts[path].scope.clone();
        if update(
            checks,
            &scope,
            name,
            m,
            Credential::Rehash {
                password: password.into(),
            },
        )?["ok"]
            != true
        {
            return Err("verifier changed".into());
        }
    }
    Ok(())
}
pub(in crate::gateway) fn basic(
    checks: &mut Checks,
    path: &str,
    auth: &str,
    ip: IpAddr,
    now: i64,
) -> Result<u16> {
    let Some(decoded) = ysnp::basic::credentials(auth) else {
        return Ok(401);
    };
    let decoded = zeroize::Zeroizing::new(decoded);
    let (name, password) = decoded.split_once(':').ok_or("invalid Basic input")?;
    let scope = &checks.hosts[path].scope;
    if checks
        .limits
        .wait(scope, ip, Some(name), Limit::Password)
        .is_some()
    {
        return Ok(401);
    }
    use super::super::basic_cache::Outcome;
    let change = if path.matches('/').count() == 2 {
        470
    } else {
        403
    };
    let known = match checks.proofs.lookup(path, &decoded) {
        Some(Outcome::ChangeRequired) => return Ok(change),
        Some(Outcome::Accepted) => true,
        None => false,
    };
    let mut verified = known;
    if !known && let Some(m) = account(checks, path)?.select(name, password, false)? {
        if m.forced {
            checks
                .proofs
                .remember(path, &decoded, Outcome::ChangeRequired);
            return Ok(change);
        }
        rehash(checks, path, name, &m, password)?;
        verified = true;
    }
    // Even a known password requires the current transactional lock check.
    if !attempt(checks, path, ip, Limit::Password, name, verified, now)? {
        return Ok(401);
    }
    // Locations never upgrade an imported bcrypt hash. Remember those checks
    // too, since each of them costs more than the current format.
    if verified && !known {
        checks.proofs.remember(path, &decoded, Outcome::Accepted);
    }
    Ok(204)
}
fn redirect(path: &str) -> Value {
    json!([303,{"location":path},null])
}

pub(super) fn decide(
    checks: &mut Checks,
    b: &Binding<'_>,
    fields: &Fields,
    action: Action,
    allowed: bool,
    skip: bool,
    now: i64,
) -> Result<Value> {
    let browser = &mut checks.browser;
    let scope = b.scope;
    let path = format!("/{}", scope.replace(':', "/"));
    let ip = b.ip;
    let basic = b.login == Some("basic");
    let stream = scope.starts_with("streams:");
    let active = b
        .session
        .filter(|_| allowed)
        .and_then(|v| browser.lookup(scope, ip, v, now))
        .cloned()
        .filter(|s| s.uid > 0);
    let pending = browser.pending_key(b, now).filter(|_| allowed);
    let expected = pending.map(|key| {
        if browser.pending[&key].change {
            CHANGE
        } else {
            VERIFY
        }
    });
    let target = if stream { STREAM } else { "/" };
    if expected.is_some_and(|op| op != b.operation) {
        return Ok(
            if matches!(
                action,
                Action::Account | Action::Login | Action::Change | Action::Verify
            ) {
                redirect(expected.unwrap())
            } else {
                denied(None)
            },
        );
    }
    if action == Action::Login {
        if active.is_some() {
            return Ok(redirect(target));
        }
        if basic {
            return Ok(
                json!([200,{},{"page":"auth","stage":"basic","flags":"b","values":{"title":"Basic authentication"}}]),
            );
        }
        return browser.prompt(
            b,
            now,
            false,
            checks.limits.wait(scope, ip, None, Limit::Password),
        );
    }
    if action == Action::Account {
        let Some(user) = active else {
            return Ok(redirect(LOGIN));
        };
        return Ok(
            json!([200,{},{"page":"auth","stage":"account","flags":"l","values":{"title":"My account","username":user.name}}]),
        );
    }
    if b.operation == VERIFY && pending.is_none()
        || b.operation == CHANGE && !basic && pending.is_none() && active.is_none()
    {
        return Ok(if matches!(action, Action::Change | Action::Verify) {
            redirect(LOGIN)
        } else {
            denied(None)
        });
    }
    if !allowed || b.operation == LOGIN && (active.is_some() || basic) {
        return Ok(denied(None));
    }
    if action == Action::Challenge {
        if !checks.limits.challenge_allowed(ip) {
            return Ok(retry(5));
        }
        return Ok(match browser.forms.challenge(b, &fields["_form"], now) {
            Ok(challenge) => json!([200,{},{"data":challenge}]),
            Err(_) => denied(None),
        });
    }
    match action {
        Action::Submit => {
            let name = &fields["username"];
            if let Some(wait) = checks
                .limits
                .wait(scope, ip, Some(name), Limit::Password)
                .max(checks.limits.busy(scope, name))
            {
                return Ok(retry(wait));
            }
            let Ok(secrets) = browser.forms.open(
                b,
                &fields["_form"],
                &fields["_sealed"],
                Stage::Password,
                now,
            ) else {
                return invalid_form(checks, b, Some(name), Limit::Password, now);
            };
            let password = &secrets["password"];
            let Some(m) = account(checks, &path)?.select(name, password, skip)? else {
                attempt(checks, &path, ip, Limit::Password, name, false, now)?;
                return checks.browser.prompt(
                    b,
                    now,
                    true,
                    checks.limits.wait(scope, ip, Some(name), Limit::Password),
                );
            };
            checks.limits.record_verified(scope, name);
            rehash(checks, &path, name, &m, password)?;
            let remember = fields.contains_key("remember") && !stream;
            if m.required && !skip {
                let secret = (!m.enrolled).then(new_factor).transpose()?;
                return checks
                    .browser
                    .step(b, m.id, name, remember, secret, false, now);
            }
            if m.forced {
                return checks.browser.step(b, m.id, name, false, None, true, now);
            }
            if !attempt(checks, &path, ip, Limit::Password, name, true, now)? {
                return Ok(denied(None));
            }
            return checks.browser.establish(b, m.id, name, remember, now, skip);
        }
        Action::Verify | Action::Code => {
            let key = pending.ok_or("no second step")?;
            let ticket = &browser.pending[&key];
            let delay = checks
                .limits
                .wait(scope, ip, Some(&ticket.identity.name), Limit::Otp);
            if action == Action::Verify {
                return browser.second(b, now, Some(ticket), delay, false);
            }
            if let Some(wait) = delay {
                return Ok(retry(wait));
            }
            let stage = if ticket.enroll.is_some() {
                Stage::Otp
            } else {
                Stage::Verify
            };
            let Ok(secrets) =
                browser
                    .forms
                    .open(b, &fields["_form"], &fields["_sealed"], stage, now)
            else {
                let name = ticket.identity.name.clone();
                return invalid_form(checks, b, Some(&name), Limit::Otp, now);
            };
            let ticket = browser.take_pending(key).ok_or("no verification ticket")?;
            let user = &ticket.identity;
            let name = &user.name;
            let m = account(checks, &path)?
                .candidate(user.uid, name)
                .ok_or("unknown member")?;
            let code = secrets["code"].clone();
            let op = if let Some(secret) = &ticket.enroll {
                Credential::Enroll {
                    secret: secret.clone(),
                    code,
                }
            } else {
                Credential::Verify { code }
            };
            let reply = update(checks, scope, name, &m, op)?;
            if reply["ok"] != true {
                attempt(checks, &path, ip, Limit::Otp, name, false, now)?;
                let delay = checks.limits.wait(scope, ip, Some(name), Limit::Otp);
                let token = checks.browser.issue_pending(ticket, now)?;
                let mut page = checks.browser.second(
                    &Binding {
                        session: Some(&token),
                        ..*b
                    },
                    now,
                    checks
                        .browser
                        .pending
                        .get(&Key::from(Sha256::digest(&token))),
                    delay,
                    true,
                )?;
                page[1]["set-cookie"] = json!(cookie(scope, &token, None));
                return Ok(page);
            }
            let mut response = if m.forced {
                checks.browser.step(b, m.id, name, false, None, true, now)?
            } else {
                if !attempt(checks, &path, ip, Limit::Otp, name, true, now)? {
                    return Ok(denied(None));
                }
                checks
                    .browser
                    .establish(b, m.id, name, ticket.remember, now, skip)?
            };
            if ticket.enroll.is_some() {
                let next = if m.forced { CHANGE } else { target };
                response[0] = json!(200);
                response[1].as_object_mut().unwrap().remove("location");
                response[2] = json!({"page":"auth","stage":"recovery","flags":"","values":{
                    "title":"Save your recovery codes","continue":next,"codes":reply["codes"]}});
            }
            return Ok(response);
        }
        Action::Change | Action::Save => {
            let identity = pending
                .map(|k| browser.pending[&k].identity.clone())
                .or(active);
            if action == Action::Change {
                return browser.second(b, now, None, None, false);
            }
            if fields.contains_key("username") != basic {
                return Ok(denied(None));
            }
            let name = if basic {
                &fields["username"]
            } else {
                &identity.as_ref().ok_or("account required")?.name
            };
            if let Some(delay) = checks.limits.wait(scope, ip, Some(name), Limit::Password) {
                return Ok(retry(delay));
            }
            let Ok(secrets) =
                browser
                    .forms
                    .open(b, &fields["_form"], &fields["_sealed"], Stage::Change, now)
            else {
                return invalid_form(checks, b, Some(name), Limit::Password, now);
            };
            let password = &secrets["password"];
            let fresh = &secrets["new_password"];
            if *fresh != secrets["confirm"]
                || fresh == password
                || fresh.chars().count() < 10
                || fresh.len() > 512
            {
                return browser.second(b, now, None, None, true);
            }
            let acc = account(checks, &path)?;
            let candidate = if basic {
                acc.select(name, password, false)?.filter(|m| m.forced)
            } else {
                identity.as_ref().and_then(|u| acc.candidate(u.uid, name))
            };
            if let Some(m) = candidate {
                let op = Credential::Change {
                    current: password.clone(),
                    new_password: fresh.clone(),
                };
                if update(checks, scope, name, &m, op)?["ok"] == true {
                    if !attempt(checks, &path, ip, Limit::Password, name, true, now)? {
                        return Ok(denied(None));
                    }
                    if basic {
                        return Ok(
                            json!([200,{},{"page":"auth","stage":"changed","flags":"","values":{"title":"Password changed"}}]),
                        );
                    }
                    return checks.browser.establish(b, m.id, name, false, now, skip);
                }
            }
            attempt(checks, &path, ip, Limit::Password, name, false, now)?;
            let wait = checks.limits.wait(scope, ip, Some(name), Limit::Password);
            checks.browser.second(b, now, None, wait, true)
        }
        _ => Ok(denied(None)),
    }
}

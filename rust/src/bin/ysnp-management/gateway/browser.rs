//! Management side of the isolated portal. Account and policy snapshots never
//! leave this process. The private worker can resume current application
//! sessions on replacement. Challenges never survive a gateway change.
#[path = "member.rs"]
pub(super) mod member;
const CHANGE: &str = "/_gate/change";
use super::{Checks, blocked};
use crate::grants;
const NETWORK: i64 = -1;
const STREAM: &str = "/_gate/stream";
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::IpAddr,
};
use ysnp::{
    Result,
    access::{Decision, Reason},
    basic::SignIn,
    envelopes::{Binding, Forms, Stage},
    identity::Verifier,
    throttle::Stage as Limit,
};

const LOGIN: &str = "/_gate/login";
const VERIFY: &str = "/_gate/verify";
const VERIFY_TTL: i64 = 300;
// Application record IDs are strictly positive. Code-only sessions have no
// named member and cannot expose account details or revoke anyone else.
const ANONYMOUS: i64 = 0;
const MAX_SESSIONS: usize = 4096;
const MAX_NETWORK: usize = 512;
const NETWORK_PER_PEER: usize = 32;
type Key = [u8; 32];
type Fields = BTreeMap<String, String>;

#[derive(Clone)]
struct Session {
    scope: String,
    ip: IpAddr,
    uid: i64,
    name: String,
    issued: i64,
    expires: i64,
}

// First-factor tickets are never inserted into the authenticated session
// store. They can only open the second step of the same browser's sign-in.
struct Pending {
    enroll: Option<String>,
    change: bool,
    identity: Session,
    csrf: Key,
    remember: bool,
}

pub(super) struct Browser {
    pub(super) live: bool,
    pub(super) grants: grants::Shared,
    forms: Forms,
    sessions: HashMap<Key, Session>,
    network: HashMap<Key, Session>,
    network_expiry: BTreeSet<(i64, Key)>,
    pending: HashMap<Key, Pending>,
    deadlines: BTreeSet<(i64, Key)>,
    expiry: BTreeSet<(i64, Key)>,
    session_secs: i64,
    remember_secs: i64,
    delay: u64,
}

impl Browser {
    pub(super) fn new() -> Result<Self> {
        Self::from_settings(&json!({}))
    }

    pub(super) fn from_settings(settings: &Value) -> Result<Self> {
        let duration = |key: &str, default, min, max| -> Result<i64> {
            match settings.get(key) {
                None => Ok(default),
                Some(v) => v
                    .as_i64()
                    .filter(|n| (min..=max).contains(n))
                    .ok_or_else(|| "invalid portal duration".into()),
            }
        };
        Ok(Self {
            live: false,
            grants: Default::default(),
            forms: Forms::new()?,
            sessions: HashMap::new(),
            network: HashMap::new(),
            network_expiry: BTreeSet::new(),
            pending: HashMap::new(),
            deadlines: BTreeSet::new(),
            expiry: BTreeSet::new(),
            session_secs: duration("session_hours", 12, 1, 24)? * 3600,
            remember_secs: duration("remember_days", 30, 1, 90)? * 86400,
            delay: duration("login_delay", 5, 2, 60)? as u64,
        })
    }

    // Shared identity and policy must match. The caller clears changed
    // streams before the next browser request can use any of these tickets.
    pub(super) fn inherit_streams(&mut self, previous: &mut Self) {
        self.grants = previous.grants.clone();
        self.network = std::mem::take(&mut previous.network);
        self.network_expiry = std::mem::take(&mut previous.network_expiry);
        let old = std::mem::take(&mut previous.sessions);
        for (key, ticket) in old {
            if ticket.scope.starts_with("streams:")
                && !self.sessions.contains_key(&key)
                && self.sessions.len() < MAX_SESSIONS
            {
                self.expiry.insert((ticket.expires, key));
                self.sessions.insert(key, ticket);
            }
        }
    }

    pub(super) fn clear_stream(&mut self, id: u64) -> Result<()> {
        let scope = format!("streams:{id}");
        self.network.retain(|_, s| s.scope != scope);
        self.network_expiry
            .retain(|(_, k)| self.network.contains_key(k));
        self.sessions.retain(|_, s| s.scope != scope);
        self.expiry
            .retain(|(_, key)| self.sessions.contains_key(key));
        self.pending.retain(|_, p| p.identity.scope != scope);
        self.deadlines
            .retain(|(_, key)| self.pending.contains_key(key));
        self.grants
            .lock()
            .map_err(|_| "grants unavailable")?
            .clear(id);
        Ok(())
    }
    fn expire(&mut self, now: i64) {
        while let Some(&(expires, key)) = self.network_expiry.first() {
            if expires > now {
                break;
            }
            self.network_expiry.pop_first();
            self.network.remove(&key);
        }
        while let Some(&(expires, key)) = self.expiry.first() {
            if expires > now {
                break;
            }
            self.expiry.pop_first();
            self.sessions.remove(&key);
        }
        while let Some(&(expires, key)) = self.deadlines.first() {
            if expires > now {
                break;
            }
            self.deadlines.pop_first();
            self.pending.remove(&key);
        }
    }

    fn token(&mut self, now: i64) -> Result<(Key, String)> {
        let mut bytes = [0; 32];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| "session unavailable")?;
        let token = URL_SAFE_NO_PAD.encode(bytes);
        let key: Key = Sha256::digest(&token).into();
        self.expire(now);
        if self.sessions.contains_key(&key)
            || self.network.contains_key(&key)
            || self.pending.contains_key(&key)
        {
            return Err("session unavailable".into());
        }
        Ok((key, token))
    }

    fn pending_key(&mut self, binding: &Binding<'_>, now: i64) -> Option<Key> {
        let key: Key = Sha256::digest(binding.session?).into();
        self.expire(now);
        let pending = self.pending.get(&key)?;
        let user = &pending.identity;
        let csrf: Key = Sha256::digest(binding.csrf).into();
        (user.scope == binding.scope
            && user.ip == binding.ip
            && pending.csrf == csrf
            && user.issued <= now
            && now < user.expires)
            .then_some(key)
    }

    fn take_pending(&mut self, key: Key) -> Option<Pending> {
        let pending = self.pending.remove(&key)?;
        self.deadlines.remove(&(pending.identity.expires, key));
        Some(pending)
    }

    fn issue_pending(&mut self, pending: Pending, now: i64) -> Result<String> {
        let (key, token) = self.token(now)?;
        // A flood of password-only logins cannot evict active sessions.
        if self.pending.len() >= MAX_SESSIONS {
            return Err("verification unavailable".into());
        }
        self.deadlines.insert((pending.identity.expires, key));
        self.pending.insert(key, pending);
        Ok(token)
    }

    fn lookup(&mut self, scope: &str, ip: IpAddr, token: &str, now: i64) -> Option<&Session> {
        if !valid_token(token) {
            return None;
        }
        self.expire(now);
        let key: Key = Sha256::digest(token).into();
        self.sessions
            .get(&key)
            .or_else(|| self.network.get(&key))
            .filter(|s| {
                s.scope == scope && s.ip == ip.to_canonical() && s.issued <= now && now < s.expires
            })
    }

    /// The caller checks today's network policy and persistent locks first.
    pub(super) fn valid(&mut self, scope: &str, ip: IpAddr, token: &str, now: i64) -> bool {
        self.lookup(scope, ip, token, now).is_some()
    }

    fn sign_in(
        &mut self,
        binding: &Binding<'_>,
        uid: i64,
        name: &str,
        remember: bool,
        now: i64,
    ) -> Result<Value> {
        self.establish(binding, uid, name, remember, now, false)
    }

    fn establish(
        &mut self,
        binding: &Binding<'_>,
        uid: i64,
        name: &str,
        remember: bool,
        now: i64,
        skip_otp: bool,
    ) -> Result<Value> {
        let duration = if remember {
            self.remember_secs
        } else {
            self.session_secs
        };
        let expires = now.checked_add(duration).ok_or("invalid session expiry")?;
        let (key, token) = self.token(now)?;
        if uid == NETWORK {
            // Network-only admissions must never evict a credentialed session.
            let peer = ysnp::throttle::network(binding.ip);
            if self.network.len() >= MAX_NETWORK
                || self
                    .network
                    .values()
                    .filter(|s| ysnp::throttle::network(s.ip) == peer)
                    .nth(NETWORK_PER_PEER - 1)
                    .is_some()
            {
                return Ok(denied(None));
            }
        } else if self.sessions.len() >= MAX_SESSIONS
            && let Some((_, oldest)) = self.expiry.pop_first()
        {
            self.sessions.remove(&oldest);
            self.grants
                .lock()
                .map_err(|_| "grants unavailable")?
                .revoke(oldest, None);
        }
        if self.live && uid > 0 {
            use ysnp::management::member::{Job, Ticket};
            let ticket = Ticket {
                scope: binding.scope.into(),
                ip: binding.ip.to_canonical(),
                uid,
                name: name.into(),
                expires,
                stamp: String::new(),
                token: ysnp::management::account::hash(&token),
                skip_otp,
            };
            if crate::members::request(Job::Login { ticket, remember })? != true {
                return Err("session refused".into());
            }
        }
        let (sessions, expiry) = if uid == NETWORK {
            (&mut self.network, &mut self.network_expiry)
        } else {
            (&mut self.sessions, &mut self.expiry)
        };
        sessions.insert(
            key,
            Session {
                scope: binding.scope.into(),
                ip: binding.ip.to_canonical(),
                uid,
                name: name.into(),
                issued: now,
                expires,
            },
        );
        expiry.insert((expires, key));
        let cookie = cookie(binding.scope, &token, remember.then_some(duration));
        if binding.scope.starts_with("streams:") {
            return Ok(json!([303,{"set-cookie":cookie,"location":STREAM},null]));
        }
        Ok(
            json!([200,{"set-cookie":cookie},{"page":"continue","stage":"-","flags":"","values":{}}]),
        )
    }

    fn sign_out(&mut self, binding: &Binding<'_>, now: i64, all: bool) -> Value {
        let token = binding.session.unwrap_or_default();
        if let Some(key) = self.pending_key(binding, now) {
            self.take_pending(key);
        }
        if let Some(uid) = self
            .lookup(binding.scope, binding.ip, token, now)
            .map(|s| s.uid)
        {
            if let Ok(mut grants) = self.grants.lock() {
                grants.revoke(Sha256::digest(token).into(), all.then_some(uid));
            }
            if all && uid > 0 {
                // IDs in the records snapshot are global. Names can repeat on
                // different lists, so never use the submitted name for this.
                self.pending.retain(|key, pending| {
                    if pending.identity.uid == uid {
                        self.deadlines.remove(&(pending.identity.expires, *key));
                        false
                    } else {
                        true
                    }
                });
                self.sessions.retain(|key, session| {
                    if session.uid == uid {
                        self.expiry.remove(&(session.expires, *key));
                        false
                    } else {
                        true
                    }
                });
            } else {
                let key: Key = Sha256::digest(token).into();
                if let Some(row) = self.network.remove(&key) {
                    self.network_expiry.remove(&(row.expires, key));
                } else if let Some(row) = self.sessions.remove(&key) {
                    self.expiry.remove(&(row.expires, key));
                }
            }
        }
        json!([303,{"location":LOGIN,"set-cookie":cookie(binding.scope,"",Some(0))},null])
    }

    fn prompt(
        &self,
        binding: &Binding<'_>,
        now: i64,
        error: bool,
        delay: Option<u64>,
    ) -> Result<Value> {
        let (stage, title, flag) = if binding.operation == VERIFY {
            ("verify", "Two-step verification", "t")
        } else if binding.login == Some("totp") {
            ("login", "Sign in", "o")
        } else {
            ("login", "Sign in", "")
        };
        let mut values = json!({"title":title,"form":self.forms.issue(binding, now)?});
        let mut headers = json!({});
        let mut flags = String::from(flag);
        if stage == "login" && binding.scope.starts_with("streams:") {
            flags.push('s');
        }
        if error {
            flags.push('e');
            values["error"] = json!("Access denied. Check your credentials.");
        }
        if let Some(seconds) = ysnp::throttle::remaining(delay, error) {
            flags.push('d');
            values["delay"] = json!(seconds.to_string());
            headers["retry-after"] = values["delay"].clone();
        }
        Ok(json!([200,headers,{"page":"auth","stage":stage,"flags":flags,"values":values}]))
    }
}

fn cookie(scope: &str, token: &str, max_age: Option<i64>) -> String {
    let age = max_age
        .map(|s| format!("; Max-Age={s}"))
        .unwrap_or_default();
    format!(
        "{}={token}; Path=/; Secure; HttpOnly; SameSite=Strict{age}",
        super::session_name(scope)
    )
}

fn valid_token(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}

fn denied(reason: Option<Reason>) -> Value {
    let flag = match reason {
        Some(Reason::HardLock) => "hard_lock",
        Some(Reason::DenyList) => "deny_list",
        Some(Reason::DefaultDeny) => "default_deny",
        Some(Reason::GlobalBlock) => "global_block",
        Some(Reason::CloudflareRequired) => "cloudflare_required",
        _ => return json!([403, {}, null]),
    };
    json!([403,{"x-gate-block":flag},null])
}

fn retry(wait: u64) -> Value {
    json!([429,{"retry-after":wait.to_string()},{"data":{"error":"Please wait before trying again."}}])
}

#[derive(PartialEq, Eq)]
enum Action {
    Asset,
    Stream,
    StreamAsset,
    Login,
    Submit,
    CodeOnly,
    Challenge,
    Verify,
    Code,
    Logout,
    Account,
    SignOut,
    Change,
    Save,
}

// The portal has checked HTTPS, origin, content type and double-submit CSRF.
// Narrow the IPC schema again before touching any authentication state.
fn action(fields: &Fields) -> Option<Action> {
    let get = |key: &str| fields.get(key).map(String::as_str);
    if get("session").is_some_and(|s| !valid_token(s)) {
        return None;
    }
    let op = get("op")?;
    let (action, names): (Action, &[&str]) = match (op, get("submit")) {
        ("asset", None) => (Action::Asset, &[]),
        ("stream_asset", None) => (Action::StreamAsset, &[]),
        ("stream", Some("0")) => (Action::Stream, &[]),
        ("stream", Some("1")) if get("action") == Some("confirm") => (Action::Stream, &["action"]),
        ("stream", Some("1"))
            if matches!(
                get("action")?,
                "start" | "stop" | "pulse" | "renew" | "pause" | "resume"
            ) && get("token")?.len() == 64 =>
        {
            (Action::Stream, &["action", "token"])
        }
        ("login", Some("0")) => (Action::Login, &[]),
        ("login", Some("1"))
            if get("username").is_none()
                && (1..=32768).contains(&get("_sealed")?.len())
                && get("_form")?.len() == 104 =>
        {
            (Action::CodeOnly, &["_form", "_sealed"])
        }
        ("login", Some("1"))
            if (1..=512).contains(&get("username")?.len())
                && (1..=32768).contains(&get("_sealed")?.len())
                && get("_form")?.len() == 104
                && matches!(get("remember"), None | Some("1")) =>
        {
            (
                Action::Submit,
                &["username", "_form", "_sealed", "remember"],
            )
        }
        ("change", Some("0")) => (Action::Change, &[]),
        ("change", Some("1"))
            if (1..=32768).contains(&get("_sealed")?.len())
                && get("_form")?.len() == 104
                && get("username").is_none_or(|v| (1..=512).contains(&v.len())) =>
        {
            (Action::Save, &["username", "_form", "_sealed"])
        }
        ("verify", Some("0")) => (Action::Verify, &[]),
        ("verify", Some("1"))
            if (1..=32768).contains(&get("_sealed")?.len()) && get("_form")?.len() == 104 =>
        {
            (Action::Code, &["_form", "_sealed"])
        }
        ("challenge", Some("1"))
            if matches!(get("operation")?, LOGIN | VERIFY | CHANGE)
                && get("_form")?.len() == 104 =>
        {
            (Action::Challenge, &["operation", "_form"])
        }
        ("logout", Some("1")) => (Action::Logout, &[]),
        ("account", Some("0")) => (Action::Account, &[]),
        ("account", Some("1")) if get("action")? == "signout" => (Action::SignOut, &["action"]),
        _ => return None,
    };
    if !matches!(action, Action::Asset | Action::StreamAsset) {
        let csrf = get("csrf")?;
        if csrf.len() != 64 || !csrf.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
            return None;
        }
    }
    fields
        .keys()
        .all(|s| match s.as_str() {
            "op" | "scope" | "peer" | "real" | "xff" | "cf" | "session" => true,
            "submit" | "csrf" => !matches!(action, Action::Asset | Action::StreamAsset),
            key => names.contains(&key),
        })
        .then_some(action)
}

pub(super) fn decide(checks: &mut Checks, fields: Fields, now: i64) -> Result<Value> {
    let get = |key: &str| fields.get(key).map(String::as_str);
    let (Some(scope), Some(peer), Some(action)) = (get("scope"), get("peer"), action(&fields))
    else {
        return Ok(denied(None));
    };
    let Some((kind, id)) = scope
        .split_once(':')
        .filter(|(k, _)| matches!(*k, "hosts" | "streams"))
    else {
        return Ok(denied(None));
    };
    let Some(host) = checks.hosts.get(&format!("/{kind}/{id}")).filter(|h| {
        h.scope == scope
            && (h.session_name.is_some()
                || checks.browser.live && h.accounts.as_ref().is_some_and(|a| a.login() == "basic"))
    }) else {
        return Ok(denied(None));
    };
    let Some(accounts) = &host.accounts else {
        return Ok(denied(None));
    };
    let stream = kind == "streams";
    if !stream && matches!(action, Action::Stream | Action::StreamAsset)
        || stream && get("remember").is_some()
    {
        return Ok(denied(None));
    }
    let code_only = accounts.login() == "totp";
    if (action == Action::CodeOnly && !code_only) || (action == Action::Submit && code_only) {
        return Ok(denied(None));
    }
    let Ok(visitor) = host
        .policy
        .authorize(peer, get("xff"), get("real"), get("cf"), now)
    else {
        return Ok(denied(None));
    };
    let ip = visitor.ip;
    let exact = ip.to_string();
    match visitor.decision {
        Decision::Deny(reason) => return Ok(denied(Some(reason))),
        Decision::Allow if !stream => return Ok(json!([303,{"location":"/"},null])),
        Decision::Allow => (),
        Decision::Login => (),
    }
    if action == Action::Asset {
        return Ok(json!([200, {}, null]));
    }
    let binding = Binding {
        scope,
        ip,
        csrf: get("csrf").unwrap_or(""),
        session: get("session"),
        operation: if matches!(action, Action::Code | Action::Verify)
            || get("operation") == Some(VERIFY)
        {
            VERIFY
        } else if matches!(action, Action::Change | Action::Save)
            || get("operation") == Some(CHANGE)
        {
            CHANGE
        } else {
            LOGIN
        },
        login: Some(accounts.login()),
    };
    let browser = &mut checks.browser;
    if matches!(action, Action::Logout | Action::SignOut) {
        if browser.live
            && let Some(token) = binding.session
            && browser
                .lookup(scope, ip, token, now)
                .is_some_and(|s| s.uid > 0)
        {
            crate::members::request(ysnp::management::member::Job::Logout {
                scope: scope.into(),
                token: ysnp::management::account::hash(token),
                all: action == Action::SignOut,
            })?;
        }
        return Ok(browser.sign_out(&binding, now, action == Action::SignOut));
    }

    // Soft locks still allow the login screen, but neither an old session
    // nor a correct password can authorize requests through a locked address.
    let allowed =
        visitor.credentials && (visitor.white || !blocked(&checks.locks.0, scope, &exact)?);
    if stream {
        let network = visitor.decision == Decision::Allow;
        let number = id.parse::<u64>()?;
        let current = binding
            .session
            .filter(|_| allowed)
            .and_then(|token| browser.lookup(scope, ip, token, now))
            .filter(|s| (s.uid == NETWORK) == network)
            .map(|s| (s.uid, s.expires));
        if action == Action::StreamAsset {
            return Ok(if current.is_some() {
                json!([200, {}, null])
            } else {
                denied(None)
            });
        }
        if action == Action::Stream {
            if network && current.is_none() && allowed {
                if get("submit") == Some("0") {
                    return Ok(
                        json!([200,{},{"page":"confirm_stream","stage":"-","flags":"","values":{}}]),
                    );
                }
                if get("action") == Some("confirm") {
                    return browser.sign_in(&binding, NETWORK, "", false, now);
                }
                return Ok(denied(None));
            }
            let Some((uid, expires)) = current else {
                return Ok(json!([303,{"location":LOGIN},null]));
            };
            if get("submit") == Some("0") {
                let name = if browser.live {
                    Some(crate::members::request(
                        ysnp::management::member::Job::StreamName {
                            id: number.try_into()?,
                        },
                    )?)
                } else {
                    None
                };
                return browser
                    .grants
                    .lock()
                    .map_err(|_| "grants unavailable")?
                    .page(number, ip, name.as_ref().and_then(Value::as_str));
            }
            let mut grants = browser.grants.lock().map_err(|_| "grants unavailable")?;
            let ticket = grants::Browser {
                client: (number, ip),
                session: binding.session.ok_or("session required")?,
                uid,
                expires,
                network,
            };
            return Ok(
                match grants.touch(
                    ticket,
                    get("action").unwrap_or(""),
                    get("token").unwrap_or(""),
                    now,
                ) {
                    Ok(status) => json!([200,{},{"data":status}]),
                    Err(_) => json!([422,{},{"data":{"error":"Invalid request"}}]),
                },
            );
        }
        if network && action == Action::Login && allowed {
            return Ok(json!([303,{"location":STREAM},null]));
        }
    }
    if browser.live && !code_only {
        return member::decide(
            checks,
            &binding,
            &fields,
            action,
            allowed,
            visitor.skip_otp,
            now,
        );
    }
    if binding.operation == CHANGE {
        return Ok(denied(None));
    }
    let pending = browser.pending_key(&binding, now).filter(|_| allowed);
    if binding.operation == VERIFY && pending.is_none() {
        return Ok(if action == Action::Verify {
            json!([303,{"location":LOGIN},null])
        } else {
            denied(None)
        });
    }
    if pending.is_some() && binding.operation != VERIFY {
        return Ok(if matches!(action, Action::Login | Action::Account) {
            json!([303,{"location":VERIFY},null])
        } else {
            denied(None)
        });
    }
    let current = binding
        .session
        .filter(|_| allowed)
        .and_then(|token| browser.lookup(scope, ip, token, now));
    match action {
        Action::Account => {
            let Some(user) = current else {
                return Ok(json!([303,{"location":LOGIN},null]));
            };
            if user.uid <= ANONYMOUS {
                return Ok(json!([303,{"location":"/"},null]));
            }
            return Ok(
                json!([200,{},{"page":"auth","stage":"account","flags":"","values":{"title":"My account","username":user.name}}]),
            );
        }
        Action::Login => {
            if current.is_some() {
                return Ok(json!([303,{"location":"/"},null]));
            }
            return browser.prompt(
                &binding,
                now,
                false,
                checks.limits.wait(
                    scope,
                    ip,
                    None,
                    if code_only {
                        Limit::Otp
                    } else {
                        Limit::Password
                    },
                ),
            );
        }
        _ if !allowed || current.is_some() => return Ok(denied(None)),
        Action::Challenge => {
            if !checks.limits.challenge_allowed(ip) {
                return Ok(retry(5));
            }
            return Ok(
                match browser.forms.challenge(&binding, &fields["_form"], now) {
                    Ok(challenge) => json!([200,{},{"data":challenge}]),
                    Err(_) => denied(None),
                },
            );
        }
        Action::Verify | Action::Code => {
            let key = pending.ok_or("missing verification step")?;
            let name = &browser.pending[&key].identity.name;
            let wait = checks.limits.wait(scope, ip, Some(name), Limit::Otp);
            if action == Action::Verify {
                return browser.prompt(&binding, now, false, wait);
            }
            if let Some(seconds) = wait {
                return Ok(retry(seconds));
            }
            // Stage::Otp permits six digits only. Recovery codes require
            // enrollment state unavailable to this read-only gateway.
            let Ok(secrets) = browser.forms.open(
                &binding,
                &fields["_form"],
                &fields["_sealed"],
                Stage::Otp,
                now,
            ) else {
                let name = name.clone();
                return member::invalid_form(checks, &binding, Some(&name), Limit::Otp, now);
            };
            let pending = browser
                .take_pending(key)
                .ok_or("verification unavailable")?;
            let user = &pending.identity;
            let accepted = accounts.verify_otp(
                user.uid,
                &user.name,
                &secrets["code"],
                &mut checks.limits,
                &mut checks.locks.0,
                scope,
                ip,
                now,
                browser.delay,
            )?;
            drop(secrets);
            if accepted {
                return browser.sign_in(&binding, user.uid, &user.name, pending.remember, now);
            }
            if blocked(&checks.locks.0, scope, &exact)? {
                return Ok(denied(None));
            }
            // One attempted code spends the ticket. Rotate it for a retry
            // without extending the original deadline or losing the cooldown.
            let wait = checks.limits.wait(scope, ip, Some(&user.name), Limit::Otp);
            let fresh = browser.issue_pending(pending, now)?;
            let mut page = browser.prompt(
                &Binding {
                    session: Some(&fresh),
                    ..binding
                },
                now,
                true,
                wait,
            )?;
            page[1]["set-cookie"] = json!(cookie(scope, &fresh, None));
            return Ok(page);
        }
        Action::CodeOnly => {
            if let Some(seconds) = checks.limits.wait(scope, ip, None, Limit::Otp) {
                return Ok(retry(seconds));
            }
            let Ok(secrets) = browser.forms.open(
                &binding,
                &fields["_form"],
                &fields["_sealed"],
                Stage::Otp,
                now,
            ) else {
                return member::invalid_form(checks, &binding, None, Limit::Otp, now);
            };
            let allowed = if browser.live {
                member::record(
                    scope,
                    ip,
                    None,
                    Limit::Otp,
                    false,
                    Some(secrets["code"].clone()),
                    now,
                    &checks.locks.0,
                    &mut checks.limits,
                    browser.delay,
                )?
            } else {
                accounts.verify_totp(
                    &secrets["code"],
                    &mut checks.limits,
                    &mut checks.locks.0,
                    scope,
                    ip,
                    now,
                )?
            };
            drop(secrets);
            return if allowed {
                browser.sign_in(&binding, ANONYMOUS, "", false, now)
            } else {
                browser.prompt(
                    &binding,
                    now,
                    true,
                    checks.limits.wait(scope, ip, None, Limit::Otp),
                )
            };
        }
        Action::Submit => (),
        _ => return Ok(denied(None)),
    }
    let name = &fields["username"];
    if let Some(wait) = checks.limits.wait(scope, ip, Some(name), Limit::Password) {
        return Ok(retry(wait));
    }
    let Ok(secrets) = browser.forms.open(
        &binding,
        &fields["_form"],
        &fields["_sealed"],
        Stage::Password,
        now,
    ) else {
        return member::invalid_form(checks, &binding, Some(name), Limit::Password, now);
    };
    if checks.verifier.is_none() {
        checks.verifier = Some(Verifier::new()?);
    }
    let uid = accounts.verify_gui(
        name,
        &secrets["password"],
        checks.verifier.as_ref().unwrap(),
        &mut checks.limits,
        &mut checks.locks.0,
        scope,
        ip,
        now,
        browser.delay,
        visitor.skip_otp,
    )?;
    drop(secrets);
    let remember = fields.contains_key("remember");
    match uid {
        Some(SignIn::Active(uid)) => browser.sign_in(&binding, uid, name, remember, now),
        Some(SignIn::Pending(uid)) => {
            let pending = Pending {
                change: false,
                enroll: None,
                identity: Session {
                    scope: scope.into(),
                    ip,
                    uid,
                    name: name.into(),
                    issued: now,
                    expires: now + VERIFY_TTL,
                },
                csrf: Sha256::digest(binding.csrf).into(),
                remember,
            };
            let token = browser.issue_pending(pending, now)?;
            Ok(json!([303,{"location":VERIFY,"set-cookie":cookie(scope,&token,None)},null]))
        }
        None => browser.prompt(
            &binding,
            now,
            true,
            checks.limits.wait(scope, ip, Some(name), Limit::Password),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Host, Locks, session_by_name, session_name};
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use ring::{aead, agreement, hkdf};
    use rusqlite::Connection;
    use ysnp::{access::Policy, basic::Accounts, throttle::FormLimits};

    const NOW: i64 = 1234567890;
    const KEY: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    const CODE: &str = "005924"; // RFC 6238, SHA-1 at NOW, six digits
    const IP: &str = "2001:db8::1";
    const SCOPE: &str = "hosts:8";
    const CSRF: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn session<'a>(scope: &str, cookies: &'a str) -> Option<&'a str> {
        session_by_name(&session_name(scope), cookies)
    }

    fn setup() -> Result<Checks> {
        let row = json!({"id":8,"enabled":true,"login":"gui","user_list_ids":[1]});
        let lists = [json!({"id":1,"type":"local","enabled":true})];
        let members = [
            json!({"id":4,"list_id":1,"username":"alice","enabled":true,"password_hash":bcrypt::hash("correct",4)?}),
        ];
        let host = Host {
            accounts: Some(Accounts::gui(&row, &lists, &members)?),
            scope: SCOPE.into(),
            session_name: Some(session_name(SCOPE)),
            policy: Policy::compile(&json!({}), Some(&row), SCOPE, &[], &[])?,
        };
        let db = Connection::open_in_memory()?;
        db.execute_batch("CREATE TABLE records(id INTEGER PRIMARY KEY,kind TEXT,payload TEXT,updated INTEGER);
            CREATE TABLE used_codes(key TEXT PRIMARY KEY, at INTEGER NOT NULL);
            CREATE TABLE failed_attempts(scope TEXT,ip TEXT,attempts INTEGER,PRIMARY KEY(scope,ip));")?;
        Ok(Checks {
            hosts: HashMap::from([("/hosts/8".into(), host)]),
            locks: Locks(db),
            limits: FormLimits::default(),
            verifier: None,
            proofs: Default::default(),
            browser: Browser::from_settings(
                &json!({"session_hours":1,"remember_days":2,"login_delay":8}),
            )?,
        })
    }

    fn request(op: &str, post: bool) -> Fields {
        let mut f = Fields::from([
            ("scope".into(), SCOPE.into()),
            ("peer".into(), IP.into()),
            ("op".into(), op.into()),
        ]);
        if op != "asset" {
            f.insert("submit".into(), u8::from(post).to_string());
            f.insert("csrf".into(), CSRF.into());
        }
        f
    }
    fn login(checks: &mut Checks, password: &str) -> Result<Fields> {
        sealed(checks, SCOPE, None, json!({"password":password}))
    }

    fn sealed(
        checks: &mut Checks,
        scope: &str,
        pending: Option<&str>,
        secrets: Value,
    ) -> Result<Fields> {
        let (step, path) = if pending.is_some() {
            ("verify", VERIFY)
        } else {
            ("login", LOGIN)
        };
        let fields_for = |op: &str, post: bool| {
            let mut fields = request(op, post);
            fields.insert("scope".into(), scope.into());
            if let Some(token) = pending {
                fields.insert("session".into(), token.into());
            }
            fields
        };
        let page = decide(checks, fields_for(step, false), NOW)?;
        assert_eq!(page[2]["stage"], step);
        let form = page[2]["values"]["form"].as_str().unwrap().to_string();
        let mut challenge = fields_for("challenge", true);
        challenge.insert("_form".into(), form.clone());
        challenge.insert("operation".into(), path.into());
        let reply = decide(checks, challenge, NOW)?;
        let id = reply[2]["data"]["id"].as_str().unwrap();
        let key = STANDARD.decode(reply[2]["data"]["public_key"].as_str().unwrap())?;
        let server = agreement::UnparsedPublicKey::new(&agreement::X25519, &key[12..]);
        let pair =
            agreement::EphemeralPrivateKey::generate(&agreement::X25519, &SystemRandom::new())
                .unwrap();
        let public = format!(
            "MCowBQYDK2VuAyEA{}",
            STANDARD.encode(pair.compute_public_key().unwrap().as_ref())
        );
        let secret = agreement::agree_ephemeral(pair, &server, |bits| {
            hkdf::Salt::new(hkdf::HKDF_SHA256, id.as_bytes())
                .extract(bits)
                .expand(&[b"secure form submission"], &aead::AES_256_GCM)
                .map(aead::UnboundKey::from)
                .unwrap()
        })
        .unwrap();
        let mut payload = serde_json::to_vec(&secrets)?;
        let iv = [7; 12];
        aead::LessSafeKey::new(secret)
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(iv),
                aead::Aad::from(id.as_bytes()),
                &mut payload,
            )
            .unwrap();
        let mut fields = fields_for(step, true);
        fields.insert("_form".into(), form);
        if pending.is_none() && page[2]["flags"].as_str().is_some_and(|f| !f.contains('o')) {
            fields.insert("username".into(), "alice".into());
        }
        fields.insert(
            "_sealed".into(),
            json!({"id":id,"key":public,"data":STANDARD.encode(payload),"iv":STANDARD.encode(iv)})
                .to_string(),
        );
        Ok(fields)
    }

    fn add_otp(checks: &mut Checks, id: u64, mode: &str, skip: bool) -> Result<()> {
        let scope = format!("hosts:{id}");
        let mut row = json!({"id":id,"enabled":true,"login":mode,"user_list_ids":[1]});
        if skip {
            row["otp_bypass_ids"] = json!([22]);
        }
        let lists = [json!({"id":1,"type":"local","enabled":true})];
        let network = [json!({"id":22,"type":"ip","name":"trusted","entries":[IP]})];
        let members = [
            json!({"id":4,"list_id":1,"enabled":true,"username":"alice","password_hash":bcrypt::hash("correct",4)?,
            "totp_required":false,"totp_secret":"encrypted","ysnp_totp_plain":KEY}),
        ];
        let host = Host {
            accounts: Some(Accounts::gui(&row, &lists, &members)?),
            session_name: Some(session_name(&scope)),
            policy: Policy::compile(&json!({}), Some(&row), &scope, &network, &[])?,
            scope,
        };
        checks.hosts.insert(format!("/hosts/{id}"), host);
        Ok(())
    }

    fn first_factor(checks: &mut Checks, scope: &str) -> Result<String> {
        let mut fields = sealed(checks, scope, None, json!({"password":"correct"}))?;
        fields.insert("remember".into(), "1".into());
        let reply = decide(checks, fields, NOW)?;
        assert_eq!(reply[1]["location"], VERIFY);
        let cookie = reply[1]["set-cookie"].as_str().unwrap();
        assert!(!cookie.contains("Max-Age"));
        let token = session(scope, cookie).unwrap();
        assert!(!checks.browser.valid(scope, IP.parse()?, token, NOW));
        Ok(token.into())
    }

    #[test]
    fn code_only_is_sealed_without_username_remember_or_password_verification() -> Result<()> {
        let mut checks = setup()?;
        let row = json!({"id":8,"enabled":true,"login":"totp","totp_keys":[{"enabled":false},{"ysnp_totp_plain":KEY}]});
        let host = checks.hosts.get_mut("/hosts/8").unwrap();
        host.policy = Policy::compile(&json!({}), Some(&row), SCOPE, &[], &[])?;
        host.accounts = Some(Accounts::totp(&row)?);
        assert_eq!(
            decide(&mut checks, request("login", false), NOW)?[2]["flags"],
            "o"
        );
        let fields = sealed(&mut checks, SCOPE, None, json!({"code":CODE}))?;
        assert!(!fields.contains_key("username"));
        for (key, value) in [("username", "alice"), ("remember", "1")] {
            let mut bad = fields.clone();
            bad.insert(key.into(), value.into());
            assert_eq!(decide(&mut checks, bad, NOW)?[0], 403);
        }
        let password = sealed(&mut checks, SCOPE, None, json!({"password":"correct"}))?;
        assert_eq!(decide(&mut checks, password, NOW)?[0], 403);
        assert_eq!(decide(&mut checks, fields.clone(), NOW)?[0], 429);
        checks.limits = FormLimits::default();
        let reply = decide(&mut checks, fields.clone(), NOW)?;
        assert_eq!(reply[2]["page"], "continue");
        let cookie = reply[1]["set-cookie"].as_str().unwrap();
        assert!(!cookie.contains("Max-Age"));
        let token = session(SCOPE, cookie).unwrap();
        assert!(checks.browser.valid(SCOPE, IP.parse()?, token, NOW));
        assert_eq!(decide(&mut checks, fields, NOW)?[0], 403);
        checks.limits = FormLimits::default();
        let replay = sealed(&mut checks, SCOPE, None, json!({"code":CODE}))?;
        let reply = decide(&mut checks, replay, NOW)?;
        assert_eq!(reply[2]["flags"], "oe");
        assert!(reply[1]["retry-after"].is_null());
        assert!(checks.verifier.is_none() && checks.browser.pending.is_empty());
        assert_eq!(checks.browser.sessions.len(), 1);
        Ok(())
    }

    #[test]
    fn two_steps_required_and_replay_stopped_even_on_another_host() -> Result<()> {
        let mut checks = setup()?;
        add_otp(&mut checks, 8, "gui_totp", false)?;
        add_otp(&mut checks, 9, "gui", false)?;
        ysnp::access::record_attempt(&mut checks.locks.0, SCOPE, IP, false, false, NOW)?;
        let pending = first_factor(&mut checks, SCOPE)?;
        assert_eq!(
            checks
                .locks
                .0
                .query_row("SELECT attempts FROM failed_attempts", [], |r| r
                    .get::<_, i64>(0))?,
            1
        );
        assert!(checks.browser.sessions.is_empty());
        // Knowing the password alone must not qualify a network for the
        // recent-login exemption from account throttling.
        for n in 1..=5 {
            checks.limits.record_failure(
                SCOPE,
                [192, 0, 2, n].into(),
                Some("alice"),
                Limit::Otp,
                5,
            );
        }
        assert!(
            checks
                .limits
                .wait(SCOPE, IP.parse()?, Some("alice"), Limit::Otp)
                .is_some()
        );
        checks.limits = FormLimits::default();
        for op in ["login", "account"] {
            let mut req = request(op, false);
            req.insert("session".into(), pending.clone());
            assert_eq!(decide(&mut checks, req, NOW)?[1]["location"], VERIFY);
        }
        let fields = sealed(&mut checks, SCOPE, Some(&pending), json!({"code":CODE}))?;
        let stale = sealed(&mut checks, SCOPE, Some(&pending), json!({"code":CODE}))?;
        for (name, value) in [
            ("scope", "hosts:9".into()),
            ("peer", "2001:db8::2".into()),
            ("csrf", "b".repeat(64)),
            ("session", "x".repeat(43)),
            ("username", "alice".into()),
            ("remember", "1".into()),
        ] {
            let mut bad = fields.clone();
            bad.insert(name.into(), value);
            assert_eq!(decide(&mut checks, bad, NOW)?[0], 403);
        }
        let reply = decide(&mut checks, fields, NOW)?;
        assert_eq!(reply[2]["page"], "continue");
        let cookie = reply[1]["set-cookie"].as_str().unwrap();
        assert!(cookie.ends_with("Max-Age=172800"));
        let active = session(SCOPE, cookie).unwrap();
        assert_ne!(active, pending);
        assert!(checks.browser.valid(SCOPE, IP.parse()?, active, NOW));
        assert_eq!(decide(&mut checks, stale, NOW)?[0], 403);
        assert!(checks.browser.pending.is_empty() && checks.browser.deadlines.is_empty());
        assert_eq!(
            checks
                .locks
                .0
                .query_row("SELECT count(*) FROM failed_attempts", [], |r| r
                    .get::<_, i64>(0))?,
            0
        );
        let second = first_factor(&mut checks, "hosts:9")?;
        let replay = sealed(&mut checks, "hosts:9", Some(&second), json!({"code":CODE}))?;
        let rejected = decide(&mut checks, replay, NOW)?;
        assert_eq!(rejected[2]["stage"], "verify");
        assert_eq!(rejected[1]["retry-after"], "3");
        assert_eq!(checks.browser.sessions.len(), 1);
        assert_eq!(
            checks.locks.0.query_row(
                "SELECT attempts FROM failed_attempts WHERE scope='hosts:9'",
                [],
                |r| r.get::<_, i64>(0)
            )?,
            1
        );
        assert_eq!(
            checks
                .locks
                .0
                .query_row("SELECT count(*) FROM used_codes", [], |r| r
                    .get::<_, i64>(0))?,
            1
        );
        Ok(())
    }

    #[test]
    fn otp_retry_rotates_ticket_without_extending_expiry_or_accepting_recovery() -> Result<()> {
        let mut checks = setup()?;
        add_otp(&mut checks, 8, "gui_totp", false)?;
        let pending = first_factor(&mut checks, SCOPE)?;
        let recovery = sealed(
            &mut checks,
            SCOPE,
            Some(&pending),
            json!({"code":"aa".repeat(16)}),
        )?;
        assert_eq!(decide(&mut checks, recovery, NOW)?[0], 403);
        assert!(
            checks
                .limits
                .wait(SCOPE, IP.parse()?, Some("alice"), Limit::Otp)
                .is_some()
        );
        checks.limits = FormLimits::default();
        let wrong = sealed(&mut checks, SCOPE, Some(&pending), json!({"code":"000000"}))?;
        let stale = sealed(&mut checks, SCOPE, Some(&pending), json!({"code":CODE}))?;
        let reply = decide(&mut checks, wrong, NOW + 10)?;
        assert_eq!(reply[2]["flags"], "ted");
        let fresh = session(SCOPE, reply[1]["set-cookie"].as_str().unwrap()).unwrap();
        assert_ne!(fresh, pending);
        assert_eq!(decide(&mut checks, stale, NOW + 10)?[0], 403);
        assert!(checks.browser.sessions.is_empty());
        assert_eq!(checks.browser.pending.len(), 1);
        let mut verify = request("verify", false);
        verify.insert("session".into(), fresh.into());
        assert_eq!(
            decide(&mut checks, verify.clone(), NOW + VERIFY_TTL - 1)?[2]["stage"],
            "verify"
        );
        assert_eq!(
            decide(&mut checks, verify, NOW + VERIFY_TTL)?[1]["location"],
            LOGIN
        );
        assert!(checks.browser.pending.is_empty() && checks.browser.deadlines.is_empty());
        Ok(())
    }

    #[test]
    fn otp_exemption_is_for_a_static_list_after_the_password_only() -> Result<()> {
        let mut checks = setup()?;
        add_otp(&mut checks, 8, "gui_totp", true)?;
        let fields = login(&mut checks, "correct")?;
        let reply = decide(&mut checks, fields, NOW)?;
        assert_eq!(reply[2]["page"], "continue");
        let token = session(SCOPE, reply[1]["set-cookie"].as_str().unwrap()).unwrap();
        assert!(
            !checks
                .browser
                .valid(SCOPE, "2001:db8::2".parse()?, token, NOW)
        );
        assert!(checks.browser.pending.is_empty());
        let wrong = login(&mut checks, "wrong")?;
        assert_eq!(decide(&mut checks, wrong, NOW)?[2]["stage"], "login");
        assert_eq!(checks.browser.sessions.len(), 1);
        Ok(())
    }

    #[test]
    fn encrypted_login_session_account_and_revocation() -> Result<()> {
        let mut checks = setup()?;
        let ip = IP.parse()?;
        let mut fields = login(&mut checks, "correct")?;
        fields.insert("remember".into(), "1".into());
        for (key, value) in [
            ("session", "A".repeat(43)),
            ("csrf", "b".repeat(64)),
            ("peer", "2001:db8::2".into()),
            ("password", "correct".into()),
        ] {
            let mut bad = fields.clone();
            bad.insert(key.into(), value);
            assert_eq!(decide(&mut checks, bad, NOW)?[0], 403);
            // Each invalid binding is a separate trial outside the cooldown.
            checks.limits = FormLimits::default();
        }
        assert!(checks.verifier.is_none());
        let first = decide(&mut checks, fields.clone(), NOW)?;
        assert_eq!(first[2]["page"], "continue");
        let cookie = first[1]["set-cookie"].as_str().unwrap();
        assert!(cookie.ends_with("; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=172800"));
        let token = session(SCOPE, cookie).unwrap();
        assert_eq!(decide(&mut checks, fields, NOW)?[0], 403);
        assert!(checks.browser.valid(SCOPE, ip, token, NOW));
        checks.limits = FormLimits::default();
        assert!(!checks.browser.valid(SCOPE, ip, token, NOW - 1));
        assert!(!checks.browser.valid("hosts:9", ip, token, NOW));
        assert!(
            !checks
                .browser
                .valid(SCOPE, "2001:db8::2".parse()?, token, NOW)
        );
        assert!(!Browser::new()?.valid(SCOPE, ip, token, NOW));
        let mut account = request("account", false);
        assert_eq!(
            decide(&mut checks, account.clone(), NOW)?[1]["location"],
            LOGIN
        );
        account.insert("session".into(), token.into());
        assert_eq!(
            decide(&mut checks, account, NOW)?[2]["values"]["username"],
            "alice"
        );
        let second = login(&mut checks, "correct")?;
        let issued = decide(&mut checks, second, NOW)?;
        let short = issued[1]["set-cookie"].as_str().unwrap();
        assert!(!short.contains("Max-Age"));
        let second = session(SCOPE, short).unwrap();
        let mut logout = request("logout", true);
        logout.insert("session".into(), second.into());
        let reply = decide(&mut checks, logout, NOW)?;
        assert!(
            reply[1]["set-cookie"]
                .as_str()
                .unwrap()
                .ends_with("Max-Age=0")
        );
        assert!(!checks.browser.valid(SCOPE, ip, second, NOW));
        assert!(checks.browser.valid(SCOPE, ip, token, NOW));
        let third = login(&mut checks, "correct")?;
        decide(&mut checks, third, NOW)?;
        assert_eq!(checks.browser.sessions.len(), 2);
        let mut revoke = request("account", true);
        revoke.insert("action".into(), "signout".into());
        revoke.insert("session".into(), token.into());
        assert_eq!(decide(&mut checks, revoke, NOW)?[0], 303);
        assert!(checks.browser.sessions.is_empty() && checks.browser.expiry.is_empty());
        Ok(())
    }

    #[test]
    fn invalid_envelopes_count_once_per_admitted_attempt() -> Result<()> {
        let mut checks = setup()?;
        let mut bad = login(&mut checks, "correct")?;
        bad.insert("_sealed".into(), "{}".into());
        for attempt in 1..=5 {
            // Simulate an elapsed in-memory cooldown. The persistent counter remains.
            checks.limits = FormLimits::default();
            assert_eq!(decide(&mut checks, bad.clone(), NOW)?[0], 403);
            if attempt < 5 {
                assert_eq!(decide(&mut checks, bad.clone(), NOW)?[0], 429);
                let count: i64 = checks.locks.0.query_row(
                    "SELECT attempts FROM failed_attempts WHERE scope=? AND ip=?",
                    (SCOPE, IP),
                    |r| r.get(0),
                )?;
                assert_eq!(count, attempt);
            }
        }
        assert!(blocked(&checks.locks.0, SCOPE, IP)?);
        assert!(checks.verifier.is_none() && checks.browser.sessions.is_empty());
        assert_eq!(
            checks.locks.0.query_row(
                "SELECT count(*) FROM records WHERE kind='login_logs'",
                [],
                |r| r.get::<_, i64>(0)
            )?,
            5
        );
        Ok(())
    }

    #[test]
    fn portal_failures_use_the_scoped_budget_and_do_not_create_sessions() -> Result<()> {
        let mut checks = setup()?;
        let wrong = login(&mut checks, "wrong")?;
        let right = login(&mut checks, "correct")?;
        let reply = decide(&mut checks, wrong, NOW)?;
        assert_eq!(reply[1]["retry-after"], "3");
        assert_eq!(reply[2]["flags"], "ed");
        assert_eq!(decide(&mut checks, right.clone(), NOW)?[0], 429);
        assert_eq!(
            checks
                .locks
                .0
                .query_row("SELECT attempts FROM failed_attempts", [], |r| r
                    .get::<_, i64>(0))?,
            1
        );
        checks.limits = FormLimits::default();
        for _ in 0..4 {
            ysnp::access::record_attempt(&mut checks.locks.0, SCOPE, IP, false, false, NOW)?;
        }
        assert_eq!(decide(&mut checks, right, NOW)?[0], 403);
        assert!(checks.browser.sessions.is_empty());
        Ok(())
    }

    #[test]
    fn policy_and_message_boundaries_apply_even_to_assets() -> Result<()> {
        let mut checks = setup()?;
        assert_eq!(decide(&mut checks, request("asset", false), NOW)?[0], 200);
        for (key, value) in [
            ("scope", "admin"),
            ("scope", "hosts:08"),
            ("scope", "hosts:9"),
            ("scope", "streams:8"),
            ("peer", ""),
            ("session", "invalid"),
            ("op", "change"),
            ("op", "logout"),
            ("csrf", "wrong"),
            ("action", "signout"),
        ] {
            let mut bad = request("login", false);
            bad.insert(key.into(), value.into());
            assert_eq!(decide(&mut checks, bad, NOW)?[0], 403);
        }
        let lock = json!({"scope":"global","type":"hard","rule":IP});
        checks.hosts.get_mut("/hosts/8").unwrap().policy = Policy::compile(
            &json!({}),
            Some(&json!({"id":8,"login":"gui"})),
            SCOPE,
            &[],
            &[lock],
        )?;
        for op in ["asset", "login", "account"] {
            let mut spoof = request(op, false);
            spoof.insert("xff".into(), "192.0.2.1".into());
            assert_eq!(
                decide(&mut checks, spoof, NOW)?,
                json!([403,{"x-gate-block":"hard_lock"},null])
            );
        }
        assert!(checks.verifier.is_none());
        Ok(())
    }

    #[test]
    fn network_stream_sessions_are_isolated_and_bounded() -> Result<()> {
        let mut b = Browser::new()?;
        let mut binding = Binding {
            scope: "streams:1",
            ip: IP.parse()?,
            csrf: CSRF,
            session: None,
            operation: STREAM,
            login: None,
        };
        let login = b.sign_in(&binding, 1, "user", false, NOW)?;
        let token = session(binding.scope, login[1]["set-cookie"].as_str().unwrap()).unwrap();
        assert!(b.valid("streams:1", binding.ip, token, NOW));
        assert!(!b.valid("streams:2", binding.ip, token, NOW));
        assert!(!b.valid("hosts:1", binding.ip, token, NOW));
        for n in 0..MAX_NETWORK / NETWORK_PER_PEER {
            for i in 1..=NETWORK_PER_PEER + 1 {
                binding.ip = if n == 0 {
                    IP.parse()?
                } else {
                    format!("2001:db8:{n}::{i}").parse()?
                };
                let response = b.sign_in(&binding, NETWORK, "", false, NOW)?;
                assert_eq!(response[0] == 303, i <= NETWORK_PER_PEER);
            }
        }
        binding.ip = "192.0.2.254".parse()?;
        assert_ne!(b.sign_in(&binding, NETWORK, "", false, NOW)?[0], 303);
        assert_eq!(b.network.len(), MAX_NETWORK);
        assert!(b.valid(binding.scope, IP.parse()?, token, NOW));
        let mut next = Browser::new()?;
        next.inherit_streams(&mut b);
        assert_eq!(next.network.len(), MAX_NETWORK);
        next.expire(NOW + 43200);
        assert!(next.network.is_empty() && next.network_expiry.is_empty());
        Ok(())
    }

    #[test]
    fn bounded_fixed_session_lifetime_and_unique_member_revocation() -> Result<()> {
        assert!(Browser::from_settings(&json!({"remember_days":91})).is_err());
        assert!(Browser::from_settings(&json!({"session_hours":0})).is_err());
        let mut b = Browser::new()?;
        let binding = Binding {
            scope: SCOPE,
            ip: IP.parse()?,
            csrf: CSRF,
            session: None,
            operation: LOGIN,
            login: Some("gui"),
        };
        let first = b.sign_in(&binding, 1, "same", false, NOW)?;
        let token = session(SCOPE, first[1]["set-cookie"].as_str().unwrap()).unwrap();
        b.sign_in(
            &Binding {
                scope: "hosts:9",
                ..binding
            },
            1,
            "same",
            false,
            NOW,
        )?;
        b.sign_in(&binding, 2, "same", true, NOW)?;
        assert!(b.valid(SCOPE, binding.ip, token, NOW + 43199));
        b.sign_out(
            &Binding {
                session: Some(token),
                ..binding
            },
            NOW + 43199,
            true,
        );
        assert_eq!(b.sessions.len(), 1);
        assert_eq!(b.sessions.values().next().unwrap().uid, 2);
        for _ in 0..MAX_SESSIONS {
            b.sign_in(&binding, 3, "user", false, NOW + 43200)?;
        }
        assert_eq!(b.sessions.len(), MAX_SESSIONS);
        assert_eq!(b.expiry.len(), MAX_SESSIONS);
        b.expire(NOW + 86400);
        assert_eq!(b.sessions.len(), 1);
        b.expire(NOW + 30 * 86400);
        assert!(b.sessions.is_empty() && b.expiry.is_empty());
        Ok(())
    }
}

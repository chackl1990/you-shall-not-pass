//! Management credentials never come from application lists. PID 1 supplies a
//! sealed, read-only projection of the immutable snapshot once, before serving.
//! Only a literal null from that loader selects the empty preview sign-in.
#[path = "account.rs"]
mod account;
use super::super::locks::Locks;
use super::{COOKIE, CSRF, Request, cookie, random, response, static_content};
use super::{Console, Operation};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs::File,
    net::IpAddr,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::FileExt,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use ysnp::management::account::Action;
use ysnp::{
    Result,
    access::{Decision, Lock, Policy},
    basic::usable,
    envelopes::{Binding, Forms, Stage},
    identity::{Verifier, accept_code},
    throttle::{FormLimits, Stage as Limit},
};

const SCOPE: &str = "admin";
const LOGIN: &str = "/login";
const VERIFY: &str = "/_gate/verify";
const CHALLENGE: &str = "/login/challenge";
const MAX_SESSIONS: usize = 4096;
// One account can only replace its own sessions, never use up the table.
// A password alone opens a pending session. Limit those separately, and per
// network first, so a stolen password cannot easily displace its owner.
const ACCOUNT_SESSIONS: usize = 16;
const ACCOUNT_PENDING: usize = 32;
const NETWORK_PENDING: usize = 4;
const PROFILE_MAX: u64 = 8 * 1024 * 1024;
type Key = [u8; 32];

pub(super) fn inherited() -> Result<Value> {
    if unsafe { libc::fcntl(4, libc::F_GETFD) } < 0 {
        return Err("missing management profile".into());
    }
    read_profile(unsafe { File::from_raw_fd(4) })
}

fn read_profile(file: File) -> Result<Value> {
    let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
    let required = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    let meta = file.metadata()?;
    if seals < 0
        || seals & required != required
        || !meta.is_file()
        || !(1..=PROFILE_MAX).contains(&meta.len())
    {
        return Err("untrusted management profile".into());
    }
    let mut bytes = vec![0; meta.len() as usize];
    file.read_exact_at(&mut bytes, 0)?;
    drop(file);
    let parsed = serde_json::from_slice(&bytes);
    bytes.fill(0);
    parsed.map_err(|_| "invalid management profile".into())
}

#[derive(PartialEq)]
struct User {
    uid: i64,
    stamp: String,
    enroll: bool,
    forced: bool,
    admin: bool,
    hash: String,
    factor: Option<String>,
}

#[derive(Clone)]
struct Ticket {
    name: String,
    ip: IpAddr,
    csrf: Key,
    issued: Instant,
    expires: Instant,
    remember: bool,
    pending: bool,
    secret: Option<String>,
}

pub(super) struct Profile {
    pub(super) managed: bool,
    pub(super) timezone: &'static str,
    hostname: String,
    forbidden: bool,
    policy: Policy,
    users: HashMap<String, User>,
    forms: Forms,
    tickets: HashMap<Key, Ticket>,
    verifier: Option<Verifier>,
    delay: u64,
    session: u64,
    remember: Option<u64>,
}

pub(super) struct Administrator {
    pub(super) admin: bool,
    pub(super) managed: bool,
    pub(super) name: String,
    pub(super) white: bool,
    pub(super) delay: u64,
}

pub(super) enum Outcome {
    Signed(Administrator),
    Reply(String),
}

fn denied() -> Outcome {
    Outcome::Reply(response("403 Forbidden", "", ""))
}
fn redirect(path: &str, headers: &str) -> Outcome {
    Outcome::Reply(response(
        "303 See Other",
        &format!("Location: {path}\r\n{headers}"),
        "",
    ))
}

fn duration(settings: &Value, key: &str, default: u64, min: u64, max: u64) -> Result<u64> {
    match settings.get(key) {
        None => Ok(default),
        Some(value) => value
            .as_u64()
            .filter(|v| (min..=max).contains(v))
            .ok_or_else(|| "invalid management setting".into()),
    }
}

fn username(name: &str) -> bool {
    (1..=512).contains(&name.len())
        && name.chars().count() <= 128
        && !name
            .chars()
            .any(|c| c == ':' || c.is_whitespace() || c.is_control())
}

// This command has no access to the writable console state. Like the sealed
// startup projection, it deliberately excludes recovery codes. Ruby consumes
// those by deleting a row, which a read-only snapshot cannot do on rollback.
pub(crate) fn compatibility() -> Result<()> {
    use std::{io::Write, path::Path};
    if unsafe { libc::geteuid() } != 0 {
        return Err("Administrator compatibility requires root".into());
    }
    let dir = Path::new("/data");
    let value = if dir.try_exists()? {
        let files = super::super::snapshot_files(dir)?;
        ysnp::isolation::landlock(&files)?;
        drop(ysnp::isolation::exec_gate()?);
        ysnp::store::console_profile(dir).map_err(
            |_| "Administrator profile unavailable. Check the snapshot and enrollment data.",
        )?
    } else {
        Value::Null
    };
    let (text, ready) = report(value)?;
    std::io::stdout().write_all(text.as_bytes())?;
    if !ready {
        return Err(
            "No eligible administrator. Correct the source accounts before migrating.".into(),
        );
    }
    Ok(())
}

fn report(value: Value) -> Result<(String, bool)> {
    use std::fmt::Write;
    if value.is_null() {
        return Ok((
            "No saved users. Preview sign-in requires a local one-time code.\n".into(),
            true,
        ));
    }
    // Measure the exact same projection as the startup helper without writing
    // credentials to disk or printing any part of it.
    let mut bytes = serde_json::to_vec(&value)?;
    let size = bytes.len() as u64;
    bytes.fill(0);
    drop(bytes);
    if size > PROFILE_MAX {
        return Err("Administrator profile exceeds the startup size limit".into());
    }
    let mut text = String::from("Administrator sign-in eligibility for the read-only snapshot\n");
    let mut total = 0;
    let (profile, _) = Profile::parse(value, |id, reason| {
        total += 1;
        writeln!(text, "User #{id}  {reason}").unwrap();
    })
    .map_err(
        |_| "Invalid administrator profile. Check identities, settings and network policies.",
    )?;
    writeln!(
        text,
        "{} of {total} user records support administrator sign-in.",
        profile.users.len()
    )?;
    text.push_str(
        "Local codes cannot replace sign-in. Recovery codes are unavailable in read-only mode.\n",
    );
    text.push_str("This checks account configuration only. Check snapshot IP policy with ysnp-management check-access admin IP and local locks with ysnp-management blocked as 110:110.\n");
    Ok((text, !profile.users.is_empty()))
}

impl Profile {
    pub(super) fn reload(&mut self, value: Value, locks: &mut Locks) -> Result<()> {
        let mut replacement = Self::load(value, locks)?.ok_or("installation unavailable")?;
        let now = Instant::now();
        self.tickets.retain(|_, ticket| {
            ticket.expires > now
                && self.users.contains_key(&ticket.name)
                && self.users.get(&ticket.name) == replacement.users.get(&ticket.name)
        });
        replacement.tickets = std::mem::take(&mut self.tickets);
        std::mem::swap(&mut self.forms, &mut replacement.forms);
        *self = replacement;
        Ok(())
    }

    pub(super) fn load(value: Value, locks: &mut Locks) -> Result<Option<Self>> {
        if value.is_null() {
            return Ok(None);
        }
        let (profile, floors) = Self::parse(value, |_, _| {})?;
        locks.restore_codes(&floors)?;
        Ok(Some(profile))
    }

    // One eligibility decision for both the HTTPS worker and the root-only
    // assessment. Diagnostics must never include strings from the snapshot.
    fn parse(
        value: Value,
        mut note: impl FnMut(i64, &'static str),
    ) -> Result<(Self, Vec<(String, i64)>)> {
        let settings = &value["settings"];
        let managed = value["managed"] == true;
        let lists = value["lists"].as_array().ok_or("missing network lists")?;
        let policy = (if managed {
            Policy::current
        } else {
            Policy::compile
        })(
            settings,
            None,
            SCOPE,
            lists,
            value["locks"].as_array().ok_or("missing locks")?,
        )?;
        let mut users = HashMap::new();
        let mut names = HashSet::new();
        let mut ids = HashSet::new();
        let mut floors = Vec::new();
        let rows = value["users"].as_array().ok_or("missing user records")?;
        for row in rows {
            let uid = row["id"]
                .as_i64()
                .filter(|id| *id > 0)
                .ok_or("invalid management ID")?;
            let name = row["username"]
                .as_str()
                .filter(|s| username(s))
                .ok_or("invalid management name")?;
            if !ids.insert(uid) || !names.insert(name.to_lowercase()) {
                return Err("ambiguous management identity".into());
            }
            // A read-only preview has no scoped workspace.
            if row["enabled"] != true {
                note(uid, "Excluded. Account disabled or missing enabled flag.");
                continue;
            }
            if (!managed && row["admin"] != true) || row.get("list_id").is_some() {
                note(
                    uid,
                    "Excluded. The preview excludes managers and list members.",
                );
                continue;
            }
            if row.get("npm_reset_required").is_some_and(|v| v != false)
                || row
                    .get("force_change")
                    .is_some_and(|v| !v.is_boolean() || !managed && v != false)
            {
                note(
                    uid,
                    "Excluded. Complete the required password reset in the source installation.",
                );
                continue;
            }
            if row.get("totp_required").is_some_and(|v| !v.is_boolean()) {
                note(uid, "Excluded. Invalid TOTP requirement.");
                continue;
            }
            let Some(hash) = row["password_hash"].as_str().filter(|s| usable(s)) else {
                note(uid, "Excluded. Missing or unsupported password hash.");
                continue;
            };
            let required = row["totp_required"] == true
                || row.get("ysnp_totp_plain").is_some()
                || row
                    .get("totp_secret")
                    .is_some_and(|v| !v.is_null() && v != "");
            let enroll = managed
                && required
                && row["ysnp_totp_plain"].is_null()
                && row["totp_secret"].as_str().is_none_or(str::is_empty);
            let factor = if required && !enroll {
                let Some(secret) = row["ysnp_totp_plain"].as_str() else {
                    note(
                        uid,
                        "Excluded. Complete TOTP enrollment in the source installation.",
                    );
                    continue;
                };
                let raw = secret.trim_end_matches('=');
                if !(8..=128).contains(&raw.len())
                    || secret.len() > 134
                    || !raw
                        .bytes()
                        .all(|c| c.is_ascii_alphabetic() || matches!(c, b'2'..=b'7'))
                {
                    note(uid, "Excluded. Invalid TOTP enrollment.");
                    continue;
                }
                if let Some(mark) = row.get("ysnp_totp_floor") {
                    let expected = format!("{:x}", Sha256::digest(secret));
                    let at = mark[1]
                        .as_i64()
                        .filter(|n| *n >= 0)
                        .ok_or("invalid authenticator timestamp")?;
                    if mark[0].as_str() != Some(&expected) {
                        return Err("invalid replay key".into());
                    }
                    floors.push((expected, at));
                }
                Some(secret.to_owned())
            } else {
                None
            };
            note(
                uid,
                if factor.is_some() {
                    "Eligible. Password and authenticator required."
                } else {
                    "Eligible. Password required."
                },
            );
            users.insert(
                name.to_owned(),
                User {
                    uid,
                    stamp: row["fingerprint"].as_str().unwrap_or("").into(),
                    enroll,
                    forced: row["force_change"] == true,
                    admin: row["admin"] == true,
                    hash: hash.to_owned(),
                    factor,
                },
            );
        }
        let remember = match settings.get("admin_remember") {
            None | Some(Value::Bool(false)) => None,
            Some(Value::Bool(true)) => {
                Some(duration(settings, "remember_days", 30, 1, 90)? * 86400)
            }
            _ => return Err("invalid remember option".into()),
        };
        let mut profile = Self {
            managed,
            timezone: settings["timezone"]
                .as_str()
                .and_then(|s| super::operations::ZONES.lines().find(|zone| *zone == s))
                .unwrap_or("Europe/Vienna"),
            forbidden: settings["blocked_response"] == "403",
            hostname: settings["management_domain"]
                .as_str()
                .filter(|_| managed)
                .unwrap_or("")
                .to_ascii_lowercase(),
            policy,
            users,
            forms: Forms::new()?,
            tickets: HashMap::new(),
            verifier: None,
            delay: duration(settings, "login_delay", 5, 2, 60)?,
            session: duration(settings, "session_hours", 12, 1, 24)? * 3600,
            remember,
        };
        if managed {
            profile.restore_remembered(&value)?;
        }
        Ok((profile, floors))
    }

    pub(super) fn form(&self, r: &Request, ip: IpAddr) -> Result<String> {
        self.form_for(r, ip, &r.path)
    }
    pub(super) fn form_for(&self, r: &Request, ip: IpAddr, operation: &str) -> Result<String> {
        let session =
            URL_SAFE_NO_PAD.encode(Sha256::digest(r.cookies.get(COOKIE).ok_or("session")?));
        let binding = Binding {
            scope: SCOPE,
            ip,
            session: Some(&session),
            operation,
            csrf: r.cookies.get(CSRF).ok_or("nonce")?,
            login: None,
        };
        self.forms.issue(&binding, ysnp::store::managed::now())
    }
    pub(super) fn unseal(
        &mut self,
        r: &Request,
        ip: IpAddr,
    ) -> Result<std::collections::BTreeMap<String, String>> {
        let session =
            URL_SAFE_NO_PAD.encode(Sha256::digest(r.cookies.get(COOKIE).ok_or("session")?));
        let binding = Binding {
            scope: SCOPE,
            ip,
            session: Some(&session),
            operation: &r.path,
            csrf: r.cookies.get(CSRF).ok_or("nonce")?,
            login: None,
        };
        let mut fields = self.forms.open(
            &binding,
            r.form.get("_form").ok_or("missing form")?,
            r.form.get("_sealed").ok_or("missing credentials")?,
            Stage::Administration,
            ysnp::store::managed::now(),
        )?;
        // Bind a single-use encrypted confirmation to its action and target,
        // including the exact revision the user saw. Keep in sync with forms.js.
        let mut intent = vec![
            "action",
            "id",
            "revision",
            "snapshot",
            "report",
            "plan",
            "certificate",
            "slug",
            "sha",
            "version",
            "reason",
            "tag",
            "source",
            "scope",
        ];
        if r.path == "/backups" {
            intent.extend(["interval", "keep", "ack"]);
        }
        let intent = intent
            .into_iter()
            .map(|k| r.form.get(k).map(String::as_str).unwrap_or(""))
            .collect::<Vec<_>>();
        if fields.remove("intent").as_deref() != Some(&serde_json::to_string(&intent)?) {
            return Err("action does not match encrypted form".into());
        }
        Ok(fields)
    }
    pub(super) fn confirm(
        &mut self,
        name: &str,
        password: &str,
        code: &str,
        storage: &mut Locks,
        console: &Console,
    ) -> Result<bool> {
        let user = self.users.get(name).ok_or("unknown session")?;
        if self.verifier.is_none() {
            self.verifier = Some(Verifier::new()?);
        }
        if !self
            .verifier
            .as_ref()
            .unwrap()
            .matches(Some(&user.hash), password)
        {
            return Ok(false);
        }
        if let Some(secret) = &user.factor {
            if self.managed {
                return Ok(self.action(
                    console,
                    name,
                    Action::Verify {
                        code: code.into(),
                        recovery: false,
                    },
                )?["ok"]
                    == true);
            }
            return accept_code(&storage.0, secret, code, ysnp::store::managed::now());
        }
        Ok(code.is_empty())
    }
    pub(super) fn factor(&self, name: &str) -> bool {
        self.users.get(name).is_some_and(|u| u.factor.is_some())
    }

    pub(super) fn client_ip(
        &self,
        peer: IpAddr,
        xff: Option<&str>,
        real: Option<&str>,
    ) -> Result<IpAddr> {
        self.policy.client_ip(&peer.to_string(), xff, real)
    }
    /// Apply built-in listener policy before dispatching assets, API or
    /// interactive requests. Empty output means close without an HTTP reply.
    pub(super) fn network_response(&self, ip: IpAddr) -> Result<Option<String>> {
        if !self.managed {
            return Ok(None);
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .as_secs()
            .try_into()?;
        let decision = self.policy.check(&ip.to_string(), now);
        if decision == Decision::Allow {
            return Ok(None);
        }
        Ok(Some(
            if ysnp::logbook::close_blocked(decision, self.forbidden) {
                String::new()
            } else {
                response("403 Forbidden", "", "")
            },
        ))
    }
    // The browser and the API share the exact same ticket, including
    // expiry, the IP binding, the CSRF cookie and the pending OTP state.
    fn ticket(&self, token: &str, nonce: &str, ip: IpAddr) -> Option<&Ticket> {
        if token.is_empty() || nonce.is_empty() {
            return None;
        }
        let key: Key = Sha256::digest(token).into();
        let csrf: Key = Sha256::digest(nonce).into();
        self.tickets.get(&key).filter(|t| {
            t.expires > Instant::now()
                && t.ip == ip
                && t.csrf == csrf
                && self.users.contains_key(&t.name)
        })
    }
    pub(super) fn browser(
        &self,
        token: &str,
        nonce: &str,
        ip: IpAddr,
        allow_forced: bool,
    ) -> Option<&str> {
        let t = self.ticket(token, nonce, ip)?;
        (!t.pending && (allow_forced || !self.users.get(&t.name)?.forced))
            .then_some(t.name.as_str())
    }
    pub(super) fn admission(
        &self,
        proof: &ysnp::console::Proof,
        setup: bool,
    ) -> Result<ysnp::console::State> {
        use ysnp::console::State;
        if !self.managed {
            return Ok(State::Preview);
        }
        let mut ip = proof.peer.to_canonical();
        if proof.forwarded.is_some() || proof.real.is_some() {
            ip = self.client_ip(ip, proof.forwarded.as_deref(), proof.real.as_deref())?;
        }
        if let Some(reply) = self.network_response(ip)? {
            return Ok(if reply.is_empty() {
                State::Close
            } else {
                State::Blocked
            });
        }
        let now = ysnp::store::managed::now();
        if setup {
            return Ok(if self.may_setup(ip, now) {
                State::Setup
            } else {
                State::Blocked
            });
        }
        if !self.hostname.is_empty() && !self.hostname.eq_ignore_ascii_case(&proof.hostname) {
            return Ok(State::WrongHost);
        }
        if !self.policy.credentials_allowed(&ip.to_string(), now) {
            return Ok(State::Guest);
        }
        let Some(t) = self.ticket(&proof.ticket, &proof.csrf, ip) else {
            return Ok(State::Guest);
        };
        Ok(if t.pending {
            State::Factor
        } else if self.users[&t.name].forced {
            State::ChangePassword
        } else {
            State::Signed
        })
    }

    pub(super) fn api_access(
        &self,
        host: &str,
        ip: IpAddr,
        now: i64,
    ) -> Result<Option<(bool, bool, u64)>> {
        let exact = ip.to_string();
        if !self.managed
            || !self.hostname.is_empty() && !self.hostname.eq_ignore_ascii_case(host)
            || self.policy.check(&exact, now) != Decision::Allow
        {
            return Ok(None);
        }
        let white = self.policy.lock(&exact, now)? == Some(Lock::White);
        Ok(Some((
            white,
            self.policy.credentials_allowed(&exact, now),
            self.delay,
        )))
    }
    pub(super) fn may_setup(&self, ip: IpAddr, now: i64) -> bool {
        self.users.is_empty()
            && self.policy.check(&ip.to_string(), now) == Decision::Allow
            && self.policy.credentials_allowed(&ip.to_string(), now)
    }
    pub(super) fn first_login(
        &mut self,
        ip: IpAddr,
        name: String,
        hash: String,
        totp: bool,
        result: &Value,
    ) -> Result<String> {
        if !self.users.is_empty() {
            return Err("already initialized".into());
        }
        self.users.insert(
            name.clone(),
            User {
                uid: ysnp::management::id(result)?,
                stamp: result["fingerprint"]
                    .as_str()
                    .ok_or("missing fingerprint")?
                    .into(),
                enroll: totp,
                forced: false,
                admin: true,
                hash,
                factor: None,
            },
        );
        match self.issue(ip, name, totp, false, None)? {
            Outcome::Reply(text) => Ok(text),
            _ => Err("session unavailable".into()),
        }
    }

    // Oldest sessions of the same account and kind that make room for one more.
    fn surplus(&self, name: &str, ip: IpAddr, pending: bool) -> Vec<Key> {
        let mut own: Vec<_> = self
            .tickets
            .iter()
            .filter(|(_, t)| t.pending == pending && t.name == name)
            .collect();
        own.sort_unstable_by_key(|(key, t)| (t.issued, t.expires, **key));
        let mut evicted = Vec::new();
        if pending {
            let network = ysnp::throttle::network(ip);
            let near: Vec<_> = own
                .iter()
                .filter(|(_, t)| ysnp::throttle::network(t.ip) == network)
                .map(|(key, _)| **key)
                .collect();
            evicted.extend(&near[..(near.len() + 1).saturating_sub(NETWORK_PENDING)]);
        }
        let limit = if pending {
            ACCOUNT_PENDING
        } else {
            ACCOUNT_SESSIONS
        };
        for (key, _) in &own {
            if own.len() - evicted.len() < limit {
                break;
            }
            if !evicted.contains(*key) {
                evicted.push(**key);
            }
        }
        evicted
    }

    // A remembered session must also leave the store, or a restart revives it.
    fn forget(&mut self, key: &Key, console: Option<&Console>) -> Result<()> {
        if let Some(t) = self.tickets.get(key)
            && self.managed
            && t.remember
            && !t.pending
        {
            let token = key.iter().map(|b| format!("{b:02x}")).collect();
            self.action(
                console.ok_or("session store required")?,
                &t.name,
                Action::Logout { token },
            )?;
        }
        self.tickets.remove(key);
        Ok(())
    }

    fn issue(
        &mut self,
        ip: IpAddr,
        name: String,
        pending: bool,
        remember: bool,
        console: Option<&Console>,
    ) -> Result<Outcome> {
        let user = self.users.get(&name).ok_or("missing account")?;
        let secret = (pending && user.factor.is_none())
            .then(ysnp::identity::new_factor)
            .transpose()?;
        let forced = user.forced && !pending;
        let remember = remember && !forced;
        let id = random();
        let csrf = random();
        let ttl = if pending {
            300
        } else if remember {
            self.remember.ok_or("remember disabled")?
        } else {
            self.session
        };
        let now = Instant::now();
        self.tickets.retain(|_, t| t.expires > now);
        let evicted = self.surplus(&name, ip, pending);
        if self.tickets.len() - evicted.len() >= MAX_SESSIONS {
            return Err("session limit".into());
        }
        let key: Key = Sha256::digest(&id).into();
        if self.tickets.contains_key(&key) {
            return Err("invalid session".into());
        }
        if !pending
            && remember
            && self.managed
            && self.action(
                console.ok_or("session store required")?,
                &name,
                Action::Remember {
                    token: ysnp::management::account::hash(&id),
                    ip,
                    csrf: ysnp::management::account::hash(&csrf),
                },
            )?["ok"]
                != true
        {
            return Err("cannot remember session".into());
        }
        for old in evicted {
            self.forget(&old, console)?;
        }
        self.tickets.insert(
            key,
            Ticket {
                name,
                ip,
                csrf: Sha256::digest(&csrf).into(),
                issued: now,
                expires: now + Duration::from_secs(ttl),
                remember,
                pending,
                secret,
            },
        );
        let age = if !pending && remember {
            format!("; Max-Age={ttl}")
        } else {
            String::new()
        };
        let header = |key: &str, val: &str| {
            format!("Set-Cookie: {key}={val}; Secure; HttpOnly; SameSite=Strict; Path=/{age}\r\n")
        };
        Ok(redirect(
            if pending {
                VERIFY
            } else if forced {
                "/account"
            } else {
                "/"
            },
            &(header(COOKIE, &id) + &header(CSRF, &csrf)),
        ))
    }

    fn prompt(
        &self,
        binding: &Binding<'_>,
        now: i64,
        wait: Option<u64>,
        failed: bool,
        ticket: Option<&Ticket>,
    ) -> Result<Outcome> {
        let view = ysnp::console::Page::Login {
            csrf: binding.csrf.to_owned(),
            form: self.forms.issue(binding, now)?,
            verify: binding.operation == VERIFY,
            managed: self.managed,
            remember: self.remember.is_some(),
            enrollment: ticket.and_then(|t| t.secret.as_ref().map(|s| (t.name.clone(), s.clone()))),
            failed,
            delay: ysnp::throttle::remaining(wait, failed),
        };
        Ok(Outcome::Reply(view.message()?))
    }

    pub(super) fn route(
        &mut self,
        r: &Request,
        ip: IpAddr,
        limits: &mut FormLimits,
        locks: &mut Locks,
        console: &Console,
    ) -> Result<Outcome> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .as_secs()
            .try_into()?;
        self.dispatch(r, ip, limits, locks, now, Some(console))
    }
    #[cfg(test)]
    fn route_at(
        &mut self,
        r: &Request,
        ip: IpAddr,
        limits: &mut FormLimits,
        locks: &mut Locks,
        now: i64,
    ) -> Result<Outcome> {
        self.dispatch(r, ip, limits, locks, now, None)
    }

    fn dispatch(
        &mut self,
        r: &Request,
        ip: IpAddr,
        limits: &mut FormLimits,
        locks: &mut Locks,
        now: i64,
        console: Option<&Console>,
    ) -> Result<Outcome> {
        if !self.hostname.is_empty() && !r.hostname.eq_ignore_ascii_case(&self.hostname) {
            return Ok(Outcome::Reply(response("421 Misdirected Request", "", "")));
        }
        let exact = ip.to_string();
        if self.policy.check(&exact, now) != Decision::Allow {
            return Ok(denied());
        }
        let white = self.policy.lock(&exact, now)? == Some(Lock::White);
        let allowed = self.policy.credentials_allowed(&exact, now)
            && (self.managed || white || !locks.blocked_peer(ip)?);
        let token = r
            .cookies
            .get(COOKIE)
            .map(String::as_str)
            .unwrap_or_default();
        let nonce = r.cookies.get(CSRF).cloned().unwrap_or_else(random);
        let key: Key = Sha256::digest(token).into();
        let ticket = self.ticket(token, &nonce, ip).cloned();
        let path = r.path.as_str();
        if path == "/logout" && ticket.is_some() {
            self.forget(&key, console)?;
            return Ok(redirect(
                if self.managed { LOGIN } else { "/" },
                &(cookie(COOKIE, "") + &cookie(CSRF, "")),
            ));
        }
        if let Some(t) = &ticket
            && !t.pending
            && allowed
        {
            let forced = self.users.get(&t.name).is_some_and(|user| user.forced);
            if self.managed && path == "/account" {
                return self.account(
                    r,
                    ip,
                    t,
                    limits,
                    locks,
                    white,
                    console.ok_or("missing store")?,
                );
            }
            if forced
                && !(path == CHALLENGE
                    && r.form.get("operation").is_some_and(|op| op == "/account"))
                && static_content(path).is_none()
            {
                return Ok(if r.post {
                    denied()
                } else {
                    redirect("/account", "")
                });
            }
            if path == CHALLENGE && r.post && r.form.len() == 3 {
                let Some(op) = r
                    .form
                    .get("operation")
                    .filter(|op| ysnp::envelopes::editor(op))
                else {
                    return Ok(denied());
                };
                if !limits.challenge_allowed(ip) {
                    return Ok(Outcome::Reply(response(
                        "429 Too Many Requests",
                        "Retry-After: 5\r\n",
                        "",
                    )));
                }
                let session = URL_SAFE_NO_PAD.encode(key);
                let binding = Binding {
                    scope: SCOPE,
                    ip,
                    csrf: &nonce,
                    session: Some(&session),
                    operation: op,
                    login: None,
                };
                let challenge =
                    self.forms
                        .challenge(&binding, r.form.get("_form").ok_or("form")?, now)?;
                return Ok(Outcome::Reply(
                    response("200 OK", "", &serde_json::to_string(&challenge)?).replacen(
                        "Content-Type: text/html;",
                        "Content-Type: application/json;",
                        1,
                    ),
                ));
            }
            if matches!(
                path,
                LOGIN | VERIFY | CHALLENGE | "/_gate/setup" | "/_gate/login"
            ) {
                return Ok(if r.post { denied() } else { redirect("/", "") });
            }
            return Ok(Outcome::Signed(Administrator {
                admin: self
                    .users
                    .get(&t.name)
                    .ok_or("missing session account")?
                    .admin,
                managed: self.managed,
                name: t.name.clone(),
                white,
                delay: self.delay,
            }));
        }
        if static_content(path).is_some() {
            return Ok(Outcome::Reply(response("404 Not Found", "", "")));
        }
        if matches!(path, "/api/monitoring" | "/monitoring/live") {
            return Ok(denied());
        }
        let pending = ticket.filter(|t| t.pending && allowed);
        let operation = if pending.is_some() { VERIFY } else { LOGIN };
        let session = pending.as_ref().map(|_| URL_SAFE_NO_PAD.encode(key));
        let binding = Binding {
            scope: SCOPE,
            ip,
            csrf: &nonce,
            session: session.as_deref(),
            operation,
            login: None,
        };
        let get = |key: &str| r.form.get(key).map(String::as_str).unwrap_or_default();
        let (stage, limit) = if pending.is_some() {
            (
                if self.managed && pending.as_ref().is_some_and(|t| t.secret.is_none()) {
                    Stage::Verify
                } else {
                    Stage::Otp
                },
                Limit::Otp,
            )
        } else {
            (Stage::Password, Limit::Password)
        };
        if !r.post {
            if path == VERIFY && pending.is_none() {
                return Ok(redirect(LOGIN, ""));
            }
            if path != VERIFY && pending.is_some() {
                return Ok(redirect(VERIFY, ""));
            }
            if self.managed && path != operation {
                return Ok(redirect(operation, ""));
            }
            let name = pending.as_ref().map(|t| t.name.as_str());
            return self.prompt(
                &binding,
                now,
                limits.wait(SCOPE, ip, name, limit),
                false,
                pending.as_ref(),
            );
        }
        if !allowed {
            return Ok(denied());
        }
        if path == CHALLENGE {
            if r.form.len() != 3 || get("operation") != operation {
                return Ok(denied());
            }
            if !limits.challenge_allowed(ip) {
                return Ok(Outcome::Reply(response(
                    "429 Too Many Requests",
                    "Retry-After: 5\r\n",
                    "",
                )));
            }
            let challenge = self.forms.challenge(&binding, get("_form"), now)?;
            let json = serde_json::to_string(&challenge)?;
            return Ok(Outcome::Reply(response("200 OK", "", &json).replacen(
                "Content-Type: text/html;",
                "Content-Type: application/json;",
                1,
            )));
        }
        if path != operation {
            return Ok(denied());
        }
        let (name, remember) = match &pending {
            Some(t) if r.form.len() == 3 => (t.name.as_str(), t.remember),
            None if username(get("username"))
                && (r.form.len() == 4 && !r.form.contains_key("remember")
                    || r.form.len() == 5 && get("remember") == "1" && self.remember.is_some()) =>
            {
                (get("username"), r.form.contains_key("remember"))
            }
            _ => return Ok(denied()),
        };
        if let Some(wait) = limits.wait(SCOPE, ip, Some(name), limit) {
            return Ok(Outcome::Reply(response(
                "429 Too Many Requests",
                &format!("Retry-After: {wait}\r\n"),
                "",
            )));
        }
        let secrets = self
            .forms
            .open(&binding, get("_form"), get("_sealed"), stage, now)?;
        let user = self.users.get(name);
        let mut recovery = None;
        let verified = if self.managed
            && let Some(t) = &pending
        {
            let code = secrets["code"].clone();
            let command = if let Some(secret) = &t.secret {
                Action::Enroll {
                    secret: secret.clone(),
                    code,
                }
            } else {
                Action::Verify {
                    code,
                    recovery: true,
                }
            };
            let result =
                self.action(console.ok_or("identity store unavailable")?, name, command)?;
            if result["ok"] == true && t.secret.is_some() {
                recovery = Some(result.clone());
            }
            recovery.is_some() || t.secret.is_none() && result["ok"] == true
        } else if pending.is_some() {
            let secret = user
                .and_then(|u| u.factor.as_deref())
                .ok_or("unavailable factor")?;
            accept_code(&locks.0, secret, &secrets["code"], now)?
        } else {
            if self.verifier.is_none() {
                self.verifier = Some(Verifier::new()?);
            }
            self.verifier
                .as_ref()
                .unwrap()
                .matches(user.map(|u| u.hash.as_str()), &secrets["password"])
        };
        drop(secrets);
        if verified && pending.is_none() && user.is_some_and(|u| u.factor.is_some() || u.enroll) {
            // A password alone must not clear failures or grant an exemption.
            return self.issue(ip, name.to_owned(), true, remember, console);
        }
        let accepted = if self.managed {
            console
                .ok_or("installation unavailable")?
                .managed_attempt(ip, verified, false)?
        } else {
            locks.admin_attempt(ip, verified, white)?
        };
        if accepted {
            self.tickets.remove(&key);
            limits.remember_success(SCOPE, ip, name);
            if let Some(result) = recovery {
                self.tickets.retain(|_, t| t.name != name);
                let user = self.users.get_mut(name).ok_or("missing account")?;
                user.factor = pending.as_ref().and_then(|t| t.secret.clone());
                user.enroll = false;
                user.stamp = result["fingerprint"]
                    .as_str()
                    .ok_or("missing fingerprint")?
                    .into();
                let next = self.issue(ip, name.to_owned(), false, remember, console)?;
                return account::recovery(next, &result);
            }
            return self.issue(ip, name.to_owned(), false, remember, console);
        }
        let wait = limits.record_failure(SCOPE, ip, Some(name), limit, self.delay);
        self.prompt(&binding, now, Some(wait), true, pending.as_ref())
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Access, Console, request, request_for};
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use ring::{aead, agreement, hkdf, rand::SystemRandom};
    use serde_json::json;
    use std::{
        collections::BTreeMap,
        io::Write,
        os::unix::net::UnixStream,
        sync::{Arc, Mutex},
    };

    const NOW: i64 = 1_234_567_890;
    const IP: &str = "2001:db8::1";
    const KEY: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    fn database() -> Result<Locks> {
        let db = rusqlite::Connection::open_in_memory()?;
        db.execute_batch("CREATE TABLE records(id INTEGER PRIMARY KEY,kind TEXT,payload TEXT,updated INTEGER);
            CREATE TABLE failed_attempts(scope TEXT, ip TEXT, attempts INTEGER,PRIMARY KEY(scope,ip));")?;
        Ok(Locks(db))
    }

    fn profile() -> Result<Value> {
        Ok(
            json!({"settings":{"admin_remember":true,"remember_days":2,"login_delay":8},
            "lists":[],"locks":[],"users":[{"id":2,"username":"alice","admin":true,"enabled":true,
                "password_hash":bcrypt::hash("correct",4)?}]}),
        )
    }
    fn req(path: &str, post: bool, id: &str, csrf: &str) -> Request {
        let mut r = Request {
            head: false,
            visitor: None,
            forwarded: None,
            real_ip: None,
            api: None,
            hostname: "localhost".into(),
            parent: None,
            path: path.into(),
            post,
            before: i64::MAX,
            unchanged: false,
            cookies: BTreeMap::new(),
            form: BTreeMap::new(),
        };
        if !id.is_empty() {
            r.cookies.insert(COOKIE.into(), id.into());
        }
        if !csrf.is_empty() {
            r.cookies.insert(CSRF.into(), csrf.into());
            if post {
                r.form.insert("_csrf".into(), csrf.into());
            }
        }
        r
    }
    fn reply(out: Outcome) -> String {
        let Outcome::Reply(text) = out else {
            panic!("unexpected grant")
        };
        if let Some(raw) = text.strip_prefix('\x01') {
            super::super::test_view::render(serde_json::from_str(raw).unwrap()).unwrap()
        } else {
            text
        }
    }
    fn hidden<'a>(text: &'a str, name: &str) -> &'a str {
        text.split_once(&format!("name=\"{name}\" value=\""))
            .unwrap()
            .1
            .split('"')
            .next()
            .unwrap()
    }
    fn cookie_value<'a>(text: &'a str, name: &str) -> &'a str {
        text.split_once(&format!("Set-Cookie: {name}="))
            .unwrap()
            .1
            .split(';')
            .next()
            .unwrap()
    }

    fn encrypted(challenge: &str, secrets: Value) -> Result<String> {
        let data: Value = serde_json::from_str(challenge.split_once("\r\n\r\n").unwrap().1)?;
        let id = data["id"].as_str().unwrap();
        let key = STANDARD.decode(data["public_key"].as_str().unwrap())?;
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
        let iv = [8; 12];
        aead::LessSafeKey::new(secret)
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(iv),
                aead::Aad::from(id.as_bytes()),
                &mut payload,
            )
            .unwrap();
        Ok(
            json!({"id":id,"key":public,"data":STANDARD.encode(payload),"iv":STANDARD.encode(iv)})
                .to_string(),
        )
    }

    fn attempt(
        profile: &mut Profile,
        limits: &mut FormLimits,
        db: &mut Locks,
        id: &str,
        csrf: &str,
        value: &str,
    ) -> Result<String> {
        let ip = IP.parse()?;
        let path = if id.is_empty() { LOGIN } else { VERIFY };
        let page = reply(profile.route_at(&req(path, false, id, csrf), ip, limits, db, NOW)?);
        assert!(page.contains("data-sealed") && page.contains("data-secret disabled"));
        let body = page.split_once("\r\n\r\n").unwrap().1;
        assert!(!body.contains("ysnp") && !page.contains(KEY));
        let form = hidden(&page, "_form");
        let mut challenge = req(CHALLENGE, true, id, csrf);
        challenge.form.insert("_form".into(), form.into());
        challenge.form.insert("operation".into(), path.into());
        let sealed = reply(profile.route_at(&challenge, ip, limits, db, NOW)?);
        let mut fields = req(path, true, id, csrf);
        let secrets = if id.is_empty() {
            fields.form.insert("username".into(), "alice".into());
            fields.form.insert("remember".into(), "1".into());
            json!({"password":value})
        } else {
            json!({"code":value})
        };
        fields.form.insert("_form".into(), form.into());
        fields
            .form
            .insert("_sealed".into(), encrypted(&sealed, secrets)?);
        Ok(reply(profile.route_at(&fields, ip, limits, db, NOW)?))
    }

    #[test]
    fn only_a_sealed_projection_can_enable_or_disable_preview() -> Result<()> {
        fn mem(raw: &[u8], seal: bool) -> Result<File> {
            let fd = unsafe { libc::memfd_create(c"profile".as_ptr(), libc::MFD_ALLOW_SEALING) };
            assert!(fd >= 0);
            let mut file = unsafe { File::from_raw_fd(fd) };
            file.write_all(raw)?;
            if seal {
                let seals = libc::F_SEAL_WRITE
                    | libc::F_SEAL_GROW
                    | libc::F_SEAL_SHRINK
                    | libc::F_SEAL_SEAL;
                assert_eq!(unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) }, 0);
            }
            Ok(file)
        }
        assert!(read_profile(mem(b"null", false)?).is_err());
        assert!(read_profile(mem(b"", true)?).is_err());
        assert!(read_profile(mem(b"broken", true)?).is_err());
        let mut db = database()?;
        assert!(Profile::load(read_profile(mem(b"null", true)?)?, &mut db)?.is_none());
        assert!(Profile::load(json!({}), &mut db).is_err());
        let original = profile()?;
        for (field, flag) in [
            ("enabled", json!(false)),
            ("admin", json!(false)),
            ("force_change", json!(true)),
            ("npm_reset_required", json!(true)),
            ("list_id", json!(3)),
            ("totp_required", json!(true)),
            ("totp_secret", json!("unavailable")),
            ("ysnp_totp_plain", json!("malformed!")),
        ] {
            let mut value = original.clone();
            value["users"][0][field] = flag;
            let admin = Profile::load(value, &mut db)?.unwrap();
            assert!(admin.users.is_empty());
        }
        Ok(())
    }

    #[test]
    fn enrolled_factor_preserves_failure_count_until_verified_and_rejects_reuse() -> Result<()> {
        let mut db = database()?;
        let mut value = profile()?;
        value["users"][0]["ysnp_totp_plain"] = json!(KEY);
        let mut state = Profile::load(value.clone(), &mut db)?.unwrap();
        let mut limits = FormLimits::default();
        let ip = IP.parse()?;
        assert!(!db.attempt(ip, false)?);
        let pending = attempt(&mut state, &mut limits, &mut db, "", &random(), "correct")?;
        assert!(pending.contains("Location: /_gate/verify") && !pending.contains("Max-Age"));
        assert_eq!(
            db.0.query_row("SELECT attempts FROM failed_attempts", [], |row| row
                .get::<_, i64>(0))?,
            1
        );
        let (id, csrf) = (cookie_value(&pending, COOKIE), cookie_value(&pending, CSRF));
        assert!(
            reply(state.route_at(
                &req("/locks", false, id, csrf),
                ip,
                &mut limits,
                &mut db,
                NOW
            )?)
            .contains("Location: /_gate/verify")
        );
        let signed = attempt(&mut state, &mut limits, &mut db, id, csrf, "005924")?;
        assert!(signed.contains("Location: /\r\n") && signed.contains("Max-Age=172800"));
        let token = cookie_value(&signed, COOKIE);
        assert_ne!(token, id);
        let signed = req("/locks", false, token, cookie_value(&signed, CSRF));
        assert!(matches!(
            state.route_at(&signed, ip, &mut limits, &mut db, NOW)?,
            Outcome::Signed(_)
        ));
        assert!(matches!(
            state.route_at(&signed, "2001:db8::2".parse()?, &mut limits, &mut db, NOW)?,
            Outcome::Reply(_)
        ));
        assert_eq!(
            db.0.query_row("SELECT count(*) FROM failed_attempts", [], |r| r
                .get::<_, i64>(0))?,
            0
        );
        // Reload the projection with an older watermark from Ruby.
        value["users"][0]["ysnp_totp_floor"] =
            json!([format!("{:x}", Sha256::digest(KEY)), NOW - 30]);
        let mut state = Profile::load(value, &mut db)?.unwrap();
        let pending = attempt(&mut state, &mut limits, &mut db, "", &random(), "correct")?;
        let failed = attempt(
            &mut state,
            &mut limits,
            &mut db,
            cookie_value(&pending, COOKIE),
            cookie_value(&pending, CSRF),
            "005924",
        )?;
        assert!(
            failed.starts_with("HTTP/1.1 403")
                && failed.contains("Retry-After: 3")
                && !failed.contains("data-retry-after")
        );
        assert!(state.tickets.values().all(|t| t.pending));
        Ok(())
    }

    #[test]
    fn one_account_cannot_use_up_the_session_table() -> Result<()> {
        let mut db = database()?;
        let mut value = profile()?;
        let mut other = value["users"][0].clone();
        other["id"] = json!(3);
        other["username"] = json!("bob");
        value["users"].as_array_mut().unwrap().push(other);
        let mut state = Profile::load(value, &mut db)?.unwrap();
        let ip: IpAddr = IP.parse()?;
        let count = |state: &Profile, name: &str, pending: bool| {
            state
                .tickets
                .values()
                .filter(|t| t.name == name && t.pending == pending)
                .count()
        };
        let issue = |state: &mut Profile, name: &str, ip: IpAddr, pending: bool| -> Result<Key> {
            let text = reply(state.issue(ip, name.into(), pending, false, None)?);
            Ok(Sha256::digest(cookie_value(&text, COOKIE)).into())
        };
        let bob = issue(&mut state, "bob", ip, false)?;
        let waiting = issue(&mut state, "bob", ip, true)?;
        let owner = issue(&mut state, "alice", "192.0.2.1".parse()?, true)?;
        let first = issue(&mut state, "alice", ip, false)?;
        let mut newest = first;
        for _ in 0..600 {
            newest = issue(&mut state, "alice", ip, false)?;
            issue(&mut state, "alice", ip, true)?;
        }
        assert_eq!(count(&state, "alice", false), ACCOUNT_SESSIONS);
        // The network limit protects a second step started elsewhere.
        assert_eq!(count(&state, "alice", true), NETWORK_PENDING + 1);
        assert!(!state.tickets.contains_key(&first));
        for key in [&newest, &owner, &bob, &waiting] {
            assert!(state.tickets.contains_key(key));
        }
        for i in 0..100 {
            issue(
                &mut state,
                "alice",
                format!("2001:db8:1:{i:x}::1").parse()?,
                true,
            )?;
        }
        assert_eq!(count(&state, "alice", true), ACCOUNT_PENDING);
        for key in [&newest, &bob, &waiting] {
            assert!(state.tickets.contains_key(key));
        }
        Ok(())
    }

    #[test]
    fn replaced_remembered_sessions_leave_the_store() -> Result<()> {
        use std::io::Read;
        let mut db = database()?;
        let mut value = profile()?;
        value["managed"] = json!(true);
        let mut state = Profile::load(value, &mut db)?.unwrap();
        let (control, mut peer) = UnixStream::pair()?;
        let broker = std::thread::spawn(move || {
            let mut store = Vec::new();
            let mut size = [0; 4];
            while peer.read_exact(&mut size).is_ok() {
                let mut raw = vec![0; u32::from_be_bytes(size) as usize];
                peer.read_exact(&mut raw).unwrap();
                let request: Value = serde_json::from_slice(&raw).unwrap();
                let command = &request["operation"]["command"];
                let token = command["token"].as_str().unwrap().to_owned();
                match command["op"].as_str().unwrap() {
                    "remember" => store.push(token),
                    "logout" => {
                        let before = store.len();
                        store.retain(|s| *s != token);
                        assert_eq!(store.len() + 1, before);
                    }
                    other => panic!("unexpected {other}"),
                }
                let reply = br#"{"ok":true}"#;
                peer.write_all(&(reply.len() as u32).to_be_bytes()).unwrap();
                peer.write_all(reply).unwrap();
            }
            store
        });
        let console = Console {
            last_probe: Mutex::new(None),
            batch: Mutex::new(control.try_clone()?),
            locks: Mutex::new(db),
            access: Arc::new(Mutex::new(Access::default())),
            control: Mutex::new(control),
        };
        for _ in 0..ACCOUNT_SESSIONS + 5 {
            state.issue(IP.parse()?, "alice".into(), false, true, Some(&console))?;
        }
        drop(console);
        let mut store = broker.join().unwrap();
        let mut active: Vec<String> = state
            .tickets
            .keys()
            .map(|key| key.iter().map(|b| format!("{b:02x}")).collect())
            .collect();
        store.sort();
        active.sort();
        assert_eq!(active.len(), ACCOUNT_SESSIONS);
        assert_eq!(store, active);
        Ok(())
    }

    #[test]
    fn account_assessment_matches_sign_in_without_printing_private_data() -> Result<()> {
        let (empty, ok) = report(Value::Null)?;
        assert!(ok && empty.contains("Preview sign-in"));
        let mut data = profile()?;
        let mut eligible = data["users"][0].clone();
        eligible["username"] = json!("SecondUser");
        eligible["id"] = json!(3);
        eligible["ysnp_totp_plain"] = json!(KEY);
        data["users"].as_array_mut().unwrap().push(eligible);
        for (index, (field, flag)) in [
            ("enabled", json!(false)),
            ("admin", json!(false)),
            ("force_change", json!(true)),
            ("totp_required", json!(true)),
            ("password_hash", json!("InvalidHash")),
        ]
        .into_iter()
        .enumerate()
        {
            let mut row = data["users"][0].clone();
            row["id"] = json!(4 + index);
            row["username"] = json!(format!("Private{index}"));
            row[field] = flag;
            data["users"].as_array_mut().unwrap().push(row);
        }
        let (text, ok) = report(data.clone())?;
        assert!(ok && text.contains("2 of 7 user records"));
        for label in [
            "#2  Eligible. Password required",
            "#3  Eligible. Password and authenticator",
            "disabled",
            "manager",
            "password reset",
            "Complete TOTP",
            "unsupported password hash",
        ] {
            assert!(text.contains(label));
        }
        for secret in ["alice", "SecondUser", KEY, "Private", "InvalidHash", "$2b$"] {
            assert!(!text.contains(secret));
        }
        data["users"].as_array_mut().unwrap().drain(..2);
        let (text, ok) = report(data.clone())?;
        assert!(!ok && text.contains("0 of 5 user records"));
        assert!(!text.contains("Preview sign-in"));
        data["users"][1]["username"] = json!("private0");
        let err = report(data).unwrap_err().to_string();
        assert!(err.contains("Invalid administrator profile") && !err.contains("private0"));
        Ok(())
    }

    #[test]
    fn no_eligible_administrator_does_not_restore_token_sign_in() -> Result<()> {
        let mut db = database()?;
        let mut data = profile()?;
        data["users"][0]["admin"] = json!(false);
        let mut state = Access {
            admin: Profile::load(data, &mut db)?,
            ..Access::default()
        };
        let code = state.issue();
        let csrf = random();
        let ip = IP.parse()?;
        let (control, _other) = UnixStream::pair()?;
        let console = Console {
            last_probe: Mutex::new(None),
            batch: Mutex::new(control.try_clone()?),
            locks: Mutex::new(db),
            access: Arc::new(Mutex::new(state)),
            control: Mutex::new(control),
        };
        let mut login = req(LOGIN, true, "", &csrf);
        login.form.insert("token".into(), code);
        assert!(console.handle(login, ip)?.starts_with("HTTP/1.1 403"));
        let page = console.handle(req("/", false, "", &csrf), ip)?;
        assert!(page.contains("data-sealed") && !page.contains("name=\"token\""));
        assert!(console.access.lock().unwrap().session.is_none());
        Ok(())
    }

    #[test]
    fn cli_code_can_confirm_an_action_but_cannot_replace_the_login() -> Result<()> {
        let mut db = database()?;
        let mut state = Access {
            admin: Profile::load(profile()?, &mut db)?,
            ..Access::default()
        };
        let code = state.issue();
        let csrf = random();
        let ip = IP.parse()?;
        let (control, _other) = UnixStream::pair()?;
        let console = Console {
            last_probe: Mutex::new(None),
            batch: Mutex::new(control.try_clone()?),
            locks: Mutex::new(db),
            access: Arc::new(Mutex::new(state)),
            control: Mutex::new(control),
        };
        let head = request_for(
            &mut "HEAD /login HTTP/1.1\r\nHost: localhost:8181\r\n\r\n".as_bytes(),
            true,
        )?;
        let reply = console.handle(head, ip)?;
        assert!(reply.starts_with("HTTP/1.1 200") && reply.ends_with("\r\n\r\n"));
        assert!(!reply.contains("Content-Length: 0\r\n"));
        let mut bypass = req(LOGIN, true, "", &csrf);
        bypass.form.insert("token".into(), code.clone());
        assert!(console.handle(bypass, ip)?.starts_with("HTTP/1.1 403"));
        let page = console.handle(req("/", false, "", &csrf), ip)?;
        assert!(page.contains("/login/auth.js") && !page.contains("server console"));
        let form = hidden(&page, "_form");
        let body = format!("operation=%2Flogin&_form={form}");
        let wire = format!(
            "POST /login/challenge HTTP/1.1\r\nHost: localhost:8181\r\nOrigin: https://localhost:8181\r\nCookie: {CSRF}={csrf}\r\nX-CSRF-Token: {csrf}\r\nContent-Type: application/x-www-form-urlencoded;charset=UTF-8\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let wrong = wire.replace(
            &format!("X-CSRF-Token: {csrf}"),
            &format!("X-CSRF-Token: {}", random()),
        );
        assert!(console.handle(request(&mut wrong.as_bytes())?, ip).is_err());
        let challenge = console.handle(request(&mut wire.as_bytes())?, ip)?;
        assert!(challenge.contains("application/json"));
        let mut login = req(LOGIN, true, "", &csrf);
        login.form.insert("username".into(), "alice".into());
        login.form.insert("_form".into(), form.into());
        login.form.insert(
            "_sealed".into(),
            encrypted(&challenge, json!({"password":"correct"}))?,
        );
        let active = console.handle(login, ip)?;
        let (id, csrf) = (cookie_value(&active, COOKIE), cookie_value(&active, CSRF));
        let mut lock = req("/locks", true, id, csrf);
        lock.form.insert("lock_id".into(), "1".into());
        lock.form.insert("confirm".into(), code.clone());
        assert!(console.handle(lock, ip)?.starts_with("HTTP/1.1 409"));
        let mut lock = req("/locks", true, id, csrf);
        lock.form.insert("lock_id".into(), "1".into());
        lock.form.insert("confirm".into(), code);
        assert!(console.handle(lock, ip)?.starts_with("HTTP/1.1 403"));
        console.handle(req("/logout", true, id, csrf), ip)?;
        assert!(
            !console
                .handle(req("/locks", false, id, csrf), ip)?
                .contains("navbar-vertical")
        );
        Ok(())
    }
}

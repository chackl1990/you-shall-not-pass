//! Application Basic and sealed password checks for one host or location.
//! Compile from one trusted snapshot of hosts, user_lists and members. Replace
//! it on every relevant change. No management credentials are queried here.
use crate::{
    Result,
    access::record_attempt,
    identity::{Verifier, accept_code},
    throttle::{FormLimits, Stage},
};
use argon2::{Params, PasswordHash};
use base64::{Engine, engine::general_purpose::STANDARD};
use rusqlite::Connection;
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
};

pub const MAX_HOST_KEYS: usize = 64;

struct Member {
    id: i64,
    password: Candidate,
    hash: String,
    factor: Factor,
}

#[derive(Clone)]
pub struct Candidate {
    pub id: i64,
    pub forced: bool,
    pub required: bool,
    pub enrolled: bool,
    pub legacy: bool,
    pub stamp: String,
}
enum Factor {
    Password,
    Authenticator(String),
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignIn {
    Active(i64),
    Pending(i64),
}

impl Factor {
    fn for_member(login: &str, member: &Value) -> Self {
        if member["force_change"] == true {
            return Self::Unavailable;
        }
        // Basic hosts do not use GUI factors. Never change authentication
        // modes implicitly or turn an incomplete GUI enrollment into Basic.
        if login == "basic" {
            return Self::Password;
        }
        if member.get("totp_required").is_some_and(|v| !v.is_boolean()) {
            return Self::Unavailable;
        }
        let required = login == "gui_totp"
            || member["totp_required"] == true
            || member
                .get("totp_secret")
                .is_some_and(|v| !v.is_null() && v != "")
            || member.get("ysnp_totp_plain").is_some();
        if !required {
            return Self::Password;
        }
        // Only the trusted snapshot loader supplies decrypted enrollments.
        // A missing or malformed secret stays unusable even on exempt IPs.
        enrollment(member)
            .map(Self::Authenticator)
            .unwrap_or(Self::Unavailable)
    }
}

fn enrollment(record: &Value) -> Option<String> {
    let secret = record["ysnp_totp_plain"].as_str()?;
    let raw = secret.trim_end_matches('=');
    ((8..=128).contains(&raw.len())
        && secret.len() <= 134
        && raw
            .bytes()
            .all(|c| c.is_ascii_alphabetic() || matches!(c, b'2'..=b'7')))
    .then(|| secret.into())
}

pub struct Accounts {
    scope: String,
    login: &'static str,
    by_name: HashMap<String, Vec<Member>>,
    codes: Vec<String>,
}

fn id(value: &Value) -> Result<i64> {
    value
        .as_i64()
        .filter(|n| *n > 0)
        .ok_or_else(|| "invalid application record ID".into())
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 512
        && name.chars().count() <= 128
        && !name
            .chars()
            .any(|c| c == ':' || c.is_whitespace() || c.is_control())
}

pub fn usable(hash: &str) -> bool {
    // Limit memory and work before invoking the verifier on imported hashes.
    if hash.len() > 256 || !hash.is_ascii() {
        return false;
    }
    if hash.starts_with("$argon2id$v=19$") {
        let Ok(parsed) = PasswordHash::new(hash) else {
            return false;
        };
        let Ok(params) = Params::try_from(&parsed) else {
            return false;
        };
        return parsed.salt.is_some()
            && parsed.hash.is_some()
            && params.m_cost() <= 65536
            && params.t_cost() <= 10
            && params.p_cost() <= 4
            && parsed
                .params
                .iter()
                .map(|(key, _)| key.as_str())
                .eq(["m", "t", "p"]);
    }
    hash.len() == 60
        && ["$2a$", "$2b$", "$2y$"]
            .iter()
            .any(|prefix| hash.starts_with(prefix))
        && hash.as_bytes()[6] == b'$'
        && hash[4..6].bytes().all(|c| c.is_ascii_digit())
        && hash[7..]
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'/'))
        && hash
            .parse::<bcrypt::HashParts>()
            .is_ok_and(|parts| (4..=14).contains(&parts.get_cost()))
}

pub fn credentials(header: &str) -> Option<String> {
    if header.len() > 2054 {
        return None;
    }
    let (scheme, encoded) = header.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Basic") {
        return None;
    }
    let text = String::from_utf8(STANDARD.decode(encoded).ok()?).ok()?;
    let (name, password) = text.split_once(':')?;
    if !valid_name(name)
        || !(1..=512).contains(&password.len())
        || password.contains(['\0', '\r', '\n'])
    {
        return None;
    }
    Some(text)
}

impl Accounts {
    pub fn compile(resource: &Value, user_lists: &[Value], members: &[Value]) -> Result<Self> {
        Self::load(resource, user_lists, members, "basic")
    }

    pub fn gui(resource: &Value, user_lists: &[Value], members: &[Value]) -> Result<Self> {
        let mode = if resource["login"] == "gui_totp" {
            "gui_totp"
        } else {
            "gui"
        };
        Self::load(resource, user_lists, members, mode)
    }

    /// Only call with a trusted snapshot after decrypting the enabled keys.
    pub fn totp(resource: &Value) -> Result<Self> {
        if resource["login"] != "totp"
            || resource["enabled"] != true
            || ["migration_blocked", "blocked"]
                .iter()
                .any(|k| resource.get(*k).is_some_and(|v| v != false))
        {
            return Err("unavailable authenticator policy".into());
        }
        let mut codes = Vec::new();
        let keys = resource["totp_keys"]
            .as_array()
            .ok_or("missing authenticators")?;
        if keys.len() > MAX_HOST_KEYS {
            return Err("too many authenticators".into());
        }
        for item in keys {
            match item.get("enabled") {
                Some(Value::Bool(false)) => continue,
                None | Some(Value::Bool(true)) => (),
                _ => return Err("invalid authenticator switch".into()),
            }
            codes.push(enrollment(item).ok_or("invalid authenticator")?);
        }
        if codes.is_empty() {
            return Err("no enabled authenticators".into());
        }
        Ok(Self {
            scope: format!("hosts:{}", id(&resource["id"])?),
            login: "totp",
            by_name: HashMap::new(),
            codes,
        })
    }

    pub fn for_stream(mut self, id: i64) -> Result<Self> {
        if self.scope != format!("hosts:{id}") {
            return Err("invalid stream scope".into());
        }
        self.scope = format!("streams:{id}");
        Ok(self)
    }
    pub fn login(&self) -> &'static str {
        self.login
    }

    fn load(
        resource: &Value,
        user_lists: &[Value],
        members: &[Value],
        login: &'static str,
    ) -> Result<Self> {
        if resource["login"] != login
            || resource["enabled"] != true
            || ["migration_blocked", "blocked"]
                .iter()
                .any(|k| resource.get(*k).is_some_and(|v| v != false))
            || [
                "basic_credentials",
                "user_ids",
                "group_ids",
                "totp_user_ids",
            ]
            .iter()
            .any(|k| resource.get(*k).is_some())
        {
            return Err("unavailable application login policy".into());
        }
        let scope = format!("hosts:{}", id(&resource["id"])?);
        let mut selected = HashSet::new();
        for list in resource["user_list_ids"]
            .as_array()
            .ok_or("missing application assignments")?
        {
            if !selected.insert(id(list)?) {
                return Err("duplicate application assignment".into());
            }
        }
        if selected.is_empty() || selected.len() > 4096 {
            return Err("invalid application assignments".into());
        }

        let mut seen = HashSet::new();
        let mut active = HashSet::new();
        for list in user_lists {
            let key = id(&list["id"])?;
            if !selected.contains(&key) {
                continue;
            }
            if !seen.insert(key) || list["type"] != "local" || !list["enabled"].is_boolean() {
                return Err("invalid or ambiguous assigned user list".into());
            }
            if list["enabled"] == true {
                active.insert(key);
            }
        }
        if seen != selected {
            return Err("unknown assigned user list".into());
        }

        let mut by_name: HashMap<String, Vec<Member>> = HashMap::new();
        let mut names = HashSet::new();
        let mut ids = HashSet::new();
        for member in members {
            let Some(list) = member["list_id"].as_i64() else {
                continue;
            };
            if !active.contains(&list) || member["enabled"] != true {
                continue;
            }
            if member.get("admin").is_some_and(|v| v != false)
                || member.get("npm_reset_required").is_some_and(|v| v != false)
                || member.get("force_change").is_some_and(|v| !v.is_boolean())
            {
                continue;
            }
            let name = member["username"]
                .as_str()
                .filter(|n| valid_name(n))
                .ok_or("invalid member name")?;
            let uid = id(&member["id"])?;
            if !ids.insert(uid) || !names.insert((list, name.to_lowercase())) {
                return Err("ambiguous application member".into());
            }
            let Some(hash) = member["password_hash"].as_str().filter(|h| usable(h)) else {
                continue;
            };
            let candidates = by_name.entry(name.into()).or_default();
            if candidates.len() >= 16 {
                return Err("too many application verifiers for one name".into());
            }
            // Keep the verifier even for unavailable second steps. Otherwise a
            // matching, weaker credential on another list could win by default.
            candidates.push(Member {
                id: uid,
                password: Candidate {
                    id: uid,
                    required: login == "gui_totp"
                        || login == "gui" && member["totp_required"] == true,
                    enrolled: member["totp_secret"]
                        .as_str()
                        .is_some_and(|s| !s.is_empty()),
                    forced: member["force_change"] == true,
                    legacy: hash.starts_with("$2"),
                    stamp: crate::management::member::stamp(member),
                },
                hash: hash.to_owned(),
                factor: Factor::for_member(login, member),
            });
        }
        Ok(Self {
            scope,
            login,
            by_name,
            codes: Vec::new(),
        })
    }

    /// Require TLS and an applicable Login decision before calling, including
    /// checking persistent locks before starting costly verification. The
    /// SQLite transaction rechecks those locks before granting. The caller
    /// owns the portal limiter and must invalidate stale policy snapshots
    /// after a failed sign-in that could have created a new lock.
    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        &self,
        authorization: &str,
        verifier: &Verifier,
        limits: &mut FormLimits,
        db: &mut Connection,
        scope: &str,
        peer: IpAddr,
        now: i64,
    ) -> Result<bool> {
        if self.login != "basic" || scope != self.scope || now < 0 {
            return Err("invalid Basic scope or timestamp".into());
        }
        // A missing header is the ordinary browser challenge, not a bad login.
        let Some(decoded) = credentials(authorization) else {
            return Ok(false);
        };
        let (name, password) = decoded.split_once(':').ok_or("invalid Basic credentials")?;
        Ok(matches!(
            self.password(name, password, verifier, limits, db, peer, now, 5, false)?,
            Some(SignIn::Active(_))
        ))
    }

    /// Only call after opening the context-bound encrypted password field.
    /// Only Active can authorize a session. Pending requires verify_otp.
    /// skip_otp must come from the host policy for this exact client IP.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_gui(
        &self,
        name: &str,
        password: &str,
        verifier: &Verifier,
        limits: &mut FormLimits,
        db: &mut Connection,
        scope: &str,
        peer: IpAddr,
        now: i64,
        delay: u64,
        skip_otp: bool,
    ) -> Result<Option<SignIn>> {
        if !matches!(self.login, "gui" | "gui_totp") || scope != self.scope || now < 0 {
            return Err("invalid GUI scope or timestamp".into());
        }
        if !valid_name(name)
            || !(1..=512).contains(&password.len())
            || password.contains(['\0', '\r', '\n'])
        {
            return Ok(None);
        }
        self.password(
            name, password, verifier, limits, db, peer, now, delay, skip_otp,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn password(
        &self,
        name: &str,
        password: &str,
        verifier: &Verifier,
        limits: &mut FormLimits,
        db: &mut Connection,
        peer: IpAddr,
        now: i64,
        delay: u64,
        skip_otp: bool,
    ) -> Result<Option<SignIn>> {
        let scope = &self.scope;
        if limits
            .wait(scope, peer, Some(name), Stage::Password)
            .is_some()
        {
            return Ok(None);
        }
        let mut matching = 0;
        let mut selected = None;
        if let Some(candidates) = self.by_name.get(name) {
            for member in candidates {
                if verifier.matches(Some(&member.hash), password) {
                    matching += 1;
                    selected = Some(member);
                }
            }
        } else {
            // Unknown, disabled and unassigned names all incur a dummy hash.
            verifier.matches(None, password);
        }
        // A successful first factor neither clears persistent failures nor
        // exempts this network from the account budget.
        let selected = selected.filter(|_| matching == 1);
        if let Some(member) = selected {
            match &member.factor {
                Factor::Unavailable => {
                    if self.login != "basic" {
                        limits.record_failure(scope, peer, Some(name), Stage::Password, delay);
                    }
                    return Ok(None);
                }
                Factor::Authenticator(_) if !skip_otp => {
                    return Ok(Some(SignIn::Pending(member.id)));
                }
                _ => (),
            }
        }
        let accepted = self.finish(
            Some(name),
            selected.is_some(),
            Stage::Password,
            limits,
            db,
            peer,
            now,
            delay,
        )?;
        Ok(selected
            .filter(|_| accepted)
            .map(|member| SignIn::Active(member.id)))
    }

    /// The caller consumes a valid, unexpired pending ticket before calling.
    /// Re-resolve the exact member, never accept a submitted account selector.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_otp(
        &self,
        uid: i64,
        name: &str,
        code: &str,
        limits: &mut FormLimits,
        db: &mut Connection,
        scope: &str,
        peer: IpAddr,
        now: i64,
        delay: u64,
    ) -> Result<bool> {
        if !matches!(self.login, "gui" | "gui_totp") || scope != self.scope || now < 0 {
            return Err("invalid verification context".into());
        }
        let Some(Factor::Authenticator(secret)) = self
            .by_name
            .get(name)
            .and_then(|members| members.iter().find(|m| m.id == uid))
            .map(|m| &m.factor)
        else {
            return Ok(false);
        };
        if limits.wait(scope, peer, Some(name), Stage::Otp).is_some() {
            return Ok(false);
        }
        let verified = accept_code(db, secret, code, now)?;
        self.finish(
            Some(name),
            verified,
            Stage::Otp,
            limits,
            db,
            peer,
            now,
            delay,
        )
    }

    pub fn verify_totp(
        &self,
        code: &str,
        limits: &mut FormLimits,
        db: &mut Connection,
        scope: &str,
        peer: IpAddr,
        now: i64,
    ) -> Result<bool> {
        if self.login != "totp" || scope != self.scope || now < 0 {
            return Err("invalid authenticator scope".into());
        }
        if limits.wait(scope, peer, None, Stage::Otp).is_some() {
            return Ok(false);
        }
        // Check all enabled keys. If two produce the same six digits in this
        // time window, a second submission must not consume the other match.
        let mut verified = false;
        for secret in &self.codes {
            verified |= accept_code(db, secret, code, now)?;
        }
        self.finish(None, verified, Stage::Otp, limits, db, peer, now, 5)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn finish(
        &self,
        name: Option<&str>,
        verified: bool,
        stage: Stage,
        limits: &mut FormLimits,
        db: &mut Connection,
        peer: IpAddr,
        now: i64,
        delay: u64,
    ) -> Result<bool> {
        let attempt = record_attempt(
            db,
            &self.scope,
            &peer.to_canonical().to_string(),
            verified,
            false,
            now,
        )?;
        if attempt.accepted {
            if let Some(name) = name {
                limits.remember_success(&self.scope, peer, name);
            }
        } else {
            limits.record_failure(&self.scope, peer, name, stage, delay);
        }
        Ok(attempt.accepted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::OnceLock;

    const SCOPE: &str = "hosts:7";
    const NOW: i64 = 1000;
    fn verifier() -> &'static Verifier {
        static VERIFIER: OnceLock<Verifier> = OnceLock::new();
        VERIFIER.get_or_init(|| Verifier::new().unwrap())
    }
    fn host() -> Value {
        json!({"id":7,"enabled":true,"login":"basic","user_list_ids":[1,2]})
    }
    fn lists() -> [Value; 2] {
        [1, 2].map(|id| json!({"id":id,"type":"local","enabled":true}))
    }
    fn user(id: i64, list: i64, hash: &str) -> Value {
        json!({"username":"alex","enabled":true,"id":id,"list_id":list,"password_hash":hash})
    }
    fn header(text: &str) -> String {
        format!("Basic {}", STANDARD.encode(text.as_bytes()))
    }
    fn database() -> Result<Connection> {
        let db = Connection::open_in_memory()?;
        db.execute_batch("CREATE TABLE records(id INTEGER PRIMARY KEY,kind TEXT NOT NULL,payload TEXT NOT NULL,updated INTEGER NOT NULL);
        CREATE TABLE failed_attempts(scope TEXT NOT NULL,ip TEXT NOT NULL,attempts INTEGER NOT NULL,PRIMARY KEY(scope,ip));")?;
        Ok(db)
    }

    #[test]
    fn header_is_strict_and_keeps_colons_and_unicode_in_passwords() {
        let good = "alex:correct:horse 🍎";
        assert_eq!(
            credentials(&header(good).replace("Basic", "bAsIc")).as_deref(),
            Some(good)
        );
        for value in [
            "",
            "Bearer YTpi",
            "Basic YTpi\r\n",
            "Basic  YTpi",
            "Basic YTpi=",
            "Basic /=+=",
            &format!("Basic {}", STANDARD.encode([b'a', b':', 0xff])),
            &header("alex"),
            &header(":pass"),
            &header("a b:pass"),
            &header("a:"),
            &header("a:\0"),
            &header(&format!("a:{}", "x".repeat(513))),
        ] {
            assert!(credentials(value).is_none());
        }
    }

    #[test]
    fn only_enabled_explicit_application_members_qualify() -> Result<()> {
        let mut h = host();
        let mut l = lists();
        let hash = bcrypt::hash("correct", 4)?;
        let m = user(3, 1, &hash);
        for (field, v) in [
            ("admin", json!(true)),
            ("npm_reset_required", json!(true)),
            ("enabled", json!(false)),
            ("list_id", json!(3)),
            ("list_id", json!("1")),
            ("list_id", Value::Null),
            ("password_hash", json!("invalid")),
        ] {
            let mut row = m.clone();
            row[field] = v;
            assert!(Accounts::compile(&h, &l, &[row])?.by_name.is_empty());
        }
        let management =
            json!({"id":3,"enabled":true,"admin":true,"username":"alex","password_hash":hash});
        assert!(Accounts::compile(&h, &l, &[management])?.by_name.is_empty());
        let mut other = user(4, 1, &hash);
        other["username"] = json!("Alex");
        assert!(Accounts::compile(&h, &l, &[m.clone(), other]).is_err());
        assert!(Accounts::compile(&h, &l, &[m.clone(), user(3, 2, &hash)]).is_err());
        l[0]["enabled"] = json!(false);
        assert!(Accounts::compile(&h, &l, &[m])?.by_name.is_empty());
        l[0]["type"] = json!("retired");
        assert!(Accounts::compile(&h, &l, &[]).is_err());
        assert!(Accounts::compile(&h, &lists()[..1], &[]).is_err());
        for v in [
            json!([]),
            json!([1, 1]),
            json!([0]),
            json!([3]),
            json!(["1"]),
        ] {
            h["user_list_ids"] = v;
            assert!(Accounts::compile(&h, &lists(), &[]).is_err());
        }
        for (field, v) in [
            ("migration_blocked", json!(true)),
            ("login", json!("none")),
            ("enabled", json!(false)),
            ("user_ids", json!([1])),
        ] {
            let mut h = host();
            h[field] = v;
            assert!(Accounts::compile(&h, &lists(), &[]).is_err());
        }
        assert!(!usable(&hash.replace("$04$", "$31$")));
        Ok(())
    }

    #[test]
    fn distinct_legacy_passwords_work_but_duplicate_matches_and_forced_change_do_not() -> Result<()>
    {
        let mut db = database()?;
        let mut limits = FormLimits::default();
        let peer = "192.0.2.1".parse()?;
        let v = verifier();
        let a = bcrypt::hash("secret", 4)?;
        let b = crate::identity::hash_password("distinct:password")?;
        assert!(usable(&b));
        assert!(!usable(&b.replace("m=32768", "m=2147483648")));
        let service = Accounts::compile(&host(), &lists(), &[user(3, 1, &a), user(4, 2, &b)])?;
        for credential in ["alex:secret", "alex:distinct:password"] {
            assert!(service.verify(
                &header(credential),
                v,
                &mut limits,
                &mut db,
                SCOPE,
                peer,
                NOW
            )?);
        }
        let mut changed = user(3, 1, &a);
        changed["force_change"] = json!(true);
        let service = Accounts::compile(&host(), &lists(), &[changed])?;
        assert!(!service.verify(
            &header("alex:secret"),
            v,
            &mut limits,
            &mut db,
            SCOPE,
            peer,
            NOW
        )?);
        let service = Accounts::compile(&host(), &lists(), &[user(3, 1, &a), user(4, 2, &a)])?;
        for scope in ["admin", "streams:7", "hosts:8"] {
            assert!(
                service
                    .verify(
                        &header("alex:secret"),
                        v,
                        &mut limits,
                        &mut db,
                        scope,
                        peer,
                        NOW
                    )
                    .is_err()
            );
        }
        assert!(!service.verify("", v, &mut limits, &mut db, SCOPE, peer, NOW)?);
        assert_eq!(
            db.query_row("SELECT count(*) FROM records", [], |row| row
                .get::<_, i64>(0))?,
            2
        );
        assert!(!service.verify(
            &header("alex:secret"),
            v,
            &mut limits,
            &mut db,
            SCOPE,
            peer,
            NOW
        )?);
        assert_eq!(
            db.query_row("SELECT attempts FROM failed_attempts", [], |row| row
                .get::<_, i64>(0))?,
            1
        );
        assert_eq!(db.query_row("SELECT count(*) FROM records WHERE payload LIKE '%alex%' OR payload LIKE '%secret%'",[],|row|row.get::<_,i64>(0))?,0);
        Ok(())
    }

    #[test]
    fn gui_only_accepts_an_unambiguous_password_without_pending_factors() -> Result<()> {
        let mut h = host();
        let l = lists();
        let hash = bcrypt::hash("secret", 4)?;
        let member = user(3, 1, &hash);
        let mut db = database()?;
        let mut limits = FormLimits::default();
        let peer = [192, 0, 2, 1].into();
        let v = verifier();
        let basic = Accounts::compile(&h, &l, std::slice::from_ref(&member))?;
        assert!(
            basic
                .verify_gui(
                    "alex",
                    "secret",
                    v,
                    &mut limits,
                    &mut db,
                    SCOPE,
                    peer,
                    NOW,
                    5,
                    false
                )
                .is_err()
        );
        for login in ["basic", "totp", "none"] {
            h["login"] = json!(login);
            assert!(Accounts::gui(&h, &l, std::slice::from_ref(&member)).is_err());
        }
        h["login"] = json!("gui");
        let gui = Accounts::gui(&h, &l, std::slice::from_ref(&member))?;
        assert!(
            gui.verify(
                &header("alex:secret"),
                v,
                &mut limits,
                &mut db,
                SCOPE,
                peer,
                NOW
            )
            .is_err()
        );
        assert!(
            gui.verify_gui(
                "alex",
                "secret",
                v,
                &mut limits,
                &mut db,
                "admin",
                peer,
                NOW,
                5,
                false
            )
            .is_err()
        );
        assert_eq!(
            gui.verify_gui(
                "alex",
                "secret",
                v,
                &mut limits,
                &mut db,
                SCOPE,
                peer,
                NOW,
                5,
                false
            )?,
            Some(SignIn::Active(3))
        );
        for (field, value) in [
            ("force_change", json!(true)),
            ("totp_required", json!(true)),
            ("totp_required", json!("false")),
            ("totp_secret", json!("encrypted")),
            ("totp_secret", json!({})),
        ] {
            let mut row = member.clone();
            row[field] = value;
            let gui = Accounts::gui(&h, &l, std::slice::from_ref(&row))?;
            assert_eq!(
                gui.verify_gui(
                    "alex",
                    "secret",
                    v,
                    &mut FormLimits::default(),
                    &mut db,
                    SCOPE,
                    peer,
                    NOW,
                    5,
                    false
                )?,
                None
            );
        }
        assert_eq!(
            db.query_row("SELECT count(*) FROM records", [], |r| r.get::<_, i64>(0))?,
            1
        );
        let mut otp = user(4, 2, &hash);
        otp["totp_required"] = json!(true);
        let gui = Accounts::gui(&h, &l, &[otp, member])?;
        assert_eq!(
            gui.verify_gui(
                "alex",
                "secret",
                v,
                &mut limits,
                &mut db,
                SCOPE,
                peer,
                NOW,
                5,
                false
            )?,
            None
        );
        Ok(())
    }

    #[test]
    fn code_only_ignores_disabled_keys_and_locks_exact_address_after_five_failures() -> Result<()> {
        let mut h = json!({"id":7,"enabled":true,"login":"totp"});
        let mut keys = vec![json!({"enabled":false}); MAX_HOST_KEYS];
        keys[0] = json!({"ysnp_totp_plain":"AAAAAAAAAAAAAAAA"});
        h["totp_keys"] = json!(keys);
        assert!(Accounts::totp(&h).is_ok());
        keys.push(json!({"enabled":false}));
        h["totp_keys"] = json!(keys);
        assert!(Accounts::totp(&h).is_err());
        for keys in [
            json!([]),
            json!([{"enabled":false}]),
            json!([{"secret":"not decrypted"}]),
            json!([{"ysnp_totp_plain":"invalid"}]),
            json!([{"enabled":"false","ysnp_totp_plain":"AAAAAAAAAAAAAAAA"}]),
        ] {
            h["totp_keys"] = keys;
            assert!(Accounts::totp(&h).is_err());
        }
        let key = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        h["totp_keys"] =
            json!([{"enabled":false,"ysnp_totp_plain":key},{"ysnp_totp_plain":"AAAAAAAAAAAAAAAA"}]);
        let accounts = Accounts::totp(&h)?;
        let mut db = database()?;
        db.execute_batch("CREATE TABLE used_codes(key TEXT PRIMARY KEY,at INTEGER NOT NULL)")?;
        let peer: IpAddr = "2001:db8::1".parse()?;
        let now = 1_234_567_890;
        for n in 0..5 {
            // Simulate each attempt once the previous volatile window is over.
            let mut limits = FormLimits::default();
            assert!(!accounts.verify_totp("005924", &mut limits, &mut db, SCOPE, peer, now)?);
            assert_eq!(
                limits.wait(SCOPE, "2001:db8::2".parse()?, None, Stage::Otp),
                Some(5)
            );
            assert!(!accounts.verify_totp("005924", &mut limits, &mut db, SCOPE, peer, now)?);
            assert_eq!(
                db.query_row(
                    "SELECT count(*) FROM records WHERE kind='login_logs'",
                    [],
                    |r| r.get::<_, i64>(0)
                )?,
                n + 1
            );
        }
        assert_eq!(
            db.query_row("SELECT count(*) FROM used_codes", [], |r| r
                .get::<_, i64>(0))?,
            0
        );
        h["totp_keys"] = json!([{"ysnp_totp_plain":key}]);
        let accounts = Accounts::totp(&h)?;
        assert!(!accounts.verify_totp(
            "005924",
            &mut FormLimits::default(),
            &mut db,
            SCOPE,
            peer,
            now
        )?);
        assert_eq!(
            db.query_row(
                "SELECT json_extract(payload,'$.rule') FROM records WHERE kind='locks'",
                [],
                |r| r.get::<_, String>(0)
            )?,
            peer.to_string()
        );
        Ok(())
    }

    #[test]
    fn static_exemption_does_not_authorize_an_incomplete_or_invalid_enrollment() -> Result<()> {
        let mut h = host();
        h["login"] = json!("gui_totp");
        let l = lists();
        let member = user(3, 1, &bcrypt::hash("secret", 4)?);
        let mut db = database()?;
        let peer = [192, 0, 2, 1].into();
        for update in [
            json!({}),
            json!({"totp_secret":"unreadable"}),
            json!({"ysnp_totp_plain": "BAD", "totp_required": true}),
            json!({"ysnp_totp_plain": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "force_change": true}),
        ] {
            let mut row = member.clone();
            row.as_object_mut()
                .unwrap()
                .extend(update.as_object().unwrap().clone());
            let accounts = Accounts::gui(&h, &l, &[row])?;
            assert_eq!(
                accounts.verify_gui(
                    "alex",
                    "secret",
                    verifier(),
                    &mut FormLimits::default(),
                    &mut db,
                    SCOPE,
                    peer,
                    NOW,
                    5,
                    true
                )?,
                None
            );
        }
        assert_eq!(
            db.query_row("SELECT count(*) FROM records", [], |r| r.get::<_, i64>(0))?,
            0
        );
        Ok(())
    }

    #[test]
    fn recent_network_bypasses_only_account_window_and_never_a_persistent_lock() -> Result<()> {
        let mut db = database()?;
        let v = verifier();
        let mut limits = FormLimits::default();
        let ip = "2001:db8:1::1".parse()?;
        let sibling = "2001:db8:1::2".parse()?;
        let service = Accounts::compile(
            &host(),
            &lists(),
            &[user(3, 1, &bcrypt::hash("secret", 4)?)],
        )?;
        let good = header("alex:secret");
        assert!(service.verify(&good, v, &mut limits, &mut db, SCOPE, ip, NOW)?);
        for i in 1..=5 {
            assert!(!service.verify(
                &header("alex:wrong"),
                v,
                &mut limits,
                &mut db,
                SCOPE,
                [192, 0, 2, i].into(),
                NOW
            )?);
        }
        assert!(!service.verify(
            &good,
            v,
            &mut limits,
            &mut db,
            SCOPE,
            [192, 0, 2, 6].into(),
            NOW
        )?);
        assert!(service.verify(&good, v, &mut limits, &mut db, SCOPE, sibling, NOW)?);
        for _ in 0..5 {
            // Simulate volatile state reset after each recorded failure.
            assert!(!service.verify(
                &header("alex:wrong"),
                v,
                &mut FormLimits::default(),
                &mut db,
                SCOPE,
                ip,
                NOW
            )?);
        }
        assert!(!service.verify(&good, v, &mut limits, &mut db, SCOPE, ip, NOW)?);
        // Current cooldown covers this /64, but only the exact address is locked.
        assert!(!service.verify(&good, v, &mut limits, &mut db, SCOPE, sibling, NOW)?);
        assert!(service.verify(
            &good,
            v,
            &mut FormLimits::default(),
            &mut db,
            SCOPE,
            sibling,
            NOW
        )?);
        assert_eq!(
            db.query_row(
                "SELECT json_extract(payload,'$.rule') FROM records WHERE kind='locks'",
                [],
                |row| row.get::<_, String>(0)
            )?,
            ip.to_string()
        );
        assert!(!service.verify(
            &header("unknown:anything"),
            v,
            &mut limits,
            &mut db,
            SCOPE,
            [203, 0, 113, 1].into(),
            NOW
        )?);
        assert_eq!(
            db.query_row(
                "SELECT attempts FROM failed_attempts WHERE ip='203.0.113.1'",
                [],
                |row| row.get::<_, i64>(0)
            )?,
            1
        );
        Ok(())
    }
}

// The managed gateway can perform pending actions against the installation.
// Preview readers continue to refuse any account that needs a write.
impl Accounts {
    pub fn candidate(&self, uid: i64, name: &str) -> Option<Candidate> {
        Some(
            self.by_name
                .get(name)?
                .iter()
                .find(|m| m.id == uid)?
                .password
                .clone(),
        )
    }
    pub fn select(&self, name: &str, password: &str, skip_otp: bool) -> Result<Option<Candidate>> {
        if !valid_name(name)
            || !(1..=512).contains(&password.len())
            || password.contains(['\0', '\r', '\n'])
        {
            return Ok(None);
        }
        let verifier = Verifier::new()?;
        let Some(members) = self.by_name.get(name) else {
            verifier.matches(None, password);
            return Ok(None);
        };
        let mut matches: Vec<_> = members
            .iter()
            .filter(|m| verifier.matches(Some(&m.hash), password))
            .map(|m| m.password.clone())
            .collect();
        // Keep the strongest common requirement if imported, equally valid
        // passwords match more than one explicit list. Conflicts fail closed.
        let otp = !skip_otp && matches.iter().any(|m| m.required);
        let change = matches.iter().any(|m| m.forced);
        matches.retain(|m| (!otp || m.required) && (!change || m.forced));
        matches.sort_by_key(|m| !m.enrolled);
        Ok(matches.into_iter().next())
    }
    // Never fall back to a second, less restrictive list with the same
    // username when one of the credentials has an unknown state.
    pub fn suspend(&mut self, uid: i64, name: &str) {
        if self.candidate(uid, name).is_some() {
            self.by_name.remove(name);
        }
    }
    pub fn refresh(&mut self, uid: i64, name: &str, update: &Value) -> Result<()> {
        if let Some(member) = self
            .by_name
            .get_mut(name)
            .and_then(|ms| ms.iter_mut().find(|m| m.id == uid))
        {
            member.hash = update["hash"]
                .as_str()
                .filter(|v| usable(v))
                .ok_or("invalid verifier")?
                .into();
            let candidate = &mut member.password;
            candidate.stamp = update["stamp"]
                .as_str()
                .filter(|s| crate::management::account::valid_digest(s))
                .ok_or("invalid member revision")?
                .into();
            candidate.legacy = member.hash.starts_with("$2");
            candidate.forced = update["forced"].as_bool().ok_or("missing change status")?;
            candidate.enrolled |= update["enrolled"] == true;
        }
        Ok(())
    }
}

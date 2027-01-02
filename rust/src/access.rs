//! Static network policy for a single scope and one coherent records snapshot.
//! Recompile on any change to the selected resource, settings, lists or locks.
//! A compilation error must disable access, never retain an older grant. There
//! is no DNS, HTTP or database work on the request path.

use crate::{Result, feeds, throttle::network};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::Value;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

const MAX_LISTS: usize = 4096;
const MAX_DEPTH: usize = 32; // edges below each assigned list
const MAX_REFERENCES: usize = 65_536; // per selection, including its roots
const MAX_ENTRIES: usize = 65_536; // per selection, each leaf counted once
const MAX_LOCKS: usize = 65_536;
// Anonymous clients create automatic locks. Keep them well below the record
// limit, so they can never stop a sign-in, a policy load or a restart. Half
// of MAX_LOCKS stays available for rules from administrators.
const MAX_AUTOMATIC: usize = 32_768;
const MAX_AUTOMATIC_SCOPE: usize = 8_192;
// Lock the whole IPv6 /64 once this many of its addresses are locked.
const NETWORK_LOCKS: usize = 16;
const MAX_EXPIRING: usize = 4096;
const MAX_HOPS: usize = 64;

pub fn address(input: &str) -> Result<IpAddr> {
    Ok(input.parse::<IpAddr>()?.to_canonical())
}

/// For quotas and automatic locks on repeatedly abused IPv6 networks only.
/// Never collapse IPv6 ACL, grant or audit addresses.
pub fn rate_address(input: &str) -> Result<String> {
    Ok(match address(input)? {
        IpAddr::V4(v) => v.to_string(),
        IpAddr::V6(v) => format!(
            "{}/64",
            Ipv6Addr::from_bits(v.to_bits() & (u128::MAX << 64))
        ),
    })
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Range(pub(crate) IpAddr, pub(crate) IpAddr);

impl Range {
    pub(crate) fn parse(rule: &str) -> Result<Self> {
        if rule.len() > 91 {
            return Err("invalid network rule length".into());
        }
        if let Some((a, b)) = rule.split_once('-') {
            let (a, b) = (address(a)?, address(b)?);
            if a.is_ipv4() != b.is_ipv4() || a > b {
                return Err("invalid IP range".into());
            }
            return Ok(Self(a, b));
        }
        if let Some((base, prefix)) = rule.split_once('/') {
            if !(1..=3).contains(&prefix.len()) || !prefix.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid CIDR prefix".into());
            }
            let n = prefix.parse::<u32>()?;
            return match base.parse::<IpAddr>()? {
                IpAddr::V4(v) if n <= 32 => {
                    let mask = u32::MAX.checked_shl(32 - n).unwrap_or(0);
                    Ok(Self(
                        Ipv4Addr::from_bits(v.to_bits() & mask).into(),
                        Ipv4Addr::from_bits(v.to_bits() | !mask).into(),
                    ))
                }
                IpAddr::V6(v) if n <= 128 && v.to_ipv4_mapped().is_none() => {
                    let mask = u128::MAX.checked_shl(128 - n).unwrap_or(0);
                    Ok(Self(
                        Ipv6Addr::from_bits(v.to_bits() & mask).into(),
                        Ipv6Addr::from_bits(v.to_bits() | !mask).into(),
                    ))
                }
                _ => Err("invalid CIDR or IPv4-mapped prefix".into()),
            };
        }
        let ip = address(rule)?;
        Ok(Self(ip, ip))
    }

    fn adjacent_end(&self) -> IpAddr {
        match self.1 {
            IpAddr::V4(v) => Ipv4Addr::from_bits(v.to_bits().saturating_add(1)).into(),
            IpAddr::V6(v) => Ipv6Addr::from_bits(v.to_bits().saturating_add(1)).into(),
        }
    }

    // Both inputs are compact, sorted and inclusive. Keep a covering range
    // for the next input interval when it straddles both. IPv4 and IPv6
    // occupy separate parts of the IpAddr ordering.
    fn excluding(ranges: &[Self], mut higher: &[Self]) -> Vec<Self> {
        let mut result = Vec::new();
        'range: for &Self(mut start, end) in ranges {
            while let Some((cut, rest)) = higher.split_first() {
                if cut.0 > end {
                    break;
                }
                if cut.1 >= start {
                    if cut.0 > start {
                        let before = match cut.0 {
                            IpAddr::V4(v) => Ipv4Addr::from_bits(v.to_bits() - 1).into(),
                            IpAddr::V6(v) => Ipv6Addr::from_bits(v.to_bits() - 1).into(),
                        };
                        result.push(Self(start, before));
                    }
                    if cut.1 >= end {
                        continue 'range;
                    }
                    start = cut.adjacent_end();
                }
                higher = rest;
            }
            result.push(Self(start, end));
        }
        result
    }

    fn contains(&self, ip: IpAddr) -> bool {
        self.0 <= ip && ip <= self.1
    }
}

/// Disjoint sorted intervals. A lookup needs no allocations or rule parsing.
#[derive(Default)]
pub struct Ranges(pub(crate) Vec<Range>, Vec<String>, Vec<String>);
impl Ranges {
    pub fn new<'a>(rules: impl IntoIterator<Item = &'a str>) -> Result<Self> {
        let mut result = Self::default();
        for rule in rules {
            result.push(rule)?;
        }
        Ok(result.compact())
    }

    fn push(&mut self, rule: &str) -> Result<()> {
        if self.0.len() >= MAX_ENTRIES {
            return Err("network entry limit exceeded".into());
        }
        self.0.push(Range::parse(rule)?);
        Ok(())
    }

    pub(crate) fn compact(mut self) -> Self {
        self.0.sort_unstable();
        self.0.dedup_by(|next, prev| {
            if next.0 <= prev.adjacent_end() {
                prev.1 = prev.1.max(next.1);
                true
            } else {
                false
            }
        });
        self.0.shrink_to_fit();
        self
    }

    fn dns(&mut self, rule: &str) {
        self.1.push(format!("dns:{}", rule.to_ascii_lowercase()));
    }
    fn matches(&self, ip: IpAddr, now: i64) -> std::result::Result<bool, Reason> {
        self.match_sources(ip, now, false)
    }
    fn match_sources(
        &self,
        ip: IpAddr,
        now: i64,
        permission: bool,
    ) -> std::result::Result<bool, Reason> {
        let mut matched = self.contains(ip);
        for key in &self.1 {
            let dns = key.starts_with("dns:");
            if matched && (permission || !dns) {
                continue;
            }
            match feeds::lookup(key, ip, now) {
                Ok(found) => matched |= found,
                Err(_) if dns && permission => (),
                Err(_) => return Err(Reason::SourceUnavailable),
            }
        }
        if matched {
            return Ok(true);
        }
        if !self.2.is_empty() {
            let code = feeds::country(ip).map_err(|_| Reason::SourceUnavailable)?;
            return Ok(code.is_some_and(|c| self.2.contains(&c)));
        }
        Ok(false)
    }
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        let pos = self.0.partition_point(|r| r.1 < ip);
        self.0.get(pos).is_some_and(|r| r.0 <= ip)
    }
}

fn id(value: &Value) -> Result<u64> {
    value
        .as_u64()
        .filter(|v| (1..=i64::MAX as u64).contains(v))
        .ok_or_else(|| "invalid record ID".into())
}

fn array<'a>(row: &'a Value, key: &str) -> Result<&'a [Value]> {
    match row.get(key) {
        None => Ok(&[]),
        Some(Value::Array(items)) => Ok(items),
        _ => Err("invalid network policy array".into()),
    }
}

fn flag(row: &Value, key: &str, default: bool) -> Result<bool> {
    match row.get(key) {
        None => Ok(default),
        Some(Value::Bool(value)) => Ok(*value),
        _ => Err("invalid network policy flag".into()),
    }
}

fn choice<'a>(row: &'a Value, key: &str, default: &'a str) -> Result<&'a str> {
    match row.get(key) {
        None => Ok(default),
        Some(Value::String(value)) => Ok(value),
        _ => Err("invalid network policy value".into()),
    }
}

struct Lists<'a>(HashMap<u64, &'a Value>, bool);
impl<'a> Lists<'a> {
    fn new(rows: &'a [Value]) -> Result<Self> {
        if rows.len() > MAX_LISTS {
            return Err("list count limit exceeded".into());
        }
        let mut by_id = HashMap::with_capacity(rows.len());
        for row in rows {
            if by_id.insert(id(&row["id"])?, row).is_some() {
                return Err("duplicate list ID".into());
            }
        }
        Ok(Self(by_id, false))
    }

    fn select(&self, roots: &[Value], direct_only: bool) -> Result<Ranges> {
        let mut selection = Selection {
            ranges: Ranges::default(),
            visited: HashMap::new(),
            remaining: MAX_REFERENCES,
            direct_only,
        };
        selection.walk(self, roots, 0)?;
        Ok(selection.ranges.compact())
    }
}

struct Selection {
    ranges: Ranges,
    // None marks the active path. Remember the entire subtree height so a
    // previously visited node cannot evade the depth limit via a deeper path.
    visited: HashMap<u64, Option<usize>>,
    remaining: usize,
    direct_only: bool,
}
impl Selection {
    fn walk(&mut self, lists: &Lists<'_>, ids: &[Value], depth: usize) -> Result<usize> {
        self.remaining = self
            .remaining
            .checked_sub(ids.len())
            .ok_or("list reference limit exceeded")?;
        let mut max_height = 0;
        for value in ids {
            let key = id(value)?;
            if depth > MAX_DEPTH {
                return Err("excessive list nesting".into());
            }
            let height = match self.visited.get(&key) {
                Some(None) => return Err("combined list cycle".into()),
                Some(Some(height)) => *height,
                None => {
                    self.visited.insert(key, None);
                    let row = lists.0.get(&key).ok_or("missing network list")?;
                    let kind = row["type"].as_str().ok_or("invalid list type")?;
                    if self.direct_only && !matches!(kind, "ip" | "network") {
                        return Err("static IP or network list required".into());
                    }
                    let h = if !flag(row, "enabled", true)? {
                        0
                    } else {
                        if row["name"].as_str().is_none_or(|v| v.trim().is_empty()) {
                            return Err("missing network list name".into());
                        }
                        match kind {
                            "ip" | "network" | "mixed" | "dns" => {
                                if kind == "dns" && !lists.1 {
                                    return Err("DNS sources unavailable".into());
                                }
                                for entry in
                                    row["entries"].as_array().ok_or("missing list entries")?
                                {
                                    let rule = entry.as_str().ok_or("invalid network entry")?;
                                    if kind == "ip" && rule.contains(['-', '/']) {
                                        return Err("expected a single IP".into());
                                    }
                                    if lists.1
                                        && matches!(kind, "mixed" | "dns")
                                        && feeds::name(rule)
                                    {
                                        self.ranges.dns(rule)
                                    } else if kind == "dns" {
                                        return Err("invalid DNS rule".into());
                                    } else {
                                        self.ranges.push(rule)?;
                                    }
                                }
                                0
                            }
                            "country" if lists.1 => {
                                for code in
                                    row["entries"].as_array().ok_or("missing country codes")?
                                {
                                    let v = code
                                        .as_str()
                                        .filter(|v| {
                                            v.len() == 2
                                                && v.bytes().all(|b| b.is_ascii_alphabetic())
                                        })
                                        .ok_or("invalid country")?;
                                    self.ranges.2.push(v.to_ascii_uppercase())
                                }
                                0
                            }
                            "feed" if lists.1 => {
                                self.ranges.1.push(feeds::reference(row)?);
                                0
                            }
                            "combined" => {
                                let children =
                                    row["list_ids"].as_array().ok_or("missing child IDs")?;
                                self.walk(lists, children, depth + 1)?
                            }
                            _ => return Err("unsupported or unavailable network source".into()),
                        }
                    };
                    self.visited.insert(key, Some(h));
                    h
                }
            };
            if height + depth > MAX_DEPTH {
                return Err("excessive list nesting".into());
            }
            max_height = max_height.max(1 + height);
        }
        Ok(max_height)
    }
}

fn scope_id(scope: &str) -> Result<Option<u64>> {
    if matches!(scope, "global" | "admin") {
        return Ok(None);
    }
    let raw = scope
        .strip_prefix("hosts:")
        .or_else(|| scope.strip_prefix("streams:"))
        .ok_or("unknown lock scope")?;
    if raw.starts_with('0') || !raw.bytes().all(|c| c.is_ascii_digit()) {
        return Err("invalid lock scope ID".into());
    }
    Ok(Some(raw.parse::<i64>()? as u64))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Lock {
    Soft,
    Hard,
    White,
}

#[derive(Default)]
struct Locks {
    // All persistent locks (including automatic soft locks) use binary search.
    soft: Ranges,
    hard: Ranges,
    white: Ranges,
    timed: Vec<TimedLock>,
    last_expiry: i64,
    hosts: Vec<(i64, Lock, String)>,
}

struct TimedLock {
    range: Range,
    kind: Lock,
    expires: i64,
    // Largest end address at or before this entry in start-address order.
    max_end: IpAddr,
}

fn lock_fields(row: &Value) -> Result<(Lock, i64, &str)> {
    let kind = match row["type"].as_str() {
        Some("white") => Lock::White,
        Some("hard") => Lock::Hard,
        Some("soft") => Lock::Soft,
        _ => return Err("unknown lock type".into()),
    };
    let rule = row["rule"].as_str().ok_or("missing lock rule")?;
    let expires = match row.get("expires_at") {
        None | Some(Value::Null) => 0,
        Some(v) => v.as_i64().ok_or("invalid lock expiry")?.max(0),
    };
    Ok((kind, expires, rule))
}

impl Locks {
    fn compile(rows: &[&Value], sources: bool) -> Result<Self> {
        let mut result = Self::default();
        for row in rows {
            let (kind, expires, rule) = lock_fields(row)?;
            if sources && feeds::name(rule) {
                result
                    .hosts
                    .push((expires, kind, format!("dns:{}", rule.to_ascii_lowercase())));
            } else if expires == 0 {
                match kind {
                    Lock::Soft => &mut result.soft,
                    Lock::Hard => &mut result.hard,
                    Lock::White => &mut result.white,
                }
                .push(rule)?;
            } else {
                if result.timed.len() >= MAX_EXPIRING {
                    return Err("expiring lock count limit exceeded".into());
                }
                let range = Range::parse(rule)?;
                result.last_expiry = result.last_expiry.max(expires);
                result.timed.push(TimedLock {
                    range,
                    kind,
                    expires,
                    max_end: range.1,
                });
            }
        }
        result.soft = result.soft.compact();
        result.hard = result.hard.compact();
        result.white = result.white.compact();
        result.timed.sort_unstable_by_key(|entry| entry.range);
        for i in 1..result.timed.len() {
            result.timed[i].max_end = result.timed[i].range.1.max(result.timed[i - 1].max_end);
        }
        Ok(result)
    }

    fn get(&self, ip: IpAddr, now: i64) -> std::result::Result<Option<Lock>, Reason> {
        let mut dynamic = None;
        for (end, kind, key) in &self.hosts {
            if (*end == 0 || *end > now) && lock_matches(*kind, key, ip, now)? {
                dynamic = dynamic.max(Some(*kind));
            }
        }
        let fixed = if self.white.contains(ip) {
            return Ok(Some(Lock::White));
        } else if self.hard.contains(ip) {
            Some(Lock::Hard)
        } else if self.soft.contains(ip) {
            Some(Lock::Soft)
        } else {
            None
        };
        let fixed = dynamic.max(fixed);
        if self.last_expiry <= now || fixed == Some(Lock::White) {
            return Ok(fixed);
        }
        let end = self.timed.partition_point(|entry| entry.range.0 <= ip);
        Ok(self.timed[..end]
            .iter()
            .rev()
            .take_while(|entry| entry.max_end >= ip)
            .filter(|entry| entry.expires > now && entry.range.1 >= ip)
            .map(|entry| entry.kind)
            .max()
            .max(fixed))
    }
}

fn lock_matches(kind: Lock, key: &str, ip: IpAddr, now: i64) -> std::result::Result<bool, Reason> {
    match feeds::lookup(key, ip, now) {
        Ok(found) => Ok(found),
        Err(_) if kind == Lock::White => Ok(false),
        Err(_) => Err(Reason::SourceUnavailable),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    InvalidRule,
    SourceUnavailable,
    ImportPending,
    Disabled,
    GlobalBlock,
    MetricsNetwork,
    CloudflareRequired,
    HardLock,
    DenyList,
    DefaultDeny,
}

/// Network decision only. Login requires a separate application identity or
/// a live stream grant. Allow for the admin scope still requires staff auth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Login,
    Deny(Reason),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Login {
    None,
    Totp,
    Credentials,
}

/// Outcome after the lock state was rechecked under the SQLite write lock.
/// On a new lock, the caller must discard cached policies for the scope
/// and notify the stream relay after commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attempt {
    pub accepted: bool,
    pub new_soft_lock: bool,
}

fn append_record(tx: &Connection, kind: &str, data: Value, now: i64) -> Result<()> {
    if crate::logbook::victoria::volatile(tx, kind, &data)? {
        return Ok(());
    }
    tx.execute(
        "INSERT INTO records(kind,payload,updated) VALUES(?1,'{}',?2)",
        params![kind, now],
    )?;
    let id = tx.last_insert_rowid();
    if tx.execute(
        "UPDATE records SET payload=json_set(?1,'$.id',id) WHERE id=?2 AND kind=?3",
        params![serde_json::to_string(&data)?, id, kind],
    )? != 1
    {
        return Err("could not save login decision".into());
    }
    Ok(())
}

/// Record one completed credential check. Do not call for a rate-limited
/// retry, an existing session, or an IP-only grant. Never pass a password or
/// a token. The result is a final veto, not a substitute for authorization.
/// The writable gateway database must already contain the Ruby tables.
pub fn record_attempt(
    db: &mut Connection,
    scope: &str,
    ip: &str,
    verified: bool,
    setup: bool,
    now: i64,
) -> Result<Attempt> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let result = record_in(&tx, scope, ip, verified, setup, now)?;
    tx.commit()?;
    Ok(result)
}
fn automatic_locks(tx: &Connection) -> Result<usize> {
    Ok(tx
        .prepare_cached(
            "SELECT count(*) FROM records WHERE kind='locks'
             AND json_type(payload,'$.automatic')='true'",
        )?
        .query_row([], |row| row.get(0))?)
}
pub fn record_in(
    tx: &Connection,
    scope: &str,
    ip: &str,
    verified: bool,
    setup: bool,
    now: i64,
) -> Result<Attempt> {
    if scope == "global" || now < 0 || (setup && scope != "admin") {
        return Err("invalid sign-in context".into());
    }
    scope_id(scope)?;
    let visitor = address(ip)?;
    let exact = visitor.to_string();
    // Load only applicable locks. This uses the legacy locks_by_scope index
    // and cannot race another success, failed attempt or administrator edit.
    let mut automatic = 0;
    let mut siblings = Vec::new();
    let state = {
        let mut query = tx.prepare_cached(
            "SELECT id,payload FROM records WHERE kind='locks'
             AND json_extract(payload,'$.scope') IN ('global',?1) LIMIT ?2",
        )?;
        let mut rows = query.query(params![scope, (MAX_LOCKS + 1) as i64])?;
        let mut state = None;
        let mut count = 0;
        while let Some(row) = rows.next()? {
            count += 1;
            if count > MAX_LOCKS {
                return Err("lock count limit exceeded".into());
            }
            let value: Value = serde_json::from_str(row.get_ref(1)?.as_str()?)?;
            let (kind, expiry, rule) = lock_fields(&value)?;
            if value["automatic"] == true && value["scope"] == scope {
                automatic += 1;
                if kind == Lock::Soft
                    && expiry == 0
                    && visitor.is_ipv6()
                    && address(rule).is_ok_and(|ip| network(ip) == network(visitor))
                {
                    siblings.push(row.get::<_, i64>(0)?);
                }
            }
            if (expiry == 0 || expiry > now)
                && if feeds::name(rule) {
                    lock_matches(
                        kind,
                        &format!("dns:{}", rule.to_ascii_lowercase()),
                        visitor,
                        now,
                    )
                    .map_err(|_| "lock source unavailable")?
                } else {
                    Range::parse(rule)?.contains(visitor)
                }
            {
                state = state.max(Some(kind));
            }
        }
        state
    };
    let accepted = verified && !matches!(state, Some(Lock::Hard | Lock::Soft));
    let mut new_soft_lock = false;
    if accepted {
        tx.execute(
            "DELETE FROM failed_attempts WHERE scope=?1 AND ip=?2",
            params![scope, exact],
        )?;
    } else if state.is_none() {
        let previous = tx
            .query_row(
                "SELECT attempts FROM failed_attempts WHERE scope=?1 AND ip=?2",
                params![scope, exact],
                |row| row.get::<_, u64>(0),
            )
            .optional()?
            .unwrap_or(0);
        if previous >= 4 {
            // Existing locks never expire or make room for newer ones. At the
            // limit only replace addresses by their network. Otherwise keep
            // the failure count, so the next failure can lock once released.
            let full = automatic >= MAX_AUTOMATIC_SCOPE || automatic_locks(tx)? >= MAX_AUTOMATIC;
            let widen = siblings.len() + 1 >= NETWORK_LOCKS || full && !siblings.is_empty();
            if widen || !full {
                let rule = if widen {
                    let mut delete =
                        tx.prepare_cached("DELETE FROM records WHERE kind='locks' AND id=?1")?;
                    for id in siblings {
                        delete.execute([id])?;
                    }
                    rate_address(&exact)?
                } else {
                    exact.clone()
                };
                tx.execute(
                    "DELETE FROM failed_attempts WHERE scope=?1 AND ip=?2",
                    params![scope, exact],
                )?;
                append_record(
                    tx,
                    "locks",
                    serde_json::json!({"scope":scope, "type":"soft", "rule":rule, "automatic":true, "at":now}),
                    now,
                )?;
                new_soft_lock = true;
            } else {
                eprintln!("Automatic lock limit reached. Review the sign-in locks.");
            }
        } else {
            tx.execute(
                "INSERT INTO failed_attempts(scope,ip,attempts) VALUES(?1,?2,?3)
                 ON CONFLICT(scope,ip) DO UPDATE SET attempts=excluded.attempts",
                params![scope, exact, previous + 1],
            )?;
        }
    }
    if state != Some(Lock::Hard) {
        append_record(
            &tx,
            "login_logs",
            serde_json::json!({"scope":scope, "ip":exact, "success":accepted, "setup":setup, "at":now}),
            now,
        )?;
    }
    Ok(Attempt {
        accepted,
        new_soft_lock,
    })
}
struct Resource {
    pending: bool,
    enabled: bool,
    cloudflare_only: bool,
    default_allow: bool,
    conflict_allow: bool,
    either: bool,
    login: Login,
    allow: Ranges,
    deny: Ranges,
    bypass: Ranges,
    otp: Ranges,
}

impl Resource {
    fn compile(row: &Value, scope: u64, lists: &Lists<'_>) -> Result<Self> {
        if !row.is_object() || (row.get("id").is_some() && id(&row["id"])? != scope) {
            return Err("resource and scope do not match".into());
        }
        let login = match choice(row, "login", "none")? {
            "none" => Login::None,
            "totp" => Login::Totp,
            "gui" | "gui_totp" | "basic" => Login::Credentials,
            _ => return Err("unknown login method".into()),
        };
        let either = match choice(row, "logic", "and")? {
            "and" => false,
            "or" => true,
            _ => return Err("unknown login logic".into()),
        };
        let is_allow = |key, default| -> Result<bool> {
            match choice(row, key, default)? {
                "allow" => Ok(true),
                "deny" => Ok(false),
                _ => Err("unknown access rule".into()),
            }
        };
        // One broken exemption invalidates the entire selection. Keep the
        // factor required, including if another selected list would match.
        let otp = array(row, "otp_bypass_ids")
            .and_then(|ids| lists.select(ids, true))
            .unwrap_or_default();
        Ok(Self {
            pending: flag(row, "migration_blocked", false)?,
            enabled: flag(row, "enabled", true)?,
            cloudflare_only: flag(row, "cloudflare_only", false)?,
            default_allow: is_allow("default_rule", "allow")?,
            conflict_allow: is_allow("conflict", "deny")?,
            either,
            login,
            allow: lists.select(array(row, "allow_ids")?, false)?,
            deny: lists.select(array(row, "deny_ids")?, false)?,
            bypass: lists.select(array(row, "bypass_ids")?, false)?,
            otp,
        })
    }

    fn list_decision(&self, allow: bool, deny: bool) -> Decision {
        let permitted = match (allow, deny) {
            (true, true) => self.conflict_allow,
            (false, false) => self.default_allow,
            (yes, _) => yes,
        };
        if !permitted {
            return if self.either && self.login != Login::None {
                Decision::Login
            } else if deny {
                Decision::Deny(Reason::DenyList)
            } else {
                Decision::Deny(Reason::DefaultDeny)
            };
        }
        Decision::Allow
    }

    fn decide(&self, ip: IpAddr, lock: Option<Lock>, now: i64) -> Decision {
        let (Ok(allow), Ok(deny)) = (
            self.allow.match_sources(ip, now, true),
            self.deny.matches(ip, now),
        ) else {
            return Decision::Deny(Reason::SourceUnavailable);
        };
        let decision = self.list_decision(allow, deny);
        if decision != Decision::Allow {
            return decision;
        }
        if self.login == Login::None
            || self.either
            || match self.bypass.match_sources(ip, now, true) {
                Ok(v) => v,
                Err(e) => return Decision::Deny(e),
            }
            || (self.login == Login::Totp && lock != Some(Lock::Soft) && self.otp.contains(ip))
        {
            Decision::Allow
        } else {
            Decision::Login
        }
    }
}

pub struct Authorization {
    pub ip: IpAddr,
    pub decision: Decision,
    pub white: bool,
    pub credentials: bool,
    pub skip_otp: bool,
}

struct Common {
    sources: bool,
    global_filter: bool,
    trusted: Ranges,
    global: Ranges,
    metrics: Option<Ranges>,
    locks: Option<Box<Locks>>,
}

pub struct Policy {
    common: Arc<Common>,
    scoped: Option<Box<Locks>>,
    resource: Option<Resource>,
}

/// Build multiple policies from one immutable snapshot. The index borrows
/// records only during compilation. Each policy owns its resource rules
/// and shares the same parsed global lists, proxies and locks.
pub struct PolicyCompiler<'a> {
    common: Arc<Common>,
    lists: Lists<'a>,
    scoped: HashMap<&'a str, Vec<&'a Value>>,
}

impl<'a> PolicyCompiler<'a> {
    pub fn new(
        settings: &Value,
        lists: &'a [Value],
        locks: &'a [Value],
        sources: bool,
    ) -> Result<Self> {
        if !settings.is_object() {
            return Err("missing network settings".into());
        }
        let mut lists = Lists::new(lists)?;
        lists.1 = sources;
        if locks.len() > MAX_LOCKS {
            return Err("lock count limit exceeded".into());
        }
        let mut scoped = HashMap::<_, Vec<_>>::new();
        for row in locks {
            let target = row["scope"].as_str().ok_or("missing lock scope")?;
            scope_id(target)?;
            scoped.entry(target).or_default().push(row);
        }
        let global = scoped.remove("global").unwrap_or_default();
        let mut trusted = Ranges::default();
        for entry in array(settings, "trusted_proxies")? {
            let rule = entry.as_str().ok_or("invalid trusted proxy")?;
            if sources && feeds::name(rule) {
                trusted.1.push(feeds::proxy_key(rule))
            } else {
                trusted.push(rule)?
            }
        }
        let metrics = match array(settings, "metrics_allow_ids") {
            Ok([]) => None,
            // A missing/unusable selection must never open the metrics port.
            Ok(ids) => Some(lists.select(ids, true).unwrap_or_default()),
            Err(_) => Some(Ranges::default()),
        };
        let global_ids = array(settings, "global_ids")?;
        let common = Arc::new(Common {
            sources,
            global_filter: !global_ids.is_empty() || global.iter().any(|r| r["type"] == "hard"),
            trusted: trusted.compact(),
            global: lists.select(global_ids, false)?,
            metrics,
            locks: if global.is_empty() {
                None
            } else {
                Some(Box::new(Locks::compile(&global, sources)?))
            },
        });
        Ok(Self {
            common,
            lists,
            scoped,
        })
    }

    pub fn policy(&self, resource: Option<&Value>, scope: &str) -> Result<Policy> {
        let resource = match (scope_id(scope)?, resource) {
            (None, None) => None,
            (Some(id), Some(row)) => Some(Resource::compile(row, id, &self.lists)?),
            _ => return Err("missing or unexpected resource for scope".into()),
        };
        let scoped = if let Some(rows) = self.scoped.get(scope) {
            let locks = Locks::compile(rows, self.common.sources)?;
            let shared = self.common.locks.as_ref().map_or(0, |l| l.timed.len());
            if shared + locks.timed.len() > MAX_EXPIRING {
                return Err("expiring lock count limit exceeded".into());
            }
            Some(Box::new(locks))
        } else {
            None
        };
        Ok(Policy {
            common: self.common.clone(),
            scoped,
            resource,
        })
    }
}

/// A projection of the already validated policy. No caller reinterprets
/// list JSON, inheritance, disabled children, defaults or conflict rules.
pub(crate) struct NetworkPolicy<'a> {
    pub sets: [NetworkSet<'a>; 3],
    resource: &'a Resource,
}

pub(crate) struct NetworkSet<'a> {
    pub ranges: Cow<'a, [Range]>,
    pub names: Vec<&'a str>,
}

impl NetworkPolicy<'_> {
    // When allow wins, a shared name may be projected into the allow
    // set. A positive match must still require every deny source to be live.
    pub fn requires_freshness(&self, key: &str) -> bool {
        self.resource.conflict_allow && self.resource.deny.1.iter().any(|k| k == key)
    }

    pub fn decide(&self, global: bool, allow: bool, deny: bool) -> Decision {
        if global {
            Decision::Deny(Reason::GlobalBlock)
        } else {
            self.resource.list_decision(allow, deny)
        }
    }
}

impl Policy {
    pub(crate) fn network_policy(&self, max_names: usize) -> Option<NetworkPolicy<'_>> {
        let r = self.resource.as_ref()?;
        let common = &self.common;
        if r.pending
            || !r.enabled
            || r.cloudflare_only
            || r.login != Login::None
            || self.scoped.is_some()
            || common.locks.is_some()
            || !common.trusted.0.is_empty()
            || !common.trusted.1.is_empty()
        {
            return None;
        }
        let sets = [&common.global, &r.allow, &r.deny];
        if sets.iter().all(|s| s.0.is_empty() && s.1.is_empty())
            || sets
                .iter()
                .any(|s| !s.2.is_empty() || s.1.iter().any(|k| !k.starts_with("dns:")))
        {
            return None;
        }
        // Resolve overlaps only in this route's projection. Never edit a
        // shared list or fold a DNS name into its current numeric answer.
        // The global block always wins, then this route's conflict rule.
        let order = if r.conflict_allow {
            [0, 1, 2]
        } else {
            [0, 2, 1]
        };
        let mut projected = sets.map(|s| NetworkSet {
            ranges: Cow::Borrowed(s.0.as_slice()),
            names: Vec::new(),
        });
        let mut names = HashSet::new();
        for (pos, &index) in order.iter().enumerate() {
            let set = &mut projected[index];
            for &higher in &order[..pos] {
                if !set.ranges.is_empty() && !sets[higher].0.is_empty() {
                    set.ranges = Cow::Owned(Range::excluding(&set.ranges, &sets[higher].0));
                }
            }
            for key in &sets[index].1 {
                if names.insert(key) {
                    if names.len() > max_names {
                        return None;
                    }
                    set.names.push(key);
                }
            }
        }
        Some(NetworkPolicy {
            sets: projected,
            resource: r,
        })
    }

    /// Scope is admin/global without a resource, hosts:ID or streams:ID
    /// with a resource. Pass all list records and at least global and scope
    /// lock records. The caller must handle Err as an access refusal.
    pub fn compile(
        settings: &Value,
        resource: Option<&Value>,
        scope: &str,
        lists: &[Value],
        locks: &[Value],
    ) -> Result<Self> {
        PolicyCompiler::new(settings, lists, locks, false)?.policy(resource, scope)
    }
    pub fn current(
        settings: &Value,
        resource: Option<&Value>,
        scope: &str,
        lists: &[Value],
        locks: &[Value],
    ) -> Result<Self> {
        PolicyCompiler::new(settings, lists, locks, true)?.policy(resource, scope)
    }

    fn lock_at(&self, ip: IpAddr, now: i64) -> std::result::Result<Option<Lock>, Reason> {
        let mut state = None;
        for locks in self.common.locks.iter().chain(self.scoped.iter()) {
            state = state.max(locks.get(ip, now)?);
        }
        Ok(state)
    }

    /// Headers are untrusted until their immediate sender matches the local
    /// trusted-proxy ranges. CF-Connecting-IP is not an alias for X-Real-IP.
    pub fn client_ip(&self, peer: &str, xff: Option<&str>, real: Option<&str>) -> Result<IpAddr> {
        self.client_from(address(peer)?, xff, real, crate::store::managed::now())
            .map_err(|why| match why {
                Reason::SourceUnavailable => "trusted proxy source unavailable".into(),
                _ => "invalid forwarded address".into(),
            })
    }

    fn client_from(
        &self,
        mut current: IpAddr,
        xff: Option<&str>,
        real: Option<&str>,
        now: i64,
    ) -> std::result::Result<IpAddr, Reason> {
        if xff.is_none() && real.is_none() {
            return Ok(current);
        }
        if !self.common.trusted.matches(current, now)? {
            return Ok(current);
        }
        let chain = xff
            .filter(|v| !v.trim_matches([' ', '\t']).is_empty())
            .or(real)
            .unwrap_or("");
        if chain.len() > 8192 {
            return Err(Reason::InvalidRule);
        }
        if !chain.is_empty() {
            for (index, hop) in chain.rsplit(',').enumerate() {
                if index > 0 && !self.common.trusted.matches(current, now)? {
                    break;
                }
                if index >= MAX_HOPS {
                    return Err(Reason::InvalidRule);
                }
                current =
                    address(hop.trim_matches([' ', '\t'])).map_err(|_| Reason::InvalidRule)?;
            }
        }
        Ok(current)
    }

    pub fn authorize(
        &self,
        peer: &str,
        xff: Option<&str>,
        real: Option<&str>,
        cf: Option<&str>,
        now: i64,
    ) -> Result<Authorization> {
        self.authorize_ip(address(peer)?, xff, real, cf, now)
    }

    /// The private Angie listener already parsed and validated the address.
    /// Keep it numeric through proxy-chain processing and every ACL check.
    pub fn authorize_ip(
        &self,
        peer: IpAddr,
        xff: Option<&str>,
        real: Option<&str>,
        cf: Option<&str>,
        now: i64,
    ) -> Result<Authorization> {
        let edge = peer.to_canonical();
        let unavailable = || Authorization {
            ip: edge,
            decision: Decision::Deny(Reason::SourceUnavailable),
            white: false,
            credentials: false,
            skip_otp: false,
        };
        let edge_only = self.resource.as_ref().is_some_and(|r| r.cloudflare_only);
        let global_cf = self.resource.is_none()
            && self.common.global_filter
            && cf.is_some_and(|s| !s.is_empty());
        let verified = if self.common.sources && (edge_only || global_cf) {
            match feeds::lookup("cloudflare", edge, now) {
                Ok(ok) => ok,
                Err(_) if global_cf => return Ok(unavailable()),
                Err(_) => false,
            }
        } else {
            false
        };
        let candidate = if edge_only || self.resource.is_none() && verified && cf.is_some() {
            if verified {
                cf.filter(|s| !s.is_empty())
                    .map(address)
                    .transpose()?
                    .unwrap_or(edge)
            } else {
                edge
            }
        } else {
            match self.client_from(edge, xff, real, now) {
                Ok(ip) => ip,
                Err(Reason::SourceUnavailable) => return Ok(unavailable()),
                Err(_) => return Err("invalid forwarded address".into()),
            }
        };
        let decision = if verified
            && (self.common.global.matches(edge, now).unwrap_or(true)
                || matches!(self.lock_at(edge, now), Err(_) | Ok(Some(Lock::Hard))))
        {
            Err(Reason::GlobalBlock)
        } else {
            self.evaluate_request(candidate, now, false, verified)
        };
        let (decision, state) = match decision {
            Ok((decision, _, state)) => (decision, state),
            Err(reason) => (Decision::Deny(reason), None),
        };
        let credentials =
            !matches!(decision, Decision::Deny(_)) && matches!(state, None | Some(Lock::White));
        Ok(Authorization {
            ip: candidate,
            decision,
            white: state == Some(Lock::White),
            credentials,
            skip_otp: credentials
                && self
                    .resource
                    .as_ref()
                    .is_some_and(|r| r.otp.contains(candidate)),
        })
    }

    pub fn lock(&self, ip: &str, now: i64) -> Result<Option<Lock>> {
        if now < 0 {
            return Err("invalid policy time".into());
        }
        self.lock_at(address(ip)?, now)
            .map_err(|_| "lock source unavailable".into())
    }

    /// A soft lock leaves the login challenge visible but rejects even
    /// otherwise valid credentials. Recheck at credential acceptance time.
    pub fn credentials_allowed(&self, ip: &str, now: i64) -> bool {
        self.credentials_ip(ip, now).is_some()
    }

    fn credentials_ip(&self, ip: &str, now: i64) -> Option<IpAddr> {
        match self.evaluate(ip, now, false) {
            Ok((_, visitor, None | Some(Lock::White))) => Some(visitor),
            _ => None,
        }
    }

    pub fn skip_otp(&self, ip: &str, now: i64) -> bool {
        self.resource.as_ref().is_some_and(|r| {
            self.credentials_ip(ip, now)
                .is_some_and(|visitor| r.otp.contains(visitor))
        })
    }

    pub fn check(&self, ip: &str, now: i64) -> Decision {
        self.evaluate(ip, now, false)
            .map(|(decision, _, _)| decision)
            .unwrap_or_else(Decision::Deny)
    }

    pub fn check_ip(&self, ip: IpAddr, now: i64) -> Decision {
        self.evaluate_request(ip.to_canonical(), now, false, false)
            .map(|(decision, _, _)| decision)
            .unwrap_or_else(Decision::Deny)
    }

    pub fn check_metrics(&self, ip: &str, now: i64) -> Decision {
        self.evaluate(ip, now, true)
            .map(|(decision, _, _)| decision)
            .unwrap_or_else(Decision::Deny)
    }

    fn evaluate(
        &self,
        ip: &str,
        now: i64,
        metrics: bool,
    ) -> std::result::Result<(Decision, IpAddr, Option<Lock>), Reason> {
        self.evaluate_request(
            address(ip).map_err(|_| Reason::InvalidRule)?,
            now,
            metrics,
            false,
        )
    }
    fn evaluate_request(
        &self,
        ip: IpAddr,
        now: i64,
        metrics: bool,
        verified_edge: bool,
    ) -> std::result::Result<(Decision, IpAddr, Option<Lock>), Reason> {
        if now < 0 || (metrics && self.resource.is_some()) {
            return Err(Reason::InvalidRule);
        }
        if let Some(r) = &self.resource {
            if r.pending {
                return Err(Reason::ImportPending);
            }
            if !r.enabled {
                return Err(Reason::Disabled);
            }
        }
        if self.common.global.matches(ip, now)? {
            return Err(Reason::GlobalBlock);
        }
        if metrics
            && self
                .common
                .metrics
                .as_ref()
                .is_some_and(|m| !m.contains(ip))
        {
            return Err(Reason::MetricsNetwork);
        }
        if !verified_edge && self.resource.as_ref().is_some_and(|r| r.cloudflare_only) {
            return Err(Reason::CloudflareRequired);
        }
        let state = self.lock_at(ip, now)?;
        if state == Some(Lock::Hard) {
            return Err(Reason::HardLock);
        }
        let decision = self
            .resource
            .as_ref()
            .map_or(Decision::Allow, |r| r.decide(ip, state, now));
        match decision {
            Decision::Deny(reason) => Err(reason),
            _ => Ok((decision, ip, state)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Decision::*;
    use serde_json::json;

    const IP: &str = "203.0.113.12";
    const OTHER: &str = "203.0.113.10";
    const NOW: i64 = 12345678;

    fn lists() -> Vec<Value> {
        vec![
            json!({"id":1,"name":"one","type":"ip","entries":[IP]}),
            json!({"id":2,"name":"subnet","type":"network","entries":["203.0.113.8/29","2001:db8::1-2001:db8::3"]}),
            json!({"id":3,"name":"mixed","type":"mixed","entries":["10.0.0.0/8","::1"]}),
            json!({"id":4,"name":"inner","type":"combined","list_ids":[1,2]}),
            json!({"id":5,"name":"outer","type":"combined","list_ids":[4,3,1]}),
            json!({"id":6,"name":"off","type":"ip","entries":[IP],"enabled":false}),
        ]
    }
    fn host(row: Value) -> Result<Policy> {
        Policy::compile(&json!({}), Some(&row), "hosts:2", &lists(), &[])
    }
    fn lock(kind: &str, scope: &str) -> Value {
        json!({"scope":scope, "rule":IP,"type":kind})
    }

    fn login_db() -> Result<Connection> {
        let db = Connection::open_in_memory()?;
        db.execute_batch(
            "CREATE TABLE records(id INTEGER PRIMARY KEY,kind TEXT NOT NULL,payload TEXT NOT NULL,updated INTEGER NOT NULL);
             CREATE TABLE failed_attempts(scope TEXT NOT NULL,ip TEXT NOT NULL,attempts INTEGER NOT NULL,PRIMARY KEY(scope,ip));",
        )?;
        Ok(db)
    }

    #[test]
    fn disabling_local_logs_preserves_failed_attempts_and_locks() -> Result<()> {
        let mut db = login_db()?;
        db.execute_batch(r#"INSERT INTO records VALUES(1,'settings','{"vl_local":false}',0)"#)?;
        for attempt in 1..=5 {
            assert_eq!(
                record_attempt(&mut db, "hosts:2", IP, false, false, NOW)?.new_soft_lock,
                attempt == 5
            );
        }
        assert!(!record_attempt(&mut db, "hosts:2", IP, true, false, NOW)?.accepted);
        for (kind, expected) in [("login_logs", 0), ("locks", 1)] {
            assert_eq!(
                db.query_row("SELECT count(*) FROM records WHERE kind=?", [kind], |r| {
                    r.get::<_, usize>(0)
                })?,
                expected
            );
        }
        Ok(())
    }

    #[test]
    fn sqlite_login_attempts_are_scoped_and_persistent() -> Result<()> {
        let mut db = login_db()?;
        let scope = "hosts:2";
        for _ in 0..4 {
            assert!(!record_attempt(&mut db, scope, IP, false, false, NOW)?.accepted);
        }
        assert!(record_attempt(&mut db, scope, IP, true, false, NOW)?.accepted);
        for _ in 0..4 {
            let result = record_attempt(&mut db, scope, "::ffff:203.0.113.12", false, false, NOW)?;
            assert!(!result.accepted && !result.new_soft_lock);
        }
        assert!(record_attempt(&mut db, scope, IP, false, false, NOW)?.new_soft_lock);
        assert!(!record_attempt(&mut db, scope, IP, true, false, NOW + 100_000)?.accepted);
        assert!(record_attempt(&mut db, "streams:2", IP, true, false, NOW)?.accepted);
        assert!(record_attempt(&mut db, "admin", IP, true, true, NOW)?.accepted);
        let soft: Value = serde_json::from_str(&db.query_row(
            "SELECT payload FROM records WHERE kind='locks'",
            [],
            |r| r.get::<_, String>(0),
        )?)?;
        assert_eq!(soft["rule"], IP);
        assert_eq!(soft["scope"], scope);
        assert_eq!(soft["type"], "soft");
        assert_eq!(soft["automatic"], true);
        assert!(soft.get("expires_at").is_none());
        let tx = db.transaction()?;
        append_record(&tx, "locks", lock("hard", "global"), NOW)?;
        tx.commit()?;
        assert!(!record_attempt(&mut db, scope, IP, true, false, NOW)?.accepted);
        let tx = db.transaction()?;
        append_record(&tx, "locks", lock("white", scope), NOW)?;
        tx.commit()?;
        assert!(record_attempt(&mut db, scope, IP, true, false, NOW)?.accepted);
        assert_eq!(db.query_row("SELECT count(*) FROM records WHERE kind='login_logs' AND json_extract(payload,'$.id')=id",[], |r|r.get::<_,i64>(0))?,14);
        assert_eq!(
            db.query_row("SELECT count(*) FROM failed_attempts", [], |r| r
                .get::<_, i64>(0))?,
            0
        );
        Ok(())
    }

    fn lock_rules(db: &Connection, scope: &str) -> Result<Vec<String>> {
        Ok(db
            .prepare(
                "SELECT json_extract(payload,'$.rule') FROM records WHERE kind='locks'
                 AND json_extract(payload,'$.scope')=? ORDER BY id",
            )?
            .query_map([scope], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?)
    }
    fn fail(db: &mut Connection, scope: &str, ip: &str) -> Result<bool> {
        for _ in 0..4 {
            assert!(!record_attempt(db, scope, ip, false, false, NOW)?.new_soft_lock);
        }
        Ok(record_attempt(db, scope, ip, false, false, NOW)?.new_soft_lock)
    }
    fn fill(db: &Connection, scope: &str, prefix: &str, count: usize) -> Result<()> {
        db.execute(
            "WITH RECURSIVE seq(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM seq WHERE i<?3)
             INSERT INTO records(kind,payload,updated) SELECT 'locks',
             json_object('scope',?1,'type','soft','rule',?2||printf('%x::1',i),'automatic',json('true')),0
             FROM seq",
            params![scope, prefix, count],
        )?;
        db.execute_batch("UPDATE records SET payload=json_set(payload,'$.id',id)")?;
        Ok(())
    }

    #[test]
    fn repeated_locks_cover_the_ipv6_network_only_in_their_scope() -> Result<()> {
        let mut db = login_db()?;
        for i in 1..NETWORK_LOCKS {
            assert!(fail(&mut db, "hosts:2", &format!("2001:db8:0:1::{i:x}"))?);
        }
        // Neighbors, other services and manual locks stay separate.
        assert!(fail(&mut db, "hosts:2", "2001:db8:0:2::1")?);
        assert!(fail(&mut db, "hosts:3", "2001:db8:0:1::1")?);
        append_record(
            &db,
            "locks",
            json!({"scope":"hosts:2","type":"soft","rule":"2001:db8:0:1::ffff"}),
            NOW,
        )?;
        assert!(record_attempt(&mut db, "hosts:2", "2001:db8:0:1::99", true, false, NOW)?.accepted);
        assert!(fail(&mut db, "hosts:2", "2001:db8:0:1::99")?);
        assert_eq!(
            lock_rules(&db, "hosts:2")?,
            ["2001:db8:0:2::1", "2001:db8:0:1::ffff", "2001:db8:0:1::/64"]
        );
        assert_eq!(lock_rules(&db, "hosts:3")?, ["2001:db8:0:1::1"]);
        for (ip, accepted) in [
            ("2001:db8:0:1::abcd", false),
            ("2001:db8:0:1:ffff::1", false),
            ("2001:db8:0:2::2", true),
            ("2001:db8::1", true),
        ] {
            assert_eq!(
                record_attempt(&mut db, "hosts:2", ip, true, false, NOW)?.accepted,
                accepted
            );
        }
        for i in 1..=NETWORK_LOCKS {
            assert!(fail(&mut db, "hosts:2", &format!("192.0.2.{i}"))?);
        }
        assert!(record_attempt(&mut db, "hosts:2", "192.0.2.99", true, false, NOW)?.accepted);
        Ok(())
    }

    #[test]
    fn full_automatic_locks_keep_old_locks_and_valid_sign_ins() -> Result<()> {
        let mut db = login_db()?;
        fill(&db, "hosts:2", "2001:db8:1:", MAX_AUTOMATIC_SCOPE)?;
        assert!(!fail(&mut db, "hosts:2", IP)?);
        assert!(!record_attempt(&mut db, "hosts:2", IP, false, false, NOW)?.new_soft_lock);
        assert_eq!(lock_rules(&db, "hosts:2")?.len(), MAX_AUTOMATIC_SCOPE);
        assert!(!record_attempt(&mut db, "hosts:2", "2001:db8:1:1::1", true, false, NOW)?.accepted);
        assert!(record_attempt(&mut db, "hosts:2", "192.0.2.9", true, false, NOW)?.accepted);
        // Replacing an address by its network needs no free slot.
        assert!(fail(&mut db, "hosts:2", "2001:db8:1:1::2")?);
        let rules = lock_rules(&db, "hosts:2")?;
        assert_eq!(rules.len(), MAX_AUTOMATIC_SCOPE);
        assert!(rules.contains(&"2001:db8:1:1::/64".into()));
        assert!(!rules.contains(&"2001:db8:1:1::1".into()));
        // Other services have their own share until the total is used up.
        assert!(fail(&mut db, "hosts:3", IP)?);
        db.execute("DELETE FROM records WHERE kind='locks' AND id=(SELECT min(id) FROM records WHERE kind='locks')", [])?;
        assert!(record_attempt(&mut db, "hosts:2", IP, false, false, NOW)?.new_soft_lock);
        fill(
            &db,
            "hosts:4",
            "2001:db8:2:",
            MAX_AUTOMATIC - automatic_locks(&db)?,
        )?;
        assert!(!fail(&mut db, "hosts:5", IP)?);
        assert!(record_attempt(&mut db, "hosts:5", "192.0.2.9", true, false, NOW)?.accepted);
        assert!(crate::store::managed::all(&db, "locks")?.len() < MAX_LOCKS);
        Ok(())
    }

    #[test]
    fn failed_audit_rolls_back_soft_lock_and_exact_ip_counter() -> Result<()> {
        let mut db = login_db()?;
        let first = "2001:db8:0:1::1";
        let second = "2001:db8:0:1::2";
        for _ in 0..4 {
            record_attempt(&mut db, "admin", first, false, false, NOW)?;
        }
        assert!(record_attempt(&mut db, "admin", second, true, false, NOW)?.accepted);
        db.execute_batch("CREATE TRIGGER broken_audit BEFORE INSERT ON records WHEN NEW.kind='login_logs' BEGIN SELECT RAISE(ABORT,'test failure'); END;")?;
        assert!(record_attempt(&mut db, "admin", first, false, false, NOW).is_err());
        db.execute_batch("DROP TRIGGER broken_audit")?;
        assert!(record_attempt(&mut db, "admin", first, false, false, NOW)?.new_soft_lock);
        assert!(record_attempt(&mut db, "admin", second, true, false, NOW)?.accepted);
        assert!(record_attempt(&mut db, "global", first, true, false, NOW).is_err());
        assert!(record_attempt(&mut db, "streams:1", first, true, true, NOW).is_err());
        Ok(())
    }

    #[test]
    fn merged_boundaries_and_address_families() -> Result<()> {
        let ranges = Ranges::new([
            "192.0.2.8-192.0.2.10",
            "192.0.2.1/29",
            "192.0.2.2",
            "192.0.2.15",
            "2001:db8::4-2001:db8::a",
            "2001:db8::/125",
            "::ffff:192.0.2.11",
        ])?;
        assert_eq!(ranges.0.len(), 3);
        for ip in [
            "192.0.2.0",
            "192.0.2.7",
            "192.0.2.11",
            "::ffff:192.0.2.15",
            "2001:db8::",
            "2001:db8::a",
        ] {
            assert!(ranges.contains(ip.parse()?), "{ip}");
        }
        for ip in [
            "192.0.1.255",
            "192.0.2.12",
            "192.0.2.16",
            "::",
            "2001:db8::b",
        ] {
            assert!(!ranges.contains(address(ip)?), "{ip}");
        }
        let v6 = Ranges::new(["::/0"])?;
        assert!(v6.contains(address("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")?));
        assert!(!v6.contains(address("::ffff:192.0.2.1")?));
        let v4 = Ranges::new(["0.0.0.0/0", "255.255.255.255"])?;
        assert!(!v4.contains(address("::1")?));
        assert!(v4.contains(address("255.255.255.255")?));
        assert_eq!(rate_address("::ffff:203.0.113.12")?, IP);
        assert_eq!(rate_address("2001:db8:0:1:abcd::1")?, "2001:db8:0:1::/64");
        Ok(())
    }

    #[test]
    fn invalid_ranges() {
        for bad in [
            "",
            "10.0.0.2-10.0.0.1",
            "127.0.0.1-::1",
            "192.0.2.2/40",
            "0.0.0.0/",
            "::1%eth0",
            "::ffff:192.0.2.0/120",
            "::1/129",
            "::1/+1",
            "::1/0000",
            "[::1]",
            " 203.0.113.12",
            "127.0.0.1:80",
            "localhost",
        ] {
            assert!(Ranges::new([bad]).is_err(), "{bad}");
        }
    }

    #[test]
    fn conflicts_logic_and_bypass() -> Result<()> {
        let mut row = json!({"allow_ids":[1],"deny_ids":[2],"login":"gui"});
        assert_eq!(host(row.clone())?.check(IP, NOW), Deny(Reason::DenyList));
        row["conflict"] = json!("allow");
        assert_eq!(host(row.clone())?.check(IP, NOW), Login);
        row["bypass_ids"] = json!([1]);
        let policy = host(row.clone())?;
        assert_eq!(policy.check(IP, NOW), Allow);
        assert_eq!(policy.check(OTHER, NOW), Deny(Reason::DenyList));
        assert_eq!(policy.check("::1", NOW), Login);
        row["logic"] = json!("or");
        let either = host(row)?;
        assert_eq!(either.check(IP, NOW), Allow);
        assert_eq!(either.check(OTHER, NOW), Login);
        assert_eq!(
            host(json!({"login":"none","logic":"or","default_rule":"deny"}))?.check(IP, NOW),
            Deny(Reason::DefaultDeny)
        );
        Ok(())
    }

    #[test]
    fn global_before_locks_and_host_allow() -> Result<()> {
        let policy = Policy::compile(
            &json!({"global_ids":[5]}),
            Some(&json!({"login":"gui","logic":"or","bypass_ids":[1]})),
            "streams:2",
            &lists(),
            &[lock("white", "global")],
        )?;
        for ip in [IP, OTHER, "::1", "2001:db8::3", "10.99.0.1"] {
            assert_eq!(policy.check(ip, NOW), Deny(Reason::GlobalBlock));
            assert!(!policy.credentials_allowed(ip, NOW));
        }
        assert_eq!(policy.check("2001:db8::4", NOW), Allow);
        Ok(())
    }

    #[test]
    fn shared_policies_keep_overlapping_locks_and_expiry_scoped() -> Result<()> {
        let rows = [
            json!({"scope":"global","rule":"2001:db8::/32","type":"hard","expires_at":NOW+8}),
            json!({"scope":"global","rule":"2001:db8::1","type":"soft","expires_at":NOW+12}),
            json!({"scope":"hosts:2","rule":"2001:db8::2","type":"white","expires_at":NOW+4}),
            json!({"scope":"hosts:3","rule":"2001:db8::2","type":"soft"}),
        ];
        let compiler = PolicyCompiler::new(&json!({}), &[], &rows, true)?;
        let a = compiler.policy(Some(&json!({})), "hosts:2")?;
        let b = compiler.policy(Some(&json!({})), "hosts:3")?;
        let global = compiler.policy(None, "global")?;
        let ip = "2001:db8::2";
        assert_eq!(a.lock(ip, NOW)?, Some(Lock::White));
        assert_eq!(b.lock(ip, NOW)?, Some(Lock::Hard));
        assert_eq!(global.lock(ip, NOW)?, Some(Lock::Hard));
        assert_eq!(a.lock(ip, NOW + 4)?, Some(Lock::Hard));
        assert_eq!(b.lock(ip, NOW + 8)?, Some(Lock::Soft));
        assert_eq!(a.lock(ip, NOW + 8)?, None);
        assert_eq!(global.lock(ip, NOW + 8)?, None);
        assert_eq!(global.lock("2001:db8::1", NOW + 8)?, Some(Lock::Soft));
        assert_eq!(global.lock("2001:db8::1", NOW + 12)?, None);
        Ok(())
    }

    #[test]
    fn global_and_scoped_expiring_locks_share_one_limit() -> Result<()> {
        let mut locks = vec![
            json!({"scope":"global","rule":IP,"type":"hard","expires_at":NOW+10});
            MAX_EXPIRING
        ];
        locks.push(json!({"scope":"hosts:2","rule":IP,"type":"soft","expires_at":NOW+10}));
        let compiler = PolicyCompiler::new(&json!({}), &[], &locks, true)?;
        assert!(compiler.policy(Some(&json!({})), "hosts:2").is_err());
        assert!(compiler.policy(Some(&json!({})), "hosts:3").is_ok());
        Ok(())
    }

    #[test]
    fn soft_hard_white_expiry_and_scope() -> Result<()> {
        let rows = [
            lock("soft", "hosts:2"),
            json!({"scope":"global","rule":"203.0.113.1-203.0.113.13","type":"hard","expires_at":NOW+8}),
            json!({"scope":"hosts:2","rule":"203.0.113.0/24","type":"white","expires_at":NOW+4}),
            lock("white", "streams:2"),
        ];
        for locks in [rows.to_vec(), rows.into_iter().rev().collect()] {
            let p = Policy::compile(
                &json!({}),
                Some(&json!({"login":"totp","otp_bypass_ids":[1]})),
                "hosts:2",
                &lists(),
                &locks,
            )?;
            assert_eq!(p.lock(IP, NOW)?, Some(Lock::White));
            assert_eq!(p.check(IP, NOW), Allow);
            assert!(p.credentials_allowed(IP, NOW));
            assert_eq!(p.check(IP, NOW + 4), Deny(Reason::HardLock));
            assert_eq!(p.lock(IP, NOW + 8)?, Some(Lock::Soft));
            assert_eq!(p.check(IP, NOW + 8), Login);
            assert!(!p.credentials_allowed(IP, NOW + 8));
            assert!(!p.skip_otp(IP, NOW + 8));
            assert!(p.credentials_allowed(OTHER, NOW + 8));
            let admin = Policy::compile(&json!({}), None, "admin", &[], &locks)?;
            assert_eq!(admin.check(IP, NOW), Deny(Reason::HardLock));
            assert_eq!(admin.lock(IP, NOW + 8)?, None);
        }
        Ok(())
    }

    #[test]
    fn direct_otp_only_and_metrics_are_distinct() -> Result<()> {
        let gui = host(json!({"login":"gui_totp","otp_bypass_ids":[2]}))?;
        assert!(gui.skip_otp(IP, NOW));
        assert_eq!(gui.check(IP, NOW), Login);
        for invalid in [
            json!([1, 3]),
            json!([1, 4]),
            json!([1, 999]),
            json!(["1"]),
            json!([6]),
            json!(true),
        ] {
            let p = host(json!({"login":"totp","otp_bypass_ids":invalid}))?;
            assert_eq!(p.check(IP, NOW), Login);
            assert!(!p.skip_otp(IP, NOW));
            let m = Policy::compile(
                &json!({"metrics_allow_ids":invalid}),
                None,
                "admin",
                &lists(),
                &[],
            )?;
            assert_eq!(m.check_metrics(IP, NOW), Deny(Reason::MetricsNetwork));
            assert_eq!(m.check(IP, NOW), Allow);
            assert!(!m.skip_otp(IP, NOW));
        }
        let m = Policy::compile(
            &json!({"metrics_allow_ids":[1]}),
            None,
            "admin",
            &lists(),
            &[],
        )?;
        assert_eq!(m.check_metrics(IP, NOW), Allow);
        assert_eq!(m.check_metrics(OTHER, NOW), Deny(Reason::MetricsNetwork));
        assert_eq!(
            Policy::compile(&json!({}), None, "admin", &[], &[])?.check_metrics(IP, NOW),
            Allow
        );
        Ok(())
    }

    #[test]
    fn forwarded_chain_ends_at_first_untrusted_peer() -> Result<()> {
        let p = Policy::compile(
            &json!({"trusted_proxies":["10.0.0.0/8"]}),
            None,
            "admin",
            &[],
            &[],
        )?;
        assert_eq!(
            p.client_ip(IP, Some("1.2.3.4"), Some("10.0.0.1"))?,
            address(IP)?
        );
        assert_eq!(
            p.client_ip("10.0.0.1", Some("1.2.3.4, 203.0.113.12, 10.1.1.3"), None)?,
            address(IP)?
        );
        assert_eq!(p.client_ip("10.0.0.1", Some(""), Some(IP))?, address(IP)?);
        assert!(
            p.client_ip("10.0.0.1", Some("malformed"), Some(IP))
                .is_err()
        );
        assert!(
            p.client_ip(
                "10.0.0.1",
                Some(&vec!["10.0.0.1"; MAX_HOPS + 1].join(",")),
                None
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn missing_dns_blocks_only_dependent_scopes_and_never_grants_exemptions() -> Result<()> {
        let lists = [
            json!({"id":1,"name":"dns","type":"dns","entries":["missing.invalid"]}),
            json!({"id":2,"name":"group","type":"combined","list_ids":[1]}),
        ];
        let policy = |row: Value| Policy::current(&json!({}), Some(&row), "hosts:2", &lists, &[]);
        let unavailable = Deny(Reason::SourceUnavailable);
        assert_eq!(policy(json!({"deny_ids":[2]}))?.check(IP, NOW), unavailable);
        assert_eq!(
            policy(json!({"allow_ids":[2],"default_rule":"deny"}))?.check(IP, NOW),
            Deny(Reason::DefaultDeny)
        );
        assert_eq!(
            Policy::current(&json!({"global_ids":[2]}), None, "admin", &lists, &[])?.check(IP, NOW),
            unavailable
        );
        for kind in ["soft", "hard", "white"] {
            let locks =
                [json!({"scope":"global","rule":"missing.invalid","type":kind,"expires_at":NOW+1})];
            let p = Policy::current(&json!({}), None, "admin", &[], &locks)?;
            assert_eq!(
                p.check(IP, NOW),
                if kind == "white" { Allow } else { unavailable }
            );
            assert_eq!(p.check(IP, NOW + 1), Allow);
        }
        Ok(())
    }

    #[test]
    fn unavailable_trusted_proxy_cannot_turn_into_a_direct_visitor() -> Result<()> {
        let p = Policy::current(
            &json!({"trusted_proxies":["10.0.0.0/8","offline.invalid"]}),
            None,
            "admin",
            &[],
            &[],
        )?;
        for (peer, xff, real) in [
            (IP, Some(OTHER), None),
            (IP, None, Some(OTHER)),
            ("10.0.0.1", Some("192.0.2.2, 203.0.113.1"), None),
        ] {
            let visitor = p.authorize(peer, xff, real, None, NOW)?;
            assert_eq!(visitor.decision, Decision::Deny(Reason::SourceUnavailable));
            assert!(!visitor.credentials && !visitor.skip_otp && !visitor.white);
            assert!(p.client_ip(peer, xff, real).is_err());
        }
        assert_eq!(p.client_ip(IP, None, None)?, address(IP)?);
        assert_eq!(p.client_ip("10.0.0.1", Some(IP), None)?, address(IP)?);
        Ok(())
    }

    #[test]
    fn invalid_data_and_unknown_sources_fail_closed() -> Result<()> {
        let p = host(json!({}))?;
        assert_eq!(p.check(IP, NOW), Allow);
        assert_eq!(p.check("invalid", NOW), Deny(Reason::InvalidRule));
        assert!(!p.credentials_allowed("invalid", NOW));
        assert_eq!(
            host(json!({"migration_blocked":true,"enabled":false}))?.check(IP, NOW),
            Deny(Reason::ImportPending)
        );
        assert_eq!(
            host(json!({"enabled":false}))?.check(IP, NOW),
            Deny(Reason::Disabled)
        );
        assert_eq!(
            host(json!({"cloudflare_only":true,"logic":"or"}))?.check(IP, NOW),
            Deny(Reason::CloudflareRequired)
        );
        for row in [
            json!({"allow_ids":[1,999]}),
            json!({"id":3}),
            json!({"enabled":1}),
            json!({"login":"unknown"}),
            json!({"logic":"maybe"}),
            json!({"conflict":null}),
            json!({"deny_ids":"1"}),
            json!({"default_rule":false}),
        ] {
            assert!(host(row).is_err());
        }
        for bad in [
            "hosts:00",
            "streams:0",
            "hosts:-1",
            "HOSTS:1",
            "hosts:1/",
            "admin:1",
            "",
        ] {
            assert!(
                Policy::compile(&json!({}), None, "admin", &[], &[lock("white", bad)]).is_err()
            );
        }
        for bad in [
            lock("bogus", "global"),
            json!({"scope":"global","type":"hard","rule":"host.example"}),
        ] {
            assert!(Policy::compile(&json!({}), None, "admin", &[], &[bad]).is_err());
        }
        for (kind, entry) in [
            ("ip", "203.0.113.0/24"),
            ("mixed", "example.org"),
            ("dns", "example.org"),
            ("feed", IP),
            ("country", "AT"),
            ("unknown", IP),
        ] {
            let row = json!({"id":7,"name":"list","type":kind,"entries":[entry]});
            assert!(
                Policy::compile(&json!({"global_ids":[7]}), None, "admin", &[row], &[]).is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn bounded_graph_checks_shared_heights_cycles_and_references() -> Result<()> {
        let mut rows = vec![lists().remove(0)];
        let compile = |rows: &[Value], ids: Value| {
            Policy::compile(&json!({"global_ids":ids}), None, "admin", rows, &[])
        };
        for i in 2..=MAX_DEPTH + 2 {
            rows.push(json!({"id":i,"name":"node","type":"combined","list_ids":[i-1,i-1]}));
        }
        assert_eq!(
            compile(&rows, json!([MAX_DEPTH + 1]))?.check(IP, NOW),
            Deny(Reason::GlobalBlock)
        );
        assert!(compile(&rows, json!([MAX_DEPTH + 1, MAX_DEPTH + 2])).is_err());
        rows[1]["list_ids"] = json!([1, 3]);
        assert!(compile(&rows, json!([2])).is_err());
        rows[1]["list_ids"] = json!([1, 999]);
        assert!(compile(&rows, json!([2])).is_err());
        rows[1]["list_ids"] = Value::Array(vec![json!(1); MAX_REFERENCES]);
        assert!(compile(&rows, json!([2])).is_err());
        rows[1] = rows[0].clone();
        assert!(compile(&rows, json!([1])).is_err());
        Ok(())
    }
}

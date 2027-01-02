//! Accept only kernel-identified service peers. Never write raw datagrams,
//! forwarded headers, backend text or an unrecognised error message.
use super::{
    EVENTS, HTTP_SOCKET, METRICS, Result, SIGNAL, STREAM_SOCKET, Value, archive, config, diagnostic,
};
use crate::{
    access::address,
    management::id,
    store::managed::{self, Lease, now},
};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::{BTreeMap, VecDeque},
    fs::{self, File, OpenOptions, Permissions},
    io::{self, Write},
    net::IpAddr,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
            net::UnixDatagram,
        },
    },
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
const DATA: &str = "/data";
const CAPACITY: usize = 2048;
static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn stop(_: i32) {
    STOP.store(true, Ordering::Relaxed)
}

fn socket(path: &str, gid: u32) -> Result<UnixDatagram> {
    let s = UnixDatagram::bind(path)?;
    if fs::symlink_metadata(path)?.gid() != gid {
        return Err("unsafe event group".into());
    }
    fs::set_permissions(
        path,
        Permissions::from_mode(if gid == 0 { 0o600 } else { 0o660 }),
    )?;
    let enable = 1i32;
    if unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PASSCRED,
            (&enable as *const i32).cast(),
            size_of::<i32>() as _,
        )
    } != 0
    {
        return Err(io::Error::last_os_error().into());
    }
    s.set_nonblocking(true)?;
    Ok(s)
}
fn receive(s: &UnixDatagram, uid: u32, raw: &mut [u8]) -> Result<Option<usize>> {
    let mut buffer = libc::iovec {
        iov_base: raw.as_mut_ptr().cast(),
        iov_len: raw.len(),
    };
    let mut control = [0usize; 16];
    let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
    header.msg_iov = &mut buffer;
    header.msg_iovlen = 1;
    header.msg_control = control.as_mut_ptr().cast();
    header.msg_controllen = std::mem::size_of_val(&control) as _;
    let n = unsafe {
        libc::recvmsg(
            s.as_raw_fd(),
            &mut header,
            libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC,
        )
    };
    if n < 0 {
        let error = io::Error::last_os_error();
        if matches!(
            error.kind(),
            io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
        ) {
            return Ok(None);
        }
        return Err(error.into());
    }
    let mut accepted = false;
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(&header);
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_SOCKET {
                if (*c).cmsg_type == libc::SCM_CREDENTIALS
                    && (*c).cmsg_len as usize
                        == libc::CMSG_LEN(size_of::<libc::ucred>() as _) as usize
                {
                    let cred = std::ptr::read_unaligned(libc::CMSG_DATA(c).cast::<libc::ucred>());
                    accepted = cred.uid == uid && cred.pid > 0;
                } else if (*c).cmsg_type == libc::SCM_RIGHTS {
                    let bytes = ((*c).cmsg_len as usize).saturating_sub(libc::CMSG_LEN(0) as usize);
                    for i in 0..bytes / size_of::<i32>() {
                        libc::close(std::ptr::read_unaligned(
                            libc::CMSG_DATA(c).cast::<i32>().add(i),
                        ));
                    }
                }
            }
            c = libc::CMSG_NXTHDR(&header, c);
        }
    }
    Ok(Some(
        if accepted && header.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) == 0 {
            n as usize
        } else {
            0
        },
    ))
}
use super::victoria::{self, Queue};
fn project(kind: &str, record: &Value, p: &Policy) -> Option<Value> {
    let at = record["at"].as_i64().unwrap_or_else(now);
    super::day(at).ok()?;
    if kind == "login_logs" {
        return Some(
            json!({"scope":"login_logs","resource":record["scope"],"at":at,"ip":record["ip"],"success":record["success"],"setup":record["setup"]}),
        );
    }
    let field = |k: &str| {
        record[k]
            .as_str()
            .unwrap_or("-")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .filter(|ch| !ch.is_control())
            .take(320)
            .collect::<String>()
    };
    let (scope, message) = if kind == "audit" {
        let scope = field("scope");
        let label = p
            .names
            .get(&scope)
            .filter(|s| !s.trim().is_empty())
            .and_then(|name| {
                let (kind, id) = scope.split_once(':')?;
                let kind = if kind == "hosts" { "Host" } else { "Stream" };
                Some(format!(
                    "{} [{kind} {id}]",
                    name.split_whitespace().collect::<Vec<_>>().join(" ")
                ))
            })
            .unwrap_or(scope);
        (
            "audit",
            format!("{label}  {}  {}", field("actor"), field("action")),
        )
    } else {
        let number = record["certificate_id"]
            .as_i64()
            .map(|n| format!("Certificate #{n} · "))
            .unwrap_or_default();
        ("acme", format!("{number}{}", field("message")))
    };
    Some(
        json!({"scope":scope,"at":at,"message":message,"resource":record["scope"],"certificate_id":record["certificate_id"]}),
    )
}
struct Policy {
    local: bool,
    remote: Option<(String, victoria::Client)>,
    filters: BTreeMap<String, (i64, usize, String, String)>,
    enabled: bool,
    details: bool,
    errors: bool,
    tls: bool,
    retention: i64,
    limit: u64,
    interval: u64,
    markers: Vec<String>,
    labels: BTreeMap<String, String>,
    names: BTreeMap<String, String>,
    servers: BTreeMap<String, String>,
    scopes: BTreeMap<String, Value>,
}
impl Policy {
    fn load(lease: &Lease) -> Result<Self> {
        lease.read(Path::new(DATA), |db, key| {
            let settings = managed::get(db, "settings", 1)?;
            let mut filters = BTreeMap::new();
            for row in managed::all(db, "filters")? {
                let id = id(&row)?;
                let Ok(epoch) = crate::filters::epoch(&row) else {
                    continue;
                };
                let name = row["name"]
                    .as_str()
                    .unwrap_or("")
                    .chars()
                    .filter(|c| c.is_alphanumeric() || " ._-".contains(*c))
                    .take(80)
                    .collect::<String>();
                let defaults = (row["filter_default"] == "deny").then_some((0, "deny"));
                let rules = row["filter_rules"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .take(64)
                    .enumerate()
                    .filter_map(|(i, r)| Some((i + 1, r["action"].as_str()?)));
                for (i, action) in defaults.into_iter().chain(rules) {
                    if matches!(
                        action,
                        "allow" | "deny" | "log" | "not_found" | "redirect" | "drop"
                    ) {
                        filters.insert(
                            format!("{action}_{id}_{i}_{epoch}"),
                            (id, i, epoch.into(), format!("{name} #{id}/{i} {action}")),
                        );
                    }
                }
            }
            let mut labels = BTreeMap::new();
            let mut names = BTreeMap::new();
            let mut scopes = BTreeMap::new();
            let mut servers = BTreeMap::new();
            for kind in ["hosts", "streams"] {
                for mut row in managed::all(db, kind)? {
                    let id = id(&row)?;
                    names.insert(
                        format!("{kind}:{id}"),
                        row["name"]
                            .as_str()
                            .unwrap_or("")
                            .chars()
                            .filter(|c| !c.is_control())
                            .take(200)
                            .collect(),
                    );
                    if row["type"] == "management" || row["enabled"] == false {
                        continue;
                    }
                    let scope = format!("{kind}:{id}");
                    let hosts: &[Value] = if kind == "hosts" {
                        row["domains"]
                            .as_array()
                            .map(Vec::as_slice)
                            .unwrap_or_default()
                    } else {
                        std::slice::from_ref(&row["auth_domain"])
                    };
                    for host in hosts
                        .iter()
                        .filter_map(Value::as_str)
                        .filter_map(|s| s.split('/').next())
                        .filter(|s| !s.is_empty())
                    {
                        servers.insert(host.to_ascii_lowercase(), scope.clone());
                    }
                    if config::persist(&row) {
                        labels.insert(scope.clone(), archive::label(kind, &row));
                    }
                    row.as_object_mut().unwrap().retain(|k, _| {
                        matches!(
                            k.as_str(),
                            "access_log" | "access_log_url" | "access_log_paths"
                        )
                    });
                    scopes.insert(scope, row);
                }
            }
            if settings["persist_unassigned_http"] != false {
                labels.insert("default".into(), "unassigned-http".into());
            }
            let mut markers: Vec<_> = config::MARKERS.split('|').map(str::to_string).collect();
            markers.extend(config::markers(&settings)?);
            Ok(Self {
                local: settings["vl_local"] != false,
                remote: victoria::sender(&settings, key),
                filters,
                enabled: settings["monitoring_enabled"] != false,
                details: settings["access_log"] != false,
                errors: settings["persist_errors"] != false,
                tls: settings["persist_tls_rejected"] != false,
                limit: settings["log_limit_gib"]
                    .as_u64()
                    .unwrap_or(5)
                    .clamp(1, 1024)
                    << 30,
                retention: settings["retention"].as_i64().unwrap_or(30).clamp(1, 365),
                interval: settings["log_interval"].as_u64().unwrap_or(30).clamp(1, 60),
                labels,
                names,
                servers,
                scopes,
                markers,
            })
        })
    }
}
const REDACTED: &str = "/[redacted]";
const ACME: &str = "/.well-known/acme-challenge/[redacted]";
pub(super) fn url(raw: &str, v: &Value, markers: &[String]) -> Option<String> {
    if raw.len() > 1400 || !raw.is_ascii() || raw.contains(['?', '#', '@']) {
        return None;
    }
    let suffix = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))?;
    let (host, path) = suffix.split_at(suffix.find('/').unwrap_or(suffix.len()));
    if host.is_empty()
        || host.len() > 260
        || !host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".-_[]:".contains(&c))
    {
        return None;
    }
    let mode = v["access_log_url"].as_str().unwrap_or("sanitized");
    if mode == "disabled" {
        return None;
    }
    let base = &raw[..raw.len() - path.len()];
    if path.is_empty() || mode == "domain" {
        return Some(base.to_owned());
    }
    let allowed = mode == "allowlist";
    if allowed
        && !v["access_log_paths"]
            .as_array()
            .is_some_and(|paths| paths.iter().any(|p| p == path))
    {
        return Some(base.to_owned());
    }
    if path == ACME || path == REDACTED {
        return Some(raw.into());
    }
    let lower = path.to_ascii_lowercase();
    if lower.trim_start_matches('/').starts_with(".well-known/") && lower.contains("acme-challenge")
    {
        return None;
    }
    let plain = path.strip_suffix(REDACTED).unwrap_or(path);
    if path.len() > 1024
        || !plain
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._~+/,:!=-".contains(&c))
    {
        return Some(format!("{base}{REDACTED}"));
    }
    let mut first = None;
    for marker in markers {
        if let Some(i) = lower.find(marker)
            && first.is_none_or(|(j, _)| i < j)
        {
            first = Some((i, marker.len()));
        }
    }
    for key in ["auth", "otp"] {
        for (i, _) in lower.match_indices(key) {
            if (i + key.len() == lower.len() || lower.as_bytes()[i + key.len()] == b'/')
                && first.is_none_or(|(j, _)| i < j)
            {
                first = Some((i, key.len()));
            }
        }
    }
    if let Some((i, len)) = first {
        if allowed {
            return Some(base.to_owned());
        }
        return Some(format!("{base}{}{REDACTED}", &path[..i + len]));
    }
    Some(raw.into())
}
#[derive(Deserialize)]
struct Event {
    scope: String,
    ip: String,
    method: String,
    bytes: u64,
    status: u16,
    #[serde(default)]
    duration: f64,
    #[serde(default)]
    long_lived: bool,
    #[serde(default)]
    received: u64,
    #[serde(default)]
    source: String,
    #[serde(default)]
    scheme: String,
    #[serde(default)]
    block: String,
    #[serde(default)]
    filter: String,
    #[serde(default)]
    url: String,
}
pub(super) fn protocol(raw: &str) -> bool {
    let (front, back) = raw.split_once('-').unwrap_or((raw, ""));
    matches!(
        front,
        "http" | "https" | "http1.1" | "https1.1" | "http2" | "http3"
    ) && matches!(back, "" | "http1.0" | "http1.1" | "http2" | "http3")
}
pub(super) fn visible_name(host: &str) -> bool {
    host.len() <= 253
        && host.bytes().any(|b| b.is_ascii_lowercase())
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
}
fn event(payload: &str) -> Option<Event> {
    let row: Event = serde_json::from_str(payload).ok()?;
    if !(100..=599).contains(&row.status)
        || row.bytes > i64::MAX as u64
        || row.received > i64::MAX as u64
        || row.ip.len() > 45
        || row.method.len() > 32
        || row.scope.len() > 30
        || row.duration < 0.0
        || !row.duration.is_finite()
    {
        return None;
    }
    Some(row)
}
fn country(ip: IpAddr) -> String {
    crate::feeds::country(ip)
        .ok()
        .flatten()
        .filter(|s| s.len() == 2 && s.bytes().all(|v| v.is_ascii_uppercase()))
        .unwrap_or_else(|| "ZZ".into())
}
#[derive(Default)]
struct State {
    remote: Queue,
    no_local: bool,
    recent: VecDeque<Vec<u8>>,
    pending: Vec<Value>,
    quota: archive::Quota,
    bytes: usize,
    dirty: bool,
    traffic: bool,
    recent_dirty: bool,
    filter_hits: crate::filters::Hits,
    totals: BTreeMap<(i64, String), [u64; 5]>,
    errors: BTreeMap<(i64, &'static str, &'static str), u64>,
    hellos: BTreeMap<u64, (u64, String, i64)>,
    since: BTreeMap<String, i64>,
    recorded: i64,
    more_records: bool,
    stats: [[i64; 5]; 2],
    http: [u64; 7],
    unassigned: [u64; 7],
    responses: BTreeMap<String, [u64; 5]>,
    services: BTreeMap<String, [u64; 9]>,
    country_events: BTreeMap<String, [u64; 5]>,
    blocks: BTreeMap<String, BTreeMap<String, u64>>,
}
impl State {
    fn append(&mut self, row: Value, persist: bool) {
        if !self.no_local
            && row["scope"] != "admin"
            && row["status"].is_number()
            && let Ok(mut encoded) = serde_json::to_vec(&row)
            && encoded.len() <= 4096
        {
            encoded.push(b'\n');
            self.bytes += encoded.len();
            self.recent.push_back(encoded);
            self.recent_dirty = true;
            while self.recent.len() > CAPACITY || self.bytes > super::MAX_BYTES as usize {
                if let Some(line) = self.recent.pop_front() {
                    self.bytes -= line.len()
                }
            }
            self.dirty = true;
        }
        if persist && (!self.no_local || self.remote.active()) {
            if self.pending.len() >= 4096 && self.remote.active() {
                Queue::lost(1);
            } else if self.pending.len() < 4096 {
                self.pending.push(row)
            }
        }
    }
    // The scope is bound to the receiving socket and the kernel UID.
    // These built-in listeners do not contribute to host response totals.
    fn denied(&mut self, scope: &str, data: &[u8]) {
        let [status @ 0..=1, reason] = data else {
            return;
        };
        let reason = match reason {
            b'G' => "global_block",
            b'H' => "hard_lock",
            _ => return,
        };
        let status = if *status == 1 { 403 } else { 444 };
        let count = self
            .blocks
            .entry(scope.into())
            .or_default()
            .entry(format!("{status}:{reason}"))
            .or_default();
        *count = count.saturating_add(1);
        self.dirty = true;
    }
    fn observe(&mut self, mut row: Event, at: i64, p: &Policy, stream: bool) {
        let key = &row.scope;
        let service = p.scopes.get(key);
        if service.is_none() && !matches!(key.as_str(), "default" | "admin") {
            return;
        }
        let peer = if row.ip.is_empty() && !stream {
            None
        } else if let Ok(ip) = address(&row.ip) {
            Some(ip)
        } else {
            return;
        };
        let location = || peer.map(country).unwrap_or_else(|| "ZZ".into());
        let status = (row.status / 100).saturating_sub(1) as usize;
        let mut code = None;
        let timed =
            row.status != 101 && !(row.method == "CONNECT" && row.status == 200) && !row.long_lived;
        if !stream && key != "admin" {
            self.dirty = true;
            self.traffic = true;
            let item = self.services.entry(key.clone()).or_default();
            item[status] = item[status].saturating_add(1);
            item[5] = item[5].saturating_add(row.bytes);
            item[6] = item[6].saturating_add(row.received);
            if timed {
                item[7] = item[7].saturating_add(1);
                item[8] = item[8].saturating_add((row.duration * 1e6) as u64);
            }
        }
        if !stream && key == "default" {
            self.unassigned[0] = self.unassigned[0].saturating_add(1);
            self.unassigned[1] = self.unassigned[1].saturating_add(row.bytes);
            self.unassigned[2 + status] = self.unassigned[2 + status].saturating_add(1);
            self.country_events
                .entry(code.get_or_insert_with(location).clone())
                .or_default()[1] += 1;
        }
        if !stream && service.is_some() {
            if key.starts_with("hosts:") {
                self.responses.entry(key.clone()).or_default()[status] += 1;
                if status == 1 || status >= 3 {
                    self.country_events
                        .entry(code.get_or_insert_with(location).clone())
                        .or_default()[if status == 1 { 4 } else { status - 1 }] += 1;
                }
            }
            let bucket = self
                .totals
                .entry((at / 3600 * 3600, key.clone()))
                .or_default();
            let values = [
                1,
                (400..500).contains(&row.status) as u64,
                (row.status >= 500) as u64,
                row.bytes,
                row.received,
            ];
            for (i, n) in values.iter().enumerate() {
                bucket[i] = bucket[i].saturating_add(*n);
                self.http[i] = self.http[i].saturating_add(*n);
            }
            if timed {
                self.http[5] = self.http[5].saturating_add((row.duration * 1000000.0) as u64);
                self.http[6] = self.http[6].saturating_add(1);
            }
        }
        if !matches!(
            row.block.as_str(),
            "global_block"
                | "hard_lock"
                | "deny_list"
                | "default_deny"
                | "cloudflare_required"
                | "source_unavailable"
        ) {
            row.block.clear()
        }
        if matches!(row.status, 403 | 444) {
            if row.block.is_empty() && key == "default" {
                row.block = "unassigned_host".into()
            }
            if !row.block.is_empty() {
                self.dirty = true;
                *self
                    .blocks
                    .entry(key.clone())
                    .or_default()
                    .entry(format!("{}:{}", row.status, row.block))
                    .or_default() += 1;
            }
        }
        let mut filter = None;
        if !stream
            && key.starts_with("hosts:")
            && !row.filter.is_empty()
            && let Some((id, i, epoch, label)) = p.filters.get(&row.filter)
        {
            if self.filter_hits.len() < 32768 {
                let hits = self
                    .filter_hits
                    .entry((*id, *i, epoch.clone()))
                    .or_default();
                *hits = hits.saturating_add(1);
            }
            filter = Some(label);
        }
        let Some(ip) = peer else { return };
        let persist = self.since.get(key).is_some_and(|start| *start <= at);
        if !persist && (!p.details || service.is_some_and(|s| s["access_log"] == false)) {
            return;
        }
        // Accounting above is independent of every detail sink. For
        // ephemeral local access the recent buffer still needs the row.
        if self.no_local
            && (!self.remote.active()
                || !persist && key != "admin"
                || if key == "default" {
                    !self.remote.accepts("default")
                } else {
                    !self.remote.accepts("access_allow") && !self.remote.accepts("access_blocked")
                })
        {
            return;
        }
        let method = match row.method.as_str() {
            m @ ("GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "OPTIONS" | "CONNECT" | "TRACE"
            | "PATCH" | "COPY" | "LOCK" | "MKCOL" | "MOVE" | "PROPFIND" | "PROPPATCH"
            | "UNLOCK") => m,
            m @ ("TCP" | "UDP") if stream => m,
            _ => "OTHER",
        };
        let code = code.unwrap_or_else(|| country(ip));

        let mut out = json!({"at":at,"scope":key,"status":row.status,"ip":ip,"method":method,"bytes":row.bytes,"received":row.received,"country":code});
        if let Some(label) = filter {
            out["filter"] = json!(label);
        }
        if protocol(&row.scheme) {
            out["scheme"] = json!(row.scheme)
        }
        if matches!(
            row.source.as_str(),
            "angie"
                | "upstream"
                | "access-denied"
                | "acme-missing"
                | "acme-local"
                | "acme-passthrough"
        ) {
            out["source"] = json!(row.source);
        }
        if !row.block.is_empty() {
            out["block"] = json!(row.block)
        } else if row.source == "angie" && matches!(row.status, 502 | 504) {
            out["reason"] = json!(if row.status == 502 {
                "upstream_gateway_error"
            } else {
                "upstream_timeout"
            });
        } else if row.status == 200
            && row.bytes == 0
            && method == "GET"
            && row.scheme.contains("-http")
        {
            out["reason"] = json!("upstream_empty_response");
        }
        if key == "admin" {
            // The console is the gateway itself. A final rejection from
            // the private sign-in responder is a gateway block.
            if matches!(row.status, 401 | 403 | 429 | 444) {
                out["source"] = json!("access-denied");
            }
            out["url"] = json!(if config::ADMIN_PATHS.contains(&row.url.as_str()) {
                row.url.as_str()
            } else {
                "/[redacted]"
            });
            return self.append(out, true);
        }
        if persist {
            if key == "default" {
                out["requested_host"] = json!(if visible_name(&row.url) {
                    &row.url
                } else {
                    "/"
                });
            } else if let Some(service) = service
                && let Some(s) = url(&row.url, service, &p.markers)
            {
                out["url"] = json!(s)
            }
        }
        self.append(out, persist);
    }

    fn angie(&mut self, raw: &[u8], at: i64, p: &Policy) {
        let Some((tag, payload)) = diagnostic::payload(raw) else {
            return;
        };
        if tag == "ysnp_access" {
            if let Some(row) = event(payload) {
                self.observe(row, at, p, false);
            }
            return;
        }
        if tag == "ysnp_sni" {
            if p.tls
                && (!self.no_local || self.remote.accepts("tls_rejected"))
                && let Some((pid, id, sni)) = diagnostic::hello(payload)
            {
                if self.hellos.len() >= 64 {
                    self.hellos.retain(|_, v| v.2 >= at);
                }
                if self.hellos.len() >= 64 && !self.hellos.contains_key(&pid) {
                    self.hellos.pop_first();
                }
                self.hellos.insert(pid, (id, sni, at + 2));
            }
            return;
        }
        if tag != "ysnp_error" {
            return;
        }
        let Some(item) = diagnostic::parse(payload) else {
            return;
        };
        if let Some(ip) = item.rejected() {
            let code = country(ip);
            self.dirty = true;
            self.country_events.entry(code.clone()).or_default()[0] += 1;
            let name = self
                .hellos
                .remove(&item.pid)
                .filter(|(id, _, until)| Some(*id) == item.connection && *until >= at)
                .map(|(_, name, _)| name);
            if p.tls && (!self.no_local || self.remote.accepts("tls_rejected")) {
                self.append(json!({"at":at,"scope":"tls_rejected","ip":ip,"country":code,"sni":name.as_deref().unwrap_or("/")}),true)
            }
        } else if item.severity != "info" {
            if !p.errors || self.no_local && !self.remote.accepts("errors") {
                *self
                    .errors
                    .entry((at / 3600 * 3600, item.severity, item.category()))
                    .or_default() += 1;
                return;
            }
            let service = p
                .servers
                .get(&item.server().to_ascii_lowercase())
                .map(String::as_str)
                .unwrap_or("default");
            let policy = p
                .scopes
                .get(service)
                .filter(|_| p.labels.contains_key(service));
            let (category, row) = item.render(at, service, policy, &p.markers);
            *self
                .errors
                .entry((at / 3600 * 3600, item.severity, category))
                .or_default() += 1;
            self.append(row, p.errors);
        }
    }
    // Audit and issuance events already live in SQLite. Copy only new,
    // committed fields to the traditional daily logs, in ID order.
    fn records(&mut self, lease: &Lease, p: &Policy) -> Result<()> {
        let start = self.recorded;
        let (last, count, mut batch)=lease.read(Path::new(DATA),|db,_|{
            let mut query=db.prepare("SELECT id,kind,payload FROM records WHERE kind IN ('audit','certificate_events','login_logs') AND id>? ORDER BY id LIMIT 512")?;
            let mut rows=query.query([start])?;
            let mut last=start;
            let mut count=0;
            let mut batch=Vec::new();
            while let Some(row)=rows.next()? {
                count+=1;
                last=row.get(0)?;
                let kind=row.get_ref(1)?.as_str()?;
                if kind=="login_logs" && !self.remote.accepts(kind) {continue}
                let record:Value=serde_json::from_str(row.get_ref(2)?.as_str()?)?;
                if let Some(item)=project(kind,&record,p){batch.push(item)}

            }
            Ok((last,count,batch))
        })?;
        if !batch.is_empty() {
            self.remote.submit(&batch, &p.labels);
            if p.local {
                batch.retain(|row| row["scope"] != "login_logs");
                self.quota.append(&batch, &p.labels, p.limit)?;
            }
        }
        self.recorded = last;
        self.more_records = count == 512;
        Ok(())
    }
    fn notice(&mut self, code: &[u8], at: i64, p: &Policy) {
        let (scope, message) = match code {
            b"M" => ("management", "Management ready"),
            b"P" => ("public", "Public login ready"),
            b"R" => {
                for row in &mut self.stats {
                    row[0] = 0
                }
                self.dirty = true;
                ("relay", "Relay started")
            }
            b"C" => ("management", "Angie configuration applied"),
            b"E" => ("management", "Angie update applied"),
            b"U" => ("management", "Application update applied"),
            _ => return,
        };
        if p.enabled || scope == "acme" {
            self.append(json!({"scope":scope,"message":message,"at":at}), true)
        }
    }
    fn stream(&mut self, raw: &[u8], at: i64, p: &Policy) {
        let Ok(value) = serde_json::from_slice::<Value>(raw) else {
            return;
        };
        if value[0] == "stats" {
            for (i, key) in ["tcp", "udp"].iter().enumerate() {
                for (j, field) in [
                    "active",
                    "opened_total",
                    "rejected_total",
                    "upstream_bytes_total",
                    "downstream_bytes_total",
                ]
                .iter()
                .enumerate()
                {
                    if let Some(n) = value[1][key][field]
                        .as_i64()
                        .filter(|n| (j == 0 || *n >= 0) && n.unsigned_abs() <= i64::MAX as u64 / 2)
                    {
                        let slot = &mut self.stats[i][j];
                        let updated = slot.saturating_add(n).max(0);
                        self.dirty |= *slot != updated;
                        *slot = updated;
                    }
                }
            }
        } else if value[0] == "access"
            && let (Some(id), Some(ip), Some(method @ ("TCP" | "UDP")), Some(status @ (200 | 403))) = (
                value[1].as_u64(),
                value[2].as_str(),
                value[3].as_str(),
                value[4].as_u64(),
            )
        {
            self.observe(
                Event {
                    scope: format!("streams:{id}"),
                    ip: ip.into(),
                    method: method.into(),
                    bytes: 0,
                    status: status as u16,
                    duration: 0.0,
                    long_lived: false,
                    received: 0,
                    source: String::new(),
                    scheme: String::new(),
                    block: String::new(),
                    filter: String::new(),
                    url: String::new(),
                },
                at,
                p,
                true,
            );
        }
    }
    fn snapshot(&mut self, p: &Policy) -> Result<()> {
        if !self.dirty && !self.remote.changed() {
            return Ok(());
        }
        // Counters can change without a new access event. Never copy or
        // rewrite the recent multi-megabyte log just to publish a counter.
        if self.recent_dirty {
            publish(EVENTS, |out| {
                for line in &self.recent {
                    out.write_all(line)?;
                }
                Ok(())
            })?;
            self.recent_dirty = false;
        }
        #[derive(serde::Serialize)]
        struct Stats<'a> {
            victoria: Value,
            at: i64,
            tcp: [i64; 5],
            udp: [i64; 5],
            http: [u64; 7],
            blocked: &'a BTreeMap<String, BTreeMap<String, u64>>,
            countries: &'a BTreeMap<String, [u64; 5]>,
            names: &'a BTreeMap<String, String>,
            responses: &'a BTreeMap<String, [u64; 5]>,
            unassigned: [u64; 7],
            services: &'a BTreeMap<String, [u64; 9]>,
        }
        let stats = Stats {
            victoria: self.remote.status(),
            at: now(),
            tcp: self.stats[0],
            udp: self.stats[1],
            http: self.http,
            blocked: &self.blocks,
            countries: &self.country_events,
            names: &p.names,
            responses: &self.responses,
            unassigned: self.unassigned,
            services: &self.services,
        };
        publish(METRICS, |out| Ok(serde_json::to_writer(out, &stats)?))?;
        self.dirty = false;
        Ok(())
    }
    fn flush(&mut self, lease: &Lease, p: &Policy) -> Result<()> {
        if !self.pending.is_empty() {
            self.remote.submit(&self.pending, &p.labels);
            if p.local
                && self
                    .quota
                    .append(&self.pending, &p.labels, p.limit)
                    .is_err()
            {
                eprintln!("Could not write access events. Check log storage.")
            }
            self.pending.clear();
        }
        if self.totals.is_empty() && self.errors.is_empty() && self.filter_hits.is_empty() {
            return Ok(());
        }
        lease.write(Path::new(DATA), |db, _| {
            crate::filters::flush(db,&self.filter_hits)?;
            if !self.totals.is_empty() {
                let mut hours = db.prepare(
                    "INSERT INTO http_hours(at,scope,requests,client_errors,server_errors,bytes,received)
                     VALUES(?,?,?,?,?,?,?) ON CONFLICT(at,scope) DO UPDATE SET requests=requests+excluded.requests,
                     client_errors=client_errors+excluded.client_errors,server_errors=server_errors+excluded.server_errors,
                     bytes=bytes+excluded.bytes,received=received+excluded.received",
                )?;
                for ((at, scope), v) in &self.totals {
                    hours.execute((at, scope, v[0], v[1], v[2], v[3], v[4]))?;
                }
            }
            if !self.errors.is_empty() {
                let mut errors = db.prepare(
                    "INSERT INTO nginx_errors(at,severity,category,occurrences) VALUES(?,?,?,?)
                     ON CONFLICT(at,severity,category) DO UPDATE SET occurrences=occurrences+excluded.occurrences",
                )?;
                for ((at, severity, category), n) in &self.errors {
                    errors.execute((at, severity, category, n))?;
                }
            }
            Ok(())
        })?;
        self.totals.clear();
        self.filter_hits.clear();
        self.errors.clear();
        Ok(())
    }
    fn refresh(&mut self, p: &Policy, at: i64) {
        self.no_local = !p.local;
        self.remote.configure(p.remote.as_ref());
        if !p.local {
            self.recent.clear();
            self.bytes = 0;
        }
        self.since
            .retain(|name, _| p.labels.contains_key(name) && p.enabled);
        if p.enabled {
            for name in p.labels.keys() {
                self.since.entry(name.clone()).or_insert(at);
            }
        }
        self.blocks.retain(|name, _| {
            p.scopes.contains_key(name) || matches!(name.as_str(), "admin" | "metrics" | "default")
        });

        self.responses.retain(|name, _| p.scopes.contains_key(name));
        self.services
            .retain(|name, _| name == "default" || p.scopes.contains_key(name));
        self.hellos.clear();
        if !p.enabled {
            self.traffic = false;
            self.recent.clear();
            self.bytes = 0;
            self.pending.clear();
            self.blocks.clear();
            self.country_events.clear();
            self.http = [0; 7];
            self.responses.clear();
            self.services.clear();
            self.unassigned = [0; 7];
            self.stats = [[0; 5]; 2];
        }
        self.dirty = true;
        self.recent_dirty = true;
    }
}
fn publish(path: &str, write: impl FnOnce(&mut io::BufWriter<File>) -> Result<()>) -> Result<()> {
    let stage = format!("{path}.next");
    let f = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&stage)?;
    let mut writer = io::BufWriter::with_capacity(32 * 1024, f);
    write(&mut writer)?;
    writer.flush()?;
    fs::rename(stage, path)?;
    Ok(())
}
fn prune(lease: &Lease, p: &Policy, at: i64) -> Result<()> {
    lease.write(Path::new(DATA), |db, _| {
        let cutoff = at - p.retention * 86400;
        db.execute(
            "DELETE FROM records WHERE kind IN ('audit','login_logs') AND updated<?",
            [cutoff],
        )?;
        db.execute("DELETE FROM http_hours WHERE at<?", [cutoff])?;
        db.execute("DELETE FROM nginx_errors WHERE at<?", [cutoff])?;
        db.execute("DELETE FROM identities WHERE expires<=?", [at])?;
        db.execute("DELETE FROM used_codes WHERE at<?", [at - 120])?;
        db.execute("DELETE FROM api_tokens WHERE expires<=?", [at])?;
        db.execute("DELETE FROM form_keys WHERE expires<=?", [at])?;
        Ok(())
    })?;
    archive::maintain(at, p.retention, p.limit)
}
pub(crate) fn retention(lease: &Lease) -> Result<()> {
    archive::directory(Path::new(archive::ROOT), true)?;
    let p = Policy::load(lease)?;
    prune(lease, &p, now())
}
pub fn serve(fd: i32) -> Result<()> {
    if fd < 3 || unsafe { libc::geteuid() != 0 || libc::fcntl(fd, libc::F_GETFD) < 0 } {
        return Err("isolated log worker required".into());
    }
    let data = Path::new(DATA);
    let lease = Lease::from_file(data, unsafe { File::from_raw_fd(fd) })?;
    unsafe {
        libc::umask(0o077);
        for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGQUIT] {
            if libc::signal(sig, stop as *const () as libc::sighandler_t) == libc::SIG_ERR {
                return Err(io::Error::last_os_error().into());
            }
        }
    }
    archive::directory(Path::new(archive::ROOT), true)?;
    if archive::adopt(Path::new(archive::ROOT)).is_err() {
        eprintln!("Previous access directory could not be adopted. Check private ownership.");
    }
    let inputs = [
        (socket(SIGNAL, 0)?, 0),
        (socket(HTTP_SOCKET, 101)?, 100),
        (socket(STREAM_SOCKET, 111)?, 111),
        (socket(super::ADMIN_DENIALS, 0)?, 110),
        (socket(super::METRICS_DENIALS, 0)?, 114),
    ];
    let rules = 2 | 4 | 8 | 32 | 256 | 16384;
    let mut files = crate::isolation::database()?;
    files.extend([
        (archive::ROOT, rules | 16 | 128),
        ("/run/ysnp-jobs", rules),
        (crate::feeds::DIRECTORY, 4),
    ]);
    for path in ["/etc/hosts", "/etc/resolv.conf"] {
        if Path::new(path).is_file() {
            files.push((path, 4))
        }
    }
    crate::isolation::landlock(&files)?;
    drop(crate::isolation::exec_gate()?);
    let mut policy = Policy::load(&lease)?;
    if policy.local
        && lease
            .write(data, |db, _| archive::export(db, Path::new(archive::ROOT)))
            .is_err()
    {
        eprintln!("Previous access rows retained for a later export.");
    }
    let mut state = State::default();
    state.refresh(&policy, 0);
    state.recorded = lease.read(data, |db, _| {
        Ok(
            db.query_row("SELECT COALESCE(max(id),0) FROM records", [], |row| {
                row.get(0)
            })?,
        )
    })?;
    let mut control = unsafe { std::os::unix::net::UnixStream::from_raw_fd(0) };
    // Reuse the private readiness socket only with a matching supervisor.
    let mut activity = if std::env::var("YSNP_TRAFFIC_WAKE").as_deref() == Ok("1") {
        control.write_all(b"T")?;
        control.set_nonblocking(true)?;
        Some(control)
    } else {
        control.write_all(b"L")?;
        drop(control);
        None
    };
    let mut descriptors = inputs.each_ref().map(|(s, _)| libc::pollfd {
        fd: s.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    });
    let mut buf = [0; 8192];
    let mut last_flush = Instant::now();
    let mut last_snapshot = last_flush;
    while !STOP.load(Ordering::Relaxed) {
        let wait = if state.more_records {
            0
        } else if state.dirty {
            1000i32.saturating_sub(last_snapshot.elapsed().as_millis().min(1000) as i32)
        } else if state.pending.is_empty()
            && state.totals.is_empty()
            && state.errors.is_empty()
            && state.filter_hits.is_empty()
        {
            60000
        } else {
            (policy.interval as i32 * 1000 - (last_flush.elapsed().as_millis().min(60000) as i32))
                .max(0)
        };
        let rc = unsafe { libc::poll(descriptors.as_mut_ptr(), descriptors.len() as _, wait) };
        if rc < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error.into());
        }
        let at = now();
        for (i, (s, uid)) in inputs.iter().enumerate() {
            if descriptors[i].revents & libc::POLLIN == 0 {
                continue;
            }
            for _ in 0..256 {
                let Some(n) = receive(s, *uid, &mut buf)? else {
                    break;
                };
                if n == 0 {
                    continue;
                }
                if i == 0 {
                    if &buf[..n] == b"C" {
                        let _ = state.flush(&lease, &policy);
                        policy = Policy::load(&lease)?;
                        state.refresh(&policy, at + 1);
                    }
                    if &buf[..n] == b"A" {
                        state.more_records = true;
                    }
                    if buf[0] == b'[' {
                        if state.remote.active()
                            && let Ok((kind, record)) =
                                serde_json::from_slice::<(String, Value)>(&buf[..n])
                            && matches!(
                                kind.as_str(),
                                "audit" | "certificate_events" | "login_logs"
                            )
                            && let Some(row) = project(&kind, &record, &policy)
                        {
                            state.remote.submit(&[row], &policy.labels);
                        }
                    } else {
                        state.notice(&buf[..n], at, &policy);
                    }
                } else if policy.enabled {
                    match i {
                        1 => state.angie(&buf[..n], at, &policy),
                        2 => state.stream(&buf[..n], at, &policy),
                        3 => state.denied("admin", &buf[..n]),
                        4 => state.denied("metrics", &buf[..n]),
                        _ => unreachable!(),
                    }
                }
                buf[..n].fill(0);
            }
        }
        if state.more_records && state.records(&lease, &policy).is_err() {
            state.more_records = false;
            eprintln!("Change archive unavailable. Check storage.");
        }
        if last_snapshot.elapsed() >= Duration::from_secs(1) {
            if state.snapshot(&policy).is_err() {
                eprintln!("In-memory log buffer unavailable.")
            } else if std::mem::take(&mut state.traffic)
                && let Some(channel) = &mut activity
            {
                // At most once per published batch. A full socket already
                // has a pending wakeup and must never stall the collector.
                let _ = channel.write(b"T");
            }
            last_snapshot = Instant::now();
        }
        if last_flush.elapsed() >= Duration::from_secs(policy.interval)
            || state.pending.len() >= 2048
        {
            if state.flush(&lease, &policy).is_err() {
                eprintln!("Hourly traffic aggregation delayed.")
            }
            last_flush = Instant::now()
        }
    }
    if state.more_records {
        let _ = state.records(&lease, &policy);
    }
    state.flush(&lease, &policy)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn management_and_metrics_count_only_policy_blocks() {
        use crate::access::{Decision::Deny, Reason::*};
        let mut state = State::default();
        for forbidden in [true, false] {
            assert_eq!(
                super::super::close_blocked(Deny(GlobalBlock), forbidden),
                !forbidden
            );
            assert_eq!(
                super::super::close_blocked(Deny(HardLock), forbidden),
                !forbidden
            );
            assert!(!super::super::close_blocked(
                Deny(MetricsNetwork),
                forbidden
            ));
            for scope in ["admin", "metrics"] {
                state.denied(scope, &[u8::from(forbidden), b'G']);
                state.denied(scope, &[u8::from(forbidden), b'H']);
            }
        }
        state.denied("admin", &[1, b'X']);
        state.denied("metrics", &[0, b'G', b'H']);
        for scope in ["admin", "metrics"] {
            let counts = &state.blocks[scope];
            assert_eq!(counts.len(), 4);
            for status in ["403", "444"] {
                for reason in ["hard_lock", "global_block"] {
                    assert_eq!(counts[&format!("{status}:{reason}")], 1);
                }
            }
        }
        assert!(state.recent.is_empty() && state.pending.is_empty());
    }
    fn policy() -> Policy {
        Policy {
            local: true,
            remote: None,
            filters: BTreeMap::new(),
            enabled: true,
            details: true,
            errors: true,
            tls: true,
            retention: 30,
            limit: 5 << 30,
            interval: 10,
            markers: config::MARKERS.split('|').map(str::to_string).collect(),
            labels: BTreeMap::from([("hosts:1".into(), "Example".into())]),
            names: BTreeMap::default(),
            servers: BTreeMap::from([("example.test".into(), "hosts:1".into())]),
            scopes: BTreeMap::from([("hosts:1".into(), json!({}))]),
        }
    }
    fn observe(state: &mut State, p: &Policy, tag: &str, line: &str) {
        state.angie(
            format!("<134>Dec  9 21:00:00 ysnp_{tag}: {line}").as_bytes(),
            3600,
            p,
        );
    }
    #[test]
    fn quiet_streams_and_console_do_not_republish_metrics() {
        let p = policy();
        let mut state = State::default();
        state.stream(
            br#"["stats",{"udp":{"active":0,"opened_total":0}}]"#,
            3600,
            &p,
        );
        observe(
            &mut state,
            &p,
            "access",
            r#"{"ip":"192.0.2.1","method":"GET","status":200,"scope":"admin","bytes":42,"url":"/logs"}"#,
        );
        assert!(!state.dirty && !state.recent_dirty);
        assert_eq!(state.pending.len(), 1);
        state.stream(br#"["stats",{"tcp":{"active":1}}]"#, 3600, &p);
        assert!(state.dirty);
        assert_eq!(state.stats[0][0], 1);
    }

    #[test]
    fn disabled_details_preserve_hourly_errors_and_tls_counts() {
        let mut p = policy();
        p.local = false;
        let mut state = State::default();
        state.refresh(&p, 0);
        observe(
            &mut state,
            &p,
            "error",
            r#"2026/12/22 01:02:03 [error] 20#21: *146 upstream timed out while reading response header from upstream, client: "192.0.2.1""#,
        );
        observe(
            &mut state,
            &p,
            "error",
            r#"2026/12/22 01:02:03 [info] 11#11: *1 handshake rejected while SSL handshaking, client: "192.0.2.1""#,
        );
        assert_eq!(state.errors[&(3600, "error", "Upstream timeout")], 1);
        assert_eq!(state.country_events.values().next().unwrap()[0], 1);
        assert!(state.pending.is_empty() && state.recent.is_empty());
    }
    #[test]
    fn console_details_are_separate_from_unassigned_and_host_denials() {
        let mut p = policy();
        p.labels.insert("default".into(), "unassigned-http".into());
        let mut state = State::default();
        state.refresh(&p, 0);
        for scope in ["hosts:1", "default", "admin"] {
            let row = json!({"ip":"192.0.2.1","method":"GET","status":403,"bytes":42,"scope":scope,"url":"/settings","block":"hard_lock"});
            observe(&mut state, &p, "access", &row.to_string());
        }
        assert_eq!(state.pending.len(), 3);
        assert_eq!(state.pending[0]["scope"], "hosts:1");
        assert_eq!(state.pending[1]["scope"], "default");
        assert_eq!(state.pending[2]["scope"], "admin");
        let mut line = String::new();
        archive::render(
            &state.pending[2],
            &p.labels,
            &mut line,
            &super::super::stamp(3600).unwrap(),
        )
        .unwrap();
        assert!(line.contains("192.0.2.1 GET 403 42 access-denied reason=hard_lock /settings"));
        assert!(
            super::super::search::Fields::parse(line.trim())
                .unwrap()
                .blocked()
        );
        assert_eq!(state.recent.len(), 2);
        assert_eq!(state.blocks["default"]["403:hard_lock"], 1);
        let row = json!({"ip":"192.0.2.1","method":"POST","status":200,"bytes":21,"scope":"admin","url":"/login?private=hidden"});
        observe(&mut state, &p, "access", &row.to_string());
        assert!(!state.pending[3].to_string().contains("hidden"));
        assert_eq!(state.pending[3]["url"], "/[redacted]");
    }
    #[test]
    fn host_country_2xx_survives_without_local_details() {
        let mut p = policy();
        p.local = false;
        let mut state = State::default();
        state.refresh(&p, 0);
        for status in [200, 204, 299, 301, 404, 502] {
            observe(&mut state,&p,"access",&json!({"ip":"192.0.2.1","method":"GET","bytes":12,"status":status,"scope":"hosts:1"}).to_string());
        }
        assert_eq!(state.country_events.values().next(), Some(&[0, 0, 1, 1, 3]));
        assert!(state.recent.is_empty() && state.pending.is_empty());
    }
    #[test]
    fn filter_log_and_anonymous_hits_accept_only_known_tokens() {
        let mut p = policy();
        p.filters.insert(
            "deny_8_1_0123456789abcdef".into(),
            (8, 1, "0123456789abcdef".into(), "Example #8/1 deny".into()),
        );
        let mut state = State::default();
        state.refresh(&p, 0);
        let mut event = json!({"ip":"192.0.2.1","method":"GET","bytes":12,"status":410,"scope":"hosts:1","filter":"deny_8_1_0123456789abcdef"});
        observe(&mut state, &p, "access", &event.to_string());
        assert_eq!(
            serde_json::from_slice::<Value>(state.recent.back().unwrap()).unwrap()["filter"],
            "Example #8/1 deny"
        );
        event["ip"] = json!("");
        observe(&mut state, &p, "access", &event.to_string());
        event["filter"] = json!("invalid");
        observe(&mut state, &p, "access", &event.to_string());
        assert_eq!(state.filter_hits.values().copied().collect::<Vec<_>>(), [2]);
        assert_eq!(state.recent.len(), 1);
    }
    #[test]
    fn anonymous_count_without_logging_and_no_backfill() {
        let mut p = policy();
        p.labels.clear();
        p.details = false;
        let mut state = State::default();
        state.refresh(&p, 0);
        let mut event = json!({"ip":"","method":"","bytes":66,"received":10,"duration":0.2,"status":502,"scope":"hosts:1","source":"angie"});
        assert!(!state.traffic);
        event["scope"] = json!("admin");
        observe(&mut state, &p, "access", &event.to_string());
        assert!(!state.traffic);
        event["scope"] = json!("hosts:1");
        observe(&mut state, &p, "access", &event.to_string());
        assert!(state.traffic);
        assert_eq!(state.http, [1, 0, 1, 66, 10, 200000, 1]);
        assert_eq!(state.totals[&(3600, "hosts:1".into())], [1, 0, 1, 66, 10]);
        assert!(state.recent.is_empty() && state.pending.is_empty());
        p.labels = policy().labels;
        state.refresh(&p, 3601);
        event["ip"] = json!("192.0.2.1");
        event["method"] = json!("SENSITIVE");
        event["url"] = json!("https://example.test/one/api-key/private");
        observe(&mut state, &p, "access", &event.to_string());
        assert!(state.pending.is_empty());
        let next = format!("<134>Dec  9 21:00:00 ysnp_access: {event}");
        state.angie(next.as_bytes(), 7200, &p);
        assert_eq!(state.pending.len(), 1);
        let out = &state.pending[0];
        assert_eq!(out["method"], "OTHER");
        assert_eq!(out["reason"], "upstream_gateway_error");
        assert_eq!(out["url"], "https://example.test/one/api-key/[redacted]");
        assert!(state.blocks.is_empty());
        assert_eq!(state.totals.len(), 2);
    }
    #[test]
    fn url_policy_restricts_sanitized_paths() {
        let mut p = policy();
        p.markers.push("ticket.id".into());
        for v in [
            "cookie/token",
            "secret",
            "key",
            "otp",
            "ticket.ID",
            "totp",
            "oauth",
            "passcode",
        ] {
            let origin = format!("https://example.test/{v}");
            assert_eq!(
                url(
                    &format!("{origin}/private/details"),
                    &Value::Null,
                    &p.markers
                ),
                Some(origin + REDACTED)
            );
        }
        let allowed = json!({"access_log_url":"allowlist","access_log_paths":["/public"]});
        for suffix in ["/private", "/api/key/secret", "/key%2Fsecret"] {
            assert_eq!(
                url(
                    &format!("https://example.test{suffix}"),
                    &allowed,
                    &p.markers
                )
                .as_deref(),
                Some("https://example.test")
            );
        }
        assert!(url("https://example.test/?secret", &allowed, &p.markers).is_none());
        assert!(url("https://x:secret@example.test/", &allowed, &p.markers).is_none());
        assert!(
            url(
                "http://example.test/.well-known/acme-challenge/private",
                &Value::Null,
                &p.markers
            )
            .is_none()
        );
    }
    #[test]
    fn rejected_sni_bound_to_worker_and_connection_and_never_reused() {
        let p = policy();
        let mut s = State::default();
        for (pid, name) in [(11, "accepted.test"), (12, "Rejected.Test.")] {
            observe(&mut s,&p,"sni",&json!({"time":"test","level":"debug","pid":pid,"tid":pid,"connection":1,"src":"ngx_http_request.c","message":format!("SSL server name: \"{name}\"")}).to_string());
        }
        for (pid, id) in [(11, 2), (12, 1), (12, 1)] {
            observe(
                &mut s,
                &p,
                "error",
                &format!(
                    r#"2026/12/22 01:02:03 [info] {pid}#{pid}: *{id} handshake rejected while SSL handshaking, client: "[2001:db8::1]", server: "[::]:443""#
                ),
            );
        }
        observe(
            &mut s,
            &p,
            "error",
            r#"2026/12/22 01:02:03 [info] 24#24: *4 handshake rejected while SSL handshaking, client: "hidden, client: 192.0.2.2, server: secret""#,
        );
        assert_eq!(
            s.pending
                .iter()
                .map(|r| r["sni"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["/", "rejected.test", "/"]
        );
        assert!(s.pending.iter().all(|v| v["ip"] == "2001:db8::1"));
        assert!(s.recent.is_empty());
    }
    #[test]
    fn diagnostics_only_use_trusted_prefix_and_filter_all_request_fields() {
        let mut p = policy();
        let mut s = State::default();
        let message = r#"2026/12/22 01:02:03 [error] 20#21: *146 upstream timed out while reading response header from upstream, client: "2001:db8::1", server: "example.test", request_line: "GET /photos?key=hidden HTTP/2.0", upstream: "http://192.0.2.1:8080/images?key=hidden", referrer: "https://example.test/hidden""#;
        observe(&mut s, &p, "error", message);
        assert_eq!(s.pending[0]["category"], "Upstream timeout");
        let text = s.pending[0]["message"].as_str().unwrap();
        for value in [
            "20#21: *146",
            "GET /photos HTTP/2.0",
            "http://192.0.2.1:8080/images",
            "reason=upstream_timeout",
            "client: 2001:db8::1",
        ] {
            assert!(text.contains(value))
        }
        p.labels.clear();
        observe(&mut s, &p, "error", message);
        let text = s.pending[1]["message"].as_str().unwrap();
        for value in ["photos", "2001:db8", "images"] {
            assert!(!text.contains(value))
        }
        observe(
            &mut s,
            &p,
            "error",
            r#"2026/12/22 01:02:03 [warn] 20#21: *2 client sent invalid header: "Authorization: Bearer hidden", request: "GET /login HTTP/1.1""#,
        );
        for row in &s.pending {
            assert!(!row.to_string().contains("hidden"))
        }
        assert_eq!(s.errors.len(), 2);
        assert!(s.recent.is_empty());
    }
}

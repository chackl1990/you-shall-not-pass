//! Static, read-only snapshot for private integration tests. No browser grants,
//! DNS, dynamic feeds or editable policies. Policy and secrets stay here.
//! Restart the gateway to replace the entire snapshot and all existing flows.
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::AsRawFd;
use std::os::unix::{fs::MetadataExt, net::UnixStream, process::CommandExt};
use std::process::{Child, Command, Stdio};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use ysnp::{
    Result,
    access::{Decision, Policy},
};

const REV: [u64; 2] = [1, 1];
const MAX: usize = 128;
const TIMEOUT: Duration = Duration::from_secs(5);

struct Stream {
    policy: Policy,
    tcp: bool,
    udp: bool,
}
struct Snapshot {
    routes: Vec<Value>,
    policies: HashMap<u64, Stream>,
    interval: f64,
}

fn port(raw: &Value) -> Result<u16> {
    let n = match raw.as_str() {
        Some(s) if s.bytes().all(|v| v.is_ascii_digit()) => s.parse()?,
        _ => u16::try_from(raw.as_u64().ok_or("invalid port")?)?,
    };
    if n == 0 {
        return Err("zero stream port".into());
    }
    Ok(n)
}
fn reserved(n: u16) -> bool {
    n < 1024 || matches!(n, 8181 | 8182 | 19080 | 19081 | 19082 | 19083 | 19443)
}
fn limit(row: &Value, name: &str, default: u64) -> Result<u64> {
    match row.get(name) {
        None => Ok(default),
        Some(v) => v
            .as_u64()
            .filter(|n| (1..=352).contains(n))
            .ok_or_else(|| "invalid stream limit".into()),
    }
}
fn interval(settings: &Value) -> Result<f64> {
    let Some(value) = settings.get("stream_check_interval") else {
        return Ok(3.0);
    };
    let seconds = if let Some(raw) = value.as_str() {
        let raw = raw.trim().replace(',', ".");
        let (whole, fract) = raw.split_once('.').unwrap_or((&raw, "0"));
        if !(1..=2).contains(&whole.len())
            || fract.is_empty()
            || !whole
                .bytes()
                .chain(fract.bytes())
                .all(|b| b.is_ascii_digit())
        {
            return Err("invalid stream interval".into());
        }
        raw.parse()?
    } else {
        value.as_f64().ok_or("invalid stream interval")?
    };
    if !(0.1..=60.0).contains(&seconds) {
        return Err("invalid stream interval".into());
    }
    Ok(seconds)
}

impl Snapshot {
    fn build(settings: &Value, rows: &[Value], lists: &[Value], locks: &[Value]) -> Result<Self> {
        let mut routes = Vec::new();
        let mut policies = HashMap::new();
        let mut sockets = HashSet::new();
        let mut ids = HashSet::new();
        for row in rows {
            if row["enabled"] != true {
                continue;
            }
            let id = row["id"]
                .as_u64()
                .filter(|n| *n > 0)
                .ok_or("invalid stream id")?;
            if !ids.insert(id) {
                return Err("duplicate stream id".into());
            }
            let incoming = port(&row["incoming_port"])?;
            let tcp = row["tcp"] == true;
            let udp = row["udp"] == true;
            // Do not silently let an eligible row take an unsupported row's port.
            for (p, active) in [("tcp", tcp), ("udp", udp)] {
                if active && !sockets.insert((incoming, p)) {
                    return Err("stream listener conflict".into());
                }
            }
            // Policy::compile handles both defaults and allow/deny conflicts.
            // Even a full login exception for an authenticated stream only
            // waives credentials at the portal. It still needs a browser lease.
            if row["login"] != "none"
                || ["stream_tls", "migration_blocked", "cloudflare_only"]
                    .iter()
                    .any(|&k| row.get(k).is_some_and(|v| v != false))
                || row
                    .get("connection_mode")
                    .is_some_and(|v| v != "restricted" && v != "unrestricted")
                || ["tcp", "udp"]
                    .iter()
                    .any(|&k| row.get(k).is_some_and(|v| !v.is_boolean()))
                || reserved(incoming)
                || !tcp && !udp
            {
                continue;
            }
            let Ok(target) = ysnp::access::address(row["target"].as_str().unwrap_or("")) else {
                continue;
            };
            let destination = port(&row["port"])?;
            if target.is_unspecified()
                || target.is_multicast()
                || matches!(target, IpAddr::V4(v) if v.is_broadcast() || v.is_link_local())
                || matches!(target, IpAddr::V6(v) if v.is_unicast_link_local())
                || target.is_loopback() && reserved(destination)
            {
                continue;
            }
            let Ok(policy) =
                Policy::compile(settings, Some(row), &format!("streams:{id}"), lists, locks)
            else {
                continue;
            };
            if routes.len() >= MAX {
                return Err("too many stream listeners".into());
            }
            routes.push(json!({"id":id,"incoming_port":incoming,"tcp":tcp,"udp":udp,
                "target":target,"port":destination,"stream_tls":false,
                "connection_limit":limit(row,"connection_limit",112)?,
                "client_connection_limit":limit(row,"client_connection_limit",32)?}));
            policies.insert(id, Stream { policy, tcp, udp });
        }
        for r in &routes {
            let dst = port(&r["port"])?;
            if r["target"] == "127.0.0.1"
                && ["tcp", "udp"]
                    .iter()
                    .any(|&p| r[p] == true && sockets.contains(&(dst, p)))
            {
                return Err("stream relay loop".into());
            }
        }
        Ok(Self {
            routes,
            policies,
            interval: interval(settings)?,
        })
    }

    fn permit(&self, msg: &Value, now: i64) -> bool {
        let Some([op, rev, id, ip, proto]) = msg.as_array().map(Vec::as_slice) else {
            return false;
        };
        if op != "allow"
            || !matches!(rev.as_array().map(Vec::as_slice), Some([a,b]) if *a == REV[0] && *b == REV[1])
        {
            return false;
        }
        let Some(service) = id.as_u64().and_then(|id| self.policies.get(&id)) else {
            return false;
        };
        let Some(ip) = ip
            .as_str()
            .filter(|s| s.parse::<Ipv4Addr>().is_ok_and(|v| v.is_loopback()))
        else {
            return false;
        };
        (proto.is_null() || proto == "tcp" && service.tcp || proto == "udp" && service.udp)
            && service.policy.check(ip, now) == Decision::Allow
    }
}

struct Channel(BufReader<UnixStream>);
impl Channel {
    fn read(&mut self) -> Result<Value> {
        let mut line = Vec::new();
        (&mut self.0).take(4096).read_until(b'\n', &mut line)?;
        if line.last() != Some(&b'\n') {
            return Err("relay message boundary".into());
        }
        Ok(serde_json::from_slice(&line)?)
    }
    fn send(&mut self, data: &Value) -> Result<()> {
        let mut line = serde_json::to_vec(data)?;
        line.push(b'\n');
        self.0.get_mut().write_all(&line)?;
        Ok(())
    }
    fn configure(&mut self, policy: &Snapshot) -> Result<()> {
        if self.read()? != json!(["isolation", true]) || self.read()? != json!(["config", null]) {
            return Err("unconfirmed relay isolation".into());
        }
        self.send(&json!([REV, policy.interval, false, policy.routes]))?;
        if self.read()? != json!(["applied", REV]) {
            return Err("unconfirmed relay listeners".into());
        }
        self.0.get_ref().set_read_timeout(None)?;
        Ok(())
    }
    fn serve(&mut self, policy: &Snapshot) -> Result<()> {
        loop {
            let msg = self.read()?;
            if msg[0] != "allow" {
                return Err("unexpected relay operation".into());
            }
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)?
                .as_secs()
                .try_into()?;
            self.send(&json!([REV, policy.permit(&msg, now)]))?;
        }
    }
}

pub(super) struct Handle {
    child: Child,
    // Losing the parent closes the wake endpoint and all active relay flows.
    _notify: UnixStream,
    worker: Option<JoinHandle<()>>,
}
impl Handle {
    pub(super) fn alive(&self) -> bool {
        self.worker.as_ref().is_some_and(|w| !w.is_finished())
    }
}
impl Drop for Handle {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn spawn(exe: &File, wake: &UnixStream, control: &UnixStream) -> Result<Child> {
    let meta = exe.metadata()?;
    if unsafe { libc::geteuid() } == 0
        || !meta.is_file()
        || meta.uid() != 0
        || meta.mode() & 0o6022 != 0
        || meta.mode() & 1 == 0
    {
        return Err("unsafe relay user or executable".into());
    }
    let bin = exe.as_raw_fd();
    let input = wake.as_raw_fd();
    let fd = control.as_raw_fd();
    if bin <= 3 || input < 3 || fd <= 3 {
        return Err("conflicting relay descriptors".into());
    }
    let mut launch = Command::new("/usr/local/bin/ysnp-relay");
    let parent = unsafe { libc::getpid() };
    launch
        .env_clear()
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    // No pathname fallback and no inherited environment or database handles.
    unsafe {
        launch.pre_exec(move || {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0
                || libc::getppid() != parent
                || libc::dup2(input, 0) < 0
                || libc::dup2(fd, 3) < 0
                || libc::syscall(
                    libc::SYS_close_range,
                    4u32,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                ) < 0
            {
                return Err(io::Error::last_os_error());
            }
            let args = [c"ysnp-relay".as_ptr(), std::ptr::null()];
            let env = [c"YSNP_LOOPBACK_ONLY=1".as_ptr(), std::ptr::null()];
            libc::syscall(
                libc::SYS_execveat,
                bin,
                c"".as_ptr(),
                args.as_ptr(),
                env.as_ptr(),
                libc::AT_EMPTY_PATH,
            );
            Err(io::Error::last_os_error())
        });
    }
    Ok(launch.spawn()?)
}

pub(super) fn launch(
    settings: &Value,
    streams: &[Value],
    lists: &[Value],
    locks: &[Value],
    relay: File,
) -> Result<Option<Handle>> {
    if !streams.iter().any(|r| r["enabled"] == true) {
        return Ok(None);
    }
    let snapshot = Snapshot::build(settings, streams, lists, locks)?;
    let count = snapshot.routes.len();
    eprintln!("Loopback stream routes: {count}");
    if count == 0 {
        return Ok(None);
    }
    let (parent, control) = UnixStream::pair()?;
    let (notify, input) = UnixStream::pair()?;
    parent.set_read_timeout(Some(TIMEOUT))?;
    parent.set_write_timeout(Some(TIMEOUT))?;
    let child = spawn(&relay, &input, &control)?;
    drop(control);
    drop(input);
    drop(relay);
    let mut handle = Handle {
        child,
        _notify: notify,
        worker: None,
    };
    let (started, ack) = std::sync::mpsc::sync_channel(1);
    handle.worker = Some(
        thread::Builder::new()
            .name("stream-policy".into())
            .spawn(move || {
                let mut channel = Channel(BufReader::new(parent));
                // Landlock and seccomp are per thread. Install before processing any
                // reply from the separate relay, including the isolation handshake.
                if ysnp::isolation::landlock(&[]).is_err() {
                    return;
                }
                let Ok(gate) = ysnp::isolation::exec_gate() else {
                    return;
                };
                drop(gate);
                if channel.configure(&snapshot).is_err() || started.send(()).is_err() {
                    return;
                }
                if let Err(err) = channel.serve(&snapshot) {
                    eprintln!("Relay channel closed: {err}");
                }
            })?,
    );
    ack.recv_timeout(TIMEOUT + TIMEOUT)
        .map_err(|_| "relay did not confirm startup")?;
    Ok(Some(handle))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn row() -> Value {
        json!({"id":5,"enabled":true,"tcp":true,"udp":true,"incoming_port":"14111","target":"127.0.0.1",
            "port":"14112","login":"none","allow_ids":[2],"default_rule":"deny","private":"must not escape"})
    }
    fn lists() -> Vec<Value> {
        vec![json!({"id":2,"name":"local","type":"ip","entries":["127.0.0.1"]})]
    }
    fn policy(row: Value) -> Result<Snapshot> {
        Snapshot::build(
            &json!({"stream_check_interval":"0,5"}),
            &[row],
            &lists(),
            &[],
        )
    }
    fn request() -> Value {
        json!(["allow", REV, 5, "127.0.0.1", "tcp"])
    }

    #[test]
    fn exact_scope_revision_ip_and_protocol() -> Result<()> {
        let rules = policy(row())?;
        assert_eq!(rules.routes.len(), 1);
        assert_eq!(rules.routes[0]["connection_limit"], 112);
        assert_eq!(rules.routes[0]["client_connection_limit"], 32);
        assert!(!rules.routes[0].to_string().contains("must not escape"));
        for proto in [json!("tcp"), json!("udp"), Value::Null] {
            let mut r = request();
            r[4] = proto;
            assert!(rules.permit(&r, 3));
        }
        for (i, bad) in [
            (0, json!("stage")),
            (1, json!([1, 0])),
            (2, json!(4)),
            (3, json!("127.0.0.2")),
            (3, json!("10.0.0.1")),
            (4, json!("icmp")),
        ] {
            let mut r = request();
            r[i] = bad;
            assert!(!rules.permit(&r, 3));
        }
        let mut r = row();
        r["tcp"] = json!(false);
        assert!(!policy(r)?.permit(&request(), 3));
        Ok(())
    }

    #[test]
    fn static_deny_and_default_for_new_flows_and_rechecks() -> Result<()> {
        let mut r = row();
        r["default_rule"] = json!("allow");
        r["deny_ids"] = json!([2]);
        r["allow_ids"] = json!([]);
        r["bypass_ids"] = json!([2]);
        r["logic"] = json!("or");
        let rules = policy(r.clone())?;
        assert_eq!(rules.routes.len(), 1);
        for proto in [json!("tcp"), json!("udp"), Value::Null] {
            for (ip, allowed) in [
                ("127.0.0.1", false),
                ("127.0.0.2", true),
                ("10.0.0.1", false),
            ] {
                assert_eq!(
                    rules.permit(&json!(["allow", REV, 5, ip, proto]), 3),
                    allowed
                );
            }
        }
        r["default_rule"] = json!("deny");
        let closed = policy(r)?;
        assert!(!closed.permit(&json!(["allow", REV, 5, "127.0.0.2", "tcp"]), 3));
        Ok(())
    }

    #[test]
    fn combined_ranges_respect_conflict_global_blocks_and_invalid_sources() -> Result<()> {
        let mut lists = lists();
        lists.push(
            json!({"id":3,"name":"local subnet","type":"network","entries":["127.0.0.0/30"]}),
        );
        lists.push(json!({"id":4,"name":"local group","type":"combined","list_ids":[3]}));
        let mut r = row();
        r["allow_ids"] = json!([4]);
        r["deny_ids"] = json!([2]);
        let build = |r: &Value, settings: Value, lists: &[Value]| {
            Snapshot::build(&settings, std::slice::from_ref(r), lists, &[])
        };
        let rules = build(&r, json!({}), &lists)?;
        assert!(!rules.permit(&request(), 3));
        assert!(rules.permit(&json!(["allow", REV, 5, "127.0.0.2", "udp"]), 3));
        assert!(!rules.permit(&json!(["allow", REV, 5, "127.0.0.4", "udp"]), 3));
        r["conflict"] = json!("allow");
        assert!(build(&r, json!({}), &lists)?.permit(&request(), 3));
        assert!(!build(&r, json!({"global_ids":[2]}), &lists)?.permit(&request(), 3));
        r["default_rule"] = json!("allow");
        r["deny_ids"] = json!([4]);
        r["allow_ids"] = json!([]);
        for source in ["dns", "country", "feed"] {
            lists[1]["type"] = json!(source);
            assert!(build(&r, json!({}), &lists)?.routes.is_empty());
        }
        lists[2]["list_ids"] = json!([4]);
        assert!(build(&r, json!({}), &lists)?.routes.is_empty());
        Ok(())
    }

    #[test]
    fn network_exemption_never_opens_browser_guarded_streams() -> Result<()> {
        for (login, key, value) in [
            ("gui", "bypass_ids", json!([2])),
            ("gui_totp", "logic", json!("or")),
            ("totp", "otp_bypass_ids", json!([2])),
        ] {
            let mut r = row();
            r["login"] = json!(login);
            r[key] = value;
            let acl = Policy::compile(&json!({}), Some(&r), "streams:5", &lists(), &[])?;
            assert_eq!(acl.check("127.0.0.1", 3), Decision::Allow);
            let rules = policy(r)?;
            assert!(rules.routes.is_empty());
            assert!(!rules.permit(&request(), 3));
        }
        Ok(())
    }

    #[test]
    fn skip_unsupported_and_invalid_routes() -> Result<()> {
        for (k, v) in [
            ("login", json!("gui")),
            ("login", json!("totp")),
            ("enabled", json!(false)),
            ("stream_tls", json!(true)),
            ("migration_blocked", json!(true)),
            ("allow_ids", json!([88])),
            ("deny_ids", json!([88])),
            ("default_rule", json!("invalid")),
            ("conflict", json!("invalid")),
            ("incoming_port", json!("19080")),
            ("incoming_port", json!(8181)),
            ("incoming_port", json!(8182)),
            ("incoming_port", json!(443)),
            ("target", json!("example.com")),
            ("target", json!("0.0.0.0")),
            ("port", json!(19443)),
            ("port", json!(19081)),
            ("port", json!(8182)),
        ] {
            let mut r = row();
            r[k] = v;
            assert!(policy(r)?.routes.is_empty(), "{k}");
        }
        for (k, v) in [
            ("port", json!(14111)),
            ("client_connection_limit", json!(353)),
            ("connection_limit", json!(0)),
        ] {
            let mut r = row();
            r[k] = v;
            assert!(policy(r).is_err());
        }
        let mut shadow = row();
        shadow["id"] = json!(2);
        shadow["login"] = json!("gui");
        assert!(Snapshot::build(&json!({}), &[row(), shadow], &lists(), &[]).is_err());
        assert!(interval(&json!({"stream_check_interval":"0"})).is_err());
        assert!(interval(&json!({"stream_check_interval":60.1})).is_err());
        Ok(())
    }
    #[test]
    fn global_denial_and_expiring_hard_lock() -> Result<()> {
        let settings = json!({"global_ids":[2]});
        let denied = Snapshot::build(&settings, &[row()], &lists(), &[])?;
        assert!(!denied.permit(&request(), 3));
        let locks = [json!({"type":"hard","scope":"streams:5","rule":"127.0.0.1","expires_at":40})];
        let timed = Snapshot::build(&json!({}), &[row()], &lists(), &locks)?;
        assert!(!timed.permit(&request(), 39));
        assert!(timed.permit(&request(), 40));
        Ok(())
    }
    #[test]
    fn handshake_before_grants_and_closed_on_unknown_operations() -> Result<()> {
        let rules = policy(row())?;
        let (server, client) = UnixStream::pair()?;
        for s in [&server, &client] {
            s.set_read_timeout(Some(TIMEOUT))?;
            s.set_write_timeout(Some(TIMEOUT))?;
        }
        let mut channel = Channel(BufReader::new(server));
        let mut peer = Channel(BufReader::new(client));
        let worker = thread::spawn(move || {
            channel.configure(&rules).unwrap();
            assert!(channel.serve(&rules).is_err());
        });
        peer.send(&json!(["isolation", true]))?;
        peer.send(&json!(["config", null]))?;
        let cfg = peer.read()?;
        assert_eq!(cfg[0], json!(REV));
        assert_eq!(cfg[1], 0.5);
        assert_eq!(cfg[2], false);
        assert_eq!(cfg[3][0]["id"], 5);
        peer.send(&json!(["applied", REV]))?;
        peer.send(&request())?;
        assert_eq!(peer.read()?, json!([REV, true]));
        peer.send(&json!(["allow", REV, 6, "127.0.0.1", "udp"]))?;
        assert_eq!(peer.read()?, json!([REV, false]));
        peer.send(&json!(["malformed"]))?;
        worker.join().unwrap();
        assert!(peer.read().is_err());
        Ok(())
    }
}

pub(super) fn supported(data: &ysnp::store::GatewayData) -> Result<HashSet<u64>> {
    Ok(
        Snapshot::build(&data.settings, &data.streams, &data.lists, &data.locks)?
            .policies
            .into_keys()
            .collect(),
    )
}

//! Only the supervisor can read an operator-mounted secret after an atomic
//! rotation. The isolated monitor receives hashes and numerical projections
//! over a private socket pair. No file names or process IDs are caller input.
use super::*;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::io::{Read, Write};

const DEFAULT: &str = "/run/secrets/metrics_token";

pub(super) fn mounted() -> bool {
    std::env::var_os("YSNP_METRICS_TOKEN_FILE").is_some()
        || !matches!(fs::symlink_metadata(DEFAULT), Err(e) if e.kind()==io::ErrorKind::NotFound)
}
fn secret() -> Result<String> {
    let file = std::env::var_os("YSNP_METRICS_TOKEN_FILE").unwrap_or_else(|| DEFAULT.into());
    let path = Path::new(&file);
    if !path.is_absolute() {
        return Err("invalid monitoring mount".into());
    }
    let mut key = Vec::new();
    let f = File::options()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)?;
    if !f.metadata()?.is_file() {
        return Err("invalid monitoring mount".into());
    }
    f.take(132).read_to_end(&mut key)?;
    if key.last() == Some(&b'\n') {
        key.pop();
        if key.last() == Some(&b'\r') {
            key.pop();
        }
    }
    let valid = (32..=128).contains(&key.len())
        && key
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(b));
    let digest = format!("{:x}", Sha256::digest(&key));
    key.fill(0);
    if valid {
        Ok(digest)
    } else {
        Err("invalid monitoring key".into())
    }
}

// The first fields after the final ')' in /proc/PID/stat start at field 3.
fn process(pid: i32) -> Option<(u64, i64, u64)> {
    if pid <= 1 {
        return None;
    }
    let info = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, values) = info.rsplit_once(") ")?;
    let mut fields = values.split_ascii_whitespace();
    // utime, stime, starttime and resident pages (fields 14, 15, 22, 24).
    let ticks = fields
        .nth(11)?
        .parse::<u64>()
        .ok()?
        .saturating_add(fields.next()?.parse().ok()?);
    Some((
        ticks,
        fields.nth(6)?.parse().ok()?,
        fields.nth(1)?.parse().ok()?,
    ))
}
fn descendants(pid: i32) -> Vec<i32> {
    if pid <= 1 {
        return vec![];
    }
    fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))
        .unwrap_or_default()
        .split_ascii_whitespace()
        .take(1024)
        .filter_map(|s| s.parse().ok())
        .collect()
}
#[derive(Default)]
struct Usage {
    at: Option<Instant>,
    ticks: BTreeMap<(i32, i64), u64>,
    microseconds: Option<u64>,
}
impl Usage {
    fn resources(&mut self, c: &Children) -> Value {
        let mut out = json!({});
        let mut ticks = BTreeMap::new();
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as f64;
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(1) as u64;
        let elapsed = self
            .at
            .replace(Instant::now())
            .map(|at| at.elapsed().as_secs_f64())
            .filter(|v| *v > 0.0);
        let mut totals = BTreeMap::new();
        let mut pids = vec![(c.management, "ruby_management"), (c.guard, "angie")];
        if c.console > 0 {
            pids.push((c.console, "ruby_public"));
        }
        if c.public > 0 {
            pids.push((c.public, "ruby_public"));
        }
        for pid in descendants(c.guard) {
            pids.push((pid, "angie"));
            pids.extend(descendants(pid).into_iter().map(|p| (p, "angie")));
        }
        for pid in descendants(c.gateway) {
            // execveat with AT_EMPTY_PATH can use a descriptor number as the
            // kernel's comm field. Use the fixed argv[0] from the launcher.
            let Ok(mut cmd) = fs::File::open(format!("/proc/{pid}/cmdline")) else {
                continue;
            };
            let mut name = [0; 16];
            if let Ok(n) = cmd.read(&mut name) {
                match &name[..n] {
                    b"ysnp-public\0" => pids.push((pid, "ruby_public")),
                    b"ysnp-relay\0" => pids.push((pid, "ruby_relay")),
                    _ => {}
                }
            }
        }
        for (pid, key) in pids {
            let Some((cpu, start, pages)) = process(pid) else {
                continue;
            };
            let row = totals.entry(key).or_insert((0u64, 0u64));
            row.0 = row.0.saturating_add(pages.saturating_mul(page));
            if let Some(previous) = self.ticks.get(&(pid, start)) {
                row.1 = row.1.saturating_add(cpu.saturating_sub(*previous));
            }
            ticks.insert((pid, start), cpu);
        }
        self.ticks = ticks;
        for (key, (bytes, cpu)) in totals {
            out[format!("{key}_rss_bytes")] = json!(bytes);
            if let Some(dt) = elapsed {
                out[format!("{key}_cpu_percent")] =
                    json!((cpu as f64 * 10000.0 / (dt * hz)).round() / 100.0)
            }
        }
        for (file, name) in [
            ("memory.current", "container_memory_bytes"),
            ("memory.max", "container_memory_limit_bytes"),
        ] {
            if let Ok(value) = fs::read_to_string(format!("/sys/fs/cgroup/{file}"))
                && let Ok(n) = value.trim().parse::<u64>()
            {
                out[name] = json!(n);
            }
        }
        if let Ok(cpu) = fs::read_to_string("/sys/fs/cgroup/cpu.stat")
            && let Some(value) = cpu.lines().find_map(|s| s.strip_prefix("usage_usec "))
            && let Ok(us) = value.parse::<u64>()
        {
            out["container_cpu_seconds_total"] = json!(us as f64 / 1e6);
            if let Some(dt) = elapsed
                && let Some(old) = self.microseconds.replace(us)
            {
                out["container_cpu_percent"] =
                    json!((us.saturating_sub(old) as f64 / (dt * 100.0)).round() / 100.0)
            } else {
                self.microseconds = Some(us)
            }
        }
        out
    }
}
#[derive(Default)]
pub(super) struct Link {
    endpoint: RefCell<Option<UnixStream>>,
    pub activity: Option<UnixStream>,
    external: Cell<bool>,
    usage: RefCell<Usage>,
}
impl Link {
    pub fn connect(&self, command: &mut Command) -> Result<()> {
        // Keep the read end across monitor restarts. The collector sends
        // only a wakeup byte, never event data or service identifiers.
        if let Some(activity) = &self.activity {
            let fd = activity.as_raw_fd();
            command.env("YSNP_TRAFFIC_FD", fd.to_string());
            unsafe {
                command.pre_exec(move || check(libc::fcntl(fd, libc::F_SETFD, 0)));
            }
        }
        let (reader, worker) = UnixStream::pair()?;
        reader.set_read_timeout(Some(Duration::from_millis(100)))?;
        reader.set_write_timeout(Some(Duration::from_millis(350)))?;
        *self.endpoint.borrow_mut() = Some(reader);
        self.external.set(self.external.get() || mounted());
        command
            .stdin(Stdio::from(std::os::fd::OwnedFd::from(worker)))
            .env("YSNP_LIVE", "1")
            .env("YSNP_WINDOW_TOTALS", "1");
        if std::env::var("NRG_IPV6").as_deref() == Ok("0") {
            command.env("NRG_IPV6", "0");
        }
        Ok(())
    }
    pub fn fd(&self) -> i32 {
        self.endpoint
            .borrow()
            .as_ref()
            .map_or(-1, AsRawFd::as_raw_fd)
    }
    pub fn handle(&self, c: &Children) {
        let mut current = self.endpoint.borrow_mut();
        if let Some(channel) = current.as_mut()
            && self.serve(channel, c).is_err()
        {
            *current = None;
        }
    }
    fn serve(&self, channel: &mut UnixStream, c: &Children) -> Result<()> {
        let mut code = [0];
        channel.read_exact(&mut code)?;
        let value = match code[0] {
            b'K' => {
                self.external.set(self.external.get() || mounted());
                if !self.external.get() {
                    Value::Null
                } else {
                    secret().map(Value::String).unwrap_or(json!(false))
                }
            }
            b'W' => {
                let mut counters = ysnp::logbook::counters();
                if counters["at"].is_number() {
                    counters["services"].take()
                } else {
                    Value::Null
                }
            }
            b'S' => {
                let mut sample = ysnp::logbook::counters();
                if !sample.is_object() {
                    sample = json!({});
                }
                sample["system"] = self.usage.borrow_mut().resources(c);
                sample["update"] = ysnp::activation::version()["update_available"].clone();
                sample["abi"] = json!(
                    unsafe {
                        libc::syscall(
                            libc::SYS_landlock_create_ruleset,
                            std::ptr::null::<u8>(),
                            0usize,
                            1u32,
                        )
                    }
                    .max(0)
                );
                sample
            }
            _ => return Err("unknown metrics request".into()),
        };
        let encoded = serde_json::to_vec(&value)?;
        if encoded.len() > 3 * 1024 * 1024 {
            return Err("oversized sample".into());
        }
        channel.write_all(&(encoded.len() as u32).to_be_bytes())?;
        Ok(channel.write_all(&encoded)?)
    }
}

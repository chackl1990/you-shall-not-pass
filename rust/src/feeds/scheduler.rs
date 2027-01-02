use super::*;
use crate::{
    management::{account, id},
    store::managed::{Lease, get, now},
};
use rusqlite::{Connection, OptionalExtension, params};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        net::UnixDatagram,
    },
    path::Path,
    sync::Arc,
    time::Duration,
};
pub const SIGNAL: &str = "/run/ysnp-jobs/sources";

pub fn wake() {
    if let Ok(socket) = UnixDatagram::unbound()
        && socket.set_nonblocking(true).is_ok()
    {
        let _ = socket.send_to(b"w", SIGNAL);
    }
}
pub fn status(db: &Connection, key: &str) -> Result<Value> {
    Ok(db.query_row("SELECT status,count,updated_at,refresh_at,expires_at,added,removed FROM access_sources WHERE key=?",
        [key],|r|Ok(json!({"status":r.get::<_,Option<String>>(0)?,"count":r.get::<_,i64>(1)?,
                 "updated_at":r.get::<_,Option<i64>>(2)?,"refresh_at":r.get::<_,i64>(3)?,
                 "expires_at":r.get::<_,i64>(4)?,"added":r.get::<_,i64>(5)?,"removed":r.get::<_,i64>(6)?}))).optional()?
        .unwrap_or_else(||json!({"status":"Pending","count":0})))
}

const COUNTRY_DAY: i64 = 24 * 60 * 60;

#[derive(PartialEq)]
enum Job {
    Name(String, Arc<resolver::Policy>),
    Cloudflare,
    List(Value),
    IpDeny,
    Mmdb(String),
}
impl Job {
    fn country(source: &str, url: &str) -> Option<Self> {
        match source {
            "dbip" => Some(Self::Mmdb(COUNTRY_URL.into())),
            "ipdeny" => Some(Self::IpDeny),
            "mmdb" => Some(Self::Mmdb(url.into())),
            _ => None,
        }
    }

    fn scheduled_country(db: &Connection, data: &Path, settings: &Value) -> Result<Option<Self>> {
        Ok(Self::country(
            source(db, data, settings)?,
            settings["geoip_url"].as_str().unwrap_or(""),
        ))
    }

    fn daily_country(&self) -> bool {
        matches!(self, Self::IpDeny) || matches!(self, Self::Mmdb(url) if url == COUNTRY_URL)
    }

    fn dns_policy(&self) -> Option<&Arc<resolver::Policy>> {
        match self {
            Self::Name(_, policy) => Some(policy),
            _ => None,
        }
    }
    fn version(&self, entries: &str) -> String {
        match self {
            Self::Name(_, policy) => policy.version(entries),
            _ => account::hash(entries),
        }
    }
    fn fetch(&self, agent: &Https) -> Result<Update> {
        let mut result = Update::default();
        match self {
            Self::Name(host, policy) => {
                (result.entries, result.ttl) = policy.resolve(host)?;
                result.grace = policy.grace;
            }
            Self::Cloudflare => {
                for url in CLOUDFLARE {
                    let entries = parse(&download(agent, url, MAX)?, &json!({}))?;
                    if entries.len() > MAX_ENTRIES - result.entries.len() {
                        return Err("too many edge ranges".into());
                    }
                    result.entries.extend(entries);
                }
                result.ttl = 21600;
                result.grace = 86400;
            }
            Self::List(list) => {
                let url = list["url"].as_str().ok_or("missing feed URL")?;
                result.ttl = list["interval"].as_i64().unwrap_or(21600);
                if !(300..=604800).contains(&result.ttl) {
                    return Err("invalid feed interval".into());
                }
                result.entries = parse(&download(agent, url, MAX)?, list)?;
            }
            Self::IpDeny => {
                let (bytes, version) = countries::fetch(agent)?;
                result.geo = Some(("country.ipdeny", bytes, version));
                result.ttl = COUNTRY_DAY;
            }
            Self::Mmdb(template) => {
                let time = time::OffsetDateTime::now_utc();
                let date = format!("{}-{:02}", time.year(), u8::from(time.month()));
                let url = template.replace("{YYYY-MM}", &date);
                let bytes = countries::get(agent, &url, countries::MAX_DATABASE, "MMDB")?;
                countries::check_mmdb(&bytes).map_err(|_| {
                    countries::invalid("MMDB", "expected a valid country or city database")
                })?;
                let version = if template == COUNTRY_URL {
                    "db-ip".into()
                } else {
                    account::hash(template)
                };
                result.geo = Some(("country.mmdb", bytes, version));
                // DB-IP publishes monthly files. Check the current file every day,
                // including after a month rollover or a failed download.
                result.ttl = if !self.daily_country() && template.contains("{YYYY-MM}") {
                    let date = time.date().replace_day(1)? + time::Duration::days(32);
                    (date
                        .replace_day(1)?
                        .midnight()
                        .assume_utc()
                        .unix_timestamp()
                        - time.unix_timestamp())
                    .max(60)
                } else {
                    COUNTRY_DAY
                }
            }
        }
        Ok(result)
    }
    fn retry(&self) -> i64 {
        if self.daily_country() {
            return COUNTRY_DAY;
        }
        match self {
            Self::Mmdb(t) if t.contains("{YYYY-MM}") => 21600,
            Self::Mmdb(_) => 3600,
            _ => 60,
        }
    }
    fn current(&self, db: &Connection, data: &Path) -> Result<bool> {
        Ok(match self {
            Self::Name(_, policy) => {
                let settings = get(db, "settings", 1)?;
                resolver::Policy::read(&settings, policy.proxy)? == **policy
            }
            Self::List(list) => get(db, "lists", id(list)?).is_ok_and(|r| &r == list),
            Self::IpDeny | Self::Mmdb(_) => {
                let settings = get(db, "settings", 1)?;
                Self::scheduled_country(db, data, &settings)?.as_ref() == Some(self)
            }
            _ => true,
        })
    }
}
fn country_failure(error: &(dyn std::error::Error + 'static)) -> String {
    error
        .downcast_ref::<countries::CountryFailure>()
        .map(ToString::to_string)
        .unwrap_or_else(|| "could not validate or publish the country database".to_string())
}

// Reuse the scheduled reader including TLS, size caps and parser checks.
// This operation never publishes a file, changes the timer or saves a URL.
pub(crate) fn test_country(source: &str, url: &str) -> Value {
    if source == "paused" {
        return match table::active_country() {
            Ok(name) => {
                json!({"ok":true,"message":format!("Local {name} database validated. Downloads are paused.")})
            }
            Err(_) => {
                json!({"ok":false,"message":"No readable country database is active. Downloads are paused."})
            }
        };
    }
    let Some(job) = Job::country(source, url) else {
        return json!({"ok":false,"message":"Choose a country source."});
    };
    let success = match source {
        "dbip" => "DB-IP Country Lite downloaded and validated.",
        "ipdeny" => "IPdeny IPv4 and IPv6 archives downloaded and validated.",
        _ => "MMDB downloaded and validated.",
    };
    match job.fetch(&Https::default()) {
        Ok(_) => json!({"ok":true,"message":success}),
        Err(error) => json!({"ok":false,"message":country_failure(error.as_ref())}),
    }
}
// Refreshed country files live in a dedicated writable directory. Continue
// reading old installations in place until the first successful refresh.
fn current_geo(data: &Path) -> std::path::PathBuf {
    let dir = data.join("geoip");
    if ["country.mmdb", "country.ipdeny"]
        .iter()
        .any(|name| dir.join(name).exists())
    {
        dir
    } else {
        data.to_owned()
    }
}
pub fn source<'a>(db: &Connection, data: &Path, s: &'a Value) -> Result<&'a str> {
    if let Some(value) = s["geoip_source"].as_str() {
        return Ok(value);
    }
    if s["geoip_disabled"] == true {
        return Ok("paused");
    }
    match s["geoip_url"].as_str().unwrap_or("") {
        COUNTRY_URL => return Ok("dbip"),
        "" => (),
        _ => return Ok("mmdb"),
    }
    // Older settings may have no source field. Do not mistake our first
    // automatic DB-IP download for a manually installed local database.
    let dir = current_geo(data);
    if dir.join("country.mmdb").exists()
        && !dir.join("country.ipdeny").exists()
        && !db.query_row(
            "SELECT EXISTS(SELECT 1 FROM access_sources WHERE key='geoip' AND version='db-ip')",
            [],
            |r| r.get::<_, bool>(0),
        )?
    {
        return Ok("paused");
    }
    Ok("dbip")
}

#[derive(Default)]
struct Update {
    entries: Vec<String>,
    ttl: i64,
    grace: i64,
    geo: Option<(&'static str, Vec<u8>, String)>,
}
fn current_entries(db: &Connection, k: &str) -> Result<Option<(String, String, i64)>> {
    Ok(db.query_row("SELECT entries,version,expires_at FROM access_sources WHERE key=? AND version IS NOT NULL AND length(CAST(entries AS BLOB))<=16777216",
        [k],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?)
}
fn cached_entries(text: &str) -> Result<Vec<String>> {
    let mut entries = Vec::new();
    if !text.trim_start().starts_with('[') {
        return Err("invalid cached ranges".into());
    }
    rows::json(text, "", &mut entries)?;
    Ok(entries)
}

impl Update {
    fn save(&self, db: &Connection, data: &Path, k: &str, job: &Job) -> Result<bool> {
        let old = current_entries(db, k)?;
        let time = now();
        let refresh = time + self.ttl;
        let expires = refresh + self.grace;
        let encoded = serde_json::to_string(&self.entries)?;
        let mut version = job.version(&encoded);
        let mut publish = true;
        if let Some((name, bytes, source)) = &self.geo {
            version = source.clone();
            let store = data.join("geoip");
            let data = store.as_path();
            let identical = old.as_ref().is_some_and(|(_, v, _)| v == source)
                && same_geo(data, name, bytes).unwrap_or(false);
            if !identical {
                table::write(data, name, bytes, true)?
            }
            if *name == "country.mmdb" && data.join("country.ipdeny").try_exists()? {
                fs::remove_file(data.join("country.ipdeny"))?;
            }
            publish = !identical;
        }
        if old
            .as_ref()
            .is_some_and(|(text, ver, _)| ver == &version && text == &encoded)
        {
            db.execute("UPDATE access_sources SET status='OK',updated_at=?,refresh_at=?,expires_at=?,added=0,removed=0 WHERE key=?",
                (time,refresh,expires,k))?;
            // Republish even unchanged addresses when a DNS or edge expiry advances.
            return Ok(if self.geo.is_some() {
                publish
            } else {
                !k.starts_with("feed:")
            });
        }
        let mut old = old
            .and_then(|(v, _, _)| cached_entries(&v).ok())
            .unwrap_or_default();
        old.sort_unstable();
        let added = self
            .entries
            .iter()
            .filter(|s| old.binary_search(s).is_err())
            .count();
        let removed = old.len().saturating_sub(self.entries.len() - added);
        db.execute("INSERT INTO access_sources(key,entries,status,version,count,updated_at,refresh_at,expires_at,added,removed)
            VALUES(?,?,'OK',?,?,?,?,?,?,?) ON CONFLICT(key) DO UPDATE SET entries=excluded.entries,
            status='OK',version=excluded.version,count=excluded.count,updated_at=excluded.updated_at,refresh_at=excluded.refresh_at,
            expires_at=excluded.expires_at,added=excluded.added,removed=excluded.removed",
            params![k,encoded,version,self.entries.len(),time,refresh,expires,added,removed])?;
        Ok(true)
    }
}
fn open_geo(data: &Path, name: &str) -> Result<(File, usize)> {
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(data.join(name))?;
    let m = file.metadata()?;
    if !m.is_file()
        || m.nlink() != 1
        || m.len() > countries::MAX_DATABASE as u64
        || m.mode() & 0o022 != 0
    {
        return Err("untrusted country file".into());
    }
    Ok((file, m.len() as usize))
}

// The replacement has already been validated. Compare the old file in
// chunks instead of allocating and verifying a second full database.
fn same_geo(data: &Path, name: &str, bytes: &[u8]) -> Result<bool> {
    let (mut file, len) = open_geo(data, name)?;
    if len != bytes.len() {
        return Ok(false);
    }
    let mut buffer = [0; 16384];
    for chunk in bytes.chunks(buffer.len()) {
        file.read_exact(&mut buffer[..chunk.len()])?;
        if &buffer[..chunk.len()] != chunk {
            return Ok(false);
        }
    }
    Ok(file.read(&mut buffer[..1])? == 0)
}
fn read_geo(data: &Path, name: &str) -> Result<Vec<u8>> {
    let (file, len) = open_geo(data, name)?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(len)?;
    read_limited(file, &mut bytes, len)?;
    if bytes.len() != len {
        return Err("country database changed".into());
    }
    if name == "country.mmdb" {
        countries::check_mmdb(&bytes)?
    } else {
        countries::split(&bytes)?;
    }
    Ok(bytes)
}
fn plan(db: &Connection, data: &Path) -> Result<BTreeMap<String, Job>> {
    let mut plan = BTreeMap::new();
    let settings = get(db, "settings", 1)?;
    let list_dns = Arc::new(resolver::Policy::read(&settings, false)?);
    let proxy_dns = Arc::new(resolver::Policy::read(&settings, true)?);
    let add = |value: &Value, plan: &mut BTreeMap<String, Job>| {
        if let Some(host) = value.as_str().filter(|s| name(s)) {
            let host = host.to_ascii_lowercase();
            plan.insert(format!("dns:{host}"), Job::Name(host, list_dns.clone()));
        }
    };
    for v in settings["trusted_proxies"].as_array().into_iter().flatten() {
        if let Some(host) = v.as_str().filter(|s| name(s)) {
            plan.insert(
                proxy_key(host),
                Job::Name(host.to_ascii_lowercase(), proxy_dns.clone()),
            );
            if plan.len() > 65536 {
                return Err("source count limit".into());
            }
        }
    }
    let mut cf = settings["global_ids"]
        .as_array()
        .is_some_and(|a| !a.is_empty());
    let mut q=db.prepare("SELECT id,payload FROM records WHERE kind='lists' AND json_extract(payload,'$.type') IN ('dns','mixed','feed')")?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let mut list: Value = serde_json::from_str(row.get_ref(1)?.as_str()?)?;
        if list["enabled"] == false {
            continue;
        }
        list["id"] = json!(row.get::<_, i64>(0)?);
        if list["type"] == "feed" {
            plan.insert(key(&list)?, Job::List(list));
        } else {
            for entry in list["entries"].as_array().into_iter().flatten() {
                add(entry, &mut plan)
            }
        }
        if plan.len() > 65536 {
            return Err("source count limit".into());
        }
    }
    let mut locks = db.prepare("SELECT payload FROM records WHERE kind='locks'")?;
    let mut rows = locks.query([])?;
    while let Some(row) = rows.next()? {
        let lock: Value = serde_json::from_str(row.get_ref(0)?.as_str()?)?;
        cf |= lock["scope"] == "global"
            && lock["type"] == "hard"
            && lock["expires_at"]
                .as_i64()
                .is_none_or(|t| t <= 0 || t > now());
        add(&lock["rule"], &mut plan);
        if plan.len() > 65536 {
            return Err("source count limit".into());
        }
    }
    if cf||db.query_row("SELECT EXISTS(SELECT 1 FROM records WHERE kind IN ('hosts','streams') AND json_extract(payload,'$.cloudflare_only')=1)",[],|r|r.get::<_,bool>(0))?{
        plan.insert("cloudflare".into(),Job::Cloudflare);
    }
    if let Some(job) = Job::scheduled_country(db, data, &settings)? {
        plan.insert("geoip".into(), job);
    }
    Ok(plan)
}

fn restore(db: &Connection, key: &str, job: &Job) -> Result<()> {
    if let Some((text, version, expires)) = current_entries(db, key)? {
        if job.version(&text) != version {
            return Err("invalid cached ranges".into());
        }
        let entries = cached_entries(&text)?;
        if entries.is_empty() {
            return Err("empty cached source".into());
        }
        native::publish(
            key,
            job.dns_policy().map(AsRef::as_ref),
            &entries,
            if key.starts_with("feed:") { 0 } else { expires },
        )?;
    }
    Ok(())
}
fn jobs(
    data: &Path,
    lease: &Lease,
    loaded: &mut BTreeMap<String, Option<Arc<resolver::Policy>>>,
) -> Result<BTreeMap<String, (i64, Job)>> {
    let plan = lease.read(data, |db, _| plan(db, data))?;
    let keys = plan.keys().cloned().collect::<BTreeSet<_>>();
    table::cleanup(&keys)?;
    let ids = plan
        .iter()
        .filter_map(|(key, job)| {
            let policy = job.dns_policy()?;
            (!policy.proxy).then(|| policy.version(key))
        })
        .collect();
    native::cleanup(&ids)?;
    loaded.retain(|k, _| keys.contains(k));
    lease.read(data, |db, _| {
        let mut jobs = BTreeMap::new();
        let mut q = db.prepare("SELECT refresh_at FROM access_sources WHERE key=?")?;
        for (k, job) in plan {
            let mut due = q
                .query_row([&k], |r| r.get::<_, i64>(0))
                .optional()?
                .unwrap_or(0);
            let policy = job.dns_policy().cloned();
            if k != "geoip" && loaded.get(&k) != Some(&policy) {
                if restore(db, &k, &job).is_err() {
                    // A previous worker or resolver policy may have published
                    // a longer-lived snapshot at this same path.
                    table::discard(&k)?;
                    due = 0;
                }
                loaded.insert(k.clone(), policy);
            }
            if job.daily_country() && due > now() + COUNTRY_DAY {
                due = 0
            }
            jobs.insert(k, (due, job));
        }
        Ok(jobs)
    })
}
fn update(data: &Path, lease: &Lease, agent: &Https, key: &str, job: &Job) -> Result<i64> {
    let downloaded = job.fetch(agent)?;
    let publish = lease.write(data, |db, _| {
        if !job.current(db, data)? {
            return Ok(false);
        }
        downloaded.save(db, data, key, job)
    })?;
    if publish {
        if let Some((_, bytes, _)) = downloaded.geo {
            table::write(Path::new(DIRECTORY), "geoip", &bytes, false)?;
        } else {
            native::publish(
                key,
                job.dns_policy().map(AsRef::as_ref),
                &downloaded.entries,
                if key.starts_with("feed:") {
                    0
                } else {
                    now() + downloaded.ttl + downloaded.grace
                },
            )?;
        }
    }
    Ok(now() + downloaded.ttl)
}
// A single background worker processes due jobs. An administrative commit
// triggers a reread. Idle installations don't rescan lists every second.
pub fn run(data: &Path, lease: &Lease, socket: UnixDatagram) -> Result<()> {
    let directory = Path::new(DIRECTORY);
    let meta = directory.symlink_metadata()?;
    if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err("untrusted range directory".into());
    }
    let geo = current_geo(data);
    for file in ["country.ipdeny", "country.mmdb"] {
        if geo.join(file).try_exists()? {
            if let Ok(bytes) = read_geo(&geo, file) {
                table::write(directory, "geoip", &bytes, false)?
            }
            break;
        }
    }
    let agent = Https::default();
    let mut loaded = BTreeMap::new();
    let mut queue = jobs(data, lease, &mut loaded)?;
    let mut signal = [0];
    loop {
        let at = now();
        let mut due: Vec<_> = queue
            .iter()
            .filter(|(_, job)| job.0 <= at)
            .map(|(k, _)| k.clone())
            .collect();
        // Country downloads are large. Refresh admission sources first.
        due.sort_by_key(|k| k == "geoip");
        let mut reload = false;
        for key in due {
            let Some((next, job)) = queue.get_mut(&key) else {
                continue;
            };
            *next = match update(data, lease, &agent, &key, job) {
                Ok(t) => t,
                Err(error) => {
                    let retry = now() + job.retry();
                    let status = if key == "geoip" {
                        format!("Failed ({})", country_failure(error.as_ref()))
                    } else {
                        "Failed (unavailable)".to_string()
                    };
                    let _ = lease.write(data, |db, _| {
                        if job.current(db, data)? {
                            db.execute("INSERT INTO access_sources(key,status,refresh_at) VALUES(?,?,?)
                              ON CONFLICT(key) DO UPDATE SET status=excluded.status,refresh_at=excluded.refresh_at", (&key,&status,retry))?;
                        }
                        Ok(())
                    });
                    retry
                }
            };
            socket.set_nonblocking(true)?;
            if socket.recv(&mut signal).is_ok() {
                reload = true;
                break;
            }
        }
        if !reload {
            socket.set_nonblocking(false)?;
            let seconds = (queue.values().map(|j| j.0).min().unwrap_or(now() + 3600) - now())
                .clamp(1, 3600) as u64;
            socket.set_read_timeout(Some(Duration::from_secs(seconds)))?;
            match socket.recv(&mut signal) {
                Ok(_) => reload = true,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    ()
                }
                Err(e) => return Err(e.into()),
            }
        }
        if reload {
            socket.set_nonblocking(true)?;
            while socket.recv(&mut signal).is_ok() {}
            if let Ok(changed) = jobs(data, lease, &mut loaded) {
                queue = changed
            }
        }
    }
}
pub fn serve(fd: i32) -> Result<()> {
    use std::os::fd::FromRawFd;
    if fd < 3 || unsafe { libc::geteuid() != 0 || libc::fcntl(fd, libc::F_GETFD) < 0 } {
        return Err("private source worker required".into());
    }
    unsafe {
        libc::umask(0o077);
    }
    let socket = UnixDatagram::bind(SIGNAL)?;
    let data = Path::new("/data");
    let lease = Lease::from_file(data, unsafe { File::from_raw_fd(fd) })?;
    let write = 2 | 4 | 8 | 32 | 256 | 16384;
    let mut paths = crate::isolation::database()?;
    paths.extend([(GEOIP, write), (DIRECTORY, write)]);
    if Path::new(native::DIRECTORY).try_exists()? {
        crate::isolation::gateway_dir(native::DIRECTORY, 0)?;
        paths.push((native::DIRECTORY, write | 16 | 128));
    }
    for old in ["/data/country.mmdb", "/data/country.ipdeny"] {
        if Path::new(old).try_exists()? {
            paths.push((old, 4));
        }
    }
    for p in ["/etc/hosts", "/etc/resolv.conf"] {
        if Path::new(p).exists() {
            paths.push((p, 4))
        }
    }
    crate::isolation::landlock(&paths)?;
    drop(crate::isolation::exec_gate()?);
    // A worker can restart without the supervisor. Reconstruct only proofs
    // backed by a valid cached answer under the current resolver policy.
    native::cleanup(&BTreeSet::new())?;
    run(data, &lease, socket)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn proxy_expiry_is_independent_of_list_grace_and_survives_retries() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch("CREATE TABLE records(id INTEGER PRIMARY KEY, kind TEXT, payload TEXT, updated INTEGER);")?;
        db.execute_batch(include_str!("../store/schema.sql"))?;
        let data = Path::new("/unused");
        let settings = json!({"id":1,"trusted_proxies":["EDGE.example"],"dns_grace":12,"geoip_source":"paused"});
        let list = json!({"id":2,"type":"dns","entries":["edge.example"]});
        db.execute(
            "INSERT INTO records VALUES (1,'settings',?,0),(2,'lists',?,0)",
            (settings.to_string(), list.to_string()),
        )?;
        let jobs = plan(&db, data)?;
        assert_eq!(jobs["dns:edge.example"].dns_policy().unwrap().grace, 12);
        let key = proxy_key("edge.example");
        let Job::Name(host, policy) = &jobs[&key] else {
            panic!("missing proxy job")
        };
        assert_eq!(host, "edge.example");
        assert_eq!(policy.grace, 300);
        let fresh = Update {
            entries: vec!["192.0.2.5".into()],
            ttl: 60,
            grace: policy.grace,
            geo: None,
        };
        assert!(fresh.save(&db, data, &key, &jobs[&key])?);
        let active = status(&db, &key)?;
        let expires = active["expires_at"].as_i64().unwrap();
        assert_eq!(expires - active["refresh_at"].as_i64().unwrap(), 300);
        db.execute(
            "UPDATE access_sources SET status='Failed', refresh_at=refresh_at+60",
            [],
        )?;
        assert_eq!(current_entries(&db, &key)?.unwrap().2, expires);
        assert!(fresh.save(&db, data, &key, &jobs[&key])?);
        db.execute(
            "UPDATE records SET payload=json_set(payload,'$.proxy_dns_grace',42) WHERE id=1",
            [],
        )?;
        let changed = plan(&db, data)?;
        assert_eq!(changed[&key].dns_policy().unwrap().grace, 42);
        assert!(jobs["dns:edge.example"].current(&db, data)?);
        assert!(!jobs[&key].current(&db, data)?);
        assert!(restore(&db, &key, &changed[&key]).is_err());
        db.execute("UPDATE records SET payload=json_set(payload,'$.dns_servers',json_array('local')) WHERE id=1", [])?;
        assert!(!changed[&key].current(&db, data)?);
        assert!(!jobs["dns:edge.example"].current(&db, data)?);
        Ok(())
    }

    #[test]
    fn country_defaults_and_daily_schedule_survive_restarts() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch("CREATE TABLE records(id INTEGER PRIMARY KEY, kind TEXT, payload TEXT, updated INTEGER);")?;
        db.execute_batch(include_str!("../store/schema.sql"))?;
        db.execute(
            "INSERT INTO records VALUES (1,'settings','{\"id\":1}',0)",
            [],
        )?;
        let data = std::env::temp_dir().join(crate::store::managed::random_hex::<16>()?);
        fs::create_dir_all(data.join("geoip"))?;
        let jobs = plan(&db, &data)?;
        let default = &jobs["geoip"];
        assert!(matches!(default, Job::Mmdb(url) if url == COUNTRY_URL));
        assert_eq!(default.retry(), 86400);
        assert!(default.current(&db, &data)?);
        assert_eq!(
            source(&db, &data, &json!({"geoip_url":COUNTRY_URL}))?,
            "dbip"
        );
        assert_eq!(
            source(&db, &data, &json!({"geoip_disabled":true}))?,
            "paused"
        );
        assert_eq!(
            source(
                &db,
                &data,
                &json!({"geoip_url":"https://example.org/c.mmdb"})
            )?,
            "mmdb"
        );
        assert!(Job::country("paused", "").is_none());
        assert!(Job::country("dbip", "https://example.org/other").as_ref() == Some(default));

        fs::write(data.join("geoip/country.mmdb"), b"local")?;
        assert!(!plan(&db, &data)?.contains_key("geoip"));
        let update = Update {
            geo: Some(("country.mmdb", b"downloaded".to_vec(), "db-ip".into())),
            ttl: COUNTRY_DAY,
            ..Default::default()
        };
        assert!(update.save(&db, &data, "geoip", default)?);
        assert!(!update.save(&db, &data, "geoip", default)?);
        assert!(default.current(&db, &data)?);
        let state = status(&db, "geoip")?;
        assert_eq!(
            state["refresh_at"].as_i64().unwrap() - state["updated_at"].as_i64().unwrap(),
            86400
        );
        db.execute(
            "UPDATE records SET payload=? WHERE id=1",
            [json!({"id":1,"geoip_source":"ipdeny","geoip_interval_hours":1}).to_string()],
        )?;
        assert!(!default.current(&db, &data)?);
        let jobs = plan(&db, &data)?;
        assert!(matches!(jobs["geoip"], Job::IpDeny));
        assert_eq!(jobs["geoip"].retry(), 86400);
        fs::remove_dir_all(data)?;
        Ok(())
    }

    #[test]
    fn safe_country_diagnostics() {
        let failure = test_country("mmdb", "http://127.0.0.1/secret");
        assert_eq!(failure["ok"], false);
        assert!(!failure.to_string().contains("secret"));
        assert_eq!(
            country_failure(&std::io::Error::other("secret")),
            "could not validate or publish the country database"
        );
    }
}

//! Loopback routing from a consistent, read-only snapshot. Only the startup
//! renderer can write configuration. The request service runs as UID 111.
#[path = "gateway/basic_cache.rs"]
mod basic_cache;
#[path = "gateway/browser.rs"]
mod browser;
#[path = "gateway/destinations.rs"]
mod destinations;
#[path = "gateway/portal.rs"]
mod portal;
#[path = "gateway/report.rs"]
mod report;
use super::{locks::Locks, streams};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File, Permissions},
    io::{self, Read, Write},
    net::IpAddr,
    os::{
        fd::AsRawFd,
        unix::{
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use ysnp::{
    Result,
    access::{Decision, Policy, PolicyCompiler},
    basic::Accounts,
    identity::Verifier,
    routes,
    store::GatewayData,
    throttle::FormLimits,
};

const CONFIG: &str = "/opt/angie/run/config";
const CHECKS: &str = "/opt/angie/run/gateway/checks.sock";
const DB: &str = "/var/lib/ysnp-gateway";
const DEFAULT: &str = r#"
access_log off;
map $http_cookie $ysnp_mixed_cookie {
    default "";
    ~*(?:__Host-(?:csrf|s_|ysnp_)|nrg_) $http_cookie;
}
map $ysnp_mixed_cookie $ysnp_clean_cookie {
    "" $http_cookie;
    default $upstream_http_x_gate_cookie;
}
ssl_certificate /run/config/gateway.pem;
ssl_certificate_key /run/config/gateway.key;
ssl_protocols TLSv1.2 TLSv1.3;
server {
    listen 127.0.0.1:19080 default_server;
    include /run/config/http01.conf;
    location / { return 444; }
}
server { listen 127.0.0.1:19443 ssl default_server; listen 127.0.0.1:19443 quic reuseport default_server; ssl_reject_handshake on; location / { return 444; } }
"#;

struct Host {
    policy: Policy,
    accounts: Option<Accounts>,
    scope: String,
    session_name: Option<Box<str>>,
}

struct Plan {
    live: bool,
    protocols: routes::protocol::Targets,
    workers: u64,
    stream_config: String,
    config: String,
    names: Vec<String>,
    certificates: HashMap<u64, Vec<String>>,
    hosts: HashMap<String, Host>,
    files: HashMap<String, String>,
}

fn certificate_id(row: &Value) -> Result<Option<u64>> {
    match row.get("certificate_id") {
        None | Some(Value::Null) => Ok(None),
        Some(v) => Ok(Some(
            v.as_u64()
                .filter(|n| *n > 0)
                .ok_or("invalid certificate assignment")?,
        )),
    }
}
fn certificate(data: &GatewayData, id: u64, names: &[String]) -> Result<(Vec<u8>, Vec<u8>)> {
    let record = data
        .certificates
        .iter()
        .find(|r| r["id"] == id)
        .ok_or("missing certificate")?;
    ysnp::live_certs::pair(Path::new("/data"), record, names)
}
fn compile(data: &GatewayData, row: &Value) -> Result<(Host, String)> {
    let conf = if let Some(id) = certificate_id(row)? {
        // A selected keypair must never fall back to the temporary TLS identity.
        let mut host = row.clone();
        host.as_object_mut()
            .ok_or("invalid host")?
            .remove("certificate_id");
        let text = routes::render(&host, &data.settings, &data.lists, &data.locks)?;
        let marker = "listen 127.0.0.1:19443 ssl;";
        if text.matches(marker).count() != 1 {
            return Err("missing TLS listener".into());
        }
        text.replacen(marker,&format!("{marker}\nssl_certificate /run/config/server-{id}.pem;\nssl_certificate_key /run/config/server-{id}.key;"),1)
    } else {
        routes::render(row, &data.settings, &data.lists, &data.locks)?
    };
    let scope = format!("hosts:{}", row["id"]);
    let policy = Policy::compile(&data.settings, Some(row), &scope, &data.lists, &data.locks)?;
    let gui = matches!(row["login"].as_str(), Some("gui" | "gui_totp" | "totp"));
    let accounts = if row["login"] == "totp" {
        Some(Accounts::totp(row)?)
    } else if gui {
        Some(Accounts::gui(row, &data.user_lists, &data.members)?)
    } else if row["login"] == "basic" {
        Some(Accounts::compile(row, &data.user_lists, &data.members)?)
    } else {
        None
    };
    Ok((
        Host {
            policy,
            accounts,
            session_name: gui.then(|| session_name(&scope)),
            scope,
        },
        conf,
    ))
}

fn live_plan(data: &GatewayData) -> Result<Plan> {
    let mut rendered = routes::live::render(data, data.settings["ysnp_ipv6"] != false)?;
    let compiler = PolicyCompiler::new(&data.settings, &data.lists, &data.locks, true)?;
    let mut hosts = HashMap::new();
    for (path, row) in rendered.checks {
        let is_stream = path.starts_with("/streams/");
        let scope = if row.is_null() {
            "global".into()
        } else if is_stream {
            format!("streams:{}", row["id"])
        } else {
            format!("hosts:{}", row["id"])
        };
        let policy = compiler.policy((!row.is_null()).then_some(&row), &scope)?;
        let gui = is_stream || matches!(row["login"].as_str(), Some("gui" | "gui_totp" | "totp"));
        let mut accounts = match row["login"].as_str() {
            Some("totp") => Some(Accounts::totp(&row)?),
            Some("gui" | "gui_totp") => Some(Accounts::gui(&row, &data.user_lists, &data.members)?),
            Some("basic") if !is_stream => {
                Some(Accounts::compile(&row, &data.user_lists, &data.members)?)
            }
            None | Some("none") => None,
            _ => return Err("unsupported login".into()),
        };
        if is_stream {
            accounts = Some(
                accounts
                    .ok_or("browser login required")?
                    .for_stream(ysnp::management::id(&row)?)?,
            );
        }
        hosts.insert(
            path,
            Host {
                policy,
                accounts,
                session_name: gui.then(|| session_name(&scope)),
                scope,
            },
        );
    }
    let config = rendered.config;
    Ok(Plan {
        live: true,
        protocols: rendered.protocols,
        stream_config: streams::live(data, &mut rendered.certificates)?,
        workers: rendered.workers,
        config,
        names: Vec::new(),
        hosts,
        certificates: rendered.certificates,
        files: rendered.files,
    })
}

fn plan(data: Option<&GatewayData>) -> Result<Plan> {
    let mut result = Plan {
        live: false,
        protocols: routes::protocol::Targets::default(),
        stream_config: String::new(),
        workers: 1,
        config: DEFAULT.into(),
        names: vec!["localhost".into()],
        certificates: HashMap::new(),
        hosts: HashMap::new(),
        files: HashMap::new(),
    };
    let Some(data) = data else { return Ok(result) };
    if data.settings["monitoring_enabled"] == true
        && data
            .settings
            .get("native_metrics")
            .is_none_or(|v| v == true)
    {
        result.config = result
            .config
            .replace(
                " default_server;",
                " default_server; status_zone default_http;",
            )
            .replace(
                "quic reuseport default_server; status_zone default_http;",
                "quic reuseport default_server;",
            );
        result.config.push_str(super::monitoring::NATIVE);
        result.config.push('\n');
    }
    routes::check_overlap(&data.hosts, &data.streams, &data.settings)?;
    for row in &data.hosts {
        if row["enabled"] != true {
            continue;
        }
        let Ok((host, conf)) = compile(data, row) else {
            eprintln!("Omitting unsupported loopback host #{}", row["id"]);
            continue;
        };
        for name in row["domains"].as_array().unwrap() {
            let name = name
                .as_str()
                .unwrap()
                .trim_end_matches('/')
                .to_ascii_lowercase();
            if let Some(id) = certificate_id(row)? {
                result.certificates.entry(id).or_default().push(name)
            } else {
                result.names.push(name)
            }
        }
        if result.names.len() > 1024 || result.config.len() + conf.len() > 6 * 1024 * 1024 {
            return Err("route limit exceeded".into());
        }
        if result
            .hosts
            .insert(format!("/hosts/{}", row["id"]), host)
            .is_some()
        {
            return Err("duplicate host id".into());
        }
        for (name, body) in routes::pages(row, &data.settings)? {
            if body.len() > 256 * 1024 || !ysnp::isolation::asset(&name) {
                return Err("invalid generated error page".into());
            }
            result.files.entry(name).or_insert_with(|| body.to_string());
        }
        result.config.push_str(&conf);
    }
    routes::check_pool_limit(&result.config)?;
    Ok(result)
}

// Docker forwards host-loopback publications to the container interface.
// Reject any unsupported active service before opening these listeners. Do
// not change the health, API, relay or private management bindings.
fn host_test(config: &mut Plan, data: &GatewayData) -> Result<()> {
    for row in &data.hosts {
        if !row["enabled"].is_boolean()
            || (row["enabled"] == true
                && !config.hosts.contains_key(&format!("/hosts/{}", row["id"])))
        {
            return Err("unsupported active host, check the compatibility report".into());
        }
    }
    let streams = streams::supported(data)?;
    for row in &data.streams {
        if !row["enabled"].is_boolean()
            || (row["enabled"] == true
                && !row["id"].as_u64().is_some_and(|id| streams.contains(&id)))
        {
            return Err("unsupported active stream, check the compatibility report".into());
        }
    }
    for port in [19080, 19443] {
        config.config = config.config.replace(
            &format!("listen 127.0.0.1:{port}"),
            &format!("listen 0.0.0.0:{port}"),
        );
    }
    Ok(())
}

fn pem(label: &str, der: &[u8]) -> String {
    let mut value = format!("-----BEGIN {label}-----\n");
    for line in STANDARD.encode(der).as_bytes().chunks(64) {
        value.push_str(std::str::from_utf8(line).unwrap());
        value.push('\n');
    }
    format!("{value}-----END {label}-----\n")
}

fn file(name: &str, value: impl AsRef<[u8]>) -> Result<()> {
    let path = Path::new(CONFIG).join(name);
    let mut out = File::options()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    if out.metadata()?.gid() != 101 {
        return Err("configuration group not inherited".into());
    }
    out.write_all(value.as_ref())?;
    if name != destinations::PINS {
        out.set_permissions(Permissions::from_mode(0o440))?;
    }
    Ok(())
}

// A live application restart keeps Angie's files and its open inodes. Bind
// the sealed gateway snapshot to the generation checked by the supervisor.
fn generation(process: &str, routes: &str, proof: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    for file in [process, routes, proof] {
        hash.update((file.len() as u64).to_be_bytes());
        hash.update(file.as_bytes());
    }
    hash.finalize().into()
}

// Only defer engine settings. Keep the routing, policy and upstream contract
// byte-identical, including ordering and all custom directives outside this set.
fn routing_contract(config: &str) -> impl Iterator<Item = &str> {
    config.split_inclusive('\n').filter(|line| {
        let Some((name, value)) = line.trim().split_once(' ') else {
            return true;
        };
        !matches!(
            name,
            "worker_processes"
                | "proxy_headers_hash_max_size"
                | "proxy_headers_hash_bucket_size"
                | "server_names_hash_max_size"
                | "server_names_hash_bucket_size"
                | "variables_hash_max_size"
                | "variables_hash_bucket_size"
        ) || !value
            .strip_suffix(';')
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    })
}

fn compatible_config(
    active: &str,
    proposed: &str,
    pinned: Option<[u8; 32]>,
    actual: [u8; 32],
) -> bool {
    match pinned {
        None => active == proposed,
        Some(expected) => {
            expected == actual && routing_contract(active).eq(routing_contract(proposed))
        }
    }
}

fn prepare(
    plan: &Plan,
    create: bool,
    data: Option<&GatewayData>,
    pins: &[u8],
    pinned: Option<[u8; 32]>,
) -> Result<()> {
    let root = Path::new(CONFIG);
    ysnp::isolation::gateway_dir(CONFIG, 0)?;
    let existing = root.join("routes.conf").try_exists()?;
    let mut budget = 8 * 1024 * 1024usize;
    let mut account = |bytes: usize| -> Result<()> {
        budget = budget
            .checked_sub(bytes.next_multiple_of(4096))
            .ok_or("generated configuration exceeds 8 MiB")?;
        Ok(())
    };
    account(plan.config.len())?;
    let mut workers = format!(
        "worker_processes {};\nworker_shutdown_timeout 5s;\n",
        plan.workers
    );
    let logged = plan.live && data.is_some_and(|s| s.settings["monitoring_enabled"] != false);
    // With only a syslog writer Angie automatically adds a file logger
    // at error level. Its default file is stderr (-e stderr), duplicating
    // raw request details into Docker logs. Set the level explicitly.
    workers.push_str("error_log stderr emerg;\n");
    if logged {
        workers.push_str("error_log syslog:server=unix:/run/config/events.sock,nohostname,tag=ysnp_error warn;\n");
    }
    let proof = if logged {
        routes::live::proof_logs(routes::HTTP01)
    } else {
        routes::HTTP01.into()
    };
    account(workers.len())?;
    account(plan.stream_config.len())?;
    if existing || !create {
        if fs::read_to_string(root.join("streams.conf"))? != plan.stream_config {
            return Err("stream configuration changed".into());
        }
    } else {
        file("streams.conf", &plan.stream_config)?;
    }
    account(proof.len())?;
    account(256 * 1024)?;
    for (name, value) in &plan.files {
        if !ysnp::isolation::asset(name) {
            return Err("unexpected asset name".into());
        }
        account(value.len())?;
        if existing || !create {
            if fs::read(root.join(name))? != value.as_bytes() {
                return Err("configuration asset changed, recreate the preview".into());
            }
        } else {
            file(name, value)?;
        }
    }
    if create {
        for (&id, names) in &plan.certificates {
            let (cert, key) = certificate(data.ok_or("no data")?, id, names)?;
            for (ext, value) in [("pem", cert), ("key", key)] {
                account(value.len())?;
                let name = format!("server-{id}.{ext}");
                if existing {
                    if fs::read(root.join(&name))? != value {
                        return Err("certificate changed, recreate the preview".into());
                    }
                } else {
                    file(&name, value)?
                }
            }
        }
    }
    // A live validation must not replace the current certificate or routes.
    if existing || !create {
        let process = fs::read_to_string(root.join("process.conf"))?;
        let active = fs::read_to_string(root.join("routes.conf"))?;
        let http01 = fs::read_to_string(root.join("http01.conf"))?;
        let actual = generation(&process, &active, &http01);
        let routes_match = compatible_config(&active, &plan.config, pinned, actual)
            || (pinned == Some(actual)
                && plan.config.contains("map $ysnp_net_result ")
                && !active.contains("map $ysnp_net_result ")
                && compatible_config(
                    &active,
                    &routes::live::previous_gateway_config(data.ok_or("missing gateway data")?)?,
                    pinned,
                    actual,
                ))
            || (pinned == Some(actual)
                && active.contains("location @ysnp_basic {")
                && !active.contains("location @ysnp_basic_reply {")
                && compatible_config(
                    &active,
                    &routes::live::previous_basic_config(data.ok_or("missing gateway data")?)?,
                    pinned,
                    actual,
                ));
        if !compatible_config(&process, &workers, pinned, actual)
            || http01 != proof
            || !routes_match
        {
            return Err(if plan.live {
                "incompatible gateway configuration, restart the container"
            } else {
                "snapshot configuration changed, recreate the preview"
            }
            .into());
        }
        return Ok(());
    }
    if plan.live {
        // Only the root activation helper reads this file. It is not in
        // Angie's Landlock allowlist and is restored on a failed commit.
        if !pins.is_empty() && account(pins.len()).is_ok() {
            file(destinations::PINS, pins)?;
        }
        let (chain, key) = ysnp::certificates::fallback_pair(Path::new("/data"))?;
        file("gateway.pem", chain)?;
        file("gateway.key", key)?;
        let data = data.ok_or("no management TLS configuration")?;
        let (chain, key) = match &data.settings["management_certificate_id"] {
            Value::Null => ysnp::certificates::default_management_pair(Path::new("/data"))?,
            id => {
                let domain = data.settings["management_domain"]
                    .as_str()
                    .ok_or("missing management domain")?
                    .to_owned();
                certificate(
                    data,
                    id.as_u64().ok_or("invalid management TLS certificate")?,
                    &[domain],
                )?
            }
        };
        file("management.pem", chain)?;
        file("management.key", key)?;
    } else {
        let tls = rcgen::generate_simple_self_signed(plan.names.clone())?;
        file(
            "gateway.key",
            &pem("PRIVATE KEY", &tls.signing_key.serialize_der()),
        )?;
        file("gateway.pem", &pem("CERTIFICATE", tls.cert.der()))?;
    }
    file("process.conf", workers)?;
    file("http01.conf", proof)?;
    file("routes.conf", &plan.config)?;
    Ok(())
}

fn drop_privileges(bind: bool) -> Result<()> {
    unsafe {
        libc::umask(0o077);
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            || libc::setgroups(0, std::ptr::null()) != 0
            || libc::setresgid(111, 111, 111) != 0
            || libc::setresuid(111, 111, 111) != 0
            || libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0
        {
            return Err(io::Error::last_os_error().into());
        }
    }
    ysnp::isolation::bind_capability(bind)
}

fn storage() -> Result<Locks> {
    if unsafe { libc::geteuid() } != 111 || unsafe { libc::getegid() } != 111 {
        return Err("run as gateway service 111:111".into());
    }
    unsafe {
        libc::umask(0o077);
    }
    let mut rules = vec![(DB, 2 | 4 | 8 | 32 | 256 | 16384)];
    crate::sources(&mut rules);
    ysnp::isolation::landlock(&rules)?;
    drop(ysnp::isolation::exec_gate()?);
    Locks::open_at(Path::new(DB), 111, 111)
}

fn blocked(db: &rusqlite::Connection, scope: &str, ip: &str) -> Result<bool> {
    let mut query = db.prepare_cached("SELECT EXISTS(SELECT 1 FROM records WHERE kind='locks' AND json_extract(payload,'$.scope')=? AND json_extract(payload,'$.rule')=?)")?;
    Ok(query.query_row((scope, ip), |r| r.get(0))?)
}

fn session_name(scope: &str) -> Box<str> {
    use sha2::{Digest, Sha256};
    let digest = format!("{:x}", Sha256::digest(scope.as_bytes()));
    format!("__Host-s_{}", &digest[..12]).into_boxed_str()
}

fn session_by_name<'a>(name: &str, cookies: &'a str) -> Option<&'a str> {
    let mut values = cookies
        .split(';')
        .filter_map(|s| s.trim().split_once('='))
        .filter(|(k, _)| *k == name);
    let value = values.next()?.1;
    (values.next().is_none()
        && value.len() == 43
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c)))
    .then_some(value)
}
// This header only travels back to Angie's private authorization subrequest.
// Strip all gateway namespaces, but keep unrelated __Host- cookies, repeated
// application names and the original order. Never reflect ambiguous input.
fn application_cookies(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > 7900 || !raw.bytes().all(|c| matches!(c, b' '..=b'~' | b'\t'))
    {
        return None;
    }
    let mut result = String::new();
    for pair in raw.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let (name, value) = pair.split_once('=')?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c))
        {
            return None;
        }
        let prefix = |s: &str| {
            name.get(..s.len())
                .is_some_and(|part| part.eq_ignore_ascii_case(s))
        };
        if name.eq_ignore_ascii_case("__Host-csrf")
            || prefix("__Host-s_")
            || prefix("__Host-nrg_")
            || prefix("nrg_")
            || prefix("__Host-ysnp_")
        {
            continue;
        }
        if value.contains(['\t', ',']) {
            return None;
        }
        if !result.is_empty() {
            result.push_str("; ");
        }
        result.push_str(pair);
    }
    if result.is_empty() || result.len() > 7900 {
        None
    } else {
        Some(result)
    }
}

#[test]
fn application_cookie_filter_is_ordered_and_keeps_only_application_values() {
    let mixed = "lang=de; __Host-s_0123456789ab=secret; nrg_old=secret; __Host-csrf=secret; __HOST-NRG_ACCESS=secret; __Host-ysnp_updates=secret; __Host-app=b==; lang=es";
    assert_eq!(
        application_cookies(mixed).as_deref(),
        Some("lang=de; __Host-app=b==; lang=es")
    );
    for input in [
        "",
        "__Host-csrf=secret",
        "__Host-s_abcdefabcdef=x; NRG_KEY=z",
        "bad; ok=1",
        "x=y\r\nX-Bad: 1",
        "x=y, __Host-csrf=z",
        "a=1; __Host-csrf =bad",
    ] {
        assert!(application_cookies(input).is_none());
    }
    assert!(application_cookies(&format!("foo={}", "a".repeat(8000))).is_none());
}

struct Check<'a> {
    path: &'a str,
    peer: IpAddr,
    auth: &'a str,
    cookies: &'a str,
    xff: Option<&'a str>,
    real: Option<&'a str>,
    cf: Option<&'a str>,
    redirect: bool,
}
fn parsed(raw: &[u8]) -> Result<Check<'_>> {
    let mut headers = [httparse::EMPTY_HEADER; 12];
    let mut req = httparse::Request::new(&mut headers);
    if req.parse(raw)? != httparse::Status::Complete(raw.len()) || req.method != Some("GET") {
        return Err("invalid subrequest".into());
    }
    let mut host = false;
    let mut authorization = None;
    let mut cookies = None;
    let mut ip = None;
    let (mut xff, mut real, mut cf, mut redirect) = (None, None, None, false);
    for h in req.headers.iter() {
        let text = std::str::from_utf8(h.value)?;
        let name = h.name;
        if name.eq_ignore_ascii_case("host") && !host && text == "internal" {
            host = true;
        } else if name.eq_ignore_ascii_case("x-client-ip") && ip.is_none() {
            ip = Some(ysnp::access::address(text)?);
        } else if name.eq_ignore_ascii_case("x-gate-cookie") && cookies.is_none() {
            cookies = Some(text);
        } else if name.eq_ignore_ascii_case("authorization") && authorization.is_none() {
            authorization = Some(text);
        } else if name.eq_ignore_ascii_case("x-gate-forwarded") && xff.is_none() {
            xff = Some(text);
        } else if name.eq_ignore_ascii_case("x-gate-real") && real.is_none() {
            real = Some(text);
        } else if name.eq_ignore_ascii_case("x-gate-cloudflare") && cf.is_none() {
            cf = Some(text);
        } else if name.eq_ignore_ascii_case("x-gate-redirect") && !redirect && text == "1" {
            redirect = true;
        } else if !name.eq_ignore_ascii_case("connection") || !text.eq_ignore_ascii_case("close") {
            return Err("unexpected subrequest header".into());
        }
    }
    if !host {
        return Err("missing host".into());
    }
    Ok(Check {
        path: req.path.ok_or("missing path")?,
        peer: ip.ok_or("missing peer")?,
        auth: authorization.unwrap_or(""),
        cookies: cookies.unwrap_or(""),
        xff,
        real,
        cf,
        redirect,
    })
}

// A gateway worker handles these short requests serially. Allocate the
// bounded input and a typical reply once. In particular, do not zero 16 KiB
// for every 100-byte access check.
struct CheckBuffers {
    raw: [u8; 16384],
    used: usize,
    reply: String,
}
impl CheckBuffers {
    fn new() -> Self {
        Self {
            raw: [0; 16384],
            used: 0,
            reply: String::with_capacity(256),
        }
    }
    fn clear(&mut self) {
        use zeroize::Zeroize;
        self.raw[..self.used].zeroize();
        self.used = 0;
        self.reply.zeroize();
    }
}

struct Checks {
    hosts: HashMap<String, Host>,
    locks: Locks,
    limits: FormLimits,
    verifier: Option<Verifier>,
    proofs: basic_cache::Proofs,
    browser: browser::Browser,
}

impl Checks {
    fn authorize(&mut self, r: &Check<'_>) -> Result<(u16, IpAddr, &'static str)> {
        let now = ysnp::store::managed::now();
        if r.redirect {
            let global = self.hosts.get("/global").ok_or("missing global policy")?;
            let global = global
                .policy
                .authorize_ip(r.peer, r.xff, r.real, r.cf, now)?;
            if global.decision != Decision::Allow {
                return Ok((403, global.ip, ysnp::logbook::reason(global.decision)));
            }
        }
        let host = self.hosts.get(r.path).ok_or("unknown host")?;
        let visitor = host.policy.authorize_ip(r.peer, r.xff, r.real, r.cf, now)?;
        let peer = visitor.ip;
        let auth = r.auth;
        let cookies = r.cookies;
        let status = match visitor.decision {
            Decision::Allow => 204,
            Decision::Login if r.redirect => 204,
            Decision::Login if visitor.credentials => {
                if !visitor.white && blocked(&self.locks.0, &host.scope, &peer.to_string())? {
                    return Ok((403, peer, ""));
                }
                if let Some(name) = &host.session_name {
                    return Ok((
                        if session_by_name(name, cookies)
                            .is_some_and(|token| self.browser.valid(&host.scope, peer, token, now))
                        {
                            204
                        } else {
                            401
                        },
                        peer,
                        "",
                    ));
                }
                let accounts = host
                    .accounts
                    .as_ref()
                    .ok_or("missing credentials provider")?;
                if auth.is_empty() {
                    return Ok((401, peer, ""));
                }
                if self.browser.live {
                    return Ok((
                        browser::member::basic(self, r.path, auth, peer, now)?,
                        peer,
                        "",
                    ));
                }
                if self.verifier.is_none() {
                    self.verifier = Some(Verifier::new()?)
                }
                let ok = accounts.verify(
                    auth,
                    self.verifier.as_ref().unwrap(),
                    &mut self.limits,
                    &mut self.locks.0,
                    &host.scope,
                    peer,
                    now,
                )?;
                if ok { 204 } else { 401 }
            }
            _ => 403,
        };
        Ok((status, peer, ysnp::logbook::reason(visitor.decision)))
    }

    fn serve(&mut self, mut socket: UnixStream, buffers: &mut CheckBuffers) -> Result<()> {
        let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of_val(&peer) as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut peer as *mut libc::ucred).cast(),
                &mut len,
            )
        } != 0
            || peer.uid != 100
        {
            return Err("invalid gateway peer".into());
        }
        let end = std::time::Instant::now() + Duration::from_secs(2);
        socket.set_write_timeout(Some(Duration::from_secs(2)))?;
        let CheckBuffers { raw, used, reply } = buffers;
        while *used < raw.len() {
            let wait = end.saturating_duration_since(std::time::Instant::now());
            socket.set_read_timeout(Some(wait))?;
            let n = socket.read(&mut raw[*used..])?;
            if n == 0 {
                break;
            }
            *used += n;
            if raw[..*used].ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let checked = parsed(&raw[..*used]).and_then(|r| {
            let (status, address, reason) = self.authorize(&r)?;
            Ok((status, address, reason, r.cookies))
        });
        // A single short write for the whole subrequest. Reuse storage, but
        // discard all cookie and credential bytes before the next connection.
        use std::fmt::Write as _;
        let status = match checked.as_ref().map(|reply| reply.0) {
            Ok(204) => "204 No Content",
            Ok(470) => "401 Unauthorized\r\nX-Gate-Redirect: change",
            Ok(401) => "401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"Restricted\"",
            _ => "403 Forbidden",
        };
        write!(reply, "HTTP/1.1 {status}\r\n")?;
        if let Ok((code, address, reason, raw_cookie)) = checked {
            write!(reply, "X-Gate-Visitor: {address}\r\n")?;
            if !reason.is_empty() {
                write!(reply, "X-Gate-Block: {reason}\r\n")?;
            }
            if code == 204
                && let Some(cookie) = application_cookies(raw_cookie)
            {
                write!(reply, "X-Gate-Cookie: {cookie}\r\n")?;
            }
        }
        reply.push_str("Content-Length: 0\r\nConnection: close\r\n\r\n");
        socket.write_all(reply.as_bytes())?;
        Ok(())
    }
}

fn requires_renderer(plan: &Plan) -> bool {
    plan.hosts.values().any(|h| {
        h.session_name.is_some()
            || plan.live && h.accounts.as_ref().is_some_and(|a| a.login() == "basic")
    })
}

// Changes to shared identity or access rules still require fresh grants on
// every stream. An isolated route edit affects just that stream's clients.
struct RelayState {
    common: [u8; 32],
    streams: HashMap<u64, [u8; 32]>,
    threshold: u32,
    lowest: Option<u16>,
}

fn relay_signature(
    data: &GatewayData,
    threshold: u32,
    keep_idle: bool,
) -> Result<Option<RelayState>> {
    use sha2::{Digest, Sha256};
    let mut streams = HashMap::new();
    for row in data.streams.iter().filter(|s| s["enabled"] == true) {
        let id = row["id"].as_u64().ok_or("invalid stream id")?;
        // Names are read on page open. Angie and the event receiver handle
        // logging options. Hash every other field, including future options.
        let mut hash = Sha256::new();
        for (k, v) in row.as_object().ok_or("invalid stream record")? {
            if !matches!(
                k.as_str(),
                "name"
                    | "description"
                    | "persist_access_log"
                    | "access_log_url"
                    | "access_log_paths"
            ) {
                serde_json::to_writer(&mut hash, &(k, v))?;
            }
        }
        streams.insert(id, hash.finalize().into());
    }
    // An already running relay can sleep without any bound sockets.
    // Avoid starting an unused one on boot, or keeping it after deletion.
    if streams.is_empty() && (!keep_idle || data.streams.is_empty()) {
        return Ok(None);
    }
    let lowest = data
        .streams
        .iter()
        .filter(|r| r["enabled"] == true)
        .filter_map(|r| {
            r["incoming_port"]
                .as_u64()
                .and_then(|v| u16::try_from(v).ok())
                .or_else(|| r["incoming_port"].as_str()?.parse().ok())
        })
        .min();
    // Only the startup path can grant or drop the bind capability.
    let privileged = lowest.is_some_and(|port| u32::from(port) < threshold);
    let locks = data
        .locks
        .iter()
        .filter(|l| {
            l["scope"]
                .as_str()
                .is_none_or(|s| !s.starts_with("hosts:") && s != "admin")
        })
        .collect::<Vec<_>>();
    let mut hash = Sha256::new();
    serde_json::to_writer(
        &mut hash,
        &(
            privileged,
            &data.settings,
            &data.lists,
            locks,
            &data.user_lists,
            &data.members,
        ),
    )?;
    Ok(Some(RelayState {
        common: hash.finalize().into(),
        streams,
        threshold,
        lowest,
    }))
}

fn refresh(
    checks: &mut Checks,
    protocols: Option<&routes::protocol::Negotiator>,
    signature: &mut Option<RelayState>,
    relay: Option<&streams::Handle>,
    renderer: bool,
    channel: &mut UnixStream,
) -> Result<bool> {
    let mut raw = [0u8; 8];
    channel.read_exact(&mut raw)?;
    let len = u64::from_be_bytes(raw);
    if !(1..=ysnp::activation::MAX_SNAPSHOT).contains(&len) {
        return Err("invalid snapshot length".into());
    }
    let mut reader = std::io::BufReader::new(channel.take(len));
    let snapshot: Snapshot = serde_json::from_reader(&mut reader)?;
    if reader.get_ref().limit() != 0 {
        return Err("incomplete snapshot".into());
    }
    let data = snapshot.data.ok_or("missing gateway data")?;
    // A missing relay always takes the full startup path on first enable.
    let threshold = signature.as_ref().map_or(0, |s| s.threshold);
    let next = relay_signature(&data, threshold, relay.is_some())?;
    let mut changed = HashSet::new();
    match (signature.as_ref(), next.as_ref()) {
        (None, None) => (),
        (Some(old), Some(new)) if old.common == new.common && relay.is_some() => {
            for id in old.streams.keys().chain(new.streams.keys()) {
                if old.streams.get(id) != new.streams.get(id) {
                    changed.insert(*id);
                }
            }
        }
        _ => return Ok(false),
    }
    let plan = live_plan(&data)?;
    if requires_renderer(&plan) != renderer || protocols.is_none() && !plan.protocols.is_empty() {
        return Ok(false);
    }
    let mut browser = browser::Browser::from_settings(&data.settings)?;
    browser.resume(&plan.hosts)?;
    if signature.is_some() {
        browser.inherit_streams(&mut checks.browser);
        if !changed.is_empty() {
            if relay
                .ok_or("missing relay")?
                .replace(&data, &browser.grants, &changed)
                .is_err()
            {
                // Keep the existing fail-closed full restart fallback.
                return Ok(false);
            }
            for id in changed {
                browser.clear_stream(id)?;
            }
        }
    }
    *signature = next;
    if let Some(worker) = protocols {
        worker.replace(plan.protocols, &snapshot.ca)?;
    }
    checks.proofs.clear();
    checks.browser = browser;
    checks.hosts = plan.hosts;
    // The persistent policy includes any automatic locks captured by this
    // transaction. The per-process overlay is for later failures only.
    checks
        .locks
        .0
        .execute("DELETE FROM records WHERE kind='locks'", [])?;
    Ok(true)
}

fn run(dir: &Path, data: Option<GatewayData>, plan: Plan) -> Result<()> {
    ysnp::isolation::gateway_dir("/opt/angie/run/gateway", 111)
        .map_err(|e| format!("authorization directory: {e}"))?;
    // Reserve fd 3 for the control channel during relay execveat.
    let reserve = File::open(dir).map_err(|e| format!("application directory: {e}"))?;
    let relay = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join("ysnp-relay"))
        .map_err(|e| format!("relay executable: {e}"))?;
    drop(reserve);
    let mut portal = if requires_renderer(&plan) {
        Some(portal::Portal::launch(dir, plan.live)?)
    } else {
        None
    };
    let mut signature = if plan.live {
        relay_signature(
            data.as_ref().ok_or("installation required")?,
            ysnp::isolation::bind_threshold(),
            false,
        )?
    } else {
        None
    };
    let low = signature.as_ref().and_then(|state| state.lowest);
    drop_privileges(
        low.map(ysnp::isolation::before_bind_as)
            .transpose()?
            .unwrap_or(false),
    )?;
    if let Ok(meta) = fs::symlink_metadata(CHECKS) {
        use std::os::unix::fs::FileTypeExt;
        if !meta.file_type().is_socket()
            || meta.uid() != 111
            || meta.gid() != 101
            || meta.nlink() != 1
            || UnixStream::connect(CHECKS).is_ok()
        {
            return Err("authorization socket still in use".into());
        }
        fs::remove_file(CHECKS)?;
    }
    let socket = UnixListener::bind(CHECKS)?;
    if fs::symlink_metadata(CHECKS)?.gid() != 101 {
        return Err("invalid socket group".into());
    }
    fs::set_permissions(CHECKS, Permissions::from_mode(0o660))?;
    let mut browser = data
        .as_ref()
        .map(|d| browser::Browser::from_settings(&d.settings))
        .unwrap_or_else(browser::Browser::new)?;
    if plan.live {
        browser
            .resume(&plan.hosts)
            .map_err(|e| format!("restoring gateway sessions: {e}"))?;
    }
    let replay: Vec<_> = data
        .iter()
        .flat_map(|d| {
            d.members.iter().chain(
                d.hosts
                    .iter()
                    .chain(d.streams.iter())
                    .flat_map(|row| row["totp_keys"].as_array().into_iter().flatten()),
            )
        })
        .filter_map(|m| m.get("ysnp_totp_floor").cloned())
        .collect();
    let handler = if let Some(data) = data {
        streams::launch(
            &data.settings,
            &data.streams,
            &data.lists,
            &data.locks,
            relay,
            plan.live.then(|| browser.grants.clone()),
        )?
    } else {
        drop(relay);
        None
    };
    ysnp::isolation::bind_capability(false)?;
    let protocols = routes::protocol::Negotiator::start(plan.protocols, &plan.files)?;
    let mut locks = if plan.live {
        // The authoritative lock and failure counters are in gate.sqlite.
        // Cache newly imposed locks only until the next validated reload.
        ysnp::isolation::landlock(&[(ysnp::feeds::DIRECTORY, 4)])
            .map_err(|e| format!("gateway policy: {e}"))?;
        drop(ysnp::isolation::exec_gate()?);
        let db = rusqlite::Connection::open_in_memory()?;
        db.execute_batch("CREATE TABLE records(id INTEGER PRIMARY KEY,kind TEXT,payload TEXT,updated INTEGER);
             CREATE INDEX by_scope ON records(kind,json_extract(payload,'$.scope'),json_extract(payload,'$.rule'));")?;
        Locks(db)
    } else {
        storage()?
    };
    let tx = locks.0.transaction()?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS used_codes(key TEXT PRIMARY KEY,at INTEGER NOT NULL)",
    )?;
    for mark in replay {
        let key = mark[0].as_str().ok_or("invalid replay key")?;
        let at = mark[1].as_i64().ok_or("invalid replay timestamp")?;
        tx.execute("INSERT INTO used_codes(key,at) VALUES (?1,?2) ON CONFLICT(key) DO UPDATE SET at=excluded.at WHERE used_codes.at<excluded.at",(key,at))?;
    }
    tx.commit()?;
    let mut checks = Checks {
        hosts: plan.hosts,
        locks,
        limits: FormLimits::default(),
        verifier: None,
        proofs: Default::default(),
        browser,
    };
    // Only PID 1 holds the other end. This channel is never passed to Angie,
    // a renderer or a relay. Zero introduces a bounded replacement snapshot.
    let mut control = if plan.live {
        use std::os::fd::FromRawFd;
        let mut channel = unsafe { UnixStream::from_raw_fd(0) };
        channel.set_read_timeout(Some(Duration::from_secs(3)))?;
        channel.set_write_timeout(Some(Duration::from_secs(3)))?;
        channel.write_all(&[
            b'G',
            u8::from(portal.is_some()),
            u8::from(handler.is_some()),
        ])?;
        Some(channel)
    } else {
        None
    };
    eprintln!("Active authorization policies: {}", checks.hosts.len());
    let readable = |fd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let mut fds = [
        socket.as_raw_fd(),
        control.as_ref().map_or(-1, AsRawFd::as_raw_fd),
        // The relay owns the other end. POLLHUP reports a dead relay
        // immediately, without a periodic wakeup on idle installations.
        handler.as_ref().map_or(-1, |h| h.notify.as_raw_fd()),
    ]
    .into_iter()
    .chain(portal.iter().flat_map(portal::Portal::fds))
    .map(readable)
    .collect::<Vec<_>>();
    let mut buffers = CheckBuffers::new();
    loop {
        if handler.as_ref().is_some_and(|h| !h.alive()) {
            return Err("relay stopped".into());
        }
        if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, -1) } < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error.into());
        }
        if fds[2].revents != 0 || fds[..2].iter().any(|p| p.revents & !libc::POLLIN != 0) {
            return Err("gateway channel disconnected".into());
        }
        if fds[1].revents != 0
            && let Some(control) = &mut control
        {
            let mut raw = [0; 8];
            control.read_exact(&mut raw)?;
            let id = u64::from_be_bytes(raw);
            if id == ysnp::public::ATTACH {
                let worker = portal.as_mut().ok_or("no public listener")?;
                fds.truncate(3);
                if worker.attach().is_ok() {
                    fds.extend(worker.fds().map(readable));
                    control.write_all(b"P")?;
                } else {
                    worker.detach()?;
                    control.write_all(b"X")?;
                }
                continue;
            }
            if id == 0 {
                let kept = refresh(
                    &mut checks,
                    protocols.as_ref(),
                    &mut signature,
                    handler.as_ref(),
                    portal.is_some(),
                    control,
                )?;
                control.write_all(if kept { b"K" } else { b"R" })?;
                continue;
            }
            checks.browser.clear_stream(id)?;
            control.write_all(b"K")?;
        }
        if let Some(worker) = &mut portal {
            for (index, fd) in fds[3..].iter().enumerate() {
                if fd.revents == 0 {
                    continue;
                }
                if fd.revents != libc::POLLIN
                    || worker
                        .request(index, |fields| {
                            let now = SystemTime::now()
                                .duration_since(UNIX_EPOCH)?
                                .as_secs()
                                .try_into()?;
                            browser::decide(&mut checks, fields, now)
                        })
                        .is_err()
                {
                    // PID 1 replaces only the renderer. Keep authorization
                    // and stream rechecks active, with no replay on retry.
                    worker.detach()?;
                    fds.truncate(3);
                    break;
                }
            }
        }
        if fds[0].revents == 0 {
            continue;
        }
        let (client, _) = socket.accept()?;
        let _ = checks.serve(client, &mut buffers);
        buffers.clear();
    }
}

fn probe(domain: &str) -> Result<()> {
    if domain.len() > 253 {
        return Err("domain too long".into());
    }
    let mut client = UnixStream::connect("/run/ysnp/certificates.sock")?;
    client.set_read_timeout(Some(Duration::from_secs(5)))?;
    writeln!(client, "{}", json!({"op":"probe","domain":domain}))?;
    let mut response = String::new();
    client.take(16).read_to_string(&mut response)?;
    if response != "passed\n" {
        return Err("Local HTTP-01 check failed or busy".into());
    }
    println!("Local HTTP-01 check passed");
    Ok(())
}

// Pass one immutable resolved view to the gateway. DNS cannot change
// between Angie validation and installation of the matching policies.
#[derive(serde::Serialize, serde::Deserialize)]
struct Snapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pinned: Option<[u8; 32]>,
    #[serde(skip)]
    pins: Vec<u8>,
    data: Option<GatewayData>,
    ca: HashMap<String, String>,
}

fn snapshot_fd(arg: &str, sealed: bool) -> Result<File> {
    use std::os::fd::FromRawFd;
    let fd = arg.parse::<i32>()?;
    let required = if sealed {
        libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL
    } else {
        0
    };
    if fd < 10 || unsafe { libc::fcntl(fd, libc::F_GET_SEALS) } != required {
        return Err("invalid snapshot descriptor".into());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != 0
        || meta.nlink() != 0
        || meta.len() > ysnp::activation::MAX_SNAPSHOT
        || sealed != (meta.len() > 0)
    {
        return Err("invalid snapshot".into());
    }
    Ok(file)
}

fn snapshot(args: &[String]) -> Result<Snapshot> {
    use std::io::{BufRead, BufReader, BufWriter, Seek};
    let cmd = &args[0];
    if cmd == "gateway" && args.len() == 4 {
        let mut file = snapshot_fd(&args[3], true)?;
        file.rewind()?;
        return Ok(serde_json::from_reader(BufReader::new(file))?);
    }
    let mut data = if cmd == "stage-routes" {
        let mut bytes = Vec::new();
        BufReader::new(io::stdin().lock().take(ysnp::activation::MAX_SNAPSHOT))
            .read_until(b'\n', &mut bytes)?;
        if bytes.last() != Some(&b'\n') {
            return Err("incomplete proposal".into());
        }
        let input: GatewayData = serde_json::from_slice(&bytes)?;
        bytes.fill(0);
        if args[1] == "0" { None } else { Some(input) }
    } else {
        match args[1].as_str() {
            "0" => None,
            "1" | "test" | "live" => {
                let dir = Path::new("/data");
                super::snapshot_files(dir)?;
                // Only a cold-start preflight may select a reduced projection.
                // Live proposals and the gateway always use the exact snapshot.
                Some(
                    if cmd == "prepare-routes"
                        && args[1] == "live"
                        && let Ok(raw) = std::env::var(ysnp::store::recovery::PROBE)
                    {
                        serde_json::from_str::<ysnp::store::recovery::Selection>(&raw)?
                            .gateway(dir)?
                    } else {
                        ysnp::store::gateway(dir)?
                    },
                )
            }
            _ => return Err("invalid routing flag".into()),
        }
    };
    if args[1] == "live"
        && let Some(d) = &mut data
    {
        d.settings["ysnp_ipv6"] = json!(std::env::var("NRG_IPV6").as_deref() != Ok("0"));
    }
    let mut pins = Vec::new();
    let ca = data
        .as_mut()
        .map(|data| destinations::prepare(data, &mut pins))
        .transpose()?
        .unwrap_or_default();
    // A cold boot and a staged edit both start with an empty config directory.
    // The existing supervisor also uses prepare-routes for both restart checks.
    let pinned = if cmd == "prepare-routes"
        && args[1] == "live"
        && args.len() == 3
        && std::env::var_os(ysnp::store::recovery::PROBE).is_none()
        && Path::new(CONFIG).join("routes.conf").try_exists()?
    {
        ysnp::isolation::gateway_dir(CONFIG, 0)?;
        let read = |name| fs::read_to_string(Path::new(CONFIG).join(name));
        Some(generation(
            &read("process.conf")?,
            &read("routes.conf")?,
            &read("http01.conf")?,
        ))
    } else {
        None
    };
    let snapshot = Snapshot {
        data,
        ca,
        pins,
        pinned,
    };
    if cmd != "gateway"
        && let Some(arg) = args.get(2)
    {
        let mut output = BufWriter::new(snapshot_fd(arg, false)?);
        serde_json::to_writer(&mut output, &snapshot)?;
        output.flush()?;
    }
    Ok(snapshot)
}

pub(super) fn command(args: &[String]) -> Result<()> {
    match args {
        [cmd] if cmd == "compatibility" => {
            let dir = Path::new("/data");
            super::snapshot_files(dir)?;
            drop(ysnp::isolation::exec_gate()?);
            let mut data = ysnp::store::gateway(dir)?;
            destinations::prepare(&mut data, &mut Vec::new())?;
            report::show(&data)?;
            return Ok(());
        }
        [cmd, domain] if cmd == "http01" => return probe(domain),
        [cmd, service] if cmd == "gateway-blocked" => {
            let scope = scope(service)?;
            for ip in storage()?.blocked_scope(&scope)? {
                println!("{ip}")
            }
            return Ok(());
        }
        [cmd, service, ip] if cmd == "gateway-unblock" => {
            if !storage()?.unblock_scope(&scope(service)?, ip)? {
                return Err("no matching automatic lock".into());
            }
            println!("Removed automatic gateway lock. Temporary rate limits still apply.");
            return Ok(());
        }
        [cmd, _] if cmd == "prepare-routes" => (),
        [cmd, _, _] if matches!(cmd.as_str(), "prepare-routes" | "stage-routes") => (),
        [cmd, _, _] | [cmd, _, _, _] if cmd == "gateway" => (),
        _ => return Err("invalid gateway command".into()),
    }
    if unsafe { libc::geteuid() } != 0 {
        return Err("root startup helper required".into());
    }
    if !matches!(args[1].as_str(), "0" | "1" | "test" | "live") {
        return Err("invalid routing mode".into());
    }
    let Snapshot {
        data,
        ca,
        pins,
        pinned,
    } = snapshot(args)?;
    let mut plan = if args[1] == "live" {
        let data = data.as_ref().ok_or("installation required")?;
        let plan = live_plan(data)?;
        if args[0] == "prepare-routes" && std::env::var_os(ysnp::store::recovery::PROBE).is_some() {
            streams::check_ports(data)?;
        }
        plan
    } else {
        plan(data.as_ref())?
    };
    for (name, pem) in ca {
        if plan.config.contains(&format!("/run/config/{name};")) {
            plan.files.insert(name, pem);
        }
    }
    if args[1] == "test" {
        host_test(&mut plan, data.as_ref().ok_or("missing snapshot")?)?;
    }
    let create = args[0] != "gateway";
    if create
        && !plan.live
        && let Some(data) = &data
    {
        streams::supported(data)?;
    }
    prepare(&plan, create, data.as_ref(), &pins, pinned)
        .map_err(|e| format!("gateway configuration: {e}"))?;
    if create {
        return Ok(());
    }
    run(Path::new(&args[2]), data, plan)
        .map_err(|e| format!("gateway startup or service failure: {e}").into())
}

fn scope(raw: &str) -> Result<String> {
    let id = raw.parse::<std::num::NonZeroU64>()?;
    Ok(format!("hosts:{id}"))
}

#[test]
fn rejected_stream_is_disabled_on_disk_and_the_next_boot_passes() -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    use ysnp::store::{self, managed, recovery};
    let dir = std::env::temp_dir().join(format!("ysnp-boot-{}", managed::random_hex::<12>()?));
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let lease = managed::Lease::acquire(&dir)?;
    lease.initialize(&dir)?;
    let _wal = lease.journal(&dir)?;
    lease.write(&dir, |db, _| {
        for port in [443, 15234] {
            managed::save(
                db,
                "streams",
                &mut json!({
                    "enabled":true, "incoming_port":port, "tcp":true, "login":"none",
                    "target":"192.0.2.1", "port":8080
                }),
            )?;
        }
        Ok(())
    })?;
    assert!(live_plan(&store::gateway(&dir)?).is_err());
    let (_, notices) = lease.write(&dir, |db, key| {
        recovery::recover(db, key, |selection| {
            Ok(live_plan(&selection.gateway(&dir)?).ok())
        })
    })?;
    assert_eq!(notices.len(), 1);
    let next = store::gateway(&dir)?;
    assert_eq!(next.streams[0]["enabled"], false);
    assert_eq!(next.streams[0]["startup_recovery"], "disabled");
    assert_eq!(next.streams[1]["enabled"], true);
    live_plan(&next)?;
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn rejects_missing_or_ambiguous_gateway_headers() {
    let valid = "GET /hosts/4 HTTP/1.1\r\nHost: internal\r\nX-Client-IP: 127.0.0.1\r\n";
    assert!(parsed(format!("{valid}\r\n").as_bytes()).is_ok());
    for more in [
        "X-Client-IP: ::1",
        "Content-Length: 42",
        "Host: internal",
        "Authorization: a\r\nAuthorization: b",
        "Transfer-Encoding: chunked",
    ] {
        assert!(parsed(format!("{valid}{more}\r\n\r\n").as_bytes()).is_err())
    }
}

#[test]
fn disabled_and_protected_names_never_become_public() -> Result<()> {
    let host = json!({"id":4,"enabled":true,"domains":["test.local"],"type":"proxy","target":"127.0.0.1","scheme":"http","port":8080});
    let mut data = GatewayData {
        stream_edit: false,
        filters: vec![],
        settings: json!({}),
        hosts: vec![host.clone()],
        streams: vec![],
        lists: vec![],
        locks: vec![],
        certificates: vec![],
        members: vec![],
        user_lists: vec![],
    };
    assert_eq!(plan(Some(&data))?.hosts.len(), 1);
    let mut bridged = plan(Some(&data))?;
    host_test(&mut bridged, &data)?;
    assert!(bridged.config.contains("listen 0.0.0.0:19443 quic;"));
    assert!(bridged.config.contains("listen 0.0.0.0:19080;"));
    assert!(!bridged.config.contains("listen 127.0.0.1:"));
    data.streams
        .push(json!({"id":8,"enabled":true,"login":"gui"}));
    assert!(host_test(&mut bridged, &data).is_err());
    data.streams.clear();
    data.hosts[0]["login"] = json!("gui_totp");
    assert!(plan(Some(&data))?.hosts.is_empty());
    assert!(host_test(&mut plan(Some(&data))?, &data).is_err());
    data.hosts.push(host);
    assert!(plan(Some(&data)).is_err());
    data.hosts[0]["domains"] = json!(["*.local"]);
    assert!(plan(Some(&data)).is_err());
    data.hosts.pop();
    data.hosts[0]["domains"] = json!(["*.lab.example.org"]);
    assert!(plan(Some(&data))?.hosts.is_empty());
    data.hosts[0]["login"] = json!("none");
    assert_eq!(plan(Some(&data))?.hosts.len(), 1);
    data.hosts
        .push(json!({"id":8,"enabled":false,"domains":["app.lab.example.org"]}));
    assert!(plan(Some(&data)).is_err());
    Ok(())
}

#[test]
fn isolated_stream_changes_preserve_only_compatible_relay_state() -> Result<()> {
    let mut data: GatewayData = serde_json::from_value(json!({
        "settings": {}, "hosts": [], "streams": [], "lists": [],
        "locks": [], "members": [], "user_lists": [], "certificates": []
    }))?;
    let state = |d: &GatewayData| relay_signature(d, 1024, true).unwrap().unwrap();
    assert!(relay_signature(&data, 1024, true)?.is_none());
    data.streams
        .push(json!({"id":8, "incoming_port":"5555", "enabled":true, "tcp":true}));
    let current = state(&data);
    data.streams[0]["name"] = json!("Renamed");
    data.streams[0]["persist_access_log"] = json!(false);
    assert_eq!(current.streams, state(&data).streams);
    data.streams[0]["connection_mode"] = json!("unrestricted");
    assert_ne!(current.streams, state(&data).streams);
    assert_eq!(current.common, state(&data).common);
    data.streams[0]["enabled"] = json!(false);
    assert!(relay_signature(&data, 1024, false)?.is_none());
    assert!(state(&data).streams.is_empty());
    assert_eq!(current.common, state(&data).common);
    data.streams[0]["enabled"] = json!(true);
    data.streams[0]["incoming_port"] = json!(500);
    assert_ne!(current.common, state(&data).common);
    assert_eq!(
        current.common,
        relay_signature(&data, 0, true)?.unwrap().common
    );
    data.streams[0]["incoming_port"] = json!(5555);
    data.locks.push(json!({"scope":"streams:8"}));
    assert_ne!(current.common, state(&data).common);
    data.locks.clear();
    data.members.push(json!({"id":2,"enabled":false}));
    assert_ne!(current.common, state(&data).common);
    Ok(())
}

#[test]
fn switching_an_existing_proxy_enforces_both_console_checks() -> Result<()> {
    let mut data: GatewayData = serde_json::from_value(json!({
        "settings": {}, "hosts":[{"id":7,"type":"proxy","domains":["console.example.org"],"enabled":true,
        "scheme":"http","target":"192.0.2.90","port":8080,"certificate_id":2,"force_ssl":true}],
        "streams": [], "lists": [],"locks": [], "members": [], "user_lists": [], "certificates": []
    }))?;
    let before = routes::live::render(&data, true)?.config;
    assert!(before.contains("listen 0.0.0.0:81 ssl;") && before.contains("listen [::]:81 ssl;"));
    assert_eq!(
        before.matches("auth_request /_nrg/console-auth;").count(),
        1
    );
    data.hosts[0]["type"] = json!("management");
    let after = routes::live::render(&data, true)?.config;
    assert!(!after.contains("192.0.2.90"));
    for line in [
        "auth_request /_nrg/console-auth;",
        "proxy_set_header X-Ysnp-Key $ysnp_console_key;",
        "proxy_set_header X-CSRF-Token $http_x_csrf_token;",
        "proxy_pass http://unix:/run/console/http.sock;",
        "proxy_pass http://unix:/run/console/auth.sock:/check;",
    ] {
        assert_eq!(after.matches(line).count(), 2, "{line}");
    }
    assert!(after.contains("try_files /_ysnp_absent @ysnp_console;"));
    assert!(after.contains("location = /_gate/setup { return 404; }"));
    assert!(after.contains("location ^~ /api/ { return 404; }"));
    assert!(after.contains("proxy_set_header X-Ysnp-Entry host;"));
    assert!(after.contains("proxy_set_header X-Ysnp-Entry port;"));
    assert!(after.contains("proxy_set_header X-Gate-Visitor $ysnp_visitor;"));
    Ok(())
}

#[test]
fn application_restart_defers_engine_tuning_only_for_the_checked_generation() {
    let old = "server {\nauth_request /_nrg/check/0;\n}\n";
    let next =
        format!("proxy_headers_hash_max_size 1024;\nproxy_headers_hash_bucket_size 128;\n{old}");
    let id = generation("process", old, "proof");
    assert!(compatible_config(old, &next, Some(id), id));
    assert!(compatible_config(
        &next,
        old,
        Some(generation("process", &next, "proof")),
        generation("process", &next, "proof")
    ));
    assert!(!compatible_config(old, &next, None, id));
    assert!(!compatible_config(
        old,
        &next,
        Some(id),
        generation("other", old, "proof")
    ));
    assert!(!compatible_config(
        old,
        &next.replace("/0", "/1"),
        Some(id),
        id
    ));
    assert!(!compatible_config(
        old,
        &next.replace("128;", "128; return 200;"),
        Some(id),
        id
    ));
}

#[test]
fn live_restart_keeps_pre_hash_routes_but_rejects_a_different_destination() -> Result<()> {
    let mut data: GatewayData = serde_json::from_value(json!({
        "settings": {}, "hosts":[{"id":7,"type":"proxy","domains":["proxy.example.org"],"enabled":true,
        "scheme":"http","target":"192.0.2.90","port":8080}],
        "streams": [], "lists": [],"locks": [], "members": [], "user_lists": [], "certificates": []
    }))?;
    let new = routes::live::render(&data, true)?.config;
    let active = new
        .replace("proxy_headers_hash_max_size 1024;\n", "")
        .replace("proxy_headers_hash_bucket_size 128;\n", "");
    assert_ne!(active, new);
    let id = generation("worker_processes 1;", &active, "proof");
    let snapshot = Snapshot {
        pinned: Some(id),
        data: None,
        ca: HashMap::new(),
        pins: Vec::new(),
    };
    let sealed: Snapshot = serde_json::from_slice(&serde_json::to_vec(&snapshot)?)?;
    assert!(compatible_config(&active, &new, sealed.pinned, id));
    assert!(compatible_config(
        "worker_processes 1;",
        "worker_processes 2;",
        sealed.pinned,
        id
    ));
    data.hosts[0]["target"] = json!("192.0.2.91");
    let changed = routes::live::render(&data, true)?.config;
    assert!(!compatible_config(&active, &changed, sealed.pinned, id));
    Ok(())
}

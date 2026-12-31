//! Angie accepts a single literal proxy_http_version. Pick it in the rewrite
//! phase, before auth and before any request bytes can reach the destination.
//! Names depend only on a validated, pinned route and its TLS policy.
use super::{field, flag};
use crate::{Result, diagnostics::tls::Trust};
use rustls::pki_types::ServerName;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    fmt::Write,
    fs::{self, File},
    io,
    net::SocketAddr,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::watch,
    time::timeout,
};

const DIRECTORY: &str = "/opt/angie/run/gateway/protocol";
const VERSIONS: [&str; 3] = ["1.0", "2", "3"];
const SYSTEM_ROOTS: &str = "/etc/ssl/certs/ca-certificates.crt";
const TCP_LIMIT: Duration = Duration::from_secs(3);
const QUIC_LIMIT: Duration = Duration::from_millis(2600);

#[derive(Clone, PartialEq, Eq, serde::Serialize)]
struct Target {
    address: SocketAddr,
    name: String,
    ca: String,
    insecure: bool,
    quic: bool,
}
#[derive(Default, Clone, PartialEq, Eq)]
pub struct Targets(BTreeMap<String, Target>);

impl Targets {
    pub(super) fn configure(
        &mut self,
        host: &serde_json::Value,
        address: SocketAddr,
        version: &str,
        out: &mut String,
    ) -> Result<()> {
        // Until a connection succeeds, use the HTTPS compatibility transport.
        // Old and plain HTTP/1.1 targets never start discovery.
        out.push_str("proxy_http_version 1.1;\nset $gate_proxy_suffix \"-http1.1\";\n");
        if version == "1.1" {
            return Ok(());
        }
        let name = field(host, "upstream_tls_name", "")?;
        let ca = field(host, "upstream_ca_pem", "")?;
        let target = Target {
            address,
            name: if name.is_empty() {
                address.ip().to_string()
            } else {
                name.to_ascii_lowercase()
            },
            ca: ca.strip_prefix("/run/config/").unwrap_or(ca).to_owned(),
            insecure: flag(host, "upstream_insecure", false)?,
            quic: version == "3",
        };
        let key = format!("{:x}", Sha256::digest(serde_json::to_vec(&target)?));
        for v in VERSIONS {
            if v == "3" && !target.quic {
                continue;
            }
            writeln!(
                out,
                "if (-f /run/gateway/protocol/{key}-{v}) {{ proxy_http_version {v}; set $gate_proxy_suffix \"-http{v}\"; }}"
            )?;
        }
        self.0.insert(key, target);
        Ok(())
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Version {
    H10,
    H11,
    H2,
    H3,
}
impl Version {
    fn marker(self) -> Option<&'static str> {
        match self {
            Self::H10 => Some("1.0"),
            Self::H11 => None,
            Self::H2 => Some("2"),
            Self::H3 => Some("3"),
        }
    }
}

impl Target {
    async fn tcp(&self, trust: &Arc<Trust>) -> Result<Version> {
        let mut cfg = trust.config(b"h2", None)?;
        cfg.alpn_protocols
            .extend([b"http/1.1".to_vec(), b"http/1.0".to_vec()]);
        let stream = tokio::net::TcpStream::connect(self.address).await?;
        let mut socket = tokio_rustls::TlsConnector::from(Arc::new(cfg))
            .connect(ServerName::try_from(self.name.clone())?, stream)
            .await?;
        let version = match socket.get_ref().1.alpn_protocol() {
            Some(b"h2") => Version::H2,
            Some(b"http/1.1") => Version::H11,
            Some(b"http/1.0") => Version::H10,
            Some(_) => return Err("unknown HTTP protocol".into()),
            None => {
                // Pre-ALPN servers cannot advertise the HTTP/1 minor version.
                // Ask the server itself, without a path or any client data.
                let host = if self.name.parse::<std::net::Ipv6Addr>().is_ok() {
                    format!("[{}]", self.name)
                } else {
                    self.name.clone()
                };
                let head = format!(
                    "OPTIONS * HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                );
                socket.write_all(head.as_bytes()).await?;
                let mut status = [0; 12];
                socket.read_exact(&mut status).await?;
                match &status[..9] {
                    b"HTTP/1.0 " => Version::H10,
                    b"HTTP/1.1 " if &status[9..] == b"505" => Version::H10,
                    b"HTTP/1.1 " => Version::H11,
                    _ => return Err("invalid HTTP version".into()),
                }
            }
        };
        let _ = socket.shutdown().await;
        Ok(version)
    }
    async fn h3(&self, trust: &Arc<Trust>) -> Result<()> {
        if !self.quic {
            return Err("QUIC disabled".into());
        }
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(trust.config(b"h3", None)?)?;
        let bind = if self.address.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let mut endpoint = quinn::Endpoint::client(bind.parse()?)?;
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
        let conn = endpoint.connect(self.address, &self.name)?.await?;
        let handshake = conn
            .handshake_data()
            .and_then(|v| v.downcast::<quinn::crypto::rustls::HandshakeData>().ok());
        conn.close(0u32.into(), b"");
        if handshake.is_none_or(|v| v.protocol.as_deref() != Some(b"h3")) {
            return Err("unconfirmed QUIC protocol".into());
        }
        Ok(())
    }
    async fn detect(&self, trust: Arc<Trust>) -> Option<Version> {
        let (h3, tcp) = tokio::join!(
            async { matches!(timeout(QUIC_LIMIT, self.h3(&trust)).await, Ok(Ok(()))) },
            async {
                timeout(TCP_LIMIT, self.tcp(&trust))
                    .await
                    .ok()
                    .and_then(|r| r.ok())
            }
        );
        if h3 { Some(Version::H3) } else { tcp }
    }
}

// Empty markers are confined to the gateway tmpfs. No trust material, host
// name or request data is written there. Angie only tests the inode type.
fn directory() -> Result<()> {
    let path = Path::new(DIRECTORY);
    match fs::create_dir(path) {
        Ok(()) => fs::set_permissions(path, fs::Permissions::from_mode(0o710))?,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e.into()),
    }
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir()
        || meta.uid() != 111
        || meta.gid() != 101
        || meta.mode() & 0o777 != 0o710
        || meta.dev() != fs::symlink_metadata(path.parent().unwrap())?.dev()
    {
        return Err("untrusted protocol directory".into());
    }
    Ok(())
}
fn discard_removed(path: &Path, targets: &Targets) -> Result<()> {
    for item in fs::read_dir(path)? {
        let item = item?;
        let name = item.file_name();
        let (key, v) = name
            .to_str()
            .and_then(|s| s.split_once('-'))
            .ok_or("invalid protocol file")?;
        if key.len() != 64
            || !key.bytes().all(|b| b.is_ascii_hexdigit())
            || !VERSIONS.contains(&v)
            || !item.file_type()?.is_file()
        {
            return Err("invalid protocol marker".into());
        }
        if !targets.0.contains_key(key) {
            fs::remove_file(item.path())?;
        }
    }
    Ok(())
}
fn publish(path: &Path, key: &str, selected: Version) -> Result<()> {
    // Create before removing the old choice. The rewrite conditions are
    // ordered so observing two markers still picks an allowed protocol.
    if let Some(v) = selected.marker() {
        let marker = path.join(format!("{key}-{v}"));
        if !marker.try_exists()? {
            File::options()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(marker)?;
        }
    }
    for v in VERSIONS {
        if selected.marker() == Some(v) {
            continue;
        }
        let marker = path.join(format!("{key}-{v}"));
        if marker.try_exists()? {
            fs::remove_file(marker)?;
        }
    }
    Ok(())
}

#[derive(Default)]
struct Schedule {
    targets: Targets,
    bundles: HashMap<String, String>,
}
impl Schedule {
    fn new(targets: Targets, files: &HashMap<String, String>) -> Result<Self> {
        let mut bundles = HashMap::new();
        for t in targets.0.values() {
            if !t.ca.is_empty() && !bundles.contains_key(&t.ca) {
                let pem = files.get(&t.ca).ok_or("missing upstream CA")?;
                bundles.insert(t.ca.clone(), pem.clone());
            }
        }
        Ok(Self { targets, bundles })
    }
    async fn pass(&self, due: &mut HashMap<String, Instant>) -> Result<()> {
        let path = Path::new(DIRECTORY);
        let mut roots = HashMap::new();
        let mut probes = tokio::task::JoinSet::new();
        let mut pending = self.targets.0.iter();
        let now = Instant::now();
        loop {
            while probes.len() < 4 {
                let Some((id, t)) = pending.next() else {
                    break;
                };
                if due.get(id).is_some_and(|time| *time > now) {
                    continue;
                }
                let pem = self
                    .bundles
                    .get(&t.ca)
                    .map(String::as_str)
                    .unwrap_or_default();
                let trust = roots
                    .entry((&t.ca, t.insecure))
                    .or_insert_with(|| Trust::new(pem, t.insecure).ok());
                let Some(trust) = trust.clone() else {
                    due.insert(id.clone(), Instant::now() + Duration::from_secs(30));
                    continue;
                };
                let (id, t) = (id.clone(), t.clone());
                probes.spawn(async move { (id, t.detect(trust).await) });
            }
            let Some(result) = probes.join_next().await else {
                break;
            };
            let (id, version) = result?;
            let delay = if let Some(v) = version {
                publish(path, &id, v)?;
                // Check an early QUIC timeout again once after a cold start.
                if v != Version::H3 && self.targets.0[&id].quic && !due.contains_key(&id) {
                    30
                } else {
                    300
                }
            } else {
                // A network outage or trust failure is not proof of a
                // downgrade. Retain the last working version for this policy.
                30
            };
            due.insert(id, Instant::now() + Duration::from_secs(delay));
        }
        Ok(())
    }
}

fn worker(
    mut rx: watch::Receiver<Arc<Schedule>>,
    ready: std::sync::mpsc::SyncSender<()>,
) -> Result<()> {
    crate::isolation::landlock(&[(SYSTEM_ROOTS, 4), (DIRECTORY, 2 | 8 | 32 | 256)])?;
    drop(crate::isolation::exec_gate()?);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        let mut first = Some(ready);
        let mut due = HashMap::new();
        loop {
            let schedule = rx.borrow_and_update().clone();
            due.retain(|key, _| schedule.targets.0.contains_key(key));
            discard_removed(Path::new(DIRECTORY), &schedule.targets)?;
            tokio::select! {
                change = rx.changed() => {
                    if change.is_err() { break; }
                    continue;
                }
                result = schedule.pass(&mut due) => result?,
            }
            if let Some(started) = first.take() {
                let _ = started.send(());
            }
            let Some(next) = due.values().min() else {
                if rx.changed().await.is_err() {
                    break;
                }
                continue;
            };
            let delay = next.saturating_duration_since(Instant::now());
            if matches!(timeout(delay, rx.changed()).await, Ok(Err(_))) {
                break;
            }
        }
        Ok(())
    })
}

pub struct Negotiator(watch::Sender<Arc<Schedule>>);
impl Negotiator {
    pub fn start(targets: Targets, files: &HashMap<String, String>) -> Result<Option<Self>> {
        if targets.is_empty() {
            return Ok(None);
        }
        directory()?;
        let (tx, rx) = watch::channel(Arc::new(Schedule::new(targets, files)?));
        let (ready, wait) = std::sync::mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("origin-http".into())
            .spawn(move || {
                if worker(rx, ready).is_err() {
                    eprintln!("Upstream protocol worker stopped.");
                    std::process::exit(1);
                }
            })?;
        // Never hold startup indefinitely for a missing or slow origin.
        if matches!(
            wait.recv_timeout(TCP_LIMIT + Duration::from_millis(150)),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
        ) {
            return Err("protocol worker unavailable".into());
        }
        Ok(Some(Self(tx)))
    }
    pub fn replace(&self, targets: Targets, files: &HashMap<String, String>) -> Result<()> {
        if self.0.borrow().targets != targets {
            self.0
                .send(Arc::new(Schedule::new(targets, files)?))
                .map_err(|_| "protocol worker unavailable")?;
        }
        Ok(())
    }
}

#[test]
fn ceilings_are_per_destination_and_preserve_tls_and_upgrades() -> Result<()> {
    let local = super::LocalAddresses::read()?;
    let mut targets = Targets::default();
    let mut row = serde_json::json!({"scheme":"https","target":"192.0.2.1","port":443,
        "upstream_tls_name":"one.test","upstream_verify":true,"websockets":true});
    for cap in ["1.1", "2", "3"] {
        row["upstream_http_version"] = serde_json::json!(cap);
        let mut out = String::new();
        super::proxy_location(
            &row,
            &mut out,
            &mut String::new(),
            (1, 0),
            Some("/"),
            &local,
            Some(&mut targets),
        )?;
        assert!(out.contains("proxy_pass https://192.0.2.1:443/;"));
        assert!(out.contains("proxy_ssl_verify on;"));
        assert!(out.contains("proxy_ssl_name one.test;"));
        assert!(out.contains("proxy_http_version 1.1;"));
        assert_eq!(out.contains("proxy_http_version 1.0;"), cap != "1.1");
        assert_eq!(out.contains("proxy_http_version 2;"), cap != "1.1");
        assert_eq!(out.contains("proxy_http_version 3;"), cap == "3");
        if cap == "1.1" {
            assert!(targets.is_empty());
            assert!(!out.contains("/run/gateway/protocol/"));
        } else {
            assert!(
                out.rfind("if ($ysnp_upgrade)").unwrap()
                    > out.rfind("/run/gateway/protocol/").unwrap()
            );
        }
    }
    assert_eq!(targets.0.len(), 2);
    for domain in ["one.test", "two.test"] {
        row["upstream_tls_name"] = serde_json::json!(domain);
        super::proxy_location(
            &row,
            &mut String::new(),
            &mut String::new(),
            (1, 1),
            Some("/a"),
            &local,
            Some(&mut targets),
        )?;
    }
    assert_eq!(targets.0.len(), 3);
    row["upstream_verify"] = serde_json::json!(false);
    assert!(
        super::proxy_location(
            &row,
            &mut String::new(),
            &mut String::new(),
            (1, 0),
            None,
            &local,
            Some(&mut targets)
        )
        .is_err()
    );
    assert_eq!(targets.0.len(), 3);
    Ok(())
}

#[test]
fn switches_protocol_without_stale_or_persistent_markers() -> Result<()> {
    let dir = std::env::temp_dir().join(format!("ysnp-protocol-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let key = "d".repeat(64);
    for v in [
        Version::H3,
        Version::H2,
        Version::H11,
        Version::H10,
        Version::H3,
    ] {
        publish(&dir, &key, v)?;
        publish(&dir, &key, v)?;
        assert_eq!(
            fs::read_dir(&dir)?.count(),
            usize::from(v.marker().is_some())
        );
        if let Some(s) = v.marker() {
            assert_eq!(fs::metadata(dir.join(format!("{key}-{s}")))?.len(), 0);
        }
    }
    discard_removed(&dir, &Targets::default())?;
    fs::remove_dir(dir)?;
    Ok(())
}

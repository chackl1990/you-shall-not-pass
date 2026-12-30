#[path = "ysnp-management/gateway.rs"]
mod gateway;
#[path = "ysnp-management/grants.rs"]
mod grants;
#[path = "ysnp-management/locks.rs"]
mod locks;
#[path = "ysnp-management/members.rs"]
mod members;
#[path = "ysnp-management/migration.rs"]
mod migration;
#[path = "ysnp-management/monitoring.rs"]
mod monitoring;
#[path = "ysnp-management/operations.rs"]
mod operations;
#[path = "ysnp-management/operator.rs"]
mod operator;
#[path = "ysnp-management/providers.rs"]
mod providers;
#[path = "ysnp-management/server.rs"]
mod server;
#[path = "ysnp-management/streams.rs"]
mod streams;
#[path = "ysnp-management/ui.rs"]
mod ui;
use std::path::Path;
fn main() -> ysnp::Result<()> {
    match std::env::args().nth(1).as_deref() {
        None => println!("{}", operator::HELP),
        Some("help" | "--help" | "-h") if std::env::args().len() == 2 => {
            println!("{}", operator::HELP)
        }
        Some("status" | "unlock" | "unblock" | "reset-password" | "reset-management")
            if std::env::args().nth(1).as_deref() != Some("unblock")
                || std::env::args().len() != 3 =>
        {
            operator::recover(&std::env::args().skip(1).collect::<Vec<_>>())?
        }
        Some("isolation") if std::env::args().len() == 2 => {
            ysnp::isolation::probe_landlock()?;
            println!("Landlock enforcement check passed.")
        }
        Some("healthcheck") if std::env::args().len() == 2 => operator::healthcheck()?,
        Some("setup-token") if std::env::args().len() == 2 => server::token(true)?,
        Some("operation") if std::env::args().len() == 3 => operations::command()?,
        Some("members") if std::env::args().len() == 3 => members::serve()?,
        Some("sources") if std::env::args().len() == 3 => {
            ysnp::feeds::serve(std::env::args().nth(2).unwrap().parse()?)?
        }
        Some("events") if std::env::args().len() == 3 => {
            ysnp::logbook::serve(std::env::args().nth(2).unwrap().parse()?)?
        }
        Some("snapshots") if std::env::args().len() == 3 => {
            ysnp::backups::serve(std::env::args().nth(2).unwrap().parse()?)?
        }
        Some("backup") if std::env::args().len() == 4 => {
            unsafe {
                libc::umask(0o077);
            }
            let args = std::env::args().collect::<Vec<_>>();
            if !matches!(args[2].as_str(), "create" | "restore" | "verify")
                || !args[3].starts_with('/')
            {
                operator::usage();
            }
            let data = std::env::var("DATA").unwrap_or_else(|_| "/data".into());
            ysnp::backups::offline(Path::new(&data), &args[2], Path::new(&args[3]))?;
            println!(
                "Backup operation complete. Store snapshots privately. They contain credentials and keys."
            );
        }
        Some("migration" | "migrate") => migration::command()?,
        Some("monitoring") if std::env::args().len() == 2 => monitoring::serve(false)?,
        Some("monitoring")
            if std::env::args().len() == 3
                && std::env::args().nth(2).as_deref() == Some("--scrape") =>
        {
            monitoring::serve(true)?
        }
        Some("console-profile") if std::env::args().len() == 3 => console_profile(
            std::env::args()
                .nth(2)
                .ok_or("missing profile fd")?
                .parse()?,
        )?,
        Some("admin-compatibility") if std::env::args().len() == 2 => {
            server::admin::compatibility()?
        }
        Some("blocked") if std::env::args().len() == 2 => {
            for ip in console_store()?.blocked()? {
                println!("{ip}");
            }
        }
        Some("unblock") if std::env::args().len() == 3 => {
            let ip = std::env::args().nth(2).ok_or("expected an IP address")?;
            if ip.parse::<std::net::IpAddr>().is_err() {
                operator::usage();
            }
            if !console_store()?.unblock(&ip)? {
                return Err("No automatic console lock for this address".into());
            }
            println!("Removed automatic console lock. Temporary rate limits still apply.");
        }
        Some("prepare-routes")
        | Some("stage-routes")
        | Some("compatibility")
        | Some("gateway")
        | Some("http01")
        | Some("gateway-blocked")
        | Some("gateway-unblock") => {
            gateway::command(&std::env::args().skip(1).collect::<Vec<_>>())?
        }
        Some("inventory") => inspect_data(None)?,
        Some("check-access") if std::env::args().len() == 4 => {
            let args = std::env::args().collect::<Vec<_>>();
            inspect_data(Some((&args[2], &args[3])))?;
        }
        Some("ready") if std::env::var("YSNP_RUST_ROUTING").as_deref() == Ok("live") => {
            operator::healthcheck()?
        }
        Some("ready") => ready()?,
        Some("serve") => server::serve()?,
        Some("token") if std::env::args().len() == 2 => server::token(false)?,
        Some("check-store") => println!(
            "Verified {} records",
            ysnp::store::inspect(Path::new("/data"))?
        ),
        Some("check-landlock") => ysnp::isolation::probe_landlock()?,
        Some("check-seccomp") => ysnp::isolation::probe_seccomp()?,
        _ => operator::usage(),
    }
    Ok(())
}

// A successful process start alone does not mean either listener is ready.
// Use the current certificate from the private tmpfs. Never issue a token here.
fn ready() -> ysnp::Result<()> {
    ysnp::isolation::landlock(&[("/run/ysnp-management/local.der", 4)])?;
    use rustls::{
        ClientConfig, ClientConnection, RootCertStore, StreamOwned,
        pki_types::{CertificateDer, ServerName},
    };
    use std::{
        io::{Read, Write},
        net::TcpStream,
        sync::Arc,
        time::Duration,
    };
    let timeout = Duration::from_secs(2);
    let connect = |port| -> std::io::Result<TcpStream> {
        let stream = TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), timeout)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        Ok(stream)
    };
    let mut health = connect(19081)?;
    health.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut text = String::new();
    health.take(4096).read_to_string(&mut text)?;
    if !text.starts_with("HTTP/1.1 200 ") || !text.ends_with("\r\n\r\nready\n") {
        return Err("Angie is not ready".into());
    }
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(std::fs::read(
        "/run/ysnp-management/local.der",
    )?))?;
    let config = ClientConfig::builder_with_provider(ysnp::tls_provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let client = ClientConnection::new(Arc::new(config), ServerName::try_from("127.0.0.1")?)?;
    let mut tls = StreamOwned::new(client, connect(8181)?);
    tls.write_all(
        b"GET /login/form.css HTTP/1.1\r\nHost: 127.0.0.1:8181\r\nConnection: close\r\n\r\n",
    )?;
    tls.flush()?;
    text.clear();
    tls.take(65536).read_to_string(&mut text)?;
    if !text.starts_with("HTTP/1.1 200 ")
        || !text.to_ascii_lowercase().contains("content-type: text/css")
    {
        return Err("management is not ready".into());
    }
    Ok(())
}

// Short-lived inspection helper. The HTTPS process never reads the database,
// credential files or the key. Restrict the helper before SQLite reads data.
fn inspect_data(check: Option<(&str, &str)>) -> ysnp::Result<()> {
    use std::io::Write;
    let dir = Path::new("/data");
    if !dir.try_exists()? {
        if check.is_some() {
            return Err("missing data snapshot".into());
        }
        print!("{{}}");
        return Ok(());
    }
    let files = snapshot_files(dir)?;
    ysnp::isolation::landlock(&files)?;
    drop(ysnp::isolation::exec_gate()?);
    if let Some((scope, ip)) = check {
        use std::time::{SystemTime, UNIX_EPOCH};
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .as_secs()
            .try_into()?;
        let ip = ysnp::access::address(ip)?.to_string();
        let metrics = scope == "metrics";
        let policy = ysnp::store::network_policy(dir, if metrics { "global" } else { scope })?;
        let decision = if metrics {
            policy.check_metrics(&ip, now)
        } else {
            policy.check(&ip, now)
        };
        println!("Static IP policy only. No access granted.");
        println!("Decision {decision:?}, lock {:?}", policy.lock(&ip, now)?);
        if !metrics {
            println!(
                "Credential checks permitted {}, skip OTP {}",
                policy.credentials_allowed(&ip, now),
                policy.skip_otp(&ip, now)
            );
        }
        return Ok(());
    }
    let bytes = serde_json::to_vec(&ysnp::store::inventory(dir)?)?;
    if bytes.len() > 96 * 1024 {
        return Err("inventory exceeds display limit".into());
    }
    std::io::stdout().write_all(&bytes)?;
    Ok(())
}

// Restrict the console to its own SQLite database and journal files. The
// update volume and read-only migration data are never part of this grant.
fn console_store() -> ysnp::Result<locks::Locks> {
    if unsafe { libc::geteuid() } != 110 || unsafe { libc::getegid() } != 110 {
        return Err("run as console service user 110:110".into());
    }
    unsafe {
        libc::umask(0o077);
    }
    const SQLITE: u64 = 2 | 4 | 8 | 32 | 256 | 16384;
    let mut paths = vec![("/var/lib/ysnp-console", SQLITE)];
    if std::env::args().nth(1).as_deref() == Some("serve") {
        paths.push(("/run/ysnp-management/local.der", 2 | 4 | 16384));
    }
    sources(&mut paths);
    ysnp::isolation::landlock(&paths)?;
    drop(ysnp::isolation::exec_gate()?);
    locks::Locks::open()
}

fn snapshot_files(dir: &Path) -> ysnp::Result<Vec<(&'static str, u64)>> {
    use std::os::unix::fs::MetadataExt;
    // Even for a managed installation, readers only receive these file grants.
    ysnp::store::managed::writable(dir)?;
    let mut files = Vec::new();
    for file in [
        "/data/gate.sqlite",
        "/data/master.key",
        "/data/gate.sqlite-wal",
        "/data/gate.sqlite-shm",
    ] {
        match std::fs::symlink_metadata(file) {
            Ok(m) if m.is_file() && m.dev() == dir.metadata()?.dev() => files.push((file, 4)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            _ => return Err("unexpected inventory file".into()),
        }
    }
    sources(&mut files);
    Ok(files)
}
fn sources(files: &mut Vec<(&'static str, u64)>) {
    if Path::new(ysnp::feeds::DIRECTORY).is_dir() {
        files.push((ysnp::feeds::DIRECTORY, 4));
    }
}

// Invoked only by PID 1 with a new anonymous file. Never serialize
// credentials to a path, terminal, pipe or inherited standard descriptor.
fn console_profile(fd: i32) -> ysnp::Result<()> {
    use std::{
        fs::File,
        os::{
            fd::FromRawFd,
            unix::fs::{FileExt, MetadataExt},
        },
    };
    if fd < 10 || unsafe { libc::geteuid() != 0 || libc::fcntl(fd, libc::F_GET_SEALS) != 0 } {
        return Err("invalid profile descriptor".into());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != 0 || meta.nlink() != 0 || meta.len() != 0 {
        return Err("invalid anonymous profile".into());
    }
    let dir = Path::new("/data");
    let profile = if dir.try_exists()? {
        let managed = ysnp::store::managed::writable(dir)?;
        let mut files = snapshot_files(dir)?;
        if managed {
            files.push(("/data/certificates/live", 4));
        }
        ysnp::isolation::landlock(&files)?;
        drop(ysnp::isolation::exec_gate()?);
        ysnp::store::console_access(dir, managed)?
    } else {
        serde_json::Value::Null
    };
    let mut bytes = serde_json::to_vec(&profile)?;
    if bytes.len() > 8 * 1024 * 1024 {
        return Err("profile too large".into());
    }
    file.write_all_at(&bytes, 0)?;
    bytes.fill(0);
    Ok(())
}

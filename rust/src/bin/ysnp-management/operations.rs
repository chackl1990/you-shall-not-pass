//! Fixed management actions, executed in isolated workers. The HTTPS
//! process never opens the installation key, the snapshot or gate.sqlite.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{Read, Write},
    os::fd::FromRawFd,
    path::Path,
};
use ysnp::{
    Result,
    store::{
        self,
        managed::{self, Lease},
    },
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    pub actor: String,
    pub operation: Operation,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "action", rename_all = "snake_case")]
pub(super) enum Operation {
    Api {
        request: ysnp::api::Request,
    },
    Diagnostic {
        command: ysnp::diagnostics::Command,
    },
    Update {
        task: String,
        source: String,
        tag: String,
        hours: u16,
    },
    Profile,
    Logs {
        query: ysnp::logbook::Query,
    },
    Monitoring {
        command: ysnp::management::metrics::Change,
    },
    History {
        days: i64,
    },
    Live,
    Attempt {
        ip: std::net::IpAddr,
        verified: bool,
        setup: bool,
    },
    Account {
        stamp: String,
        command: ysnp::management::account::Action,
    },
    Setup {
        totp: bool,
        username: String,
        password_hash: String,
        timezone: String,
    },
    Providers {
        slug: String,
    },
    SaveProvider {
        slug: String,
        revision: String,
        definition: String,
    },
    DeleteProvider {
        slug: String,
        revision: String,
    },
    Confirmation {
        kind: String,
        attrs: Value,
        revision: String,
        extra: bool,
    },
    Records {
        kind: String,
        selected: Option<i64>,
        parent: Option<i64>,
    },
    Change {
        kind: String,
        change: ysnp::management::Change,
    },
    RefreshFeed {
        id: i64,
        revision: String,
    },
    Certificates,
    Plan {
        id: i64,
    },
    Certificate {
        command: ysnp::certificates::Command,
    },
    Migrations,
    Review {
        command: ysnp::npm::review::Change,
    },
    Preview,
    Import {
        snapshot: String,
    },
    Report {
        id: i64,
    },
}

// The worker can see private data and errors from the database, TLS parser
// and supervisor. Only send fixed, actionable messages to the console.
fn host_issue(reason: &str) -> Option<&'static str> {
    Some(match reason {
        "record changed since it was opened" => {
            "This host changed after the page was opened. Reload Hosts and try again."
        }
        "an administrator must change this destination" => {
            "ACME passthrough uses this destination for certificate challenges. Ask an administrator to change its address."
        }
        "zero proxy timeout" => {
            "Set each enabled timeout in Advanced to a positive duration, or turn off its override."
        }
        "maintenance requires proxy" => "Maintenance mode is available for proxy hosts only.",
        "remove custom directives before enabling maintenance"
        | "incompatible host directives"
        | "incompatible location directives" => {
            "Maintenance mode cannot run with custom Angie directives. Ask an administrator to review Advanced and each custom location before enabling it."
        }
        "availability HTML required" | "invalid custom HTML" => {
            "Check the selected custom pages. Each HTML response needs content and can contain at most 256 KiB."
        }
        "select a different alternative destination" => {
            "Choose an alternative destination different from the primary destination and all custom locations."
        }
        "invalid availability destination"
        | "alternative port required"
        | "missing alternative"
        | "invalid alternative destination" => {
            "Check the alternative destination and port under Pages."
        }
        "review the imported service first" => "Review this imported host before enabling it.",
        "import requires certificate assignment" => {
            "This imported host needs a certificate. Check the selection under SSL/TLS."
        }
        "certificate is not ready" | "certificate not available" => {
            "Check the selected certificate under SSL/TLS. New assignments require a ready certificate."
        }
        "Invalid or unavailable live certificate" => {
            "The installed certificate could not be verified. Check its validity, domain coverage and matching private key."
        }
        "invalid, reserved or duplicate location" | "invalid location destination" => {
            "Check each custom location path and destination. Paths must be unique."
        }
        "invalid upstream keepalive settings" => {
            "Reuse HTTP/1.1 upstream connections requires plain HTTP/1.1 on every destination, Proxy redirects and Pass Authorization off, and no custom HTTP, host or location directives. Client HTTPS is supported."
        }
        "too many keepalive pools" | "upstream keepalive pool limit exceeded" => {
            "At most 64 upstream connection pools are supported across hosts and custom locations."
        }
        "upstream HTTP/2 or HTTP/3 requires TLS" => {
            "HTTP/2 and HTTP/3 upstreams require HTTPS for clients, the primary destination and every custom location."
        }
        "explicit upstream TLS policy required" => {
            "Under General, enable Verify HTTPS upstream certificate or explicitly turn it off and accept the risk. Reload the editor if the controls are missing."
        }
        "invalid domain or folder" | "missing domain" | "missing source" => {
            "Check Domains / Sources. Enter a valid hostname and optional folder on each line."
        }
        "replace legacy assignments with local lists" | "local application list required" => {
            "Check the local application lists assigned to this host under Login."
        }
        "Angie rejected the proposed configuration" => {
            "The proposed routes failed validation. Check the domains, TLS settings and custom directives. The running configuration was kept."
        }
        _ => return None,
    })
}

fn live(db: &rusqlite::Connection, name: &str) -> Result<Value> {
    if name.is_empty() {
        return Err("authentication required".into());
    }
    let actor = managed::actor(db, name)?;
    if managed::get(db, "settings", 1)?["monitoring_enabled"] == false {
        return Ok(json!({"disabled":true}));
    }
    let mut state = ysnp::logbook::overview_state(db, &actor)?;
    let admin = state["admin"] == true;
    if !admin && state["scopes"].as_array().is_none_or(Vec::is_empty) {
        return Err("access denied".into());
    }
    state["restart_required"] =
        json!(admin && ysnp::activation::version()["restart_required"] == true);
    Ok(state)
}

impl Request {
    fn perform(self, data: &Path, source: &Path, lease: Option<&Lease>) -> Result<Value> {
        use Operation::*;
        let writer = || lease.ok_or("installation is read-only");
        if let Api { request } = self.operation {
            if self.actor.is_empty() {
                return Err("browser session required".into());
            }
            return Ok(ysnp::api::execute(data, writer()?, &self.actor, request));
        }
        if let Attempt {
            ip,
            verified,
            setup,
        } = self.operation
        {
            if !self.actor.is_empty() {
                return Err("unexpected actor".into());
            }
            return writer()?.write(data, |db, _| {
                let result = ysnp::access::record_in(
                    db,
                    "admin",
                    &ip.to_string(),
                    verified,
                    setup,
                    managed::now(),
                )?;
                Ok(json!({"ok":result.accepted,"locked":result.new_soft_lock}))
            });
        }
        if let Setup {
            totp,
            username,
            password_hash,
            timezone,
        } = self.operation
        {
            if !self.actor.is_empty()
                || !valid_name(&username)
                || !password_hash.starts_with("$argon2id$")
                || !ysnp::basic::usable(&password_hash)
                || !ZONES.lines().any(|zone| zone == timezone)
            {
                return Err("invalid initial settings".into());
            }
            return writer()?.write(data, |db,_|{
                if db.query_row("SELECT EXISTS(SELECT 1 FROM records WHERE kind='users')",[], |r|r.get::<_,bool>(0))? {
                    return Err("initial setup already complete".into());
                }
                let mut settings=managed::get(db,"settings",1)?;
                settings["timezone"]=json!(timezone);
                managed::save(db,"settings",&mut settings)?;
                let mut user=json!({"name":username,"username":username,"password_hash":password_hash,
                    "enabled":true,"admin":true,"totp_required":totp});
                let id=managed::save(db,"users",&mut user)?;
                managed::audit(db,&username,"Initial setup","admin")?;
                Ok(json!({"id":id,"fingerprint":ysnp::management::account::fingerprint(&user)}))
            });
        }
        if matches!(self.operation, Profile) && self.actor.is_empty() {
            writer()?;
            return store::console_access(data, true);
        }
        let name = &self.actor;
        if name.is_empty() {
            return Err("authentication required".into());
        }
        match self.operation {
            Diagnostic { command } => ysnp::diagnostics::run(data, writer()?, name, command),
            Update {
                task,
                source,
                tag,
                hours,
            } => writer()?.write(data, |db, _| {
                managed::admin(db, name)?;
                let action = match task.as_str() {
                    "interval" if (1..=168).contains(&hours) => {
                        let mut settings = managed::all(db, "updates")?
                            .into_iter()
                            .next()
                            .unwrap_or(json!({}));
                        settings["interval_hours"] = json!(hours);
                        managed::save(db, "updates", &mut settings)?;
                        "Saved update check interval"
                    }
                    "check" => {
                        if !(1..=168).contains(&hours)
                            || !matches!(source.as_str(), "latest" | "preview" | "custom")
                            || (if source == "custom" {
                                !ysnp::valid_tag(&tag)
                            } else {
                                !tag.is_empty()
                            })
                        {
                            return Err("invalid update preferences".into());
                        }
                        let mut settings = managed::all(db, "updates")?
                            .into_iter()
                            .next()
                            .unwrap_or(json!({}));
                        settings["source"] = json!(source);
                        settings["tag"] = json!(tag);
                        settings["interval_hours"] = json!(hours);
                        managed::save(db, "updates", &mut settings)?;
                        "Requested update check"
                    }
                    "stage" => "Requested signed application update",
                    "patch" => "Requested Angie patch",
                    "restart_app" => "Requested application restart",
                    "restart_nginx" => "Requested Angie restart",
                    "restart" => "Requested container restart",
                    _ => return Err("invalid service operation".into()),
                };
                managed::audit(db, name, action, "admin")?;
                Ok(json!({"ok":true}))
            }),
            Account { stamp, command } => {
                ysnp::management::account::action(data, writer()?, name, &stamp, command)
            }
            Attempt { .. } => unreachable!(),
            Logs { query } => ysnp::logbook::victoria::logs(data, name, &query),
            Monitoring { command } => {
                ysnp::management::metrics::apply(data, writer()?, name, command)
            }
            Live => store::verified_read(data, |db| live(db, name)),
            History { days } => {
                store::verified_read(data, |db| ysnp::logbook::history(db, name, days))
            }
            Confirmation {
                kind,
                attrs,
                revision,
                extra,
            } => store::verified_read(data, |db| {
                use ysnp::management::{digest, id, permitted, resource, sensitive};
                let actor = managed::actor(db, name)?;
                if !resource(&kind) {
                    return Err("invalid resource".into());
                }
                let old = managed::get(db, &kind, id(&attrs)?)?;
                if !permitted(db, &actor, &kind, &old)
                    || !revision.is_empty() && digest(&old) != revision
                {
                    return Err("resource unavailable".into());
                }
                Ok(json!({"required":extra || sensitive(&old,&attrs)}))
            }),
            Records {
                kind,
                selected,
                parent,
            } => ysnp::management::view(data, name, &kind, selected, parent, lease.is_some()),
            Change { kind, change } => {
                let result = ysnp::management::execute(data, writer()?, name, &kind, change);
                if kind == "hosts"
                    && let Err(error) = &result
                    && let Some(message) = host_issue(&error.to_string())
                {
                    return Ok(json!({"error":"host_change", "message":message}));
                }
                result
            }
            RefreshFeed { id, revision } => {
                writer()?.write(data,|db,_|{
                    managed::admin(db,name)?;
                    let row=managed::get(db,"lists",id)?;
                    if row["type"]!="feed"||row["enabled"]==false||ysnp::management::digest(&row)!=revision{
                        return Err("unavailable source".into())
                    }
                    db.execute("INSERT INTO access_sources(key,status,refresh_at) VALUES(?,'Pending',0) ON CONFLICT(key) DO UPDATE SET status='Pending',refresh_at=0",
                         [ysnp::feeds::key(&row)?])?;
                    Ok(())
                })?;
                ysnp::feeds::wake();
                Ok(json!({"ok":true}))
            }
            Plan { id } => store::verified_read(data, |db| {
                managed::admin(db, name)?;
                let row = managed::get(db, "certificate_plans", id)?;
                let mut view = ysnp::certificates::listing(db, lease.is_some())?;
                view["plan"] = json!({"name":row["name"],"domains":row["domains"],"dns_provider":row["dns_provider"]});
                Ok(view)
            }),
            Certificates => store::verified_read(data, |db| {
                managed::admin(db, name)?;
                ysnp::certificates::listing(db, lease.is_some())
            }),
            Certificate { command } => ysnp::certificates::execute(data, writer()?, name, command),
            Providers { slug } => store::verified_read(data, |db| {
                managed::admin(db, name)?;
                super::providers::view(db, &slug, lease.is_some())
            }),
            SaveProvider {
                slug,
                revision,
                definition,
            } => writer()?.write(data, |db, _| {
                ysnp::dns::catalog::save(db, name, &slug, &revision, &definition)
            }),
            DeleteProvider { slug, revision } => writer()?.write(data, |db, _| {
                ysnp::dns::catalog::delete(db, name, &slug, &revision)
            }),
            Review { command } => ysnp::npm::review::change(data, writer()?, name, command),
            Migrations | Report { .. } => store::verified_read(data, |db| {
                managed::admin(db, name)?;
                match self.operation {
                    Report { id } => {
                        let report = managed::get(db, "imports", id)?;
                        let mut view = super::migration::summary(report.clone(), true)?;
                        if lease.is_some() {
                            view["options"] = ysnp::npm::review::options(db, name, &report)?;
                            view["writable"] = json!(true);
                        }
                        Ok(view)
                    }
                    _ => super::migration::history(db, lease.is_some()),
                }
            }),
            Preview | Import { .. } => {
                let snapshot = if let Import { snapshot } = self.operation {
                    writer()?;
                    if !ysnp::npm::token(&snapshot) {
                        return Err("invalid snapshot".into());
                    }
                    Some(snapshot)
                } else {
                    None
                };
                store::verified_read(data, |db| managed::admin(db, name))?;
                let report =
                    ysnp::npm::process(source, data, snapshot.as_deref(), lease, Some(name))?;
                let mut summary = super::migration::summary(report, snapshot.is_some())?;
                summary["writable"] = json!(lease.is_some());
                Ok(summary)
            }
            Api { .. } | Setup { .. } | Profile => unreachable!(),
        }
    }
}

pub(super) fn valid_name(name: &str) -> bool {
    (1..=100).contains(&name.len())
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._@+-".contains(&c))
}

// IANA tzdata 2026c zone and link names, also available in the scratch image.
pub(super) const ZONES: &str = include_str!("zones.txt");

// Reuse only the isolated process. Each poll starts a separate verified
// read transaction and checks the signed-in actor and current assignments.
pub(super) fn overview() -> Result<()> {
    use std::os::unix::net::UnixStream;
    if unsafe { libc::geteuid() } != 0 {
        return Err("private overview worker required".into());
    }
    let mut channel = unsafe { UnixStream::from_raw_fd(0) };
    if !channel.peer_addr()?.is_unnamed() {
        return Err("private broker required".into());
    }
    crate::members::peer(&channel, 0)?;
    channel.set_read_timeout(None)?;
    let data = Path::new("/data");
    let mut files = super::snapshot_files(data)?;
    files.retain(|(f, _)| f.starts_with("/data/"));
    files.push(("/run/ysnp-jobs", 4));
    ysnp::isolation::landlock(&files)?;
    drop(ysnp::isolation::exec_gate()?);
    let mut reader = store::OverviewReader::open(data)?;
    channel.write_all(b"V")?;
    loop {
        let bytes = ysnp::console::frame(&mut channel, 1024)?;
        let request: Request = serde_json::from_slice(&bytes)?;
        if !matches!(request.operation, Operation::Live) {
            return Err("invalid overview request".into());
        }
        let value = reader
            .read(|db| live(db, &request.actor))
            .unwrap_or_else(|_| json!({"error":"unavailable"}));
        let reply = serde_json::to_vec(&value)?;
        if reply.len() > ysnp::REPLY_LIMIT {
            return Err("oversized overview".into());
        }
        ysnp::console::send(&mut channel, &reply)?;
    }
}

pub(super) fn command() -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("private management worker required".into());
    }
    unsafe {
        libc::umask(0o077);
    }
    let data = Path::new("/data");
    let source = Path::new("/migration");
    let fd = std::env::args()
        .nth(2)
        .ok_or("missing descriptor")?
        .parse::<i32>()?;
    let lease = match fd {
        -1 => None,
        n if n >= 3 && unsafe { libc::fcntl(n, libc::F_GETFD) } >= 0 => {
            Some(Lease::from_file(data, unsafe { File::from_raw_fd(n) })?)
        }
        _ => return Err("invalid lease".into()),
    };
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(ysnp::OPERATION_LIMIT as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > ysnp::OPERATION_LIMIT {
        return Err("oversized request".into());
    }
    let request: Request =
        serde_json::from_slice(&bytes).map_err(|_| "invalid management request")?;
    bytes.fill(0);
    let writes = matches!(
        request.operation,
        Operation::Api { .. }
            | Operation::Update { .. }
            | Operation::Diagnostic { .. }
            | Operation::Attempt { .. }
            | Operation::Monitoring { .. }
            | Operation::RefreshFeed { .. }
            | Operation::Setup { .. }
            | Operation::Account { .. }
            | Operation::Change { .. }
            | Operation::Certificate { .. }
            | Operation::Import { .. }
            | Operation::Review { .. }
            | Operation::SaveProvider { .. }
            | Operation::DeleteProvider { .. }
    );
    let mut files = if writes {
        lease
            .as_ref()
            .ok_or("read-only installation")?
            .check(data)?;
        ysnp::isolation::database()?
    } else {
        super::snapshot_files(data)?
    };
    if matches!(
        request.operation,
        Operation::Preview | Operation::Import { .. }
    ) {
        if managed::writable(source)? {
            return Err("read-only NPM snapshot required".into());
        }
        files.push(("/migration", 4));
    }
    if matches!(
        request.operation,
        Operation::Api { .. }
            | Operation::Certificate { .. }
            | Operation::Change { .. }
            | Operation::Import { .. }
    ) {
        files.push(("/data/certificates", ysnp::certificates::renewal::FILES));
    }
    if matches!(request.operation, Operation::Logs { .. }) {
        for path in ["/etc/hosts", "/etc/resolv.conf"] {
            if Path::new(path).is_file() {
                files.push((path, 4))
            }
        }
    }
    if matches!(request.operation, Operation::Logs { .. }) && Path::new("/data/logs").is_dir() {
        files.push(("/data/logs", 4 | 8));
    }
    if matches!(request.operation, Operation::Attempt { .. }) {
        crate::sources(&mut files);
    }
    if matches!(
        request.operation,
        Operation::Api { .. }
            | Operation::Monitoring { .. }
            | Operation::Logs { .. }
            | Operation::History { .. }
            | Operation::Live
    ) {
        files.push(("/run/ysnp-jobs", 4));
    }
    if let Operation::Diagnostic { command } = &request.operation {
        use ysnp::diagnostics::Command;
        if matches!(command, Command::Country { .. }) {
            crate::limit_source_memory()?;
        }
        if matches!(command, Command::Country { source, .. } if source == "paused") {
            files.push((ysnp::feeds::DIRECTORY, 4));
        } else if matches!(
            command,
            Command::Upstream { .. } | Command::Http01 { .. } | Command::Country { .. }
        ) {
            for file in [
                "/etc/hosts",
                "/etc/resolv.conf",
                "/etc/ssl/certs/ca-certificates.crt",
            ] {
                if Path::new(file).is_file() {
                    files.push((file, 4))
                }
            }
        }
        if matches!(command, Command::Config { reload: false }) {
            files.push(("/opt/angie/run/config", 4));
        }
    }
    if matches!(
        request.operation,
        Operation::Profile
            | Operation::Diagnostic {
                command: ysnp::diagnostics::Command::Preferred { .. },
            }
    ) {
        // Match the exact live pair used on save, with read-only access.
        files.push(("/data/certificates/live", 4));
    }
    ysnp::isolation::landlock(&files)?;
    drop(ysnp::isolation::exec_gate()?);
    let value = request.perform(data, source, lease.as_ref())?;
    let reply = serde_json::to_vec(&value)?;
    if reply.len() > ysnp::REPLY_LIMIT {
        return Err("reply too large".into());
    }
    Ok(std::io::stdout().write_all(&reply)?)
}

#[test]
fn live_request_keeps_the_private_reader_wire_format() -> Result<()> {
    let request = Request {
        actor: "reader".into(),
        operation: Operation::Live,
    };
    assert_eq!(
        serde_json::to_string(&request)?,
        r#"{"actor":"reader","operation":{"action":"live"}}"#
    );
    Ok(())
}

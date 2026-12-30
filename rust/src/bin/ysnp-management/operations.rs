//! Fixed management actions, executed in short-lived workers. The HTTPS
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
    Backup {
        command: ysnp::backups::Command,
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

impl Request {
    fn perform(self, data: &Path, source: &Path, lease: Option<&Lease>) -> Result<Value> {
        use Operation::*;
        let writer = || lease.ok_or("installation is read-only");
        if let Api { request } = self.operation {
            if !self.actor.is_empty() {
                return Err("unexpected session".into());
            }
            return Ok(ysnp::api::execute(data, writer()?, request));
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
                    "check" => {
                        if !(1..=168).contains(&hours)
                            || !matches!(source.as_str(), "latest" | "preview" | "main" | "custom")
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
            Logs { query } => {
                store::verified_read(data, |db| ysnp::logbook::activity(db, name, &query))
            }
            Backup { command } => ysnp::backups::perform(data, writer()?, name, command),
            Monitoring { command } => {
                ysnp::management::metrics::apply(data, writer()?, name, command)
            }
            Live => store::verified_read(data, |db| {
                let actor = managed::actor(db, name)?;
                if managed::get(db, "settings", 1)?["monitoring_enabled"] == false {
                    return Ok(json!({"disabled":true}));
                }
                let admin = ysnp::management::administrator(&actor);
                // Only select stable IDs, never the contents of services or
                // credentials. Re-read assignments for every dashboard poll.
                let mut stmt=db.prepare("SELECT kind,id FROM records WHERE kind IN ('hosts','streams') AND
                    (?1 OR (COALESCE(json_extract(payload,'$.type'),'')<>'management' AND
                      EXISTS(SELECT 1 FROM json_each(records.payload,'$.manager_ids') WHERE type='integer' AND value=?2))) ORDER BY id")?;
                let mut scopes = Vec::new();
                let mut rows = stmt.query((admin, ysnp::management::id(&actor)?))?;
                while let Some(row) = rows.next()? {
                    scopes.push(format!(
                        "{}:{}",
                        row.get_ref(0)?.as_str()?,
                        row.get::<_, i64>(1)?
                    ));
                }
                if !admin && scopes.is_empty() {
                    return Err("access denied".into());
                }
                Ok(
                    json!({"admin":admin,"scopes":scopes,"restart_required":admin&&ysnp::activation::version()["restart_required"]==true}),
                )
            }),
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
            } => store::verified_read(data, |db| {
                ysnp::management::view(db, name, &kind, selected, parent, lease.is_some())
            }),
            Change { kind, change } => {
                ysnp::management::execute(data, writer()?, name, &kind, change)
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
            | Operation::Backup { .. }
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
        const SQLITE: u64 = 2 | 4 | 8 | 32 | 256 | 16384;
        vec![(
            "/data",
            if matches!(request.operation, Operation::Backup { .. }) {
                ysnp::backups::RIGHTS
            } else {
                SQLITE
            },
        )]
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
    if matches!(request.operation, Operation::Logs { .. }) && Path::new("/data/logs").is_dir() {
        files.push(("/data/logs", 4 | 8));
    }
    if matches!(request.operation, Operation::Attempt { .. }) {
        crate::sources(&mut files);
    }
    if matches!(
        request.operation,
        Operation::Api { .. }
            | Operation::Logs { .. }
            | Operation::History { .. }
            | Operation::Live
    ) {
        files.push(("/run/ysnp-jobs", 4));
    }
    if let Operation::Diagnostic { command } = &request.operation {
        use ysnp::diagnostics::Command;
        if matches!(command, Command::Upstream { .. } | Command::Http01 { .. }) {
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
    if matches!(request.operation, Operation::Profile) {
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

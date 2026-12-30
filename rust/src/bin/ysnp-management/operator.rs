//! Offline recovery. Use the same non-blocking installation lock as the
//! supervisor and the same password and session rules as the console.
use rusqlite::Connection;
use serde_json::{Value, json};
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::Path;
use ysnp::{
    Result, identity, management,
    store::managed::{self, Lease},
};
use zeroize::Zeroizing;

pub(super) const HELP: &str = r#"YouShallNotPass operator commands

Running service, using ysnp-management
  setup-token              Issue a single-use token for the first administrator.
  isolation                Check Landlock enforcement.
  healthcheck              Check the service processes without sending traffic.

Stop the service and take a private backup before recovery or import.
  status
  unlock LOCK_ID --confirm
  unblock LIST_ID --confirm
  reset-management --confirm
  reset-password ADMIN [--reset-totp] --confirm
  migration preview
  migration import [SNAPSHOT_TOKEN]

Offline snapshots run in ysnp-supervisor
  backup create|verify|restore /backup/ARCHIVE.zip

One unlock removes one management or global lock. Unblock detaches a
global list. Reset-management clears the hostname and certificate selection.
Enter a new password only at the hidden prompts. Restore requires an empty
data volume. Mount the NPM source read-only at /migration and review the
preview first. Imported services stay disabled for review."#;

pub(super) fn usage() -> ! {
    eprintln!("Unknown command or invalid arguments. Run ysnp-management --help.");
    std::process::exit(2)
}
fn identifier(raw: &str) -> Result<i64> {
    if raw.starts_with('0') || raw.is_empty() || !raw.bytes().all(|c| c.is_ascii_digit()) {
        return Err("positive ID required".into());
    }
    Ok(raw.parse()?)
}
fn selection(value: &Value, keys: &[&str]) -> Value {
    let mut out = json!({});
    for &key in keys {
        if let Some(row) = value.get(key) {
            out[key] = row.clone()
        }
    }
    out
}
fn status(db: &Connection) -> Result<Value> {
    let settings = selection(
        &managed::get(db, "settings", 1)?,
        &[
            "management_domain",
            "management_certificate_id",
            "global_ids",
        ],
    );
    let admins = managed::all(db, "users")?
        .into_iter()
        .filter(|u| u["admin"] == true && u["enabled"] == true)
        .map(|u| u["username"].clone())
        .collect::<Vec<_>>();
    let locks = managed::all(db, "locks")?
        .into_iter()
        .filter(|l| matches!(l["scope"].as_str(), Some("admin" | "global")))
        .map(|l| selection(&l, &["id", "type", "scope", "rule", "expires_at"]))
        .collect::<Vec<_>>();
    Ok(json!({"settings":settings,"administrators":admins,"locks":locks}))
}

struct Terminal(libc::termios);
impl Drop for Terminal {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(0, libc::TCSAFLUSH, &self.0);
        }
    }
}
fn password(label: &str) -> Result<Zeroizing<Vec<u8>>> {
    let stdin = io::stdin();
    if !stdin.is_terminal() {
        return Err("Use an interactive terminal for password entry.".into());
    }
    let mut terminal = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(0, &mut terminal) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let restore = Terminal(terminal);
    terminal.c_lflag &= !(libc::ECHO | libc::ECHONL);
    if unsafe { libc::tcsetattr(0, libc::TCSAFLUSH, &terminal) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    eprint!("{label}: ");
    io::stderr().flush()?;
    let mut raw = Zeroizing::new(Vec::with_capacity(515));
    let n = stdin.lock().take(515).read_until(b'\n', &mut raw)?;
    drop(restore);
    eprintln!();
    if n == 0 || raw.pop() != Some(b'\n') {
        return Err("Cancelled or input too long.".into());
    }
    if raw.last() == Some(&b'\r') {
        raw.pop();
    }
    Ok(raw)
}
fn prompt() -> Result<String> {
    let initial = password("New password")?;
    let repeat = password("Repeat password")?;
    if *initial != *repeat {
        return Err("Passwords do not match.".into());
    }
    identity::hash_password(std::str::from_utf8(&initial)?)
}

enum Action<'a> {
    Unlock(i64),
    Unblock(i64),
    ResetManagement,
    ResetPassword(&'a str, bool),
}
impl<'a> Action<'a> {
    fn parse(args: &'a [String]) -> Result<Self> {
        let Some((_, params)) = args.split_last().filter(|(s, _)| *s == "--confirm") else {
            return Err("Explicit --confirm required.".into());
        };
        match params {
            [op, key] if op == "unlock" => Ok(Self::Unlock(identifier(key)?)),
            [op, key] if op == "unblock" => Ok(Self::Unblock(identifier(key)?)),
            [op] if op == "reset-management" => Ok(Self::ResetManagement),
            [op, name, rest @ ..]
                if op == "reset-password"
                    && (rest.is_empty() || rest == ["--reset-totp"])
                    && !name.is_empty() =>
            {
                Ok(Self::ResetPassword(name, !rest.is_empty()))
            }
            _ => Err("Unknown command or invalid arguments. Run ysnp-management --help.".into()),
        }
    }
    fn change(self, db: &Connection, input: impl FnOnce() -> Result<String>) -> Result<()> {
        let action = match self {
            Self::Unlock(id) => {
                let row = managed::get(db, "locks", id)?;
                let scope = row["scope"]
                    .as_str()
                    .filter(|s| matches!(*s, "admin" | "global"))
                    .ok_or("Select a management or global lock.")?;
                if !matches!(row["type"].as_str(), Some("soft" | "hard")) {
                    return Err("Invalid lock.".into());
                }
                managed::delete(db, "locks", id)?;
                db.execute(
                    "DELETE FROM failed_attempts WHERE scope=? AND ip=?",
                    (scope, row["rule"].as_str().ok_or("missing address")?),
                )?;
                format!("Removed {scope} lock {id}")
            }
            Self::Unblock(id) => {
                let mut row = managed::get(db, "settings", 1)?;
                let ids = row["global_ids"]
                    .as_array_mut()
                    .filter(|v| v.iter().any(|k| k.as_i64() == Some(id)))
                    .ok_or("List is not on the global blocklist.")?;
                ids.retain(|v| v.as_i64() != Some(id));
                managed::save(db, "settings", &mut row)?;
                format!("Removed list {id} from global blocklist")
            }
            Self::ResetManagement => {
                let mut row = managed::get(db, "settings", 1)?;
                row["management_domain"] = Value::Null;
                row["management_certificate_id"] = Value::Null;
                managed::save(db, "settings", &mut row)?;
                "Reset management domain and certificate selection".into()
            }
            Self::ResetPassword(name, totp) => {
                let mut row = managed::enabled_user(db, name)?;
                if row["admin"] != true {
                    return Err("Expected an enabled administrator.".into());
                }
                let id = row["id"].as_i64().ok_or("Invalid user ID.")?;
                row["password_hash"] = json!(input()?);
                row["force_change"] = json!(false);
                if totp {
                    row.as_object_mut()
                        .ok_or("Invalid administrator.")?
                        .remove("totp_secret");
                    row["totp_required"] = json!(true);
                    db.execute("DELETE FROM recovery_codes WHERE uid=?", [id])?;
                }
                management::revoke(db, id)?;
                managed::save(db, "users", &mut row)?;
                format!(
                    "Reset password for user {id}{}",
                    if totp {
                        " and require TOTP enrollment"
                    } else {
                        ""
                    }
                )
            }
        };
        managed::audit(db, "offline-recovery", &action, "admin")
    }
}
pub(super) fn recover(args: &[String]) -> Result<()> {
    let action = if args == ["status"] {
        None
    } else {
        Some(Action::parse(args).unwrap_or_else(|_| usage()))
    };
    unsafe {
        libc::umask(0o077);
    }
    let base = std::env::var("DATA").unwrap_or_else(|_| "/data".into());
    let data = Path::new(&base);
    if !data.is_absolute()
        || data.canonicalize()? != data
        || !data.join("master.key").try_exists()?
        || !data.join("gate.sqlite").try_exists()?
    {
        return Err("Expected an existing data volume.".into());
    }
    let lease = Lease::operator(data)?;
    lease.check(data)?;
    if let Some(action) = action {
        lease.initialize(data)?;
        lease.write(data, |db, _| action.change(db, prompt))?;
        println!("Recovery change saved. Restart the service and review your settings.");
    } else {
        let info = lease.read(data, |db, _| status(db))?;
        println!("{}", serde_json::to_string_pretty(&info)?);
    }
    Ok(())
}

struct Process {
    id: u32,
    parent: u32,
    name: String,
    role: String,
}
fn process(dir: &Path) -> Option<Process> {
    let id = dir.file_name()?.to_str()?.parse::<u32>().ok()?;
    let read = |field: &str| -> Option<Vec<u8>> {
        let mut bytes = Vec::new();
        std::fs::File::open(dir.join(field))
            .ok()?
            .take(8192)
            .read_to_end(&mut bytes)
            .ok()?;
        Some(bytes)
    };
    let stat = String::from_utf8_lossy(&read("stat")?).into_owned();
    let mut fields = stat.rsplit_once(") ")?.1.split_whitespace();
    if !matches!(fields.next()?, "R" | "S" | "D" | "I") {
        return None;
    }
    let parent = fields.next()?.parse().ok()?;
    let bytes = read("cmdline")?;
    let mut argv = bytes
        .split(|&c| c == 0)
        .map(|arg| std::str::from_utf8(arg).unwrap_or_default());
    let mut exe = argv.next()?;
    if exe.rsplit('/').next()?.starts_with("qemu-") {
        exe = argv.next()?
    }
    let name = if exe.starts_with("angie: master process ") {
        "angie-master"
    } else {
        exe.rsplit('/').next()?
    };
    let role = argv.next().unwrap_or("");
    if matches!(name, "angie-debug" | "angie-nodebug" | "angie") && argv.any(|s| s == "-t") {
        return None;
    }
    Some(Process {
        id,
        parent,
        name: name.to_string(),
        role: role.to_string(),
    })
}
fn running(all: &[Process], public: bool) -> bool {
    let child = |parent, name: &str, role: &str| {
        all.iter()
            .any(|p| p.parent == parent && p.name == name && p.role == role)
    };
    all.iter()
        .filter(|p| p.name == "ysnp-management" && p.role == "serve")
        .any(|console| {
            let init = console.parent;
            let guard = all.iter().any(|guard| {
                guard.name == "ysnp-supervisor"
                    && guard.parent == init
                    && guard.role == "run"
                    && all.iter().any(|p| {
                        p.parent == guard.id
                            && matches!(
                                p.name.as_str(),
                                "angie-master" | "angie" | "angie-debug" | "angie-nodebug"
                            )
                    })
            });
            let gateway = all.iter().any(|p| {
                p.name == "ysnp-management"
                    && p.role == "gateway"
                    && p.parent == init
                    && (!public || child(init, "ysnp-public", "") || child(p.id, "ysnp-public", ""))
            });
            guard
                && gateway
                && child(init, "ysnp-public", "console")
                && child(init, "ysnp-certificates", "serve")
        })
}
pub(super) fn healthcheck() -> Result<()> {
    ysnp::isolation::landlock(&[("/proc", 4 | 8)])?;
    let all = Path::new("/proc")
        .read_dir()?
        .flatten()
        .filter_map(|e| process(&e.path()))
        .collect::<Vec<_>>();
    // The renderer is started only if at least one route needs a public UI.
    if !running(
        &all,
        Path::new(ysnp::public::PRIVATE).try_exists()?
            || Path::new(ysnp::public::SOCKET).try_exists()?,
    ) {
        return Err("Service processes are not ready.".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn require_service_ancestry_and_reject_unrelated_masters() {
        let mut processes = vec![];
        for (id, parent, name, role) in [
            (2, 1, "ysnp-management", "serve"),
            (3, 1, "ysnp-management", "gateway"),
            (4, 1, "ysnp-supervisor", "run"),
            (5, 1, "ysnp-certificates", "serve"),
            (6, 4, "angie-master", ""),
            (7, 3, "ysnp-public", ""),
            (8, 1, "ysnp-public", "console"),
        ] {
            processes.push(Process {
                id,
                parent,
                name: name.into(),
                role: role.into(),
            });
        }
        assert!(running(&processes, true));
        processes[4].parent = 99;
        assert!(!running(&processes, true));
        processes[4].parent = 4;
        processes[5].parent = 99;
        assert!(!running(&processes, true));
        assert!(running(&processes, false));
        processes.pop();
        assert!(!running(&processes, false));
    }
    #[test]
    fn offline_recovery_scope_and_revocation() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch(
            "CREATE TABLE records(id INTEGER PRIMARY KEY,kind TEXT,payload TEXT,updated INTEGER);",
        )?;
        db.execute_batch(include_str!("../../store/schema.sql"))?;
        let settings = json!({"id":1,"global_ids":[17,18],"management_domain":"gate.local","management_certificate_id":22,"private":"secret"});
        db.execute(
            "INSERT INTO records VALUES (1,'settings',?,0)",
            [settings.to_string()],
        )?;
        let uid = managed::save(
            &db,
            "users",
            &mut json!({"username":"ops","enabled":true,"admin":true,"password_hash":"old","totp_secret":"secret"}),
        )?;
        let lock = managed::save(
            &db,
            "locks",
            &mut json!({"scope":"admin","type":"soft","rule":"192.0.2.1"}),
        )?;
        let other = managed::save(
            &db,
            "locks",
            &mut json!({"scope":"hosts:77","type":"soft","rule":"192.0.2.1"}),
        )?;
        db.execute(
            "INSERT INTO failed_attempts VALUES ('admin','192.0.2.1',2)",
            [],
        )?;
        db.execute(
            "INSERT INTO identities VALUES ('session','admin',?,'fp','active',NULL,NULL,0,NULL)",
            [uid],
        )?;
        db.execute(
            "INSERT INTO api_tokens VALUES ('api',?,'fp','api',NULL,0,0,NULL)",
            [uid],
        )?;
        let view = status(&db)?;
        assert!(!view.to_string().contains("secret"));
        assert_eq!(view["locks"].as_array().unwrap().len(), 1);
        assert!(Action::parse(&["reset-management".into()]).is_err());
        assert!(
            Action::Unlock(other)
                .change(&db, || unreachable!())
                .is_err()
        );
        for cmd in [
            Action::Unlock(lock),
            Action::Unblock(17),
            Action::ResetManagement,
            Action::ResetPassword("ops", true),
        ] {
            cmd.change(&db, || Ok("new".into()))?;
        }
        assert_eq!(status(&db)?["settings"]["global_ids"], json!([18]));
        assert!(managed::get(&db, "settings", 1)?["management_domain"].is_null());
        let user = managed::get(&db, "users", uid)?;
        assert_eq!(user["password_hash"], "new");
        assert!(user.get("totp_secret").is_none());
        assert_eq!(user["totp_required"], true);
        for table in ["identities", "api_tokens", "failed_attempts"] {
            assert_eq!(
                db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r
                    .get::<_, usize>(0))?,
                0
            )
        }
        assert_eq!(managed::all(&db, "audit")?.len(), 4);
        Ok(())
    }
}

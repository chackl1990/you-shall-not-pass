use super::{editor::Editor, ui::escape, *};
use std::fmt::Write as _;
use ysnp::backups::Command;

fn time(v: &Value) -> String {
    v.as_i64()
        .map(|n| format!(r#"<time data-time="{n}">{n}</time>"#))
        .unwrap_or_else(|| "—".into())
}
pub(super) fn allowed(key: &str) -> bool {
    matches!(
        key,
        "_form" | "_sealed" | "action" | "interval" | "keep" | "backup_id" | "ack" | "ack_access"
    )
}
fn page(e: &Editor<'_>, view: &Value) -> Result<String> {
    let entries = view["entries"]
        .as_array()
        .ok_or("snapshot list unavailable")?;
    let schedule = &view["policy"];
    let csrf = e.plain();
    if view["pending"] == true {
        return Ok(r#"<div class="alert alert-warning">A restore is pending. Changes are locked until the container restarts.</div>"#.into());
    }
    let deleting = !e.get("delete").is_empty();
    let action = if deleting { "delete" } else { "restore" };
    let selected = e.get(action);
    if !selected.is_empty() {
        if !entries.iter().any(|entry| entry["name"] == selected) {
            return Err("unknown snapshot".into());
        }
        let name = escape(selected);
        let (title, warning, ack, button) = if deleting {
            (
                "Delete snapshot",
                "This permanently removes the selected backup from this host. This cannot be undone.",
                "I want to permanently delete this snapshot.",
                "Delete snapshot",
            )
        } else {
            (
                "Restore snapshot",
                "The supervisor creates and verifies a safety snapshot first. The restore replaces the database, master key, certificates, provider files and country data. Existing sessions and API tokens expire. Local logs and other backups stay in place.",
                "I can sign in as an administrator from this backup and understand that newer changes will be replaced.",
                "Restore and restart",
            )
        };
        let access_warning = if deleting {
            ""
        } else {
            r#"<div class="alert alert-danger mt-3">Restoring an older backup can give removed managers access again and reactivate old Authenticator keys. Review accounts and replace outdated keys before reopening access.</div>
            <label class="form-check"><input class="form-check-input" type="checkbox" name="ack_access" value="1" required><span class="form-check-label">I understand that former managers and old Authenticator keys may regain access.</span></label>"#
        };
        return Ok(format!(
            r#"<section class="card"><div class="card-header"><h2 class="card-title">{title}</h2></div>
        <form class="card-body" method="post" action="/backups" data-sealed data-label="{name}">{}
        <input type="hidden" name="action" value="{action}"><input type="hidden" name="backup_id" value="{name}" data-secret disabled>
        <p>Selected snapshot <code>{name}</code></p>
        <div class="alert alert-warning">{warning}</div>
        <label class="form-check"><input class="form-check-input" type="checkbox" name="ack" value="1" required><span class="form-check-label">{ack}</span></label>
        {access_warning}
        {}<div class="d-flex gap-2"><button class="btn btn-danger">{button}</button><a class="btn" href="/backups">Cancel</a></div>
        </form></section>"#,
            e.signed(),
            e.confirm()
        ));
    }
    let signed = e.signed();
    let confirm = e.confirm();
    let mut html = format!(
        r#"<div class="alert alert-warning d-block"><strong>Backups contain unencrypted credentials and keys.</strong> Protect <code>/data/backups</code> and keep an encrypted copy off this host. Save logs separately. The backup includes the database, keys, certificates and provider files.</div>
    <div class="row row-cards mb-3"><section class="col-lg-7"><form method="post" action="/backups" class="card card-body" data-sealed>{signed}
        <input type="hidden" name="action" value="schedule"><h2 class="card-title">Scheduled backups</h2>
        <div class="row g-2 align-items-end"><div class="col-sm-5"><label class="form-label" for="interval">Frequency</label><select class="form-select" name="interval" id="interval">"#
    );
    for (key, label) in [
        ("off", "Off"),
        ("hourly", "Hourly"),
        ("daily", "Daily"),
        ("weekly", "Weekly"),
    ] {
        write!(
            html,
            r#"<option value="{key}"{}>{label}</option>"#,
            if schedule["interval"] == key {
                " selected"
            } else {
                ""
            }
        )?;
    }
    write!(
        html,
        r#"</select></div><div class="col-sm-3"><label class="form-label" for="keep">Keep</label><input id="keep" class="form-control" name="keep" type="number" min="1" max="100" required value="{}"></div>
        </div>
        <p class="form-hint">The supervisor checks the schedule hourly and at startup. It verifies each new backup before removing old scheduled snapshots.</p>
        <div>Next due · {}</div>
        <label class="form-check mt-3"><input class="form-check-input" type="checkbox" name="ack" value="1" required><span class="form-check-label">Apply this schedule and retention limit. Older scheduled backups may be deleted.</span></label>
        {confirm}<button class="btn btn-primary">Save schedule</button></form></section>
        <section class="col-lg-5"><div class="card card-body h-100"><h2 class="card-title">Manual backup</h2>
        <p>Every new backup is verified immediately. Use Verify to recheck a stored copy at any time.</p>
        <form method="post" action="/backups">{csrf}<button class="btn btn-primary" name="action" value="create">Create backup</button></form></div></section></div>"#,
        schedule["keep"].as_u64().unwrap_or(7),
        time(&schedule["next"])
    )?;
    if schedule["failure"].is_number() {
        write!(
            html,
            r#"<p class="alert alert-danger">Scheduled backup failed at {}. Check permissions and disk space.</p>"#,
            time(&schedule["failure"])
        )?;
    }
    write!(
        html,
        r#"<section class="card"><div class="card-header"><h2 class="card-title">Local snapshots ({})</h2></div><div class="table-responsive"><table class="table table-vcenter"><thead><tr><th>Created</th><th>Snapshot</th><th>Size</th><th>Last verified</th><th>Actions</th></tr></thead><tbody>"#,
        entries.len()
    )?;
    if entries.is_empty() {
        html.push_str(r#"<tr><td class="text-secondary" colspan="5">No snapshots yet.</td></tr>"#)
    }
    for entry in entries {
        let id = escape(entry["name"].as_str().ok_or("missing snapshot name")?);
        let size = entry["bytes"]
            .as_u64()
            .map(|v| format!("{} KiB", v.div_ceil(1024)))
            .unwrap_or_else(|| "Folder".into());
        let verified = if entry["previous_check_at"].is_i64() {
            format!(
                r#"<div class="text-secondary">Previous check · {}</div><strong class="text-warning">File metadata changed. Verify again.</strong>"#,
                time(&entry["previous_check_at"])
            )
        } else {
            time(&entry["verified_at"])
        };
        write!(
            html,
            r#"<tr><td>{}</td><td><code>{id}</code></td><td>{size}</td><td>{verified}</td>
        <td><form method="post" action="/backups" class="d-flex flex-wrap gap-2 align-items-center">{csrf}<input type="hidden" name="backup_id" value="{id}">
        <button class="btn btn-sm" name="action" value="verify">Verify</button><a class="btn btn-sm" href="/backups?restore={id}">Restore</a>
        <a class="btn btn-sm btn-outline-danger" href="/backups?delete={id}">Delete</a></form></td></tr>"#,
            time(&entry["created"])
        )?;
    }
    html.push_str("</tbody></table></div></section>");
    Ok(html)
}
pub(super) fn sensitive(action: &str) -> bool {
    matches!(action, "schedule" | "delete" | "restore")
}

fn command(e: &Editor<'_>, post: bool) -> Result<Command> {
    if !e.admin {
        return Err("administrator required".into());
    }
    if !post {
        return Ok(Command::List {});
    }
    let action = e.get("action");
    if sensitive(action) && (!e.confirmed || !e.checkbox("ack")?) {
        return Err("confirm the backup operation".into());
    }
    Ok(match action {
        "create" => Command::Create {},
        "verify" => Command::Verify {
            name: e.get("backup_id").into(),
        },
        "schedule" => Command::Schedule {
            interval: e.get("interval").into(),
            keep: e.get("keep").parse()?,
            ack: true,
        },
        "delete" | "restore"
            if !e.input.contains_key("backup_id") && !e.secret("backup_id").is_empty() =>
        {
            let name = e.secret("backup_id").into();
            if action == "delete" {
                Command::Delete { name, ack: true }
            } else {
                if !e.checkbox("ack_access")? {
                    return Err("confirm restored accounts and keys".into());
                }
                Command::Restore {
                    name,
                    ack: true,
                    ack_access: true,
                }
            }
        }
        _ => return Err("invalid snapshot action".into()),
    })
}

impl Console {
    pub(super) fn backups(&self, e: &Editor<'_>, post: bool) -> Result<String> {
        let command = command(e, post)?;
        // A distinct supervisor request cannot be decoded by a store worker.
        let mut frame = vec![b'B'];
        serde_json::to_writer(
            &mut frame,
            &ysnp::backups::Request {
                actor: e.name.to_owned(),
                command,
            },
        )?;
        if frame.len() > ysnp::backups::REQUEST_LIMIT + 1 {
            return Err("invalid backup request".into());
        }
        let view: Value = serde_json::from_str(&self.exchange(frame, ysnp::REPLY_LIMIT, true)?)?;
        let (status, html) = if view.get("error").is_some() {
            ("422 Unprocessable Content",r#"<div class="alert alert-danger">The backup operation failed. Check active jobs, snapshot integrity, administrator access, available space and storage permissions.</div><a class="btn" href="/backups">Back to backups</a>"#.into())
        } else if view["restart"] == true {
            (
                "200 OK",
                format!(
                    r#"<div class="alert alert-info d-block" data-restarting>Restore staged. Safety snapshot <code>{}</code> is available in the backups directory. Sign in again after the container restarts.</div><a class="btn btn-primary" href="/">Return to sign-in</a>"#,
                    escape(view["safety"].as_str().unwrap_or_default())
                ),
            )
        } else if post {
            return Ok(response("303 See Other", "Location: /backups\r\n", ""));
        } else {
            ("200 OK", page(e, &view)?)
        };
        Ok(response(
            status,
            "",
            &ui::workspace("Backups", &e.plain(), "/backups", &html, e.admin, e.name),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn backup_changes_require_an_admin_and_explicit_reauthentication() {
        for action in ["delete", "schedule", "restore"] {
            for (admin, confirmed, ack, access) in [
                (false, true, "1", "1"),
                (true, false, "1", "1"),
                (true, true, "0", "1"),
                (true, true, "1", "0"),
                (true, true, "1", "1"),
            ] {
                let input = BTreeMap::from([
                    ("action".into(), action.into()),
                    ("ack".into(), ack.into()),
                    ("ack_access".into(), access.into()),
                    ("interval".into(), "weekly".into()),
                    ("keep".into(), "2".into()),
                ]);
                let mut e = Editor {
                    admin,
                    confirmed,
                    name: "admin",
                    csrf: "",
                    factor: true,
                    form: String::new(),
                    secondary: None,
                    input: &input,
                    secrets: BTreeMap::from([("backup_id".into(), "example.zip".into())]),
                };
                assert_eq!(
                    command(&e, true).is_ok(),
                    admin && confirmed && ack == "1" && (action != "restore" || access == "1")
                );
                if action != "schedule" {
                    e.secrets.clear();
                    assert!(command(&e, true).is_err());
                }
            }
        }
    }
}

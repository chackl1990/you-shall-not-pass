//! Admin-only update controls. The supervisor independently validates every
//! argument and resolves and verifies a selected release again before staging.
use super::{editor::Editor, ui::escape, *};
use std::fmt::Write as _;

const EMERGENCY_CONFIRMATION: &str = "Back up all data first. This emergency fix is temporary. You must still recreate the container with the patched image on the Docker host.";

fn text(v: &Value) -> String {
    v.as_str().map(escape).unwrap_or_else(|| "—".into())
}
fn number(v: &Value) -> String {
    v.as_u64()
        .map(|n| n.to_string())
        .unwrap_or_else(|| "—".into())
}
fn stamp(value: &Value) -> String {
    value
        .as_u64()
        .map(|t| format!(r#"<time data-time="{t}">{t}</time>"#))
        .unwrap_or_else(|| "—".into())
}
fn confirm(
    e: &Editor<'_>,
    action: &str,
    title: &str,
    detail: &str,
    fields: &str,
    required: bool,
    disabled: bool,
) -> String {
    let class = if required {
        "btn-danger"
    } else {
        "btn-outline-primary"
    };
    let disabled = if disabled { "disabled" } else { "" };
    let note = match action {
        "stage" | "patch" => EMERGENCY_CONFIRMATION,
        _ => detail,
    };
    format!(
        r#"<form class="d-flex flex-column align-items-start h-100 gap-2 pb-2" action="/updates" method="post" data-sealed data-confirm-note="{note}">{}<input type="hidden" name="action" value="{action}">{fields}{}
<button class="btn {class}" type="submit" {disabled}>{title}</button><p class="form-hint m-0">{detail}</p></form>"#,
        e.signed(),
        e.confirm()
    )
}
fn content(e: &Editor<'_>, v: &Value, message: &str) -> Result<String> {
    let mut html = String::new();
    if !message.is_empty() {
        write!(
            html,
            r#"<div class="alert alert-info" role="status">{}</div>"#,
            escape(message)
        )?;
    }
    if !v.is_object() {
        html.push_str(
            r#"<div class="alert alert-warning">Update status unavailable. Try again later.</div>"#,
        );
        return Ok(html);
    }
    let blocked = v["busy"] == true || v["restarting"] == true;
    let busy = blocked || v["certificate_busy"] == true;
    let app = v["staged"] == true;
    let engine = v["angie_staged"] == true;
    let active = &v["active"];
    if v["reverted"] == true {
        html.push_str(r#"<div class="alert alert-warning">An update failed to start. The last working selection was restored. Review the container log.</div>"#)
    }
    let refreshing = if v["restarting"] == true {
        " data-restarting"
    } else {
        ""
    };
    let status = if v["restarting"] == true {
        "Restart scheduled. Sign in again after the service returns."
    } else if blocked {
        "Update in progress."
    } else if busy {
        "Certificate work is active. Restart controls are paused."
    } else if app || engine {
        "Restart required."
    } else {
        "No restart required."
    };
    write!(
        html,
        r#"<section class="card card-body mb-3"><h2 class="card-title">Service controls</h2>
<p id="update-status" data-busy="{busy}" data-app="{app}" data-engine="{engine}"{refreshing}>{status}</p>
<div class="row"><div class="col-lg-4">{}</div><div class="col-lg-4">{}</div><div class="col-lg-4">{}</div></div></section>"#,
        confirm(
            e,
            "restart_app",
            "Restart application",
            "End application sessions and close relayed streams. Angie keeps listening with its current configuration until the next routing change or container restart.",
            "",
            app,
            busy
        ),
        confirm(
            e,
            "restart_nginx",
            "Restart Angie",
            "Test the configuration before replacing the master and workers. HTTP connections and TLS streams can close.",
            "",
            engine,
            busy
        ),
        confirm(
            e,
            "restart",
            "Restart Docker",
            "Stop all services. Docker must have an automatic restart policy. Keep access to the host so you can run docker compose restart ysnp.",
            "",
            app || engine,
            busy
        )
    )?;
    let source = match v["channel"].as_str() {
        // An older supervisor may still report a retired channel. Let the
        // operator select a release and require a fresh check before staging.
        Some("main") => "latest",
        Some("prerelease") => "preview",
        Some("release") => "latest",
        _ if v["channel"]["custom"].is_string() => "custom",
        _ => return Err("unknown channel".into()),
    };
    let mut options = String::new();
    for (value, label) in [
        ("latest", "Latest release"),
        ("preview", "Latest pre-release"),
        ("custom", "Custom release"),
    ] {
        write!(
            options,
            r#"<option value="{value}"{}>{label}</option>"#,
            if value == source { " selected" } else { "" }
        )?;
    }
    let disabled = if blocked || app { "disabled" } else { "" };
    let target = if v["channel"] == "main" {
        &Value::Null
    } else {
        &v["target"]
    };
    let revision = active["current"]
        .as_str()
        .map(escape)
        .unwrap_or_else(|| "Bundled build".into());
    let current = format!("{} · {revision}", ysnp::APP_VERSION);
    write!(
        html,
        r#"<section class="card card-body mb-3">{}
<dl class="row"><dt class="col-sm-3">Running</dt><dd class="col-sm-9 text-break">{current}</dd>
<dt class="col-sm-3">Last check</dt><dd class="col-sm-9">{}</dd>
<dt class="col-sm-3">Verified target</dt><dd class="col-sm-9 text-break">{} · {}</dd>
<dt class="col-sm-3">Next startup</dt><dd class="col-sm-9 text-break">{}</dd></dl>
<form action="/updates" method="post" class="row g-2 align-items-end">{}
<div class="col-md-4"><label class="form-label">Source<select class="form-select" name="source" id="update-source">{options}</select></label></div>
<div class="col-md-3" id="release-tag"><label class="form-label">Custom tag<input id="update-tag" type="text" class="form-control" name="tag" placeholder="v1.2.3" maxlength="128" value="{}"></label></div>
<div class="col-md-3"><label class="form-label">Check interval (hours)<input type="number" class="form-control" min="1" max="168" name="interval_hours" required value="{}"></label></div>
<div class="col-12 d-flex gap-2"><button class="btn btn-outline-primary" type="submit" name="action" value="interval" formnovalidate {disabled}>Save interval</button><button class="btn btn-primary" type="submit" name="action" value="check" {disabled}>Check now</button></div></form>
<p class="text-secondary">Automatic checks report availability only. Updates require a signed manifest matching this architecture, the published tag and its commit. The supervisor verifies all five programs before activation.</p>"#,
        ui::emergency_update("Application updates", "the application"),
        stamp(&v["checked"]),
        text(&target["tag"]),
        text(&target["commit"]),
        if v["selected"].is_null() {
            "Bundled build".into()
        } else {
            text(&v["selected"])
        },
        e.plain(),
        escape(v["channel"]["custom"].as_str().unwrap_or("")),
        number(&v["interval_hours"])
    )?;
    if v["failed"] == true {
        let error = match v["github"]["code"].as_u64() {
            Some(401) => "GitHub authentication failed. Verify the token and its expiry.",
            Some(403 | 429) if !v["github"]["retry"].is_null() => {
                "Request limit reached. Wait until the retry time."
            }
            Some(403) => "GitHub denied access. Check repository permissions.",
            _ => {
                "Unable to verify an eligible build. Check the source, signature, published assets and network access."
            }
        };
        write!(html, r#"<div class="alert alert-warning">{error}</div>"#)?;
    }
    let quota = &v["github"];
    write!(
        html,
        r#"<p>GitHub API · {} · {} of {} requests remaining · Reset {} · Retry {}</p>"#,
        if v["token"] == true {
            "Token file configured"
        } else {
            "Anonymous"
        },
        number(&quota["remaining"]),
        number(&quota["limit"]),
        stamp(&quota["reset"]),
        stamp(&quota["retry"])
    )?;
    if !app
        && active["update_available"] == true
        && let Some(commit) = target["commit"].as_str()
    {
        html.push_str(&confirm(
            e,
            "stage",
            "Prepare application update",
            "The signed target will be checked again before downloading.",
            &format!(
                r#"<input type="hidden" name="sha" value="{}">"#,
                escape(commit)
            ),
            true,
            blocked,
        ));
    }
    html.push_str("</section>");
    write!(
        html,
        r#"<section class="card card-body">{}
<p>Running {} · Available {} · Prepared {}</p>
<p class="text-secondary">The server and the headers-more module must have the same version and vendor signature. A new release series requires a container image update.</p>"#,
        ui::emergency_update("Angie OSS Update", "Angie OSS"),
        text(&active["angie"]),
        text(&active["angie_latest"]),
        if engine {
            text(&v["angie_selected"])
        } else {
            "—".into()
        }
    )?;
    if v["angie_failed"] == true {
        let reason = v["angie_issue"]
            .as_str()
            .unwrap_or("The previous repository check failed. Check again to see the reason.");
        write!(
            html,
            r#"<div class="alert alert-warning" role="alert">{}</div>"#,
            escape(reason)
        )?;
    }
    if !engine && v["angie_available"] == true {
        html.push_str(&confirm(
            e,
            "patch",
            "Prepare Angie patch",
            "Prepare the verified pair for a service restart.",
            &format!(
                r#"<input type="hidden" name="version" value="{}">"#,
                text(&active["angie_latest"])
            ),
            true,
            blocked,
        ));
    }
    html.push_str("</section>");
    Ok(html)
}

impl Console {
    fn details(&self) -> Result<Value> {
        Ok(serde_json::from_str(&self.call(&["details"])?)?)
    }
    pub(super) fn update_status(&self) -> Result<String> {
        let v = self.details()?;
        let mut required = Vec::new();
        if v["staged"] == true {
            required.push("app")
        }
        if v["angie_staged"] == true {
            required.push("nginx")
        }
        let out = json!({"required":required,"busy":v["busy"],"certificate_busy":v["certificate_busy"],"restarting":v["restarting"]});
        Ok(response("200 OK", "", &out.to_string()).replacen("text/html;", "application/json;", 1))
    }
    pub(super) fn updates(&self, e: &Editor<'_>, post: bool) -> Result<String> {
        let mut view = self.details().unwrap_or(Value::Null);
        let mut message = String::new();
        if post {
            if !e.admin || view["busy"] != false || view["restarting"] != false {
                return Ok(response("409 Conflict", "", "Update already in progress."));
            }
            let task = e.get("action");
            let tag = e.get("tag").trim();
            let source = e.get("source");
            let hours = e.get("interval_hours");
            let args = match task {
                "interval" if hours.parse::<u16>().is_ok_and(|n| (1..=168).contains(&n)) => {
                    vec!["interval", hours]
                }
                "check" if view["staged"] == false => {
                    if !hours.parse::<u16>().is_ok_and(|n| (1..=168).contains(&n)) {
                        return Err("select one to 168 hours".into());
                    }
                    match source {
                        "latest" => vec!["configure", hours, "release"],
                        "preview" => vec!["configure", hours, "prerelease"],
                        "custom" if ysnp::valid_tag(tag) => vec!["configure", hours, "custom", tag],
                        _ => return Err("invalid source".into()),
                    }
                }
                "stage"
                    if view["channel"] != "main"
                        && view["target"]["commit"] == e.get("sha")
                        && view["active"]["update_available"] == true
                        && view["staged"] == false =>
                {
                    vec!["stage", e.get("sha")]
                }
                "patch"
                    if view["active"]["angie_latest"] == e.get("version")
                        && view["angie_available"] == true
                        && view["angie_staged"] == false =>
                {
                    vec!["angie", e.get("version")]
                }
                "restart_app" if view["certificate_busy"] == false => vec!["restart", "app"],
                "restart_nginx" if view["certificate_busy"] == false => vec!["restart", "angie"],
                "restart" if view["certificate_busy"] == false => vec!["restart", "docker"],
                _ => {
                    return Ok(response(
                        "409 Conflict",
                        "",
                        "Refresh and review the current selection.",
                    ));
                }
            };
            let audit = self.perform(
                e.name,
                Operation::Update {
                    task: task.into(),
                    source: source.into(),
                    tag: if source == "custom" {
                        tag.into()
                    } else {
                        String::new()
                    },
                    hours: hours.parse().unwrap_or(0),
                },
            )?;
            if audit["ok"] != true {
                return Err("service request unavailable".into());
            }
            message = self.call(&args)?;
            view = self.details().unwrap_or(Value::Null);
        }
        let body = content(e, &view, message.trim())?;
        Ok(response(
            "200 OK",
            "",
            &ui::workspace("Updates", &e.plain(), "/updates", &body, e.admin, e.name),
        ))
    }
}

#[test]
fn emergency_updates_warn_before_both_confirmation_forms() -> Result<()> {
    let editor = Editor {
        admin: true,
        confirmed: false,
        name: "test",
        csrf: "test",
        factor: false,
        form: String::new(),
        secondary: None,
        input: &BTreeMap::new(),
        secrets: BTreeMap::new(),
    };
    let status = serde_json::json!({"channel":"release","active":{"update_available":true,"angie_latest":"1.12.8"},
        "target":{"commit":"b".repeat(40)}, "angie_available":true});
    let html = content(&editor, &status, "")?;
    assert!(!html.contains(r#"<option value="main""#));
    let mut legacy = status.clone();
    legacy["channel"] = serde_json::json!("main");
    let old = content(&editor, &legacy, "")?;
    assert!(old.contains(r#"<option value="latest" selected>"#));
    assert!(!old.contains(r#"name="action" value="stage""#));
    assert!(!old.contains(&"b".repeat(40)));
    assert_eq!(html.matches(">Emergency Update</span>").count(), 2);
    for (title, action) in [
        ("Application updates", "stage"),
        ("Angie OSS Update", "patch"),
    ] {
        let section = html
            .split_once(&format!(">{title}</h2>"))
            .unwrap()
            .1
            .split_once("</section>")
            .unwrap()
            .0;
        let (before, _) = section
            .split_once(&format!(r#"name="action" value="{action}""#))
            .unwrap();
        assert!(before.contains("badge bg-danger text-white"));
        assert!(before.contains("alert alert-danger"));
        assert!(before.contains("Back up all data"));
        assert!(before.contains("critical security vulnerability"));
        assert!(before.contains("This fix is temporary"));
        assert!(before.contains("Docker host") && before.contains("recreate the container"));
        assert!(before.contains(EMERGENCY_CONFIRMATION));
    }
    Ok(())
}

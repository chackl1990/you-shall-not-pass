use super::*;
use std::fmt::Write as _;
use ui::escape;

pub(super) fn query(raw: &str) -> Result<BTreeMap<String, String>> {
    let mut fields = BTreeMap::new();
    for (field, input) in form_urlencoded::parse(raw.as_bytes()) {
        if !matches!(
            field.as_ref(),
            "log"
                | "scope"
                | "ip"
                | "result"
                | "search"
                | "format"
                | "window"
                | "cursor"
                | "revision"
                | "before"
                | "page"
        ) || input.len() > 1024
            || input.chars().any(char::is_control)
            || fields
                .insert(field.into_owned(), input.into_owned())
                .is_some()
        {
            return Err("invalid log parameters".into());
        }
    }
    Ok(fields)
}

fn link(args: &[(&str, &str)]) -> String {
    let query = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(args.iter().copied())
        .finish();
    escape(&format!("/logs?{query}"))
}

fn lines_json(data: &Value, window: bool, history: bool) -> Result<String> {
    use time::{OffsetDateTime, format_description::well_known::Rfc3339};
    let mut entries = vec![];
    for line in data["lines"].as_array().ok_or("missing log lines")? {
        let line = line.as_str().ok_or("invalid log line")?;
        if history {
            entries.push(json!(format!("{line}\n")));
        } else {
            let at = line
                .get(..20)
                .and_then(|s| OffsetDateTime::parse(s, &Rfc3339).ok())
                .map_or(0, |time| time.unix_timestamp());
            entries.push(json!([at, format!("{line}\n")]));
        }
    }
    let body = if window || history {
        json!({"lines":entries,"day":data["day"],"cursor":data["cursor"],"revision":data["revision"]})
    } else {
        Value::Array(entries)
    };
    Ok(diagnostics::json_reply("200 OK", &body))
}

fn signins(html: &mut String, data: &Value, q: &ysnp::logbook::Query) -> Result<()> {
    let rows = data["logins"].as_array().ok_or("missing sign-ins")?;
    let pages = rows.len().div_ceil(10).max(1);
    let page = q.page.parse::<usize>().unwrap_or(1).clamp(1, pages);
    html.push_str(r#"<div class="table-responsive"><table class="table table-vcenter card-table"><thead><tr><th>Time</th><th>Scope</th><th>Client IP</th><th>Result</th></tr></thead><tbody>"#);
    for login in rows.iter().skip(10 * (page - 1)).take(10) {
        let scope = login["scope"].as_str().unwrap_or("");
        let label = data["scopes"][scope].as_str().unwrap_or(scope);
        let at = login["at"].as_i64().unwrap_or_default();
        let ip = login["ip"].as_str().unwrap_or_default();
        let (color, status) = if login["success"] == true {
            ("green", "Successful")
        } else {
            ("red", "Failed")
        };
        let setup = if login["setup"] == true {
            " · Setup"
        } else {
            ""
        };
        write!(
            html,
            r#"<tr><td><time data-time="{at}">{at}</time></td><td>{}</td><td>{}</td><td><span class="badge bg-{color}-lt">{status}</span>{setup}</td></tr>"#,
            escape(label),
            escape(ip)
        )?;
    }
    if rows.is_empty() {
        html.push_str(
            r#"<tr><td class="text-secondary" colspan="4">No matching records.</td></tr>"#,
        );
    }
    write!(
        html,
        r#"</tbody></table></div><div class="card-footer d-flex gap-2 align-items-center"><span class="me-auto">Page {page} of {pages}</span>"#
    )?;
    for (label, n) in [("Previous", page - 1), ("Next", page + 1)] {
        if n > 0 && n <= pages {
            let href = link(&[
                ("log", "login_logs"),
                ("scope", &q.scope),
                ("ip", &q.ip),
                ("result", &q.result),
                ("page", &n.to_string()),
            ]);
            write!(html, r#"<a href="{href}" class="btn btn-sm">{label}</a>"#)?;
        }
    }
    html.push_str("</div>");
    Ok(())
}

fn window(html: &mut String, data: &Value, q: &ysnp::logbook::Query) -> Result<()> {
    let source = q.log.as_str();
    let on = matches!(source, "audit" | "acme") || data["enabled"] == true;
    let delay = if q.is_access() {
        data["interval"].as_u64().unwrap_or(30)
    } else {
        5
    };
    let interval = if on && q.cursor.is_empty() && source != "error_counts" {
        format!(
            r#"data-interval="{delay}" data-revision="{}""#,
            escape(data["revision"].as_str().unwrap_or(""))
        )
    } else {
        String::new()
    };
    if !on {
        html.push_str(r#"<div class="alert alert-warning mx-3">Access logs are paused while monitoring is off.</div>"#);
    }
    let lines = data["lines"].as_array().ok_or("missing log lines")?;
    html.push_str(r#"<div class="card-body pt-0"><div class="d-flex flex-wrap gap-2 mb-2 align-items-center">"#);
    let href = link(&[
        ("log", source),
        ("scope", &q.scope),
        ("ip", &q.ip),
        ("search", &q.search),
    ]);
    if let Some(cursor) = data["cursor"].as_str() {
        write!(
            html,
            r#"<button type="button" class="btn btn-sm" id="log-older" data-cursor="{}">Load older entries</button>"#,
            escape(cursor)
        )?;
    }
    let hide = if q.cursor.is_empty() { "hidden" } else { "" };
    write!(
        html,
        r#"<a class="btn btn-sm" id="log-live" href="{href}" {hide}>Return to latest</a>
<span class="text-secondary me-auto" id="log-status" role="status">{} entries · oldest first · UTC</span>
<label class="form-check mb-0"><input class="form-check-input" id="log-follow" type="checkbox" aria-controls="log-text" checked> Follow</label></div>
<pre id="log-text" class="log-window" data-raw="true" tabindex="0" aria-label="Log entries" {interval}>"#,
        lines.len()
    )?;
    if lines.is_empty() {
        html.push_str("No matching records.");
    }
    for line in lines {
        writeln!(html, "{}", escape(line.as_str().unwrap_or("")))?;
    }
    html.push_str("</pre></div>");
    Ok(())
}

fn filters(html: &mut String, data: &Value, q: &ysnp::logbook::Query) -> Result<()> {
    let auth = q.log == "login_logs";
    let access = q.is_access();
    let search = access || q.log == "default";
    let scoped = auth || access || q.log == "audit";
    if !scoped && !search {
        return Ok(());
    }
    html.push_str(r#"<div class="card-body"><form id="log-filters" class="row g-2 align-items-end" action="/logs" method="get">"#);
    if access {
        // Keep existing bookmarks and bind history cursors to the selected decision.
        html.push_str(r#"<label class="col-md-2"><span class="form-label">Decision</span><select id="access-decision" class="form-select" name="log">"#);
        for (value, label) in [
            ("access", "All"),
            ("access_blocked", "Blocked"),
            ("access_allow", "Allowed"),
        ] {
            let selected = if q.log == value { " selected" } else { "" };
            write!(
                html,
                r#"<option value="{value}"{selected}>{label}</option>"#
            )?;
        }
        html.push_str("</select></label>");
    } else {
        write!(
            html,
            r#"<input type="hidden" name="log" value="{}">"#,
            escape(&q.log)
        )?;
    }
    if scoped {
        html.push_str(r#"<label class="col-md-4"><span class="form-label">Scope</span><select id="scope" class="form-select" name="scope"><option value="">All available scopes</option>"#);
        for (k, v) in data["scopes"].as_object().ok_or("missing scopes")? {
            write!(
                html,
                r#"<option value="{}"{}>{}</option>"#,
                escape(k),
                if k == &q.scope { " selected" } else { "" },
                escape(v.as_str().unwrap_or(""))
            )?;
        }
        html.push_str("</select></label>");
    }
    if auth || search {
        write!(
            html,
            r#"<label class="col-md-2"><span class="form-label">Client IP</span><input id="ip" name="ip" class="form-control" value="{}" maxlength="64"></label>"#,
            escape(&q.ip)
        )?;
    }
    if auth {
        html.push_str(r#"<label class="col-md-3"><span class="form-label">Result</span><select class="form-select" name="result">"#);
        for (k, label) in [
            ("", "All results"),
            ("success", "Successful"),
            ("failed", "Failed"),
        ] {
            write!(
                html,
                r#"<option value="{k}"{}>{label}</option>"#,
                if k == q.result { " selected" } else { "" }
            )?;
        }
        html.push_str("</select></label>");
    }
    if search {
        write!(
            html,
            r#"<label class="col-md-3"><span class="form-label">Search</span><input type="search" class="form-control" id="log-search" name="search" value="{}" maxlength="256" placeholder="DE /api 5xx|404"></label>"#,
            escape(&q.search)
        )?;
    }
    write!(
        html,
        r#"<div class="col-auto"><button type="submit" class="btn btn-primary">Filter</button> <a class="btn" href="{}">Reset filters</a></div></form>"#,
        link(&[
            ("log", if access { "access" } else { &q.log }),
            ("scope", "")
        ])
    )?;
    if access {
        for (group, terms) in [
            (
                "Client protocol",
                &["", "http", "https", "http1.1", "https1.1", "http2", "http3"][..],
            ),
            (
                "HTTP-01 source",
                &["acme-local", "acme-passthrough", "acme-missing"][..],
            ),
        ] {
            write!(
                html,
                r#"<nav class="d-flex flex-wrap gap-2 mt-2 align-items-center" aria-label="{group}"><span class="text-secondary">{group}</span>"#
            )?;
            for term in terms {
                let mut args = vec![
                    ("log", q.log.as_str()),
                    ("scope", q.scope.as_str()),
                    ("ip", q.ip.as_str()),
                ];
                if !term.is_empty() {
                    args.push(("search", *term));
                }
                let active = if q.search.eq_ignore_ascii_case(term) {
                    " btn-primary"
                } else {
                    ""
                };
                write!(
                    html,
                    r#"<a class="btn btn-sm{active}" href="{}">{}</a>"#,
                    link(&args),
                    if term.is_empty() { "All" } else { *term }
                )?;
            }
            html.push_str("</nav>");
        }
    }
    html.push_str("</div>");
    Ok(())
}

// Keep only file offsets, never log content. Every request is authorized
// again, including requests from a page that was open during a role change.
struct Saved {
    token: String,
    binding: String,
    position: ysnp::logbook::Position,
}
use std::{collections::VecDeque, sync::Mutex};
static PAGES: Mutex<VecDeque<Saved>> = Mutex::new(VecDeque::new());
fn binding(actor: &admin::Administrator, q: &ysnp::logbook::Query) -> String {
    ysnp::management::account::hash(
        &json!([actor.name, actor.admin, q.log, q.scope, q.ip, q.search]).to_string(),
    )
}
fn next_page(actor: &admin::Administrator, q: &mut ysnp::logbook::Query) -> Result<()> {
    if q.cursor.starts_with("live-") {
        let binding = binding(actor, q);
        let pages = PAGES.lock().map_err(|_| "log positions unavailable")?;
        let saved = pages
            .iter()
            .find(|p| p.token == q.cursor && p.binding == binding)
            .ok_or("log position expired")?;
        q.position = Some(saved.position.clone());
    }
    Ok(())
}
fn remember(
    actor: &admin::Administrator,
    q: &ysnp::logbook::Query,
    data: &mut Value,
) -> Result<()> {
    if !data["cursor"].is_object() {
        return Ok(());
    }
    let position: ysnp::logbook::Position = serde_json::from_value(data["cursor"].take())?;
    if q.format == "lines" && q.window != "1" {
        return Ok(());
    }
    let token = format!("live-{}", ysnp::store::managed::random_hex::<16>()?);
    let binding = binding(actor, q);
    let mut pages = PAGES.lock().map_err(|_| "log positions unavailable")?;
    let mut offsets =
        pages.iter().map(|p| p.position.ends.len()).sum::<usize>() + position.ends.len();
    while pages.len() >= 256 || offsets > 16384 {
        let Some(old) = pages.pop_front() else {
            return Err("too many files".into());
        };
        offsets = offsets.saturating_sub(old.position.ends.len());
    }
    data["cursor"] = json!(token);
    pages.push_back(Saved {
        token,
        binding,
        position,
    });
    Ok(())
}
impl Console {
    pub(super) fn logs(
        &self,
        r: &Request,
        actor: &admin::Administrator,
        csrf: &str,
    ) -> Result<String> {
        let mut q: ysnp::logbook::Query = serde_json::from_value(serde_json::to_value(&r.form)?)?;
        if q.log == "victoria_test" {
            return Ok(response("403 Forbidden", "", ""));
        }
        if matches!(q.log.as_str(), "" | "login" | "logins") {
            q.log = "login_logs".into();
        }
        if q.before.is_empty() && r.before != i64::MAX {
            q.before = r.before.to_string();
        }
        if q.search.chars().count() > 256 {
            return Ok(response("422 Unprocessable Entity", "", ""));
        }
        let auth = q.log == "login_logs";
        if !auth && !q.is_access() && q.log != "default" {
            q.ip.clear();
        }
        if !q.is_access() && q.log != "default" {
            q.search.clear();
        }
        if !auth && q.format.is_empty() {
            q.window = "1".into();
        }
        // The live cursor is a hint only. Rebuild a full page if another
        // tab evicted its saved offsets or the console was restarted.
        if q.format == "lines" && q.window == "1" && !q.revision.is_empty() {
            if q.cursor.starts_with("live-") {
                let key = binding(actor, &q);
                let pages = PAGES.lock().map_err(|_| "log positions unavailable")?;
                if !pages
                    .iter()
                    .any(|p| p.token == q.cursor && p.binding == key)
                {
                    q.revision.clear();
                }
            }
            q.cursor.clear();
        }
        if next_page(actor, &mut q).is_err() {
            return Ok(response("422 Unprocessable Entity", "", ""));
        }
        let mut data = self.perform(&actor.name, Operation::Logs { query: q.clone() })?;
        let unavailable = data["remote_error"] == true;
        if unavailable && !q.format.is_empty() {
            return Ok(response("503 Service Unavailable", "", ""));
        }
        remember(actor, &q, &mut data)?;
        if data.get("error").is_some() {
            return Ok(response("403 Forbidden", "", ""));
        }
        if matches!(q.format.as_str(), "history" | "lines") {
            if q.format == "lines"
                && data["enabled"] == false
                && !matches!(q.log.as_str(), "audit" | "login_logs" | "acme")
            {
                return Ok(response("204 No Content", "", ""));
            }
            if data["unchanged"] == true {
                return Ok(diagnostics::json_reply(
                    "200 OK",
                    &json!({"unchanged":true}),
                ));
            }
            return lines_json(&data, q.window == "1", q.format == "history");
        }
        let mut kinds = vec![
            ("login_logs", "Sign-ins"),
            ("access", "Access"),
            ("audit", "Changes"),
        ];
        if actor.admin {
            kinds.extend([
                ("default", "Unassigned HTTP"),
                ("tls_rejected", "Rejected TLS"),
                ("errors", "Angie errors"),
                ("error_counts", "Hourly error totals"),
                ("acme", "Certificates"),
                ("management", "Management"),
                ("public", "Public login"),
                ("relay", "Stream relay"),
            ]);
        }
        let mut html = String::from(
            r#"<section class="card"><div class="card-header"><nav class="nav nav-tabs card-header-tabs" aria-label="Log sources">"#,
        );
        for (kind, title) in kinds {
            let on = kind == q.log || kind == "access" && q.is_access();
            let active = if on { " active" } else { "" };
            let mut args = vec![("log", kind), ("scope", &q.scope)];
            if kind == "access" && !q.ip.is_empty() {
                args.push(("ip", &q.ip));
            }
            if kind == "access" && !q.search.is_empty() {
                args.push(("search", &q.search));
            }
            write!(
                html,
                r#"<a class="nav-link{active}" href="{}">{title}</a>"#,
                link(&args)
            )?;
        }
        html.push_str("</nav></div>");
        if unavailable {
            html.push_str(r#"<div class="alert alert-danger m-3" role="alert">VictoriaLogs is unavailable. Check the connection and try again. No local logs were loaded.</div></section>"#);
            return Ok(response(
                "503 Service Unavailable",
                "",
                &ui::workspace(
                    "Logs",
                    &ui::hidden(csrf),
                    "/logs",
                    &html,
                    actor.admin,
                    &actor.name,
                ),
            ));
        }
        if data["remote"] == true {
            html.push_str(r#"<div class="px-3 pt-2 text-secondary">Source · VictoriaLogs</div>"#);
        }
        filters(&mut html, &data, &q)?;
        if auth {
            signins(&mut html, &data, &q)?;
        } else {
            window(&mut html, &data, &q)?;
        }
        html.push_str(r#"</section><script defer src="/_gate/access.js"></script>"#);
        Ok(response(
            "200 OK",
            "",
            &ui::workspace(
                "Logs",
                &ui::hidden(csrf),
                "/logs",
                &html,
                actor.admin,
                &actor.name,
            ),
        ))
    }
}

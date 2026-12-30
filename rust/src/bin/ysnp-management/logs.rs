use super::*;
use std::fmt::Write as _;
use ui::escape;

pub(super) fn query(raw: &str) -> Result<BTreeMap<String, String>> {
    let mut fields = BTreeMap::new();
    for (field, input) in form_urlencoded::parse(raw.as_bytes()) {
        if !matches!(
            field.as_ref(),
            "log" | "scope" | "ip" | "search" | "format" | "window" | "cursor" | "before" | "page"
        ) || input.len() > 800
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

impl Console {
    pub(super) fn logs(
        &self,
        r: &Request,
        actor: &admin::Administrator,
        csrf: &str,
    ) -> Result<String> {
        let mut query: ysnp::logbook::Query =
            serde_json::from_value(serde_json::to_value(&r.form)?)?;
        if query.log.is_empty() {
            query.log = "access".into()
        }
        if query.before.is_empty() && r.before != i64::MAX {
            query.before = r.before.to_string()
        }
        let kind = query.log.clone();
        let format = query.format.clone();
        let selected = query.scope.clone();
        let cursor = !query.cursor.is_empty();
        let data = self.perform(&actor.name, Operation::Logs { query })?;
        if data.get("error").is_some() {
            return Ok(response("403 Forbidden", "", ""));
        }
        if matches!(format.as_str(), "history" | "lines") {
            if format == "lines"
                && data["enabled"] == false
                && !matches!(kind.as_str(), "audit" | "login" | "logins" | "acme")
            {
                return Ok(response("204 No Content", "", ""));
            }
            let body = if format == "lines" && r.form.get("window").is_none_or(|s| s != "1") {
                data["lines"].to_string()
            } else {
                json!({"lines":data["lines"],"day":data["day"],"cursor":data["cursor"]}).to_string()
            };
            return Ok(response("200 OK", "", &body).replacen(
                "text/html;",
                "application/json;",
                1,
            ));
        }
        let mut kinds = vec![
            ("access", "Live access"),
            ("saved_access", "Saved access"),
            ("login", "Sign-ins"),
            ("audit", "Changes"),
        ];
        if actor.admin {
            kinds.extend([
                ("default", "Unassigned HTTP"),
                ("tls_rejected", "Rejected TLS"),
                ("errors", "Angie diagnostics"),
                ("error_counts", "Hourly error totals"),
                ("acme", "Certificates"),
                ("management", "Management"),
                ("public", "Public login"),
                ("relay", "Stream relay"),
                ("ruby_management", "Previous management logs"),
                ("ruby_public", "Previous public login logs"),
                ("ruby_relay", "Previous relay logs"),
            ]);
        }
        let mut html = String::from(
            r#"<section class="card"><div class="card-header"><h2 class="card-title me-auto">Logs</h2><a href="/security" class="btn btn-sm">Network locks</a></div>
        <form class="card-body row g-3" action="/logs"><div class="col-md-3"><label class="form-label" for="log">Source</label><select class="form-select" name="log" id="log">"#,
        );
        for (k, name) in kinds {
            write!(
                html,
                r#"<option value="{k}"{}>{name}</option>"#,
                if k == kind { " selected" } else { "" }
            )?;
        }
        html.push_str(r#"</select></div><div class="col-md-4"><label class="form-label" for="scope">Service</label><select class="form-select" id="scope" name="scope"><option value="">All available services</option>"#);
        for (k, v) in data["scopes"].as_object().ok_or("missing scopes")? {
            write!(
                html,
                r#"<option value="{}"{}>{}</option>"#,
                escape(k),
                if k == &selected { " selected" } else { "" },
                escape(v.as_str().unwrap_or(""))
            )?;
        }
        let field = |k: &str| r.form.get(k).map(|s| escape(s)).unwrap_or_default();
        write!(
            html,
            r#"</select></div><div class="col-md-2"><label class="form-label" for="ip">Client IP</label><input id="ip" name="ip" class="form-control" value="{}"></div>
            <div class="col-md-3"><label class="form-label" for="search">Search</label><input class="form-control" type="search" maxlength="256" placeholder="DE 5xx | 403 -url:assets" name="search" id="search" value="{}"></div>
            <div class="d-flex flex-wrap gap-3 align-items-center"><button class="btn btn-primary">Show latest</button><a class="btn" href="/logs">Reset filters</a>"#,
            field("ip"),
            field("search")
        )?;
        if !cursor && data["enabled"] == true {
            html.push_str(r#"<label class="form-check mb-0"><input type="checkbox" class="form-check-input" id="auto-refresh"> Refresh every 15 seconds</label>"#)
        }
        html.push_str("</div></form>");
        if data["enabled"] == false {
            html.push_str(r#"<div class="alert alert-warning mx-3">Monitoring is off. New access events are paused.</div>"#)
        }
        let lines = data["lines"].as_array().ok_or("missing log lines")?;
        write!(
            html,
            r#"<div class="card-body"><div class="mb-2 text-secondary">UTC · {} entries</div><pre class="p-3 text-wrap" id="log-lines">"#,
            lines.len()
        )?;
        if lines.is_empty() {
            html.push_str("No matching events.")
        }
        for line in lines {
            writeln!(html, "{}", escape(line.as_str().unwrap_or("")))?
        }
        html.push_str("</pre></div><div class=\"card-footer d-flex gap-2\">");
        let link = |token: &str| {
            let mut query = form_urlencoded::Serializer::new(String::new());
            for (key, value) in &r.form {
                if !matches!(
                    key.as_str(),
                    "cursor" | "format" | "page" | "window" | "before"
                ) {
                    query.append_pair(key, value);
                }
            }
            if !token.is_empty() {
                query.append_pair("cursor", token);
            }
            escape(&format!("/logs?{}", query.finish()))
        };
        if let Some(value) = data["cursor"].as_str() {
            write!(
                html,
                r#"<a class="btn" href="{}">Load older entries</a>"#,
                link(value)
            )?;
        }
        if cursor {
            write!(
                html,
                r#"<a class="btn" href="{}">Return to latest</a>"#,
                link("")
            )?;
        }
        html.push_str("</div></section>");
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

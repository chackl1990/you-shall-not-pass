use super::{editor::Editor, ui::escape, *};
use std::fmt::Write as _;
use ysnp::management::metrics::Change;
fn checkbox(name: &str, title: &str, checked: bool) -> String {
    let flag = if checked { " checked" } else { "" };
    format!(
        r#"<label class="form-check form-switch"><input class="form-check-input" type="checkbox" name="{name}" value="1"{flag}><span class="form-check-label">{title}</span></label>"#
    )
}
pub(super) fn allowed(key: &str) -> bool {
    matches!(
        key,
        "_form"
            | "_sealed"
            | "action"
            | "revision"
            | "monitoring_enabled"
            | "persist_unassigned_http"
            | "persist_tls_rejected"
            | "require_key"
            | "access_policy"
    )
}
fn settings(e: &Editor<'_>, view: &Value) -> Result<String> {
    let revision = escape(
        view["revision"]
            .as_str()
            .ok_or("missing monitoring settings")?,
    );
    let hidden = format!(r#"<input type="hidden" name="revision" value="{revision}">"#);
    let mut html = format!(
        r#"<div class="row row-cards"><section class="col-lg-5"><div class="card"><div class="card-header"><h2 class="card-title">Traffic collection</h2></div>
        <form class="card-body" method="post" action="/monitoring">{}{hidden}<input type="hidden" name="action" value="collection">{}<p class="form-hint mb-3">Turning monitoring off pauses all access logs, dashboard metrics and Prometheus. Sign-ins and configuration changes remain in the audit history.</p>{}{}<p class="form-hint">Persistent logs store peer addresses and country codes on disk. Busy listeners can write large volumes of data.</p>
        <div class="d-flex align-items-center gap-2"><button class="btn btn-primary">Save collection settings</button><a class="btn" href="/logs">View logs</a></div>
        </form></div><div class="card mt-3"><div class="card-header"><h2 class="card-title">Prometheus configuration</h2></div>
        <div class="card-body"><p>Use your server address and published metrics port. HTTP carries the key in clear text. Restrict access to a trusted network.</p><pre><code>scrape_configs:
  - job_name: youshallnotpass
    scheme: http
    metrics_path: /metrics
    scrape_interval: 15s
{}    static_configs:
      - targets: ["proxy.example.test:8182"]</code></pre></div></div></section>
        <section class="col-lg-7"><div class="card"><div class="card-header"><h2 class="card-title">Prometheus access</h2></div>
        <form method="post" action="/monitoring" class="card-body" data-sealed>{}{hidden}<input type="hidden" name="action" value="access">
        <label class="form-label" for="metrics-allow">Allowed source IP lists</label>
        <select id="metrics-allow" class="form-select" name="metrics_allow_ids" multiple size="5">"#,
        e.plain(),
        checkbox(
            "monitoring_enabled",
            "Enable monitoring",
            view["enabled"] == true
        ),
        checkbox(
            "persist_unassigned_http",
            "Persist unassigned HTTP logs",
            view["unassigned"] == true
        ),
        checkbox(
            "persist_tls_rejected",
            "Persist rejected TLS logs",
            view["rejected"] == true
        ),
        if view["required"] == true || view["external"] == true {
            "    authorization:\n      type: Bearer\n      credentials_file: /run/secrets/metrics_token\n"
        } else {
            ""
        },
        e.signed()
    );
    for row in view["lists"].as_array().into_iter().flatten() {
        let id = row["id"].as_i64().ok_or("missing list")?;
        write!(
            html,
            r#"<option value="{id}"{}>{}{}</option>"#,
            if view["allow"]
                .as_array()
                .is_some_and(|v| v.contains(&row["id"]))
            {
                " selected"
            } else {
                ""
            },
            escape(row["name"].as_str().unwrap_or("")),
            if row["enabled"] == true {
                ""
            } else {
                " (disabled)"
            }
        )?;
    }
    html.push_str(r#"</select><p class="form-hint mb-3">Only static IP, network and range lists are available. An empty selection allows any source IP. Global blocks and the API key policy still apply. <a href="/lists">Manage lists</a></p>"#);
    if view["external"] == true {
        html.push_str(r#"<div class="alert alert-info">A mounted secret controls access. A missing or invalid secret blocks every scrape.</div>"#)
    } else {
        html.push_str(r#"<input type="hidden" name="access_policy" value="1">"#);
        html.push_str(&checkbox(
            "require_key",
            "Require API key",
            view["required"] == true,
        ));
        if let Some(key) = view["key"].as_str() {
            write!(
                html,
                r#"<div class="input-group"><input class="form-control font-monospace" id="metrics-key" type="password" aria-label="Metrics API key" autocomplete="off" readonly value="{}"><button class="btn" id="copy-metrics-key" type="button">Copy key</button></div><p class="form-hint" id="metrics-copy-status" role="status">Use this key as the bearer token for /metrics.</p>"#,
                escape(key)
            )?;
        } else if view["required"] == true {
            html.push_str(
                r#"<p class="text-danger">The stored key cannot be read. Access is blocked.</p>"#,
            );
        }
        html.push_str(r#"<p class="text-warning-emphasis">Without an API key every allowed source can read host and certificate names.</p>"#);
    }
    write!(
        html,
        r#"{}<button class="btn btn-primary">Save access policy</button></form></div></section></div>"#,
        e.confirm()
    )?;
    Ok(html)
}
fn number(v: &Value) -> u64 {
    v.as_u64().unwrap_or(0)
}
fn history(view: &Value) -> Result<String> {
    if view["enabled"] != true {
        return Ok(r#"<p class="alert alert-warning">Monitoring is off. New access events are paused.</p>"#.into());
    }
    let mut html = String::from(
        r#"<section class="card mt-4" id="http-history"><div class="card-header"><h2 class="card-title me-auto">HTTP history</h2><a href="/monitoring/history" class="btn btn-sm">24 hours</a><a href="/monitoring/history?days=7" class="btn btn-sm ms-1">7 days</a></div>"#,
    );
    let step = number(&view["step"]);
    let start = number(&view["start"]);
    let rows = view["totals"].as_array().ok_or("missing history")?;
    let max = rows.iter().map(|v| number(&v[0])).max().unwrap_or(0).max(1);
    html.push_str(r#"<div class="card-body"><svg viewBox="0 0 720 112" width="100%" height="112" preserveAspectRatio="none" aria-label="HTTP requests by time period" role="img" class="text-azure">"#);
    let width = 720 / rows.len().max(1);
    for (i, v) in rows.iter().enumerate() {
        let count = number(&v[0]);
        let h = (count as f64 / max as f64 * 105.0) as usize;
        write!(
            html,
            r#"<rect x="{}" y="{}" width="{}" height="{h}" fill="currentColor"><title>{count} requests</title></rect>"#,
            i * width + 2,
            110 - h,
            width.saturating_sub(4)
        )?;
    }
    html.push_str(r#"</svg></div><div class="table-responsive"><table class="table table-vcenter"><thead><tr><th>Starting at</th><th>Requests</th><th>4xx</th><th>5xx</th><th>Sent</th><th>Received</th></tr></thead><tbody>"#);
    for (i, v) in rows.iter().enumerate().rev() {
        let at = start + step * i as u64;
        write!(
            html,
            r#"<tr><td><time data-time="{at}">{at}</time></td><td>{}</td><td>{}</td><td>{}</td><td>{} B</td><td>{} B</td></tr>"#,
            number(&v[0]),
            number(&v[1]),
            number(&v[2]),
            number(&v[3]),
            number(&v[4])
        )?;
    }
    html.push_str(r#"</tbody></table></div></section><section class="card mt-3"><div class="card-header"><h2 class="card-title">Service totals</h2></div><div class="table-responsive"><table class="table"><thead><tr><th>Service</th><th>Requests</th><th>4xx</th><th>5xx</th><th>Sent</th><th>Received</th></tr></thead><tbody>"#);
    for (scope, values) in view["services"].as_object().into_iter().flatten() {
        let mut totals = [0u64; 5];
        for v in values.as_array().into_iter().flatten() {
            for (i, item) in totals.iter_mut().enumerate() {
                *item = item.saturating_add(number(&v[i]));
            }
        }
        let [total, client, server, sent, received] = totals;
        write!(
            html,
            r#"<tr><td><a href="/logs?scope={}">{}</a></td><td>{total}</td><td>{client}</td><td>{server}</td><td>{sent} B</td><td>{received} B</td></tr>"#,
            escape(scope),
            escape(view["names"][scope].as_str().unwrap_or(""))
        )?;
    }
    html.push_str("</tbody></table></div></section>");
    Ok(html)
}
impl Console {
    pub(super) fn monitoring_settings(&self, e: &Editor<'_>, post: bool) -> Result<String> {
        if !e.admin {
            return Err("administrator required".into());
        }
        let revision = e.get("revision").to_owned();
        let command = match (post, e.get("action")) {
            (false, _) => Change::View,
            (true, "collection") => Change::Collection {
                revision,
                enabled: e.checkbox("monitoring_enabled")?,
                unassigned: e.checkbox("persist_unassigned_http")?,
                rejected: e.checkbox("persist_tls_rejected")?,
            },
            (true, "access") => Change::Access {
                revision,
                allow: e
                    .get("metrics_allow_ids")
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(record_id)
                    .collect::<Result<Vec<_>>>()?,
                required: if e.checkbox("access_policy")? {
                    Some(e.checkbox("require_key")?)
                } else {
                    None
                },
            },
            _ => return Err("invalid monitoring form".into()),
        };
        let view = self.perform(e.name, Operation::Monitoring { command })?;
        if view.get("error").is_some() {
            return Ok(response(
                "409 Conflict",
                "",
                &ui::administration(
                    "Monitoring",
                    &e.plain(),
                    "/monitoring",
                    r#"<p class="alert alert-danger">Could not load or update this policy. Check the selected lists and reload.</p><a class="btn" href="/monitoring">Reload</a>"#,
                ),
            ));
        }
        if post {
            return Ok(response("303 See Other", "Location: /monitoring\r\n", ""));
        }
        Ok(response(
            "200 OK",
            "",
            &ui::administration(
                "Monitoring",
                &e.plain(),
                "/monitoring",
                &settings(e, &view)?,
            ),
        ))
    }
    pub(super) fn overview(
        &self,
        actor: &admin::Administrator,
        csrf: &str,
        path: &str,
    ) -> Result<String> {
        let view = self.perform(
            &actor.name,
            Operation::History {
                days: if path.ends_with("days=7") { 7 } else { 1 },
            },
        )?;
        if view.get("error").is_some() {
            return Ok(response("503 Service Unavailable", "", ""));
        }
        let mut html = String::new();
        if path == "/" {
            if actor.admin {
                html.push_str(&self.latest_diagnostic());
            }
            html.push_str(r#"<div class="row row-cards">"#);
            for (name, k, url) in [
                ("Hosts", "hosts", "/hosts"),
                ("Streams", "streams", "/streams"),
                ("Active services", "active", "/logs"),
                ("Sign-in locks", "locks", "/security"),
            ] {
                write!(
                    html,
                    r#"<div class="col-6 col-xl-3"><a class="card card-link" href="{url}"><div class="card-body"><div class="subheader">{name}</div><div class="h1 mt-2 mb-0">{}</div></div></a></div>"#,
                    number(&view["counts"][k])
                )?;
            }
            html.push_str("</div>");
            if actor.admin && view["enabled"] == true {
                ui::live_monitoring(&mut html);
                html.push_str(r#"<div class="row row-cards mt-1">"#);
                for (key, name, labels) in [
                    (
                        "system",
                        "Container",
                        vec![
                            ("container_cpu_percent", "CPU (%)"),
                            ("container_memory_bytes", "Memory"),
                            ("container_memory_limit_bytes", "Memory limit"),
                        ],
                    ),
                    (
                        "tcp",
                        "TCP",
                        vec![
                            ("0", "Active"),
                            ("1", "Opened"),
                            ("2", "Rejected"),
                            ("3", "Sent"),
                            ("4", "Received"),
                        ],
                    ),
                    (
                        "udp",
                        "UDP",
                        vec![
                            ("0", "Active"),
                            ("1", "Opened"),
                            ("2", "Rejected"),
                            ("3", "Sent"),
                            ("4", "Received"),
                        ],
                    ),
                ] {
                    write!(
                        html,
                        r#"<div class="col-lg-4"><div class="card card-body h-100"><h3>{name}</h3>"#
                    )?;
                    for (field, title) in labels {
                        write!(
                            html,
                            r#"<div class="d-flex justify-content-between"><span>{title}</span><strong data-extra="{key}.{field}">—</strong></div>"#
                        )?;
                    }
                    html.push_str("</div></div>");
                }
                html.push_str("</div>");
            }
        }
        html.push_str(&history(&view)?);
        Ok(response(
            "200 OK",
            "",
            &ui::workspace(
                if path == "/" {
                    "Overview"
                } else {
                    "HTTP history"
                },
                &ui::hidden(csrf),
                "/",
                &html,
                actor.admin,
            ),
        ))
    }
}

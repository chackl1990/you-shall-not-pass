use super::{editor::Editor, ui::escape, *};
use std::fmt::Write as _;
use ysnp::management::metrics::Change;
fn checkbox(name: &str, title: &str, checked: bool) -> String {
    let id = match name {
        "require_key" => "metrics-key-required",
        "monitoring_enabled" => "monitoring-enabled",
        _ => name,
    };
    let flag = if checked { " checked" } else { "" };
    format!(
        r#"<label class="form-check form-switch"><input class="form-check-input" type="checkbox" id="{id}" name="{name}" value="1"{flag}><span class="form-check-label">{title}</span></label>"#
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
    )
}
fn settings(e: &Editor<'_>, view: &Value) -> Result<String> {
    let revision = escape(
        view["revision"]
            .as_str()
            .ok_or("missing monitoring settings")?,
    );
    let hidden = format!(r#"<input type="hidden" name="revision" value="{revision}">"#);
    let port = ysnp::routes::published_port(82);
    let endpoint = if view["enabled"] == true {
        format!(
            r#"<p>Scrape URL <a class="text-break font-monospace" data-metrics-url="{port}" rel="noreferrer">http://SERVER:{port}/metrics</a></p>"#
        )
    } else {
        r#"<p class="text-secondary">Metrics are unavailable while monitoring is off.</p>"#
            .to_string()
    };
    let mut html = format!(
        r#"<form id="monitoring-settings" class="card" method="post" action="/monitoring" autocomplete="off" data-sealed>
        {}{hidden}<input type="hidden" name="action" value="save">
        <div class="card-body"><div class="row g-4">
        <section class="col-lg-5" aria-labelledby="collection-title">
        <h2 class="card-title" id="collection-title">Traffic collection</h2>
        {}<p class="form-hint mb-3">Turning monitoring off pauses access logs, dashboard metrics and Prometheus. Sign-ins and configuration changes remain in the audit history.</p>
        {}{}<p class="form-hint mb-0">Persistent logs store peer addresses and country codes on disk. Busy listeners can write large volumes of data.</p>
        </section>
        <section class="col-lg-7" aria-labelledby="metrics-access-title">
        <h2 class="card-title" id="metrics-access-title">Prometheus access</h2>
        <div class="rule-allow" id="metrics-sources">
        <label class="form-label" for="metrics-allow">Allowed source IP lists</label>
        <select id="metrics-allow" class="form-select" name="metrics_allow_ids" multiple size="5">"#,
        e.signed(),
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
    html.push_str("</div>");
    if view["external"] == true {
        html.push_str(r#"<div class="alert alert-info">Token configured. A mounted secret controls access. A missing or invalid secret blocks every scrape.</div>"#)
    } else {
        html.push_str(&checkbox(
            "require_key",
            "Require API key",
            view["required"] == true,
        ));
        html.push_str(r#"<div class="mt-2">"#);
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
        html.push_str(r#"<p class="text-warning-emphasis">Without an API key every allowed source can read host and certificate names.</p></div>"#);
    }
    let bearer = if view["required"] == true || view["external"] == true {
        "    authorization:\n      type: Bearer\n      credentials_file: /run/secrets/metrics_token\n"
    } else {
        ""
    };
    write!(
        html,
        r#"</section></div></div>
        <div class="card-footer d-flex align-items-center gap-2 justify-content-between">
        <a class="btn" href="/logs">View logs</a>{}<button type="submit" class="btn btn-primary px-4">Save</button>
        </div></form>
        <section class="card mt-3"><div class="card-body"><h2 class="card-title">Prometheus configuration</h2>
        {endpoint}<p>Use your server address and published metrics port. HTTP carries the key in clear text. Restrict access to a trusted network.</p><pre class="mb-0"><code>scrape_configs:
  - job_name: youshallnotpass
    scheme: http
    metrics_path: /metrics
    scrape_interval: 15s
{bearer}    static_configs:
      - targets: ["proxy.example.test:{port}"]</code></pre></div></section>"#,
        e.confirm()
    )?;
    if let Some(stats) = view.get("victoria") {
        let lost = number(&stats["lost"]);
        let failed = number(&stats["failures"]);
        let active = stats["active"] == true;
        let level = if active && lost == 0 && failed == 0 {
            "info"
        } else {
            "warning"
        };
        let state = if active { "enabled" } else { "unavailable" };
        write!(
            html,
            r#"<div role="status" class="alert alert-{level} mt-3">VictoriaLogs sender {state} · {lost} dropped events · {failed} failed attempts since log worker startup</div>"#
        )?;
    }
    Ok(html)
}
fn number(v: &Value) -> u64 {
    v.as_u64().unwrap_or(0)
}
// Dashboard data uses the existing counter names for Prometheus and
// browser compatibility. Display names follow the Rust service roles.
fn chart(
    out: &mut String,
    key: &str,
    label: &str,
    kind: &str,
    field: &str,
    unit: &str,
    transfer: bool,
) -> Result<()> {
    write!(
        out,
        include_str!("chart.html"),
        protocol = if transfer {
            format!(r#"data-protocol="{key}""#)
        } else {
            String::new()
        },
        marker = if kind == "cpu" {
            format!(r#"data-resource="{key}""#)
        } else {
            String::new()
        },
        label = label,
        kind = kind,
        field = field,
        series = format_args!("{key}-{kind}"),
        unit = unit
    )?;
    Ok(())
}
fn system_charts(native: bool) -> Result<String> {
    let mut system = String::new();
    for (key, label) in [
        ("container", "Container"),
        ("nginx", "Angie"),
        ("rust_management", "Management"),
        ("rust_public", "Public"),
        ("rust_relay", "Relay"),
    ] {
        let marker = if key == "rust_relay" {
            "hidden data-relay"
        } else {
            ""
        };
        write!(
            system,
            r#"<section class="resource-series" {marker} aria-label="{label} resources"><h4>{label}</h4>"#
        )?;
        chart(
            &mut system,
            key,
            label,
            "cpu",
            &format!("{key}_cpu_percent"),
            "CPU",
            false,
        )?;
        let (field, unit) = if key == "container" {
            ("container_memory_bytes".to_string(), "RAM")
        } else {
            (format!("{key}_rss_bytes"), "RSS")
        };
        chart(&mut system, key, label, "memory", &field, unit, false)?;
        system.push_str("</section>");
    }
    let mut transfer = String::new();
    for (key, label) in [("tcp", "TCP"), ("udp", "UDP")] {
        write!(
            transfer,
            r#"<section class="resource-series" aria-label="{label} transfer"><h4>{label} <span data-resource="{key}">—</span></h4>"#
        )?;
        for (dir, unit) in [("upstream", "↑ To backend"), ("downstream", "↓ To client")] {
            chart(
                &mut transfer,
                key,
                label,
                dir,
                &format!("{dir}_bytes_total"),
                unit,
                true,
            )?;
        }
        transfer.push_str("</section>");
    }
    let mut html = format!(
        include_str!("resources.html"),
        system = system,
        transfer = transfer
    );
    if native {
        html.push_str(include_str!("native.html"));
    }
    Ok(html)
}
fn dashboard(view: &Value, admin: bool) -> Result<String> {
    let mut rows = String::new();
    let mut cells = String::new();
    for field in [
        "requests",
        "info",
        "success",
        "redirect",
        "client_errors",
        "server_errors",
        "received",
        "bytes",
    ] {
        write!(cells, r#"<td data-field="{field}">—</td>"#)?;
    }
    if admin {
        write!(
            rows,
            r#"<tr data-sort-fixed data-host-scope="default" class="table-secondary"><td class="record-id">—</td><td class="text-start"><strong>Unassigned</strong><div class="small text-secondary">Default site · excluded from service totals</div><a href="/logs?log=default">View logs</a></td>{cells}</tr>"#
        )?;
    }
    for (scope, name) in view["names"].as_object().into_iter().flatten() {
        let Some(n) = scope.strip_prefix("hosts:") else {
            continue;
        };
        let id = record_id(n)?;
        let name = escape(
            name.as_str()
                .unwrap_or_default()
                .trim_end_matches(&format!(" · {scope}")),
        );
        write!(
            rows,
            r#"<tr data-edit="/hosts/{id}" data-host-scope="hosts:{id}"><td class="record-id">{id}</td>
<td class="text-start text-break"><a href="/hosts/{id}">{name}</a><br><a class="small" href="/logs?log=access&amp;scope=hosts:{id}">View logs</a></td>{cells}</tr>"#
        )?;
    }
    let hosts = format!(
        include_str!("traffic.html"),
        rows = rows,
        hidden = if rows.is_empty() { " hidden" } else { "" }
    );
    Ok(format!(
        include_str!("dashboard.html"),
        scope = if admin {
            "All services"
        } else {
            "Assigned services"
        },
        window = view["window"].as_u64().unwrap_or(30).clamp(10, 60),
        prometheus = if admin {
            r#"<a href="/monitoring" class="monitor-setup">Prometheus ↗</a>"#
        } else {
            ""
        },
        resources = if admin {
            system_charts(view["native"] == true)?
        } else {
            String::new()
        },
        hosts = hosts,
        countries = if admin {
            include_str!("countries.html")
        } else {
            ""
        }
    ))
}

#[path = "report/history.rs"]
mod history;
fn services(view: &Value, admin: bool) -> Result<String> {
    let mut html = String::from(
        r#"<div class="row row-cards" id="overview-services">
<div class="col-xl-8"><div class="card"><div class="card-header"><h2 class="card-title">Services</h2>"#,
    );
    if admin {
        html.push_str(
            r#"<a class="ms-auto btn btn-primary btn-sm" href="/hosts/new">+ Add host</a>"#,
        );
    }
    html.push_str("</div>");
    let recent = view["recent"].as_array().ok_or("missing services")?;
    if recent.is_empty() {
        html.push_str(r#"<div class="empty py-5"><h3>No services yet</h3>"#);
        if admin {
            html.push_str(r#"<p class="text-secondary">Route a domain to a service or review an existing NPM installation.</p><a class="btn" href="/migration">Preview NPM import</a>"#);
        }
    } else {
        html.push_str(r#"<div class="list-group list-group-flush">"#);
        for service in recent {
            let stream = service["kind"] == "streams";
            let kind = if stream { "streams" } else { "hosts" };
            let id = number(&service["id"]);
            let name = escape(service["name"].as_str().unwrap_or_default());
            let login = escape(service["login"].as_str().unwrap_or_default());
            let status = if service["active"] == true {
                "green"
            } else {
                "secondary"
            };
            let description = if stream {
                number(&service["port"]).to_string()
            } else {
                escape(
                    &service["domains"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(", "),
                )
            };
            write!(
                html,
                r#"<a class="list-group-item list-group-item-action d-flex align-items-center gap-3" href="/{kind}/{id}">
<span class="status-dot bg-{status}"></span><div class="flex-fill text-break"><strong>{name}</strong><div class="text-secondary small">{description}</div></div><span class="badge bg-blue-lt">{login}</span></a>"#
            )?;
        }
    }
    html.push_str(r#"</div></div></div><div class="col-xl-4"><div class="card">
<div class="card-header"><h2 class="card-title">Management · Sign-ins</h2><a href="/logs?log=login" class="ms-auto">View log</a></div>"#);
    let attempts = view["attempts"].as_array().ok_or("missing sign-ins")?;
    if view["remote"] == true {
        html.push_str(r#"<div class="card-body text-secondary">Open the sign-in log to read entries from VictoriaLogs.</div>"#);
    } else if attempts.is_empty() {
        html.push_str(
            r#"<div class="card-body text-secondary">No sign-in attempts recorded.</div>"#,
        );
    }
    for event in attempts {
        let ip = escape(event["ip"].as_str().unwrap_or_default());
        let at = number(&event["at"]);
        let (color, state) = if event["success"] == true {
            ("green", "Success")
        } else {
            ("red", "Failed")
        };
        write!(
            html,
            r#"<div class="card-body py-3 d-flex align-items-center justify-content-between">
<div class="text-break">{ip}<br><time class="small text-secondary" data-time="{at}"></time></div>
<span class="badge bg-{color}-lt">{state}</span></div>"#
        )?;
    }
    html.push_str("</div></div></div>");
    Ok(html)
}
impl Console {
    pub(super) fn monitoring_settings(&self, e: &Editor<'_>, post: bool) -> Result<String> {
        if !e.admin {
            return Err("administrator required".into());
        }
        let revision = e.get("revision").to_owned();
        let list_ids = || {
            e.get("metrics_allow_ids")
                .split(',')
                .filter(|s| !s.is_empty())
                .map(record_id)
                .collect::<Result<Vec<_>>>()
        };
        let command = match (post, e.get("action")) {
            (false, _) => Change::View,
            (true, "save") if e.confirmed => Change::Save {
                revision,
                enabled: e.checkbox("monitoring_enabled")?,
                unassigned: e.checkbox("persist_unassigned_http")?,
                rejected: e.checkbox("persist_tls_rejected")?,
                allow: list_ids()?,
                required: e.checkbox("require_key")?,
            },
            (true, "collection") => Change::Collection {
                revision,
                enabled: e.checkbox("monitoring_enabled")?,
                unassigned: e.checkbox("persist_unassigned_http")?,
                rejected: e.checkbox("persist_tls_rejected")?,
            },
            (true, "access") => Change::Access {
                revision,
                allow: list_ids()?,
            },
            (true, "key") => Change::Key {
                revision,
                required: e.checkbox("require_key")?,
            },
            _ => return Err("invalid monitoring form".into()),
        };
        let view = self.perform(e.name, Operation::Monitoring { command })?;
        if view.get("error").is_some() {
            return Ok(response(
                "409 Conflict",
                "",
                &ui::workspace(
                    "Monitoring",
                    &e.plain(),
                    "/monitoring",
                    r#"<p class="alert alert-danger">Could not load or update this policy. Check the selected lists and reload.</p><a class="btn" href="/monitoring">Reload</a>"#,
                    e.admin,
                    e.name,
                ),
            ));
        }
        if post {
            return Ok(response(
                "303 See Other",
                "Location: /monitoring?saved=1\r\n",
                "",
            ));
        }
        Ok(response(
            "200 OK",
            "",
            &ui::workspace(
                "Monitoring",
                &e.plain(),
                "/monitoring",
                &settings(e, &view)?,
                e.admin,
                e.name,
            ),
        ))
    }
    pub(super) fn overview(
        &self,
        actor: &admin::Administrator,
        csrf: &str,
        path: &str,
        period: Option<&str>,
    ) -> Result<String> {
        let view = self.perform(
            &actor.name,
            Operation::History {
                days: if period == Some("week") || path.ends_with("days=7") {
                    7
                } else {
                    1
                },
            },
        )?;
        if view.get("error").is_some() {
            return Ok(response("503 Service Unavailable", "", ""));
        }
        let history = history::render(&view)?;
        if path == "/monitoring/history" && period.is_some() {
            return Ok(response("200 OK", "", &history));
        }
        let mut html = String::new();
        if path == "/" {
            if actor.admin {
                html.push_str(r#"<div id="overview-alerts">"#);
                html.push_str(&self.latest_diagnostic());
                html.push_str("</div>");
            }
            write!(
                html,
                r#"<div class="row row-cards mb-4" id="overview-counts" data-revision="{}" data-history="{}">"#,
                escape(view["revision"].as_str().unwrap_or_default()),
                escape(view["history_revision"].as_str().unwrap_or_default())
            )?;
            for (name, k, url) in [
                ("Hosts", "hosts", "/hosts"),
                ("Streams", "streams", "/streams"),
                ("Active services", "active", "/hosts"),
                ("Sign-in locks", "locks", "/security"),
            ] {
                write!(
                    html,
                    r#"<div class="col-6 col-xl-3"><a class="card card-link" href="{url}"><div class="card-body"><div class="subheader">{name}</div><div class="h1 mt-2 mb-0" data-count="{k}">{}</div></div></a></div>"#,
                    number(&view["counts"][k])
                )?;
            }
            html.push_str("</div>");
            if view["enabled"] == true {
                html.push_str(&dashboard(&view, actor.admin)?);
            }
        }
        if view["enabled"] == true {
            if path != "/" {
                html.push_str(r#"<link rel="stylesheet" href="/_gate/monitoring.css">"#);
            }
            write!(
                html,
                r#"<section id="http-history" class="card mb-4" aria-labelledby="usage-heading">{history}</section><script defer src="/_gate/access.js"></script>"#
            )?;
        } else {
            html.push_str(&history);
        }
        if path == "/" {
            html.push_str(&services(&view, actor.admin)?);
        }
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
                &actor.name,
            ),
        ))
    }
}

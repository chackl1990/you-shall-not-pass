use super::{
    editor::{self, Editor},
    ui::escape,
    *,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::fmt::Write as _;
use ysnp::certificates::{Command, DIVISORS, Issue};

pub(super) fn allowed(key: &str) -> bool {
    matches!(
        key,
        "_form"
            | "_sealed"
            | "action"
            | "id"
            | "type"
            | "name"
            | "domains"
            | "fullchain"
            | "email"
            | "terms"
            | "staging"
            | "dns_provider"
            | "propagation"
            | "reason"
            | "fraction"
            | "enabled"
            | "domain"
    )
}
pub(super) fn confirm(action: &str) -> bool {
    matches!(action, "replace" | "export" | "delete" | "revoke")
}
fn create(e: &Editor<'_>, view: &Value) -> String {
    let mut options = String::new();
    let mut fields = String::new();
    for row in view["providers"].as_array().into_iter().flatten() {
        let slug = escape(row["slug"].as_str().unwrap_or(""));
        let _ = write!(
            options,
            r#"<option value="{slug}"{}>DNS-01 · {}</option>"#,
            if view["plan"]["dns_provider"] == row["slug"] {
                " selected"
            } else {
                ""
            },
            escape(row["name"].as_str().unwrap_or(""))
        );
        let _ = write!(
            fields,
            r#"<div class="row g-3" data-provider="{slug}" hidden>"#
        );
        let keys = row["fields"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>();
        if keys.iter().any(|k| k.ends_with("password")) || slug == "dnsmulti" {
            fields.push_str(r#"<div class="col-12 alert alert-warning" role="alert" data-password-warning>This provider may require your full account password. Prefer a dedicated account or restricted API token where supported.</div>"#);
        }
        if keys.contains(&"exclusive") {
            fields.push_str(r#"<div class="col-12 text-warning">Use an isolated ACME zone with no other writers. This adapter may replace records. Enter yes in Exclusive to confirm.</div>"#);
        }
        let setting=match slug.as_str(){
            "acmedns"|"cloudxns"|"cpanel"|"directadmin"|"edgedns"|"ispconfig"|"plesk"=>format!("Set YSNP_DNS_{}_HOST to the trusted HTTPS host first.",slug.to_ascii_uppercase()),
            "rfc2136"=>"Set YSNP_DNS_RFC2136_SERVER on the server and use a Base64 HMAC-SHA256 TSIG secret.".into(),
            "powerdns"=>"Set NRG_POWERDNS_HOST to the trusted HTTPS host first.".into(),
            "dnsmulti"=>"Enter a JSON object mapping zones to provider and credentials. The longest matching zone wins.".into(),
            _=>String::new()
        };
        if !setting.is_empty() {
            let _ = write!(fields, r#"<p class="col-12">{}</p>"#, escape(&setting));
        }
        for key in keys {
            let optional = slug == "cloudflare" && key == "zone_id";
            let attr = if optional {
                r#"data-optional placeholder="Detect automatically""#
            } else {
                ""
            };
            let mut label = key.replace('_', " ");
            if let Some(first) = label.get_mut(..1) {
                first.make_ascii_uppercase();
            }
            let _ = write!(
                fields,
                r#"<label class="col-md-6"><span class="form-label">{}{}</span><input type="password" class="form-control" data-credential="{}" autocomplete="off" spellcheck="false" disabled {attr}></label>"#,
                escape(&label),
                if optional { " (optional)" } else { "" },
                escape(key)
            );
        }
        fields.push_str("</div>");
    }
    let message = if view["requests"] == true {
        "The background worker will process your request and renew the certificate."
    } else {
        "Let’s Encrypt requests are paused. This order will be queued until you switch them on under Certificates."
    };
    let sealed = e.signed();
    format!(
        include_str!("certificate.html"),
        sealed = sealed,
        controls = include_str!("http-controls.html"),
        options = options,
        fields = fields,
        plan_name = escape(view["plan"]["name"].as_str().unwrap_or_default()),
        plan_domains = escape(
            &view["plan"]["domains"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        message = message
    )
}

// Use a compact row of labelled controls. Only actions needing additional
// inputs open a dedicated form. Password-only actions use the shared dialog.
fn action(e: &Editor<'_>, id: i64, op: &str, title: &str, fields: &str) -> String {
    if id == 0 {
        return format!(
            r#"<form method="post" action="/certificates" class="certificate-control">{}<input type="hidden" name="action" value="{op}">{fields}<button class="btn btn-sm btn-outline-primary">{title}</button></form>"#,
            e.plain()
        );
    }
    let path = match op {
        "download" => "M12 3v12m-5-5 5 5 5-5M4 15v4a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-4",
        "export" => "M14 13a5 5 0 1 0-3-3l-8 8v3h4v-3h3v-2zM16 8h.01",
        "renew" => "M20 5v5h-5M4 19v-5h5M5 9a7.5 7.5 0 0 1 13-2l2 3M4 14l2 3a7.5 7.5 0 0 0 13-2",
        "revoke" => "M5.6 5.6l12.8 12.8M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0",
        "delete" => ui::TRASH_ICON,
        "inspect" => "M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0m-2 5 6 6",
        "replace" => "M4 7h15l-4-4m4 14H4l4 4M19 7l-4 4M4 17l4-4",
        _ => "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M12 7v5l3 2",
    };
    let danger = matches!(op, "delete" | "revoke");
    let style = if danger { "action-danger" } else { "" };
    let button = if fields.is_empty() {
        r#"type="submit""#.to_string()
    } else {
        format!(r#"type="button" aria-haspopup="dialog" data-open-dialog="cert-{op}-{id}""#)
    };
    let control = format!(
        r#"<button class="btn btn-icon btn-sm certificate-action {style}" {button} aria-label="{title}" title="{title}"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="{path}"/></svg></button>"#
    );
    let (sealed, hidden) = if confirm(op) || op == "inspect" {
        ("data-sealed", e.signed())
    } else {
        ("", e.plain())
    };
    let inputs = format!(
        r#"{hidden}<input type="hidden" name="id" value="{id}"><input type="hidden" name="action" value="{op}">"#
    );
    if fields.is_empty() {
        let confirmation = if confirm(op) {
            e.confirm()
        } else {
            String::new()
        };
        let note = match op {
            "export" => "The ZIP contains the unencrypted private key. Store it securely.",
            "delete" => "Deletion is permanent. Only unassigned certificates can be deleted.",
            _ => "",
        };
        let download = if op == "export" { "data-download" } else { "" };
        return format!(
            r#"<form method="post" action="/certificates" {sealed} {download} data-confirm-note="{note}">{inputs}{confirmation}{control}</form>"#
        );
    }
    let credential = if confirm(op) {
        ui::dialog_fields(e.factor)
    } else {
        String::new()
    };
    let submit = if danger { "btn-danger" } else { "btn-primary" };
    format!(
        r#"{control}<dialog id="cert-{op}-{id}" class="certificate-dialog" aria-labelledby="cert-title-{op}-{id}">
<form method="post" action="/certificates" {sealed} autocomplete="off">{inputs}
<div class="card-header"><h2 class="card-title" id="cert-title-{op}-{id}">{title}</h2></div>
<div class="card-body">
<p class="text-break text-secondary" data-certificate-name></p>{fields}{credential}</div>
<div class="card-footer d-flex gap-2 justify-content-end">
<button type="button" class="btn" data-cancel>Cancel</button><button type="submit" class="btn {submit}">{title}</button>
</div></form></dialog>"#
    )
}

fn page(e: &Editor<'_>, view: &Value, notice: &str, latest: &str) -> String {
    let writable = view["writable"] == true;
    let mut html = String::new();
    if !notice.is_empty() {
        let _ = write!(
            html,
            r#"<div class="alert alert-info" role="status">{}</div>"#,
            escape(notice)
        );
    }
    if view.get("error").is_some() {
        html.push_str(r#"<div class="alert alert-danger" role="alert">Certificate operation unavailable. Check the request, certificate material, current assignments and account permissions.</div><a href="/certificates">Return to certificates</a>"#);
    } else if e.get("action") == "new" && writable {
        html.push_str(r#"<dialog id="record-editor" aria-label="Add certificate">"#);
        html.push_str(&create(e, view));
        html.push_str("</dialog>");
    } else {
        let detail = e.get("id").parse::<i64>().ok();
        let enabled = view["requests"] == true;
        if detail.is_some() {
            html.push_str(r#"<a class="btn mb-3" href="/certificates">All certificates</a>"#);
        }
        if let Some(info) = view.get("inspection") {
            let _ = write!(
                html,
                r#"<section class="card card-body mb-3"><h2 class="card-title">Certificate inspection</h2><p>No files were changed.</p>
<dl class="row"><dt class="col-sm-3">Subject</dt><dd class="col-sm-9">{}</dd><dt class="col-sm-3">Issuer</dt><dd class="col-sm-9">{}</dd>
<dt class="col-sm-3">Domain names</dt><dd class="col-sm-9">{}</dd><dt class="col-sm-3">Valid from</dt><dd class="col-sm-9"><time data-time="{}"></time></dd>
<dt class="col-sm-3">Expires</dt><dd class="col-sm-9"><time data-time="{}"></time></dd><dt class="col-sm-3">SHA-256</dt><dd class="col-sm-9 text-break"><code>{}</code></dd>
<dt class="col-sm-3">Private key</dt><dd class="col-sm-9">{}</dd></dl></section>"#,
                escape(info["cn"].as_str().unwrap_or("")),
                escape(info["issuer"].as_str().unwrap_or("")),
                escape(
                    &info["domains"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                info["dates"]["from"].as_i64().unwrap_or(0),
                info["dates"]["to"].as_i64().unwrap_or(0),
                escape(info["sha256"].as_str().unwrap_or("")),
                if e.secret("private_key").is_empty() {
                    "Not provided"
                } else {
                    "Matches certificate"
                }
            );
        }
        if writable && detail.is_none() {
            html.push_str(
                r#"<section class="card card-body mb-3"><div class="d-flex flex-wrap gap-2">"#,
            );
            html.push_str(&action(e, 0, "new", "Add certificate", ""));
            html.push_str(&action(e, 0, "ca", "Download local CA", ""));
            html.push_str(&action(e, 0, "check", "Check certificates now", ""));
            html.push_str("</div>");
            let checked = if enabled { " checked" } else { "" };
            write!(html, r#"<form method="post" action="/certificates" class="my-3">
{}<input type="hidden" name="action" value="requests">
<label class="form-check form-switch"><input class="form-check-input" id="acme-enabled" type="checkbox" role="switch" name="enabled" value="1"{checked}>
<span class="form-check-label">Enable Let’s Encrypt requests</span></label>
<p class="form-hint">While requests are paused, new orders and renewals stay in the queue.</p>
<noscript><button class="btn" type="submit">Save request setting</button></noscript></form>"#, e.plain()).unwrap();
            let mut options = String::new();
            for d in DIVISORS {
                let selected = if view["divisor"] == d {
                    " selected"
                } else {
                    ""
                };
                let _ = write!(options, r#"<option value="{d}"{selected}>1/{d}</option>"#);
            }
            let _ = write!(
                html,
                "<p>Hourly check · renew at 1/{} of the original lifetime remaining.</p>",
                view["divisor"].as_i64().unwrap_or(4)
            );
            html.push_str(&action(e,0,"divisor","Save threshold",&format!(r#"<label class="form-label">Remaining lifetime<select class="form-select" id="renewal-divisor" name="fraction">{options}</select></label>"#)));
            let open = if latest.is_empty() { "" } else { " open" };
            write!(html,r#"<details class="pt-3" id="http-test"{open}>
<summary class="fw-semibold">Test HTTP-01 routing · Local or Let’s Debug</summary>
<p class="text-secondary mt-2">Both tests serve a temporary proof on TCP port 80. All IPs can request that exact token, including blocked IPs. The local proof takes priority over device passthrough. Neither test changes your certificates.</p>
{latest}<label class="form-label" for="http-domain">Domain name</label>
<input class="form-control" id="http-domain" type="text" required maxlength="253" placeholder="app.example.org" autocomplete="off" spellcheck="false">
{}{}</details>"#, e.plain(),include_str!("http-controls.html")).unwrap();
            html.push_str("</section>");
        }
        html.push_str(r#"<div id="certificate-failures" role="region" aria-label="ACME errors" aria-live="polite"></div>
<section class="card mb-3"><div class="card-header"><h2 class="card-title me-auto">Certificates</h2><input class="form-control w-auto" data-filter placeholder="Filter certificates" aria-label="Filter certificates"></div>
<div class="table-responsive"><table class="table table-vcenter card-table certificate-table" data-list="/certificates" data-sort-by="1"><thead><tr><th>ID</th><th>Name</th><th>Source</th><th>Status</th><th>Expires</th><th>Renewal</th><th class="text-end" data-no-sort>Actions</th></tr></thead><tbody>"#);
        for row in view["records"].as_array().into_iter().flatten() {
            let Some(id) = row["id"].as_i64() else {
                continue;
            };
            if detail.is_some_and(|n| n != id) {
                continue;
            }
            let kind = row["type"].as_str().unwrap_or("");
            let status = if row["deferred"] == true {
                "Queued"
            } else {
                row["status"].as_str().unwrap_or("")
            };
            let name = row["name"].as_str().unwrap_or("");
            let names = row["domains"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .filter(|domain| *domain != name)
                .map(escape)
                .collect::<Vec<_>>()
                .join(", ");
            let name = escape(name);
            let source = match kind {
                "acme" => "Let’s Encrypt",
                "import" => "Imported",
                "self_signed" => "Self-signed",
                "internal" => "Internal CA",
                _ => kind,
            };
            let diagnostic = if kind == "acme" {
                let mode = if row["staging"] == true {
                    "staging"
                } else {
                    "production"
                };
                let validation = match row["dns_provider"].as_str().filter(|s| !s.is_empty()) {
                    Some(slug) => format!("DNS-01 · {} · {mode}", escape(slug)),
                    None => format!("HTTP-01 · {mode}"),
                };
                let note = &row["diagnostic"];
                format!(
                    r#" data-validation="{validation}" data-failure="{}" data-retry="{}""#,
                    escape(note["message"].as_str().unwrap_or_default()),
                    note["retry"].as_i64().unwrap_or_default()
                )
            } else {
                String::new()
            };
            let stamp = |v: &Value| {
                v.as_i64()
                    .map(|ts| format!(r#"<time data-time="{ts}">{ts}</time>"#))
                    .unwrap_or_else(|| "—".into())
            };
            let _ = write!(
                html,
                r#"<tr data-row data-edit="/certificates/{id}" data-label="{name} · #{id}">
<td class="text-secondary">{id}</td>
<td class="certificate-name"><a href="/certificates/{id}"><strong>{name}</strong></a><div class="text-secondary small">{names}</div></td>
<td data-column="Source">{}{}</td><td data-column="Status"><span class="certificate-status" data-status-id="{id}" data-state="{}"{diagnostic}>{}</span></td>
<td data-column="Expires">{}</td><td data-column="Renewal">{}</td><td><div class="certificate-actions">"#,
                escape(source),
                if row["staging"] == true {
                    " · Staging"
                } else {
                    ""
                },
                escape(&status.to_ascii_lowercase()),
                escape(status),
                stamp(&row["expires_at"]),
                if kind == "import" {
                    "Manual".into()
                } else {
                    stamp(&row["renew_at"])
                }
            );
            if writable {
                if ysnp::certificates::active(row) {
                    if row["expires_at"].is_number() {
                        html.push_str(&action(e, id, "download", "Download certificate", ""));
                        html.push_str(&action(e, id, "export", "Download with private key", ""));
                    }
                    if kind != "import" {
                        html.push_str(&action(e, id, "renew", "Renew", ""));
                    }
                }
                if kind == "import" {
                    html.push_str(&action(e,id,"inspect","Inspect PEM",r#"<label class="form-label">Certificate chain (PEM)<textarea name="fullchain" required class="form-control" spellcheck="false"></textarea></label>
<label class="form-label">Private key (optional)<textarea name="private_key" data-secret disabled class="form-control" spellcheck="false"></textarea></label>"#));
                    html.push_str(&action(e,id,"replace","Replace certificate",r#"<label class="form-label">Full chain<textarea name="fullchain" required class="form-control" spellcheck="false"></textarea></label>
<label class="form-label">Private key (leave empty to keep it)<textarea name="private_key" data-secret disabled class="form-control" spellcheck="false"></textarea></label>"#));
                }
                if kind == "acme" {
                    if detail.is_some()
                        && row["dns_provider"].as_str().is_some_and(|s| !s.is_empty())
                    {
                        html.push_str(&action(e,id,"propagation","DNS timeout",&format!(r#"<label class="form-label">Seconds<input class="form-control" type="number" min="0" max="900" required id="dns-timeout" name="propagation" value="{}"></label>"#,row["propagation"].as_u64().unwrap_or(60))));
                    }
                    if enabled
                        && row["expires_at"].is_number()
                        && !matches!(status, "revoked" | "revoking")
                    {
                        html.push_str(&action(e,id,"revoke","Revoke certificate",r#"<p class="text-danger">Revocation is permanent. Detach this certificate first.</p><select class="form-select" aria-label="Reason" name="reason"><option value="0">Unspecified</option><option value="1">Key compromise</option><option value="4">Superseded</option><option value="5">Cessation of operation</option></select>"#));
                    }
                }
                html.push_str(&action(e, id, "delete", "Delete unused certificate", ""));
            }
            html.push_str("</div></td></tr>");
        }
        let open = if e.get("log") == "1" || detail.is_some() {
            " open"
        } else {
            ""
        };
        if view["remote"] == true {
            html.push_str(r#"</tbody></table></div></section><a href="/logs?log=acme" class="my-2">View certificate logs in VictoriaLogs</a>"#);
        } else {
            let refresh = detail.map_or_else(
                || "/certificates?log=1".to_string(),
                |id| format!("/certificates/{id}"),
            );
            let _ = write!(
                html,
                r#"</tbody></table></div></section><details class="card card-body"{open}><summary class="fw-semibold">ACME and DNS request log</summary>
<a href="{refresh}" class="my-2">Refresh log</a><pre class="log-window" id="certificate-events">"#
            );
            for event in view["events"].as_array().into_iter().flatten() {
                if detail.is_some_and(|n| event["certificate_id"] != n) {
                    continue;
                }
                let _ = write!(
                    html,
                    r#"<time data-time="{}"></time> · {}{}
"#,
                    event["at"].as_i64().unwrap_or(0),
                    event["certificate_id"]
                        .as_i64()
                        .map(|id| format!("Certificate ID {id} · "))
                        .unwrap_or_default(),
                    escape(event["message"].as_str().unwrap_or(""))
                );
            }
            html.push_str("</pre></details>");
        }
    }
    ui::workspace(
        "Certificates",
        &e.plain(),
        "/certificates",
        &html,
        e.admin,
        e.name,
    )
}

impl Console {
    pub(super) fn certificates(
        &self,
        e: &Editor<'_>,
        post: bool,
        attachment: &mut Vec<u8>,
    ) -> Result<String> {
        let action = e.get("action");
        let mut notice = "";
        if (post && !matches!(action, "new" | "inspect")) || action == "ca" {
            let command = match action {
                "issue" => {
                    let kind = e.get("type");
                    let acme = kind == "acme";
                    let input = Issue {
                        name: e.get("name").into(),
                        kind: kind.into(),
                        domains: e
                            .get("domains")
                            .split(|c: char| c == ',' || c.is_whitespace())
                            .filter(|s| !s.is_empty())
                            .map(String::from)
                            .collect(),
                        fullchain: e.get("fullchain").into(),
                        private_key: e.secret("private_key").into(),
                        email: e.get("email").into(),
                        terms: e.checkbox("terms")?,
                        staging: Some(e.checkbox("staging")?),
                        dns_provider: if acme {
                            e.get("dns_provider").into()
                        } else {
                            String::new()
                        },
                        dns_credentials: json!(e.secret("dns_credentials")),
                        propagation: e.input.get("propagation").map(|s| s.parse()).transpose()?,
                    };
                    Command::Issue { input }
                }
                "replace" => Command::Replace {
                    id: e.id()?,
                    fullchain: e.get("fullchain").into(),
                    private_key: e.secret("private_key").into(),
                },
                "download" | "export" => Command::Download {
                    id: e.id()?,
                    private_key: action == "export",
                },
                "ca" => Command::Authority,
                "renew" => Command::Renew { id: e.id()? },
                "revoke" => Command::Revoke {
                    id: e.id()?,
                    reason: e.get("reason").parse()?,
                },
                "delete" => Command::Delete { id: e.id()? },
                "requests" => Command::Requests {
                    enabled: e.checkbox("enabled")?,
                },
                "divisor" => Command::Divisor {
                    fraction: e.get("fraction").parse()?,
                },
                "propagation" => Command::Propagation {
                    id: e.id()?,
                    seconds: e.get("propagation").parse()?,
                },
                "check" => Command::Check,
                "probe" => Command::Probe {
                    domain: e.get("domain").trim().to_ascii_lowercase(),
                },
                _ => return Err("unknown certificate action".into()),
            };
            let view = self.perform(e.name, Operation::Certificate { command })?;
            if view.get("error").is_some() {
                return Ok(response(
                    "409 Conflict",
                    "",
                    &page(e, &view, "", &self.latest_diagnostic()),
                ));
            }
            let result = &view["result"];
            match action {
                "download" | "export" => {
                    return editor::download(
                        attachment,
                        &format!("certificate-{}.zip", e.id()?),
                        "application/zip",
                        result["zip"].as_str().ok_or("archive unavailable")?,
                    );
                }
                "ca" => {
                    return editor::download(
                        attachment,
                        "ca.pem",
                        "application/x-pem-file",
                        &STANDARD.encode(result["pem"].as_str().ok_or("authority unavailable")?),
                    );
                }
                "probe" => {
                    notice = if result["probe"] == true {
                        "Local HTTP-01 check passed."
                    } else {
                        "Local HTTP-01 check failed or busy."
                    }
                }
                _ => {
                    let location = match action {
                        "propagation" | "replace" => format!("/certificates/{}?saved=1", e.id()?),
                        "check" => "/certificates?log=1".into(),
                        _ => "/certificates?saved=1".into(),
                    };
                    return Ok(response(
                        "303 See Other",
                        &format!("Location: {location}\r\n"),
                        "",
                    ));
                }
            }
        }
        let mut view = self.perform(
            e.name,
            if !post && !e.get("plan").is_empty() {
                Operation::Plan {
                    id: record_id(e.get("plan"))?,
                }
            } else {
                Operation::Certificates
            },
        )?;
        if !e.get("id").is_empty() {
            let id = e.id()?;
            let Some(row) = view["records"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|r| r["id"] == id)
            else {
                return Ok(response("404 Not Found", "", ""));
            };
            if action == "inspect" {
                if !post || row["type"] != "import" || !e.admin {
                    return Ok(response("403 Forbidden", "", ""));
                }
                let private_key = e.secret("private_key");
                let info = ysnp::certificates::inspect(
                    e.get("fullchain"),
                    (!private_key.is_empty()).then_some(private_key),
                    false,
                );
                match info {
                    Ok(info) => view["inspection"] = info,
                    Err(_) => {
                        notice = "Check the PEM chain, certificate validity and key. No files were changed."
                    }
                }
            }
        }
        Ok(response(
            "200 OK",
            "",
            &page(e, &view, notice, &self.latest_diagnostic()),
        ))
    }
}

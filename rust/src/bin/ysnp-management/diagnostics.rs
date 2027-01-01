use super::*;
use serde_json::json;
use ui::escape;
use ysnp::diagnostics::{Command, Input};

const NOTICE_SECONDS: i64 = 5 * 60;

// Only the latest result lives in memory. An older tab must not be able to
// dismiss a subsequent test, even when both checked the same hostname.
fn current_notice(slot: &mut Option<Value>, now: i64) -> Option<(&Value, i64)> {
    let age = slot
        .as_ref()
        .and_then(|v| v["at"].as_i64())
        .and_then(|at| now.checked_sub(at));
    let Some(age) = age.filter(|n| (0..NOTICE_SECONDS).contains(n)) else {
        *slot = None;
        return None;
    };
    Some((slot.as_ref()?, NOTICE_SECONDS - age))
}

fn dismiss(slot: &mut Option<Value>, id: &str) {
    if slot.as_ref().is_some_and(|v| v["notice_id"] == id) {
        *slot = None;
    }
}

pub(super) fn path(path: &str) -> bool {
    matches!(
        path,
        "/config"
            | "/hosts/test-upstream"
            | "/settings/test-country"
            | "/hosts/certificate"
            | "/filters/test"
            | "/lists/check-entries"
            | "/certificates/http-test"
            | "/certificates/http-test/dismiss"
            | "/certificates/status"
    )
}

pub(super) fn allowed(path: &str, k: &str) -> bool {
    match path {
        "/config" => matches!(k, "_form" | "_sealed"),
        "/filters/test" => k == "input",
        "/lists/check-entries" => k == "entries",
        "/hosts/certificate" => k == "domains",
        "/settings/test-country" => matches!(k, "source" | "url"),
        "/hosts/test-upstream" => matches!(
            k,
            "target"
                | "port"
                | "scheme"
                | "domain"
                | "upstream_tls_name"
                | "upstream_host"
                | "upstream_ca_pem"
                | "websocket_path"
                | "allow_invalid"
        ),
        "/certificates/http-test" => matches!(k, "mode" | "consent" | "domain" | "inline"),
        "/certificates/http-test/dismiss" => k == "notice_id",
        _ => false,
    }
}
pub(super) fn json_reply(status: &str, value: &Value) -> String {
    response(status, "", &value.to_string()).replacen("text/html;", "application/json;", 1)
}

impl Console {
    pub(super) fn config(&self, e: &editor::Editor<'_>, post: bool) -> Result<String> {
        let view = self.perform(
            e.name,
            Operation::Diagnostic {
                command: Command::Config { reload: post },
            },
        )?;
        if post {
            return if view["ok"] == true {
                Ok(response("303 See Other", "Location: /config\r\n", ""))
            } else {
                Ok(response(
                    "422 Unprocessable Content",
                    "",
                    "The generated configuration could not be activated.",
                ))
            };
        }
        let text = escape(view["config"].as_str().ok_or("no configuration")?);
        let body = format!(
            r#"<article class="card"><div class="card-header"><h2 class="card-title">Generated configuration</h2></div>
<div class="card-body"><p>Configure custom directives in the advanced options for each <a href="/hosts">host</a>. Angie validates the complete configuration before each activation.</p>
<form action="/config" method="post" data-sealed>{}{}<button class="btn btn-primary">Test &amp; reload</button></form>
<pre class="mt-4">{text}</pre></div></article>"#,
            e.signed(),
            e.confirm()
        );
        Ok(response(
            "200 OK",
            "",
            &ui::workspace(
                "Angie configuration",
                &e.plain(),
                "/config",
                &body,
                e.admin,
                e.name,
            ),
        ))
    }
    pub(super) fn current_notice_id(&self) -> Option<String> {
        let mut slot = self.last_probe.lock().ok()?;
        let (info, _) = current_notice(&mut slot, ysnp::store::managed::now())?;
        info["notice_id"].as_str().map(String::from)
    }

    pub(super) fn latest_diagnostic(&self) -> String {
        let Ok(mut value) = self.last_probe.lock() else {
            return String::new();
        };
        let Some((info, remaining)) = current_notice(&mut value, ysnp::store::managed::now())
        else {
            return String::new();
        };
        let kind = if info["external"] == true {
            "External"
        } else {
            "Local"
        };
        let id = escape(info["notice_id"].as_str().unwrap_or(""));
        let domain = escape(info["domain"].as_str().unwrap_or(""));
        let message = escape(info["message"].as_str().unwrap_or(""));
        let mut html = format!(
            r#"<div id="http-test-result" class="alert alert-info alert-dismissible d-block text-break" data-http-notice="{id}" data-remaining="{remaining}">
<button type="button" class="btn-close" aria-label="Dismiss HTTP-01 result" title="Dismiss HTTP-01 result"></button>
<strong>{kind} HTTP-01 · {domain}</strong><p class="mb-1">{message}</p>"#
        );
        for item in info["findings"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            html.push_str(&format!("<div>{}</div>", escape(item)))
        }
        if let Some(url) = info["url"]
            .as_str()
            .filter(|s| s.starts_with("https://letsdebug.net/"))
        {
            html.push_str(&format!(
                r#"<a href="{}" target="_blank" rel="noopener noreferrer">Public report</a>"#,
                escape(url)
            ))
        }
        html.push_str("</div>");
        html
    }
    pub(super) fn diagnose(&self, actor: &str, r: &Request) -> Result<String> {
        if r.post == (r.path == "/certificates/status") {
            return Ok(json_reply(
                "405 Method Not Allowed",
                &json!({"error":"Method not allowed"}),
            ));
        }
        let get = |key: &str| r.form.get(key).map(|s| s.trim()).unwrap_or("");
        if r.path == "/certificates/http-test/dismiss" {
            let id = get("notice_id");
            if !valid(id) {
                return Ok(json_reply(
                    "422 Unprocessable Content",
                    &json!({"ok":false}),
                ));
            }
            let mut slot = self
                .last_probe
                .lock()
                .map_err(|_| "diagnostic unavailable")?;
            dismiss(&mut slot, id);
            return Ok(json_reply("200 OK", &json!({"ok":true})));
        }
        let command = match r.path.as_str() {
            "/filters/test" => Command::FilterTest {
                input: serde_json::from_str(get("input"))?,
            },
            "/lists/check-entries" => Command::List {
                entries: get("entries").into(),
            },
            "/certificates/status" => Command::CertificateStatus,
            "/hosts/certificate" => Command::Preferred {
                domains: get("domains")
                    .split(|c: char| c.is_whitespace() || c == ',')
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect(),
            },
            "/settings/test-country" => Command::Country {
                source: get("source").into(),
                url: get("url").into(),
            },
            "/hosts/test-upstream" => Command::Upstream {
                input: Input {
                    target: get("target").into(),
                    port: get("port").parse().unwrap_or(0),
                    scheme: get("scheme").into(),
                    domain: get("domain").into(),
                    upstream_tls_name: get("upstream_tls_name").into(),
                    upstream_host: get("upstream_host").into(),
                    upstream_ca_pem: get("upstream_ca_pem").into(),
                    websocket_path: get("websocket_path").into(),
                    allow_invalid: get("allow_invalid") == "1",
                },
            },
            "/certificates/http-test" => {
                let external = match get("mode") {
                    "local" => false,
                    "external" => true,
                    _ => {
                        return Ok(json_reply(
                            "422 Unprocessable Content",
                            &json!({"error":"Choose a test."}),
                        ));
                    }
                };
                let consent = get("consent") == "1";
                if external && !consent {
                    return Ok(response("403 Forbidden", "", ""));
                }
                Command::Http01 {
                    domain: get("domain").to_ascii_lowercase(),
                    external,
                    consent,
                }
            }
            _ => return Err("unknown diagnostic".into()),
        };
        let mut report = self.perform(actor, Operation::Diagnostic { command })?;
        if report.get("error").is_some() {
            return Ok(json_reply(
                "422 Unprocessable Content",
                &json!({"error":"Check the supplied values and try again."}),
            ));
        }
        if r.path == "/certificates/http-test" {
            report["notice_id"] = json!(random());
            report["remaining"] = json!(NOTICE_SECONDS);
            *self
                .last_probe
                .lock()
                .map_err(|_| "diagnostic unavailable")? = Some(report.clone());
            if get("inline") != "1" {
                return Ok(response(
                    "303 See Other",
                    "Location: /certificates?diagnostics=1#http-test\r\n",
                    "",
                ));
            }
        }
        Ok(json_reply("200 OK", &report))
    }
}

#[test]
fn http_notice_expires_and_can_only_dismiss_the_displayed_test() {
    let mut slot = Some(json!({"at": 500, "notice_id": "new", "external":true}));
    dismiss(&mut slot, "previous");
    assert_eq!(current_notice(&mut slot, 500).unwrap().1, NOTICE_SECONDS);
    assert_eq!(
        current_notice(&mut slot, 500 + NOTICE_SECONDS - 1)
            .unwrap()
            .1,
        1
    );
    assert!(current_notice(&mut slot, 500 + NOTICE_SECONDS).is_none());
    assert!(slot.is_none());
    slot = Some(json!({"at": 501, "notice_id":"new"}));
    dismiss(&mut slot, "new");
    assert!(slot.is_none());
    slot = Some(json!({"at": 600}));
    assert!(current_notice(&mut slot, 599).is_none());
    assert!(path("/certificates/http-test/dismiss"));
    assert!(allowed("/certificates/http-test/dismiss", "notice_id"));
    assert!(!allowed("/certificates/http-test/dismiss", "domain"));
}

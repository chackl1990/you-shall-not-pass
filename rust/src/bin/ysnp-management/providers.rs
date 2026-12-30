use super::ui::{escape, hidden, workspace};
use rusqlite::Connection;
use serde_json::{Value, json};
use std::fmt::Write;
use ysnp::{Result, dns::catalog};

pub(super) fn view(db: &Connection, name: &str, writable: bool) -> Result<Value> {
    let mut result = json!({"writable":writable});
    if name.is_empty() {
        result["rows"] = json!(catalog::list(db)?);
    } else {
        let p = catalog::find(db, name)?;
        let system = catalog::built_in(name)?;
        result["built_in"] = json!(system);
        result["definition"] = json!(p);
        result["revision"] = json!(p.fingerprint()?);
    }
    Ok(result)
}

const EXAMPLE: &str = r#"{
  "slug": "example",
  "label": "Example DNS",
  "host": "api.example.org",
  "fields": ["api_token"],
  "headers": {"Authorization": "Bearer {credential.api_token}"},
  "create": [{
    "method": "POST",
    "path": "/zones/{zone}/records",
    "json": {"name": "{relative}", "type": "TXT", "value": "{value}", "ttl": 300},
    "capture": {"id": "/record/id"}
  }],
  "verify": [{
    "method": "GET",
    "path": "/zones/{zone}/records/{result.id}",
    "expect": {"/record/value": "{value}", "/record/type": "TXT"}
  }],
  "delete": [{
    "method": "DELETE",
    "path": "/zones/{zone}/records/{result.id}"
  }]
}"#;

pub(super) fn page(
    csrf: &str,
    view: &Value,
    new: bool,
    token: &str,
    factor: bool,
    username: &str,
) -> String {
    let sealed = super::ui::secure(csrf, token);
    let confirm = super::ui::confirmation(factor);
    let hidden = hidden(csrf);
    let mut out = String::new();
    if view.get("error").is_some() {
        out.push_str(r#"<div class="alert alert-danger" role="alert">Could not complete the request. Check the administrator session, confirmation and JSON. Only unused custom providers can be changed. Reload the current definition before editing.</div><a href="/dns-providers">Return to DNS providers</a>"#);
    } else if !new && let Some(rows) = view["rows"].as_array() {
        let action = if view["writable"] == true {
            format!(
                r#"<form method="post" action="/dns-providers">{hidden}<button class="btn btn-primary" name="action" value="new">New provider</button></form>"#
            )
        } else {
            String::from("Read-only installation")
        };
        let _ = write!(
            out,
            r#"<section class="card"><div class="card-header d-flex flex-wrap gap-2"><h2 class="card-title me-auto">DNS-01 providers</h2>{action}</div>
<div class="card-body"><input type="search" class="form-control" data-filter="dns-providers" placeholder="Filter providers" aria-label="Filter providers"></div>
<div class="table-responsive"><table class="table table-vcenter" data-list="dns-providers" data-sort-by="0" id="dns-providers">
<thead><tr><th>Provider</th><th>Source</th><th>Credential fields</th><th data-no-sort>Definition</th></tr></thead><tbody>"#
        );
        for row in rows {
            let system = row["built_in"] == true;
            let source = if system { "Built-in" } else { "Custom" };
            let action = if system || view["writable"] != true {
                "View"
            } else {
                "Edit"
            };
            let fields = row["fields"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            let _ = write!(
                out,
                r#"<tr data-row><td>{}</td><td>{source}</td><td class="text-wrap">{}</td><td><form method="post" action="/dns-providers">{hidden}<input type="hidden" name="slug" value="{}"><button name="action" value="edit" class="btn btn-sm">{action}</button></form></td></tr>"#,
                escape(row["name"].as_str().unwrap_or("")),
                escape(&fields),
                escape(row["slug"].as_str().unwrap_or(""))
            );
        }
        out.push_str("</tbody></table></div></section>");
    } else {
        let builtin = view["built_in"] == true;
        let editable =
            view["writable"] == true && (!builtin || view["definition"].get("protocol").is_none());
        let slug = if new || builtin {
            ""
        } else {
            view["definition"]["slug"].as_str().unwrap_or("")
        };
        let rev = if slug.is_empty() {
            ""
        } else {
            view["revision"].as_str().unwrap_or("")
        };
        let definition = if new {
            EXAMPLE.to_owned()
        } else {
            serde_json::to_string_pretty(&view["definition"]).unwrap_or_default()
        };
        let attrs = if editable { "" } else { "readonly" };
        let title = if new {
            "New DNS provider"
        } else if builtin {
            "Built-in definition"
        } else {
            "Custom definition"
        };
        let _ = write!(
            out,
            r#"<section class="card card-body"><h2 class="card-title">{title}</h2>
<p>Keep credentials in the certificate settings. Use placeholders such as <code>{{credential.api_token}}</code> here. Each request uses HTTPS on port 443. Redirects are blocked.</p>
<details class="mb-3"><summary>Fields and steps</summary><p>Use a unique lowercase slug. Each step needs a method and a path. A step may include headers, query fields and a JSON or form body. Capture identifiers using JSON pointers. A verification failure still runs cleanup.</p>
<p>Available values include <code>{{zone}}</code>, <code>{{name}}</code>, <code>{{relative}}</code>, <code>{{value}}</code>, <code>{{quoted}}</code> and <code>{{result.id}}</code>. Use <code>exclusive</code> as a required field only for dedicated ACME records. Protocol-specific built-ins use fixed Rust implementations.</p></details>
<form method="post" action="/dns-providers" autocomplete="off" data-sealed>{sealed}<input type="hidden" name="action" value="save">
<input type="hidden" name="slug" value="{}"><input type="hidden" name="revision" value="{}">
<label class="form-label" for="definition">JSON definition</label>
<textarea spellcheck="false" class="form-control font-monospace mb-3" id="definition" rows="24" name="definition" maxlength="24576" {attrs} required>{}</textarea>"#,
            escape(slug),
            escape(rev),
            escape(&definition)
        );
        if editable {
            let label = if builtin {
                "Save as new provider"
            } else {
                "Save provider"
            };
            if builtin {
                out.push_str(r#"<p>Choose a new slug to save your copy. The built-in definition remains available.</p>"#);
            }
            out.push_str(&confirm);
            let _ = write!(out, r#"<button class="btn btn-primary">{label}</button>"#);
            if !slug.is_empty() {
                let _ = write!(
                    out,
                    r#"</form><details class="mt-4"><summary>Delete unused provider</summary><form method="post" action="/dns-providers" data-sealed>{sealed}
<input type="hidden" name="slug" value="{}"><input type="hidden" name="revision" value="{}"><input type="hidden" name="action" value="delete">{confirm}
<button class="btn btn-outline-danger">Delete unused provider</button></form></details><form method="get" action="/dns-providers">"#,
                    escape(slug),
                    escape(rev)
                );
            }
        }
        out.push_str(r#"<a class="btn btn-link" href="/dns-providers">Back to providers</a></form></section>"#);
    }
    workspace(
        "DNS providers",
        &hidden,
        "/dns-providers",
        &out,
        true,
        username,
    )
}

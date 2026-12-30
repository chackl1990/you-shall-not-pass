use std::path::Path;
pub(super) fn command() -> ysnp::Result<()> {
    let args = std::env::args().skip(2).collect::<Vec<_>>();
    let reviewed = match args.as_slice() {
        [op] if op == "preview" => None,
        [op, token] if op == "import" => Some(token.as_str()),
        _ => return Err("Usage: ysnp-management migrate preview | import SNAPSHOT_SHA256".into()),
    };
    let summary = ysnp::npm::run(Path::new("/migration"), Path::new("/data"), reviewed)?;
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}

use super::ui::{administration, escape, hidden};
use rusqlite::Connection;
use serde_json::{Value, json};
use std::fmt::Write;
use ysnp::Result;

pub(super) fn digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|c| matches!(c,b'a'..=b'f'|b'0'..=b'9'))
}

pub(super) fn history(db: &Connection, writable: bool) -> Result<Value> {
    let mut q=db.prepare("SELECT id,updated,json_extract(payload,'$.snapshot') FROM records WHERE kind='imports' ORDER BY id DESC LIMIT 20")?;
    let history=q.query_map([],|r|Ok(json!({"id":r.get::<_,i64>(0)?,"updated":r.get::<_,i64>(1)?,
        "snapshot":r.get::<_,Option<String>>(2)?.unwrap_or_default().chars().take(64).collect::<String>()})))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(json!({"history":history,"writable":writable}))
}

// Historical Ruby reports may have extra fields. Project only display data.
pub(super) fn summary(report: Value, imported: bool) -> Result<Value> {
    let mut view = json!({"snapshot":report["snapshot"].as_str().unwrap_or("").chars().take(64).collect::<String>(),
        "imported":imported,"counts":{},"services":[],"inventory":[],"warnings":[]});
    if let Some(counts) = report["counts"].as_object() {
        for (k, v) in counts.iter().take(32) {
            if k.len() < 64 && k.bytes().all(|c| c.is_ascii_lowercase() || c == b'_') && v.is_u64()
            {
                view["counts"][k] = v.clone();
            }
        }
    }
    let text = |v: &Value| {
        v.as_str()
            .unwrap_or_default()
            .chars()
            .take(256)
            .collect::<String>()
    };
    for (field, keys) in [
        (
            "services",
            &[
                "origin",
                "name",
                "login",
                "active",
                "missing",
                "mismatch",
                "locations",
                "certificate",
                "id",
            ][..],
        ),
        (
            "inventory",
            &["number", "name", "provider", "references", "expiry"][..],
        ),
    ] {
        if let Some(rows) = report[field].as_array() {
            view[format!("{field}_total")] = json!(rows.len());
            for row in rows.iter().take(100) {
                let mut out = json!({});
                for &k in keys {
                    let v = &row[k];
                    out[k] = if v.is_u64() || v.is_boolean() {
                        v.clone()
                    } else {
                        json!(text(v))
                    };
                }
                view[field].as_array_mut().unwrap().push(out);
            }
        }
    }
    if let Some(warnings) = report["warnings"].as_array() {
        view["warning_total"] = json!(warnings.len());
        view["warnings"] = json!(warnings.iter().take(100).map(text).collect::<Vec<_>>());
    }
    Ok(view)
}

pub(super) fn page(csrf: &str, view: &Value) -> String {
    let hidden = hidden(csrf);
    let mut out = format!(
        r#"<section class="card card-body mb-4">
<h2 class="card-title">Review a SQLite snapshot</h2>
<p>Mount a consistent copy at <code>/migration/database.sqlite</code> or <code>/migration/data/database.sqlite</code>, read-only.</p>
<p class="text-secondary">Preview makes no changes. Imported services and management accounts start disabled. DNS credentials, signing keys and active sessions are excluded.</p>
<form action="/migration" method="post">{hidden}<button class="btn btn-primary" name="action" value="preview">Check source and preview</button></form></section>"#
    );
    if view.get("error").is_some() {
        out.push_str(r#"<div role="alert" class="alert alert-danger">Could not complete the request. Check the source mount, snapshot, administrator and installation. An imported snapshot cannot be imported again.</div>"#);
    }
    if view["writable"] == false {
        out.push_str(r#"<p class="alert alert-info">Read-only data. Import requires a managed installation.</p>"#);
    }
    if let Some(rows) = view["history"].as_array() {
        out.push_str("<h2>Previous imports</h2>");
        if rows.is_empty() {
            out.push_str("<p>No imports recorded.</p>");
        }
        for row in rows {
            let _ = write!(
                out,
                r#"<a class="card card-body mb-2" href="/migration?report={}">Import #{} · <code class="text-break">{}</code></a>"#,
                row["id"].as_i64().unwrap_or(0),
                row["id"].as_i64().unwrap_or(0),
                escape(row["snapshot"].as_str().unwrap_or(""))
            );
        }
    } else if let Some(counts) = view["counts"].as_object() {
        let saved = view["imported"] == true;
        let sha = view["snapshot"].as_str().unwrap_or("");
        let _ = write!(
            out,
            r#"<section class="card card-body mb-3"><h2>{}</h2><p>Snapshot · <code class="text-break">{}</code></p><div class="row g-2">"#,
            if saved { "Import review" } else { "Preview" },
            escape(sha)
        );
        for (k, v) in counts {
            let _ = write!(
                out,
                r#"<div class="col-6 col-md-3"><strong class="fs-2">{}</strong> {}</div>"#,
                v.as_u64().unwrap_or(0),
                escape(&k.replace('_', " "))
            );
        }
        out.push_str("</div></section>");
        for (field, title, columns) in [
            (
                "services",
                "Services",
                &[
                    "origin",
                    "name",
                    "login",
                    "active",
                    "locations",
                    "certificate",
                    "missing",
                    "mismatch",
                ][..],
            ),
            (
                "inventory",
                "Certificates",
                &["number", "name", "provider", "references", "expiry"][..],
            ),
        ] {
            let Some(rows) = view[field].as_array().filter(|a| !a.is_empty()) else {
                continue;
            };
            let _ = write!(
                out,
                r#"<section class="card mb-3"><div class="card-header"><h2 class="card-title">{title} · {} of {}</h2></div><div class="table-responsive"><table class="table table-vcenter"><thead><tr>"#,
                rows.len(),
                view[format!("{field}_total")].as_u64().unwrap_or(0)
            );
            for &k in columns {
                let _ = write!(
                    out,
                    "<th>{}</th>",
                    match k {
                        "active" => "Previously active",
                        "missing" => "Missing TLS",
                        "mismatch" => "TLS mismatch",
                        _ => k,
                    }
                );
            }
            out.push_str("</tr></thead><tbody>");
            for row in rows {
                out.push_str("<tr>");
                for &k in columns {
                    let v = &row[k];
                    let label = match v {
                        Value::Bool(b) => {
                            if *b {
                                "Yes".into()
                            } else {
                                "No".into()
                            }
                        }
                        Value::Number(n) => n.to_string(),
                        _ => escape(v.as_str().unwrap_or("")),
                    };
                    let _ = write!(out, "<td>{label}</td>");
                }
                out.push_str("</tr>");
            }
            out.push_str("</tbody></table></div></section>");
        }
        if let Some(warnings) = view["warnings"].as_array().filter(|a| !a.is_empty()) {
            let _ = write!(
                out,
                r#"<details class="mb-3"><summary>Import notices · {} of {}</summary><ul>"#,
                warnings.len(),
                view["warning_total"].as_u64().unwrap_or(0)
            );
            for msg in warnings {
                let _ = write!(out, "<li>{}</li>", escape(msg.as_str().unwrap_or("")));
            }
            out.push_str("</ul></details>");
        }
        if !saved && digest(sha) && view["writable"] == true {
            let _ = write!(
                out,
                r#"<form method="post" action="/migration" class="card card-body">{hidden}
<input type="hidden" name="snapshot" value="{sha}"><p>Keep a verified backup. Review all records and replace missing certificates before enabling services.</p>
<label class="form-label" for="confirm">Fresh confirmation code</label>
<input id="confirm" type="password" class="form-control mb-2" name="confirm" autocomplete="off" required maxlength="64">
<button class="btn btn-primary" name="action" value="import">Import disabled records</button></form>"#
            );
        }
    }
    administration("NPM import", &hidden, "/migration", &out)
}

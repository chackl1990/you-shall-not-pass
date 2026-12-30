use std::path::Path;
pub(super) fn command() -> ysnp::Result<()> {
    use ysnp::store::managed;
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let snapshot = Path::new("/migration");
    let base = std::env::var("DATA").unwrap_or_else(|_| "/data".into());
    let data = Path::new(&base);
    let summary = match args.as_slice() {
        // Keep the standalone Rust preview usable without an installation.
        [name, op] if name == "migrate" && op == "preview" => ysnp::npm::run(snapshot, data, None)?,
        [name, op, token] if op == "import" && matches!(name.as_str(), "migrate" | "migration") => {
            ysnp::npm::run(snapshot, data, Some(token))?
        }
        // The original offline operator command always locks the installation.
        // Pin both the database and PEM bundle between review and import.
        [name, op] if name == "migration" && matches!(op.as_str(), "preview" | "import") => {
            if !data.is_absolute()
                || data.canonicalize()? != data
                || !data.join("gate.sqlite").try_exists()?
            {
                return Err("Run setup in the management GUI before migrating.".into());
            }
            let lease = managed::Lease::acquire(data)?;
            lease.check(data)?;
            lease.read(data, |db, _| {
                if !managed::all(db, "users")?
                    .iter()
                    .any(|u| u["admin"] == true && u["enabled"] == true)
                {
                    return Err("No active administrator. Finish setup first.".into());
                }
                Ok(())
            })?;
            let preview = ysnp::npm::process(snapshot, data, None, Some(&lease), None)?;
            if op == "preview" {
                preview
            } else {
                let id = preview["snapshot"]
                    .as_str()
                    .ok_or("missing snapshot token")?;
                ysnp::npm::process(snapshot, data, Some(id), Some(&lease), None)?
            }
        }
        _ => super::operator::usage(),
    };
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}

use super::ui::{escape, hidden, workspace};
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
    let mut view = json!({"id":report["id"].as_i64(),"default_site":report["default_site"].as_str().filter(|s|matches!(*s,"404"|"444"|"welcome")),
        "snapshot":report["snapshot"].as_str().unwrap_or("").chars().take(129).collect::<String>(),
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
            &[
                "number",
                "name",
                "provider",
                "references",
                "expiry",
                "available",
            ][..],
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
    build(csrf, view, None, "")
}
pub(super) fn build(
    csrf: &str,
    view: &Value,
    protection: Option<(&str, bool)>,
    username: &str,
) -> String {
    let hidden = hidden(csrf);
    let secure = protection.map(|(form, factor)| {
        format!(
            "{}{}",
            super::ui::secure(csrf, form),
            super::ui::confirmation(factor)
        )
    });
    let (attributes, credentials) = match &secure {
        Some(fields) => ("data-sealed", fields.as_str()),
        None => ("", hidden.as_str()),
    };
    let mut out = format!(
        r#"<section class="card card-body mb-4">
<h2 class="card-title">Review a SQLite snapshot</h2>
<p>Mount a consistent copy at <code>/migration/database.sqlite</code> or <code>/migration/data/database.sqlite</code>, read-only.</p>
<p class="text-secondary">Preview makes no changes. Imported services and management accounts start disabled. DNS credentials, signing keys and active sessions are excluded.</p>
<form action="/migration" method="post" {attributes}>{credentials}<input type="hidden" name="action" value="preview"><button class="btn btn-primary">Check source and preview</button></form></section>"#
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
                &[
                    "number",
                    "name",
                    "provider",
                    "references",
                    "expiry",
                    "available",
                ][..],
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
        if !saved && ysnp::npm::token(sha) && view["writable"] == true && secure.is_some() {
            let _ = write!(
                out,
                r#"<form method="post" action="/migration" class="card card-body" data-sealed>
                <input type="hidden" name="snapshot" value="{sha}"><input type="hidden" name="action" value="import">
                <p>Keep a verified backup. Review all records and replace missing certificates before enabling services.</p>
                {credentials}<button class="btn btn-primary">Import disabled records</button></form>"#
            );
        }
        if saved
            && secure.is_some()
            && let Some(report) = view["id"].as_i64()
        {
            if view.get("options").is_none() {
                let _ = write!(
                    out,
                    r#"<a class="btn btn-primary" href="/migration?report={report}">Review certificate assignments and default site</a>"#
                );
            } else {
                if let Some(site) = view["default_site"].as_str() {
                    let _ = write!(
                        out,
                        r#"<details class="card card-body mb-3"><summary>Use imported default site · {}</summary><form action="/migration" method="post" data-sealed>
                        <input type="hidden" name="report" value="{report}"><input type="hidden" name="action" value="default">{credentials}
                        <button class="btn btn-primary">Apply default site</button></form></details>"#,
                        escape(site)
                    );
                }
                let mut options = String::new();
                for c in view["options"]["certificates"]
                    .as_array()
                    .into_iter()
                    .flatten()
                {
                    if let Some(id) = c["id"].as_i64() {
                        let _ = write!(
                            options,
                            r#"<option value="{id}">{} · #{id}</option>"#,
                            escape(c["name"].as_str().unwrap_or(""))
                        );
                    }
                }
                for p in view["options"]["plans"].as_array().into_iter().flatten() {
                    let Some(id) = p["id"].as_i64() else { continue };
                    let domains = p["domains"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(", ");
                    let _ = write!(
                        out,
                        r#"<details class="card card-body mb-3"><summary>Certificate plan · {} · #{id}</summary><p class="mt-2 text-break">{}</p>
                    <p>Only disabled services from this import without an assigned certificate are eligible. The production certificate must cover their names.</p>
                    <a class="btn btn-sm" href="/certificates?plan={id}">Request a certificate for this plan</a>"#,
                        escape(p["name"].as_str().unwrap_or("")),
                        escape(&domains)
                    );
                    if !options.is_empty() {
                        let _ = write!(
                            out,
                            r#"<form action="/migration" method="post" data-sealed><input type="hidden" name="report" value="{report}">
                        <input type="hidden" name="plan" value="{id}"><input type="hidden" name="action" value="assign">
                        <label class="form-label mt-2">Issued certificate<select class="form-select" name="certificate" required><option value="">Select a certificate</option>{options}</select></label>
                        {credentials}<button class="btn btn-primary">Assign to eligible services</button></form>"#
                        );
                    }
                    out.push_str("</details>");
                }
            }
        }
    }
    workspace("NPM import", &hidden, "/migration", &out, true, username)
}

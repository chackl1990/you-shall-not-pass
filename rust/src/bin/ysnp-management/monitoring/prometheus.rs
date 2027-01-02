//! Stable series and label names match existing installations, including
//! resource series used by previously configured dashboards.
use serde_json::Value;
use std::fmt::Write as _;
const CLASSES: [&str; 5] = [
    "Info (1xx)",
    "Success (2xx)",
    "Redirect (3xx)",
    "Client-Error (4xx)",
    "Server-Error (5xx)",
];
fn label(v: &Value) -> String {
    v.as_str()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect::<String>()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}
pub(super) fn host_labels(id: u64, name: &Value) -> String {
    let mut name = label(name);
    if name.trim().is_empty() {
        name = format!("Host #{id}");
    }
    format!(r#"host_id="{id}",host_name="{name}""#)
}
fn series(out: &mut String, name: &str, number: impl std::fmt::Display) {
    let kind = if name.ends_with("_total") {
        "counter"
    } else {
        "gauge"
    };
    let _ = writeln!(
        out,
        "# TYPE youshallnotpass_{name} {kind}\nyoushallnotpass_{name} {number}"
    );
}
fn scope(v: &Value, key: &str) -> Option<String> {
    if matches!(key, "admin" | "metrics" | "default") {
        return Some(format!("scope=\"{key}\""));
    }
    let (kind, id) = key.split_once(':')?;
    let id = id.parse::<u64>().ok()?;
    let kind = match kind {
        "hosts" => "host",
        "streams" => "stream",
        _ => return None,
    };
    let name = v["names"].get(key)?;
    if kind == "host" {
        return Some(format!(r#"scope="host",{}"#, host_labels(id, name)));
    }
    let name = label(name);
    Some(format!(
        r#"scope="stream",stream_id="{id}",stream_name="{name}""#
    ))
}
fn block_reason(raw: &str) -> Option<(u16, &str)> {
    let (status, reason) = raw.split_once(':')?;
    if !reason.bytes().all(|c| c.is_ascii_lowercase() || c == b'_') {
        return None;
    }
    Some((status.parse().ok()?, reason))
}
pub(super) fn append(out: &mut String, v: &Value) {
    let n = |x: &Value| x.as_u64().unwrap_or(0);
    let ok = v["at"].is_number();
    series(out, "access_log_up", u8::from(ok));
    series(out, "landlock_abi", n(&v["abi"]));
    series(out, "landlock_available", u8::from(n(&v["abi"]) > 0));
    if n(&v["abi"]) > 0 {
        out.push_str("# TYPE youshallnotpass_landlock_enabled gauge\n");
        // Each role must acknowledge its mandatory sandbox before startup
        // completes. The supervisor only samples running, owned processes.
        for (name, field) in [
            ("management", "ruby_management_rss_bytes"),
            ("angie", "angie_rss_bytes"),
            ("public", "ruby_public_rss_bytes"),
            ("relay", "ruby_relay_rss_bytes"),
        ] {
            if v["system"][field].is_number() {
                let _ = writeln!(
                    out,
                    "youshallnotpass_landlock_enabled{{process=\"{name}\"}} 1"
                );
            }
        }
    }
    series(
        out,
        "public_seccomp_enabled",
        u8::from(n(&v["abi"]) > 0 && v["system"]["ruby_public_rss_bytes"].is_number()),
    );
    if let Some(available) = v["update"].as_bool() {
        series(out, "update_available", u8::from(available))
    }
    for (field, val) in v["system"].as_object().into_iter().flatten() {
        if val.is_number() && field.bytes().all(|c| c.is_ascii_lowercase() || c == b'_') {
            series(out, field, val)
        }
    }
    if !ok {
        return;
    }
    for protocol in ["tcp", "udp"] {
        for (i, key) in [
            "active",
            "opened_total",
            "rejected_total",
            "upstream_bytes_total",
            "downstream_bytes_total",
        ]
        .iter()
        .enumerate()
        {
            series(out, &format!("{protocol}_{key}"), n(&v[protocol][i]));
        }
    }
    for (i, key) in [
        "requests",
        "client_errors",
        "server_errors",
        "response_bytes",
        "request_bytes",
        "request_duration_seconds",
        "timed_requests",
    ]
    .iter()
    .enumerate()
    {
        let value = n(&v["http"][i]);
        if i == 5 {
            series(
                out,
                "http_request_duration_seconds_total",
                value as f64 / 1e6,
            )
        } else {
            series(out, &format!("http_{key}_total"), value)
        }
    }
    let missing = &v["unassigned"];
    series(out, "unassigned_http_requests_total", n(&missing[0]));
    series(out, "unassigned_http_response_bytes_total", n(&missing[1]));
    out.push_str("# TYPE youshallnotpass_unassigned_http_responses_total counter\n");
    for (i, class) in CLASSES.iter().enumerate() {
        let _ = writeln!(
            out,
            "youshallnotpass_unassigned_http_responses_total{{status_class=\"{class}\"}} {}",
            n(&missing[i + 2])
        );
    }
    out.push_str("# TYPE youshallnotpass_host_http_responses_total counter\n");
    for (key, name) in v["names"].as_object().into_iter().flatten() {
        let Some(id) = key
            .strip_prefix("hosts:")
            .and_then(|id| id.parse::<u64>().ok())
        else {
            continue;
        };
        let host = host_labels(id, name);
        for (i, class) in CLASSES.iter().enumerate() {
            let _ = writeln!(
                out,
                "youshallnotpass_host_http_responses_total{{{host},status_class=\"{class}\"}} {}",
                n(&v["responses"][key][i])
            );
        }
    }
    out.push_str("# TYPE youshallnotpass_http_blocked_requests_total counter\n");
    for (key, row) in v["blocked"].as_object().into_iter().flatten() {
        let Some(scope) = scope(v, key) else { continue };
        for (raw, count) in row.as_object().into_iter().flatten() {
            if let Some((code, reason)) = block_reason(raw) {
                let _ = writeln!(
                    out,
                    "youshallnotpass_http_blocked_requests_total{{{scope},reason=\"{reason}\",status=\"{code}\"}} {}",
                    n(count)
                );
            }
        }
    }
    let mut tls = 0u64;
    out.push_str("# TYPE youshallnotpass_country_events_total counter\n");
    for (iso, row) in v["countries"].as_object().into_iter().flatten() {
        if iso.len() != 2 || !iso.bytes().all(|b| b.is_ascii_uppercase()) {
            continue;
        }
        tls = tls.saturating_add(n(&row[0]));
        for (i, event) in [
            "tls_rejected",
            "unassigned_http",
            "host_4xx",
            "host_5xx",
            "host_2xx",
        ]
        .iter()
        .enumerate()
        {
            let _ = writeln!(
                out,
                "youshallnotpass_country_events_total{{country=\"{iso}\",event=\"{event}\"}} {}",
                n(&row[i])
            );
        }
    }
    series(out, "tls_handshakes_rejected_total", tls);
}

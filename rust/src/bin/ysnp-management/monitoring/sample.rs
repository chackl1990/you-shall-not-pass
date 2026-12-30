//! Numeric allowlist for the fixed, private Angie endpoints. The raw
//! status document is discarded before publishing a sample.
use super::{DOWN, Instant, Sample, window};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    fmt::Write,
    io::{Read, Write as _},
    net::TcpStream,
    time::Duration,
};
use ysnp::Result;

const BUCKETS: [&str; 15] = [
    "0.001", "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1", "2.5", "5", "10", "30",
    "60", "inf",
];

fn probe(path: &'static str, max: usize) -> Result<Vec<u8>> {
    let timeout = Duration::from_millis(450);
    let deadline = Instant::now() + timeout;
    let mut socket = TcpStream::connect_timeout(&([127, 0, 0, 1], 19081).into(), timeout)?;
    socket.set_write_timeout(Some(timeout))?;
    write!(socket, "GET {path} HTTP/1.0\r\nConnection: close\r\n\r\n")?;
    let mut raw = Vec::new();
    let mut chunk = [0; 16 * 1024];
    loop {
        socket.set_read_timeout(Some(
            deadline
                .checked_duration_since(Instant::now())
                .ok_or("status timeout")?,
        ))?;
        let n = socket.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        if raw.len() + n > max {
            return Err("oversized status".into());
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut response = httparse::Response::new(&mut headers);
    let httparse::Status::Complete(start) = response.parse(&raw)? else {
        return Err("missing status".into());
    };
    if response.code == Some(404) {
        return Err(std::io::Error::from(std::io::ErrorKind::NotFound).into());
    }
    if response.code != Some(200) {
        return Err("unavailable status".into());
    }
    for h in response.headers {
        if h.name.eq_ignore_ascii_case("transfer-encoding")
            || (h.name.eq_ignore_ascii_case("content-length")
                && std::str::from_utf8(h.value)?.parse::<usize>()? != raw.len() - start)
        {
            return Err("invalid status framing".into());
        }
    }
    raw.drain(..start);
    Ok(raw)
}

#[derive(Serialize)]
struct Connections {
    active: u64,
    accepted: u64,
    handled: u64,
    requests: u64,
    reading: u64,
    writing: u64,
    waiting: u64,
}

fn connections(raw: &[u8]) -> Option<Connections> {
    let fields = std::str::from_utf8(raw)
        .ok()?
        .split_ascii_whitespace()
        .collect::<Vec<_>>();
    let [
        "Active",
        "connections:",
        active,
        "server",
        "accepts",
        "handled",
        "requests",
        accepted,
        handled,
        requests,
        "Reading:",
        reading,
        "Writing:",
        writing,
        "Waiting:",
        waiting,
    ] = fields.as_slice()
    else {
        return None;
    };
    Some(Connections {
        active: active.parse().ok()?,
        accepted: accepted.parse().ok()?,
        handled: handled.parse().ok()?,
        requests: requests.parse().ok()?,
        reading: reading.parse().ok()?,
        writing: writing.parse().ok()?,
        waiting: waiting.parse().ok()?,
    })
}

#[derive(Default, Serialize)]
struct Traffic {
    requests: u64,
    processing: u64,
    discarded: u64,
    received: u64,
    sent: u64,
    client_errors: u64,
    server_errors: u64,
    failures: u64,
    handshaked: u64,
    reuses: u64,
    failed: u64,
    timedout: u64,
    websocket: u64,
    stream: u64,
    http: u64,
    https: u64,
    http2: u64,
    http3: u64,
    request_ms: Option<f64>,
    upstream_ms: Option<f64>,
    request_p95: Option<f64>,
    used: u64,
    free: u64,
    pages: u64,
    capacity: u64,
    #[serde(skip)]
    services: window::Totals,
    #[serde(flatten)]
    summary: std::collections::BTreeMap<String, Value>,
}
struct Zone<'a> {
    labels: String,
    requests: u64,
    processing: u64,
    discarded: u64,
    received: u64,
    sent: u64,
    responses: Vec<(&'a str, u64)>,
}

fn counter(v: &Value) -> Option<u64> {
    v.as_u64().filter(|n| *n <= i64::MAX as u64)
}

fn optional(obj: &Value, name: &str) -> Option<u64> {
    match obj.get(name) {
        None => Some(0),
        Some(v) => counter(v),
    }
}

fn histogram(
    row: &Value,
    kind: &str,
    out: &mut String,
    summary: &mut std::collections::BTreeMap<String, Value>,
) -> Option<(Option<f64>, Option<f64>)> {
    if row.is_null() {
        return Some((None, None));
    }
    let name = format!("angie_{kind}_duration_seconds");
    let sum = row["sum"].as_f64().filter(|v| v.is_finite() && *v >= 0.)?;
    let hist = &row["hist"];
    let total = counter(&hist["inf"])?;
    writeln!(out, "# TYPE {name} histogram").ok()?;
    let mut previous = 0u64;
    let mut low = 0.;
    let mut p95 = None;
    let mut inserted = [false; 3];
    for bound in BUCKETS {
        let n = counter(&hist[bound])?;
        if n < previous {
            return None;
        }
        let le = if bound == "inf" { "+Inf" } else { bound };
        writeln!(out, "{name}_bucket{{le=\"{le}\"}} {n}").ok()?;
        if bound != "inf" {
            let high = bound.parse::<f64>().ok()?;
            for (i, q) in [50, 95, 99].into_iter().enumerate() {
                let rank = total as f64 * q as f64 / 100.;
                if !inserted[i] && n as f64 >= rank && n > previous {
                    let value = 1000.
                        * (low + (high - low) * (rank - previous as f64) / (n - previous) as f64);
                    if q == 95 {
                        p95 = Some(value);
                    }
                    summary.insert(format!("{kind}_p{q}"), json!((value * 100.).round() / 100.));
                    inserted[i] = true;
                }
            }
            low = high;
        }
        previous = n;
    }
    writeln!(out, "{name}_count {total}\n{name}_sum {sum}").ok()?;
    let mean = (total > 0).then(|| sum * 1000. / total as f64);
    if let Some(avg) = mean {
        summary.insert(format!("{kind}_mean"), json!((avg * 100.).round() / 100.));
        summary.insert(format!("{kind}_count"), json!(total));
    }
    Some((mean, p95))
}

fn service_scope(name: &str) -> Option<String> {
    if name == "default_http" {
        return Some("default".into());
    }
    let id = name
        .strip_prefix("hosts_")
        .or_else(|| name.strip_prefix("streams_"))?;
    (!id.starts_with('0')
        && id.bytes().all(|b| b.is_ascii_digit())
        && id.parse::<i64>().is_ok_and(|n| n > 0))
    .then(|| name.replace('_', ":"))
}

fn service_counts(name: &str, totals: &Value) -> Option<window::Counts> {
    let mut service = window::Counts::default();
    let mut key = String::with_capacity(name.len() + 16);
    key.push_str(name);
    key.push('_');
    for (i, k) in [
        "info",
        "success",
        "redirect",
        "client_errors",
        "server_errors",
        "bytes",
        "received",
        "timed_count",
    ]
    .iter()
    .enumerate()
    {
        key.truncate(name.len() + 1);
        key.push_str(k);
        service[i] = optional(totals, &key)?;
    }
    key.truncate(name.len() + 1);
    key.push_str("timed_seconds");
    let seconds = totals.get(&key).map_or(Some(0.), Value::as_f64)?;
    if !seconds.is_finite() || seconds < 0. || seconds > i64::MAX as f64 / 1e6 {
        return None;
    }
    service[8] = (seconds * 1e6).round() as u64;
    Some(service)
}

// No readers need a full dashboard during an idle period. Keep just the
// cumulative counts for the same rolling window, including traffic that
// arrived before an operator opened the overview.
fn window_totals(zone: &Value) -> Option<window::Totals> {
    if zone["discarded"] != 0 {
        return None;
    }
    let totals = &zone["metrics"];
    let mut rows = window::Totals::new();
    let mut last = "";
    // A counter name starts with hosts_<id>_, streams_<id>_ or default_http_.
    // Ignore any unrelated metrics. Never copy arbitrary labels into the UI.
    for key in totals.as_object()?.keys() {
        let Some((_, suffix)) = key
            .split_once('_')
            .and_then(|(_, tail)| tail.split_once('_'))
        else {
            continue;
        };
        let name = &key[..key.len() - suffix.len() - 1];
        if last == name {
            continue;
        }
        last = name;
        if let Some(scope) = service_scope(name) {
            rows.insert(scope, service_counts(name, totals)?);
            if rows.len() > 4096 {
                return None;
            }
        }
    }
    Some(rows)
}

pub(super) fn idle(enabled: bool) -> Option<window::Totals> {
    if !enabled {
        // A new application slot can run on a previous supervisor. Avoid
        // sending an unknown command on the private telemetry channel.
        let rows = if std::env::var_os("YSNP_WINDOW_TOTALS").is_some() {
            super::query(b'W').ok()?
        } else {
            super::query(b'S').ok()?["services"].take()
        };
        return serde_json::from_value(rows).ok();
    }
    match probe("/native_service_totals", 1 << 20) {
        Ok(bytes) => window_totals(&serde_json::from_slice::<Value>(&bytes).ok()?),
        // A signed app update may still run with an older container image.
        Err(err)
            if err
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
        {
            let raw = probe("/native_http_status", 1 << 20).ok()?;
            let root = serde_json::from_slice::<Value>(&raw).ok()?;
            window_totals(&root["http"]["metric_zones"]["ysnp_totals"])
        }
        Err(_) => None,
    }
}

fn native(raw: &[u8], names: &Value) -> Option<(Traffic, String)> {
    let root: Value = serde_json::from_slice(raw).ok()?;
    let http = &root["http"];
    let metrics = &http["metric_zones"];
    let zone = |name: &str| {
        let row = &metrics[name];
        (row["discarded"] == 0 && row["metrics"].is_object()).then_some(&row["metrics"])
    };
    let protocols = zone("ysnp_protocol")?;
    let totals = zone("ysnp_totals")?;
    let latency = zone("ysnp_latency_v2")?;
    let mut out = String::new();
    let mut data = Traffic::default();
    let mut zones = Vec::new();
    for (name, row) in http["server_zones"].as_object()? {
        let Some(scope) = service_scope(name) else {
            continue;
        };
        let service = service_counts(name, totals)?;
        let mut labels = format!(r#"scope="{name}""#);
        if let Some(id) = name.strip_prefix("hosts_") {
            // Use the configured display name only. Never copy request hosts,
            // SNI or arbitrary text from a native status response into labels.
            let host = super::prometheus::host_labels(id.parse().ok()?, &names[&scope]);
            write!(labels, ",{host}").ok()?;
        }
        data.services.insert(scope, service);
        if zones.len() >= 4096 {
            return None;
        }
        let requests = &row["requests"];
        let mut item = Zone {
            labels,
            requests: counter(&requests["total"])?,
            processing: counter(&requests["processing"])?,
            discarded: counter(&requests["discarded"])?,
            received: counter(&row["data"]["received"])?,
            sent: counter(&row["data"]["sent"])?,
            responses: Vec::new(),
        };
        data.requests = data.requests.checked_add(item.requests)?;
        data.processing = data.processing.checked_add(item.processing)?;
        data.discarded = data.discarded.checked_add(item.discarded)?;
        data.received = data.received.checked_add(item.received)?;
        data.sent = data.sent.checked_add(item.sent)?;
        for (code, v) in row["responses"].as_object()? {
            if code.len() != 3
                || !code.bytes().all(|b| b.is_ascii_digit())
                || !(b'1'..=b'5').contains(&code.as_bytes()[0])
            {
                continue;
            }
            let n = counter(v)?;
            if code.starts_with('4') {
                data.client_errors = data.client_errors.checked_add(n)?;
            }
            if code.starts_with('5') {
                data.server_errors = data.server_errors.checked_add(n)?;
            }
            item.responses.push((code.as_str(), n));
        }
        let ssl = &row["ssl"];
        data.handshaked = data.handshaked.checked_add(optional(ssl, "handshaked")?)?;
        data.reuses = data.reuses.checked_add(optional(ssl, "reuses")?)?;
        data.failed = data.failed.checked_add(optional(ssl, "failed")?)?;
        data.timedout = data.timedout.checked_add(optional(ssl, "timedout")?)?;
        zones.push(item);
    }
    for (suffix, kind, field) in [
        ("requests_total", "counter", 0),
        ("requests_processing", "gauge", 1),
        ("requests_discarded_total", "counter", 2),
        ("wire_bytes_received_total", "counter", 3),
        ("wire_bytes_sent_total", "counter", 4),
    ] {
        writeln!(out, "# TYPE angie_http_{suffix} {kind}").ok()?;
        for z in &zones {
            let v = [z.requests, z.processing, z.discarded, z.received, z.sent][field];
            writeln!(out, "angie_http_{suffix}{{{}}} {v}", z.labels).ok()?;
        }
    }
    out.push_str("# TYPE angie_http_responses_total counter\n");
    for z in zones {
        for (code, n) in z.responses {
            writeln!(
                out,
                "angie_http_responses_total{{{},status=\"{code}\"}} {n}",
                z.labels
            )
            .ok()?;
        }
    }
    out.push_str("# TYPE angie_http_protocol_requests_total counter\n");
    for (name, value) in [
        ("http", &mut data.http),
        ("https", &mut data.https),
        ("http2", &mut data.http2),
        ("http3", &mut data.http3),
    ] {
        *value = optional(protocols, name)?;
        writeln!(
            out,
            "angie_http_protocol_requests_total{{protocol=\"{name}\"}} {value}"
        )
        .ok()?;
    }
    for slab in root["slabs"].as_object()?.values() {
        data.used = data.used.checked_add(counter(&slab["pages"]["used"])?)?;
        data.free = data.free.checked_add(counter(&slab["pages"]["free"])?)?;
    }
    writeln!(out,"# TYPE angie_slab_pages gauge\nangie_slab_pages{{state=\"used\"}} {}\nangie_slab_pages{{state=\"free\"}} {}",data.used,data.free).ok()?;
    for (name, n) in [
        ("handshaked", data.handshaked),
        ("reuses", data.reuses),
        ("failed", data.failed),
        ("timedout", data.timedout),
    ] {
        writeln!(
            out,
            "# TYPE angie_tls_{name}_total counter\nangie_tls_{name}_total {n}"
        )
        .ok()?;
    }
    data.failures = optional(totals, "failures")?;
    writeln!(
        out,
        "# TYPE angie_upstream_failures_total counter\nangie_upstream_failures_total {}",
        data.failures
    )
    .ok()?;
    let mut standing = Vec::new();
    for (name, active) in [
        ("websocket", &mut data.websocket),
        ("stream", &mut data.stream),
    ] {
        let opened = optional(totals, &format!("standing_{name}_opened"))?;
        let closed = optional(totals, &format!("standing_{name}_closed"))?;
        *active = opened.saturating_sub(closed);
        for (field, val) in [("active", *active), ("opened", opened), ("closed", closed)] {
            data.summary
                .insert(format!("standing_{name}_{field}"), json!(val));
        }
        standing.push((name, [*active, opened, closed]));
    }
    for (i, (field, kind)) in [
        ("active", "gauge"),
        ("opened_total", "counter"),
        ("closed_total", "counter"),
    ]
    .iter()
    .enumerate()
    {
        writeln!(out, "# TYPE angie_standing_connections_{field} {kind}").ok()?;
        for (name, values) in &standing {
            writeln!(
                out,
                "angie_standing_connections_{field}{{type=\"{name}\"}} {}",
                values[i]
            )
            .ok()?;
        }
    }
    (data.request_ms, data.request_p95) =
        histogram(&latency["request"], "request", &mut out, &mut data.summary)?;
    data.pages = data.used;
    data.capacity = data.used.checked_add(data.free)?;
    data.summary.remove("request_p95");
    data.upstream_ms = histogram(
        &latency["upstream"],
        "upstream",
        &mut out,
        &mut data.summary,
    )?
    .0;
    Some((data, out))
}

fn certificates(rows: &[Value], now: i64, out: &mut String) {
    for metric in ["validity_days", "remaining_days", "status"] {
        let prefix = format!("youshallnotpass_certificate_{metric}");
        writeln!(out, "# TYPE {prefix} gauge").unwrap();
        for row in rows {
            let Some(id) = row["id"].as_i64().filter(|id| *id > 0) else {
                continue;
            };
            let name = row["name"]
                .as_str()
                .filter(|s| {
                    !s.trim().is_empty()
                        && s.len() <= 512
                        && !s.chars().any(|c| c.is_control() && c != '\n')
                })
                .map(str::to_owned)
                .unwrap_or_else(|| format!("Certificate #{id}"));
            let name = name
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "\\n");
            let label = format!("certificate_id=\"{id}\",certificate_name=\"{name}\"");
            let end = row["expires_at"].as_i64();
            match metric {
                "status" => {
                    let status = match row["status"].as_str() {
                        Some("ready") if end.is_some_and(|t| t <= now) => "expired",
                        Some("ready") if row["deferred"] == true => "deferred",
                        Some(
                            s @ ("ready" | "pending" | "error" | "revoked" | "awaiting_upload"
                            | "revoking" | "revoke_failed"),
                        ) => s,
                        _ => "unknown",
                    };
                    writeln!(out, "{prefix}{{{label},status=\"{status}\"}} 1").unwrap();
                }
                field => {
                    let start = if field == "validity_days" {
                        row["valid_from"].as_i64()
                    } else {
                        Some(now)
                    };
                    if let Some(seconds) = end.zip(start).and_then(|(e, s)| e.checked_sub(s)) {
                        writeln!(out, "{prefix}{{{label}}} {:.6}", seconds as f64 / 86400.)
                            .unwrap();
                    }
                }
            }
        }
    }
}

// The supervisor retains the original wire keys for installed releases and
// existing scrape queries. Publish the Rust series from the same observation.
fn process_series(system: &mut Value) {
    let Some(fields) = system.as_object_mut() else {
        return;
    };
    for role in ["management", "public", "relay"] {
        for suffix in ["cpu_percent", "rss_bytes"] {
            if let Some(value) = fields
                .get(&format!("ruby_{role}_{suffix}"))
                .filter(|v| v.is_number())
                .cloned()
            {
                fields.insert(format!("rust_{role}_{suffix}"), value);
            }
        }
    }
}

pub(super) fn collect(
    at: i64,
    enabled: bool,
    scrape: bool,
    certs: &[Value],
    window: &mut window::Window,
) -> Sample {
    let conn = probe("/stub_status", 4096)
        .ok()
        .and_then(|b| connections(&b));
    let mut extra = super::query(b'S').unwrap_or(Value::Null);
    let mut native = enabled
        .then(|| {
            probe("/native_http_status", 1 << 20)
                .ok()
                .and_then(|b| native(&b, &extra["names"]))
        })
        .flatten();
    let state = if conn.is_none() {
        "unavailable"
    } else if enabled && native.is_none() {
        "partial"
    } else {
        "ready"
    };
    if let Some(system) = extra.get_mut("system") {
        process_series(system);
    }
    let services = if conn.is_none() || !extra["at"].is_number() {
        None
    } else if enabled {
        native
            .as_mut()
            .map(|(summary, _)| std::mem::take(&mut summary.services))
    } else {
        serde_json::from_value::<window::Totals>(extra["services"].take()).ok()
    };
    if enabled && let Some(rows) = services.as_ref() {
        window::exported(&mut extra, rows);
    }
    if services.is_none() && extra.is_object() {
        extra["at"] = Value::Null;
    }
    let recent = window.observe(at, services);
    let dashboard=json!({"at":at,"state":state,"scrape":scrape,"native":enabled,"connections":conn,"window":recent,"countries":extra["countries"],"system":extra["system"],"tcp":extra["tcp"],"udp":extra["udp"],"totals":extra["http"],"traffic":native.as_ref().map(|(summary,_)| summary)}).to_string();
    let available = conn.is_some() && dashboard.len() <= super::MAX_JSON;
    let mut metrics = String::new();
    if scrape {
        let gauge = |out: &mut String, name: &str, value: u64| {
            writeln!(out, "# TYPE {name} gauge\n{name} {value}").unwrap();
        };
        gauge(&mut metrics, "angie_up", u64::from(conn.is_some()));
        gauge(
            &mut metrics,
            "youshallnotpass_last_sample_timestamp_seconds",
            at as u64,
        );
        if let Some(c) = conn {
            for (name, v) in [
                ("active", c.active),
                ("reading", c.reading),
                ("writing", c.writing),
                ("waiting", c.waiting),
            ] {
                gauge(&mut metrics, &format!("angie_connections_{name}"), v);
            }
            for (name, v) in [
                ("connections_accepted", c.accepted),
                ("connections_handled", c.handled),
                ("http_listener_requests", c.requests),
            ] {
                writeln!(
                    metrics,
                    "# TYPE angie_{name}_total counter\nangie_{name}_total {v}"
                )
                .unwrap();
            }
        }
        if enabled {
            gauge(
                &mut metrics,
                "angie_native_metrics_up",
                u64::from(native.is_some()),
            );
            if let Some((_, body)) = native {
                metrics.push_str(&body);
            }
        }
        certificates(certs, at, &mut metrics);
        if super::TELEMETRY.get().is_some() {
            super::prometheus::append(&mut metrics, &extra);
        }
    }
    Sample {
        available,
        dashboard: if dashboard.len() <= super::MAX_JSON {
            dashboard
        } else {
            DOWN.into()
        },
        metrics,
        at: Instant::now(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status() -> Value {
        let hist = BUCKETS
            .iter()
            .map(|b| ((*b).to_owned(), json!(2)))
            .collect::<serde_json::Map<_, _>>();
        json!({"angie":{"version":"PRIVATE"},"slabs":{"test":{"pages":{"used":7,"free":9}}},
        "http":{"server_zones":{
            "hosts_15":{"requests":{"total":3,"processing":1,"discarded":0},
                "data":{"received":50,"sent":100},"responses":{"200":1,"403":1,"PRIVATE":7},"ssl":{"failed":2}},
            "PRIVATE":{}},
            "metric_zones":{
                "ysnp_protocol":{"discarded":0,"metrics":{"http3":3,"PRIVATE":2}},
                "ysnp_totals":{"discarded":0,"metrics":{"standing_websocket_opened":4,"standing_websocket_closed":2,"standing_stream_opened":1}},
                "ysnp_latency_v2":{"discarded":0,"metrics":{"request":{"hist":hist,"sum":0.001}}}
            }
        }})
    }

    #[test]
    fn idle_counters_match_an_active_dashboard_and_skip_private_labels() {
        let mut data = status();
        let metrics = &mut data["http"]["metric_zones"]["ysnp_totals"]["metrics"];
        metrics["hosts_15_success"] = json!(17);
        metrics["hosts_15_timed_seconds"] = json!(0.001234);
        metrics["hosts_15_received"] = json!(83);
        metrics["PRIVATE_4_success"] = json!(66);
        let zone = &data["http"]["metric_zones"]["ysnp_totals"];
        let idle = window_totals(zone).unwrap();
        let full = native(&serde_json::to_vec(&data).unwrap(), &Value::Null)
            .unwrap()
            .0;
        assert_eq!(idle, full.services);
        assert_eq!(idle["hosts:15"][8], 1234);
        assert_eq!(idle["hosts:15"][1], 17);
        assert!(window_totals(&json!({"discarded":1,"metrics":{}})).is_none());
        let mut w = window::Window::new(30);
        assert!(w.record(0, Some(Default::default())));
        assert!(w.record(3, Some(idle.clone())));
        let recent = w.observe(4, Some(idle));
        assert_eq!(recent["services"]["hosts:15"][1], 17);
    }

    #[test]
    fn bounded_numeric_projection_keeps_tunnels_out_of_latency() {
        let data = status();
        let (sample, text) = native(
            data.to_string().as_bytes(),
            &json!({"hosts:15":"West \"Hall\"\\A"}),
        )
        .unwrap();
        assert_eq!(sample.request_ms, Some(0.5));
        assert_eq!(sample.upstream_ms, None);
        assert_eq!((sample.websocket, sample.stream), (2, 1));
        assert_eq!(
            (sample.client_errors, sample.failed, sample.free),
            (1, 2, 9)
        );
        let host = r#"scope="hosts_15",host_id="15",host_name="West \"Hall\"\\A""#;
        let scoped: Vec<_> = text
            .lines()
            .filter(|line| line.contains("hosts_15"))
            .collect();
        assert_eq!(scoped.len(), 7);
        assert!(scoped.iter().all(|line| line.contains(host)));
        assert!(text.contains(&format!("angie_http_requests_total{{{host}}} 3")));
        assert!(text.contains("angie_request_duration_seconds_count 2"));
        assert!(text.contains("angie_http_protocol_requests_total{protocol=\"http3\"} 3"));
        assert!(!text.contains("PRIVATE"));
        assert!(!serde_json::to_string(&sample).unwrap().contains("PRIVATE"));
        for (path, v) in [
            ("/http/metric_zones/ysnp_protocol/discarded", json!(1)),
            ("/http/server_zones/hosts_15/requests/total", json!(-1)),
            (
                "/http/metric_zones/ysnp_latency_v2/metrics/request/hist/inf",
                json!(1),
            ),
        ] {
            let mut bad = data.clone();
            *bad.pointer_mut(path).unwrap() = v;
            assert!(native(bad.to_string().as_bytes(), &Value::Null).is_none());
        }
    }

    #[test]
    fn host_and_certificate_labels_cover_all_scoped_series() {
        let mut data = status();
        let zones = &mut data["http"]["server_zones"];
        zones["default_http"] = zones["hosts_15"].clone();
        zones["streams_1"] = zones["hosts_15"].clone();
        let mut extra = json!({
            "at":3, "names":{"hosts:15":"West","streams:1":"Stream"},
            "system":{"ruby_management_rss_bytes":456,"ruby_public_cpu_percent":0.4},
            "blocked":{"hosts:15":{"444:denied":1}}
        });
        process_series(&mut extra["system"]);
        let (_, mut out) = native(data.to_string().as_bytes(), &extra["names"]).unwrap();
        super::super::prometheus::append(&mut out, &extra);
        certificates(
            &[json!({"id":8,"name":"West TLS","status":"ready","valid_from":0,"expires_at":86400})],
            1,
            &mut out,
        );
        let mut count = 0;
        for line in out.lines().filter(|l| !l.starts_with('#')) {
            if line.contains("hosts_15") || line.contains("host_id=") {
                assert!(line.contains(r#"host_id="15",host_name="West""#));
                count += 1;
            } else if line.starts_with("youshallnotpass_certificate_") {
                assert!(line.contains(r#"certificate_id="8",certificate_name="West TLS""#));
                count += 1;
            } else {
                assert!(!line.contains("host_name=") && !line.contains("certificate_name="));
            }
        }
        assert_eq!(count, 7 + 5 + 1 + 3);
        assert!(out.contains("youshallnotpass_rust_management_rss_bytes 456"));
        assert!(out.contains("youshallnotpass_rust_public_cpu_percent 0.4"));
        assert!(out.contains("youshallnotpass_ruby_management_rss_bytes 456"));
    }

    #[test]
    fn status_and_certificate_fields_remain_private() {
        let parsed=connections(b"Active connections: 4 \nserver accepts handled requests\n 10 9 23 \nReading: 1 Writing: 1 Waiting: 2 \n").unwrap();
        assert_eq!((parsed.active, parsed.requests, parsed.waiting), (4, 23, 2));
        assert!(connections(b"Active connections: 3").is_none());
        let mut out = String::new();
        certificates(
            &[
                json!({"id":7,"name":"west\"\nsite","status":"ready","expires_at":86400,"valid_from":0,"key":"PRIVATE"}),
            ],
            172800,
            &mut out,
        );
        assert!(out.contains("certificate_name=\"west\\\"\\nsite\""));
        assert!(out.contains("status=\"expired\""));
        assert!(out.contains(" -1.000000"));
        assert!(!out.contains("PRIVATE"));
    }
}

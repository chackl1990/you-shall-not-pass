//! Rolling counters keyed only by internal service IDs. A native sample
//! includes completed requests, body bytes and timings excluding tunnels.
//! Keep raw samples inside the monitor and authorize the projected rows on
//! each dashboard request, including requests from an already open tab.
use serde_json::{Value, json};
use std::collections::{BTreeMap, VecDeque};

pub(super) type Counts = [u64; 9];
pub(super) type Totals = BTreeMap<String, Counts>;
const LABELS: [&str; 5] = [
    "info",
    "success",
    "redirect",
    "client_errors",
    "server_errors",
];

pub(super) fn service(scope: &str) -> bool {
    scope == "default"
        || scope.split_once(':').is_some_and(|(kind, id)| {
            matches!(kind, "hosts" | "streams")
                && id
                    .parse::<i64>()
                    .is_ok_and(|n| n > 0 && n.to_string() == id)
        })
}

fn sum<'a>(values: impl Iterator<Item = &'a u64>) -> u64 {
    values.fold(0, |n, v| n.saturating_add(*v))
}
fn requests(row: &Counts) -> u64 {
    sum(row[..5].iter())
}
fn add(to: &mut Counts, from: &Counts) {
    for (a, b) in to.iter_mut().zip(from) {
        *a = a.saturating_add(*b)
    }
}
fn host(row: &Counts) -> Value {
    let mut record = json!({"requests":requests(row),"received":row[6],"bytes":row[5]});
    for (i, key) in LABELS.iter().enumerate() {
        record[key] = json!(row[i]);
    }
    record
}
fn traffic(row: &Counts, span: u64) -> Value {
    let rate = |n: u64| n as f64 / span as f64;
    let average = (row[7] > 0).then(|| (row[8] as f64 / row[7] as f64).round() / 1000.);
    json!({"requests_per_second":rate(requests(row)),"received_per_second":rate(row[6]),
        "bytes_per_second":rate(row[5]),"client_errors":row[3],"server_errors":row[4],
        "average_ms":average,"window_seconds":span})
}

/// Keep the existing Prometheus label and aggregate formats when native
/// counters replace the fallback event counters.
pub(super) fn exported(status: &mut Value, rows: &Totals) {
    let mut total = Counts::default();
    let mut responses = json!({});
    let mut default = Counts::default();
    for (scope, row) in rows {
        if scope == "default" {
            default = *row;
            continue;
        }
        add(&mut total, row);
        if scope.starts_with("hosts:") {
            responses[scope] = json!(&row[..5]);
        }
    }
    status["responses"] = responses;
    status["unassigned"] = json!([
        requests(&default),
        default[5],
        default[0],
        default[1],
        default[2],
        default[3],
        default[4]
    ]);
    status["http"] = json!([
        requests(&total),
        total[3],
        total[4],
        total[5],
        total[6],
        total[8],
        total[7]
    ]);
}
pub(super) struct Window {
    span: i64,
    previous: Option<(i64, Totals)>,
    samples: VecDeque<(i64, Totals)>,
    listening: bool,
}
impl Window {
    pub fn new(interval: i64) -> Self {
        Self {
            span: interval.clamp(10, 60),
            previous: None,
            samples: VecDeque::new(),
            listening: false,
        }
    }
    // A successful baseline followed by silence on the collector socket
    // is still usable. A failed probe or a missing socket is a sampling gap.
    pub fn baseline(&mut self, at: i64, rows: Option<Totals>, listening: bool) -> bool {
        let valid = self.record(at, rows);
        self.listening = valid && listening;
        valid
    }
    pub fn record(&mut self, at: i64, rows: Option<Totals>) -> bool {
        let Some(rows) = rows.filter(|m| m.len() <= 4096 && m.keys().all(|k| service(k))) else {
            self.listening = false;
            return false;
        };
        // A live request can arrive during an idle tick. Keep the earlier
        // counter baseline so the next delta still includes this second.
        if self.previous.as_ref().is_some_and(|(old, _)| *old == at) {
            return true;
        }
        let cutoff = at - self.span;
        if let Some((old, _)) = &self.previous
            && (*old > at || (*old < cutoff && !self.listening))
        {
            self.previous = None;
            self.samples.clear();
        }
        while self.samples.front().is_some_and(|(time, _)| *time < cutoff) {
            self.samples.pop_front();
        }
        if let Some((_, before)) = &self.previous {
            let mut delta = Totals::new();
            for (name, row) in &rows {
                let prev = before.get(name).copied().unwrap_or_default();
                if row == &prev {
                    continue;
                }
                let values = std::array::from_fn(|i| row[i].checked_sub(prev[i]).unwrap_or(row[i]));
                delta.insert(name.clone(), values);
            }
            if !delta.is_empty() {
                self.samples.push_back((at - 1, delta))
            }
        }
        self.previous = Some((at, rows));
        true
    }
    pub fn observe(&mut self, at: i64, rows: Option<Totals>) -> Value {
        if !self.record(at, rows) {
            return Value::Null;
        }
        let mut out = Totals::new();
        for (_, changes) in &self.samples {
            for (key, row) in changes {
                add(out.entry(key.clone()).or_default(), row)
            }
        }
        json!({"seconds":self.span,"services":out})
    }
}
fn protocols(sample: &Value) -> Value {
    let mut out = json!({});
    for proto in ["tcp", "udp"] {
        if let Some(counters) = sample[proto].as_array().filter(|v| v.len() == 5) {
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
                out[proto][key] = counters[i].clone();
            }
        }
    }
    out
}
pub(crate) fn project(access: &Value, sample: &Value, now: i64) -> Value {
    let at = sample["at"].as_i64().unwrap_or(0);
    let fresh = (0..=6).contains(&now.saturating_sub(at));
    let admin = access["admin"] == true;
    let window = &sample["window"];
    let mut out = json!({"at":at,"hosts":{},"traffic":null});
    for key in ["counts", "revision", "history_revision"] {
        if let Some(value) = access.get(key) {
            out[key] = value.clone();
        }
    }
    if fresh
        && let Some(seconds) = window["seconds"].as_u64().filter(|v| (10..=60).contains(v))
        && let Some(rows) = window["services"].as_object()
    {
        let mut total = Counts::default();
        for name in access["scopes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .chain(admin.then_some("default"))
        {
            if !service(name) {
                continue;
            }
            let row = rows
                .get(name)
                .and_then(|v| serde_json::from_value::<Counts>(v.clone()).ok())
                .unwrap_or_default();
            if name != "default" {
                add(&mut total, &row)
            }
            if name == "default" || name.starts_with("hosts:") {
                out["hosts"][name] = host(&row);
            }
        }
        out["traffic"] = traffic(&total, seconds);
    }
    if !admin {
        return out;
    }
    let mut countries = json!({});
    let mut tls = 0u64;
    for (iso, values) in sample["countries"].as_object().into_iter().flatten() {
        if iso.len() != 2 || !iso.bytes().all(|b| b.is_ascii_uppercase()) {
            continue;
        }
        if let Some(row) = values.as_array()
            && let [rejected, default, client, server, ..] = row.as_slice()
            && row.iter().all(Value::is_u64)
        {
            countries[iso] = json!({"tls_rejected":rejected,"unassigned_http":default,"host_2xx":row.get(4).and_then(Value::as_u64).unwrap_or_default(),"host_4xx":client,"host_5xx":server});
            tls = tls.saturating_add(rejected.as_u64().unwrap_or_default());
        }
    }
    out["countries"] = countries;
    out["tls_handshakes_rejected"] = json!(tls);
    out["restart_required"] = json!(access["restart_required"] == true);
    out["nginx"] = json!({"up":false});
    if fresh && sample["connections"].is_object() {
        for key in ["active", "reading", "writing", "waiting"] {
            out["nginx"][key] = sample["connections"][key].clone();
        }
        out["nginx"]["up"] = json!(true);
        out["protocols"] = protocols(sample);
        if sample["traffic"].is_object() {
            out["angie"] = sample["traffic"].clone();
        }
        for field in [
            "connections",
            "native",
            "system",
            "tcp",
            "udp",
            "scrape",
            "state",
        ] {
            out[field] = sample[field].clone();
        }
        // Keep the dashboard's legacy field names while exposing Angie metrics.
        if let Some(system) = out["system"].as_object_mut() {
            for suffix in ["cpu_percent", "rss_bytes"] {
                if let Some(value) = system.get(&format!("angie_{suffix}")).cloned() {
                    system.insert(format!("nginx_{suffix}"), value);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn first_request_after_silence_counts_without_replaying_old_traffic() {
        let totals = |n| {
            Some(Totals::from([(
                "hosts:1".into(),
                [0, n, 0, 0, 0, 0, 0, 0, 0],
            )]))
        };
        let mut window = Window::new(10);
        assert!(window.baseline(1, totals(3), true));
        assert!(window.baseline(4, totals(7), true));
        let after = window.observe(3600, totals(8));
        assert_eq!(after["services"]["hosts:1"][1], 1);
        assert_eq!(window.observe(3900, totals(8))["services"], json!({}));
        assert!(!window.baseline(3901, None, true));
        assert_eq!(window.observe(4000, totals(22))["services"], json!({}));
        assert!(window.baseline(4003, totals(22), false));
        assert_eq!(window.observe(4200, totals(30))["services"], json!({}));
    }
    #[test]
    fn only_current_assignments_and_no_unassigned_rates() {
        let mut window = Window::new(30);
        window.observe(100, Some(Totals::new()));
        let rows = Totals::from([
            ("hosts:7".into(), [0, 0, 0, 1, 0, 10, 100, 1, 13000]),
            ("hosts:8".into(), [0, 0, 0, 0, 1, 10, 100, 1, 7000]),
            ("default".into(), [1, 1, 1, 1, 1, 50, 500, 0, 0]),
        ]);
        let data = json!({"at":130,"connections":{"active":8},"countries":{"ZZ":[0,0,1,0]},"window":window.observe(130,Some(rows.clone()))});
        let manager = json!({"scopes":["hosts:7"]});
        let limited = project(&manager, &data, 130);
        assert!(limited.get("nginx").is_none() && limited.get("countries").is_none());
        assert_eq!(limited["traffic"]["average_ms"], 13.0);
        assert_eq!(limited["traffic"]["requests_per_second"], 1.0 / 30.);
        assert_eq!(limited["hosts"].as_object().unwrap().len(), 1);
        let full = project(
            &json!({"admin":true,"scopes":["hosts:7","hosts:8"]}),
            &data,
            130,
        );
        assert_eq!(full["hosts"]["default"]["requests"], 5);
        assert_eq!(full["nginx"]["active"], 8);
        assert_eq!(full["traffic"]["bytes_per_second"], 20.0 / 30.);
        assert_eq!(full["traffic"]["average_ms"], 10.0);
        assert!(project(&manager, &data, 137)["traffic"].is_null());
        assert!(window.observe(140, None).is_null());
        assert_eq!(window.observe(160, Some(rows))["services"], json!({}));
    }
}

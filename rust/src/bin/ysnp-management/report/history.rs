//! Render all series from the same authorized hourly buckets. Only the
//! inner card is returned on a period change, leaving live samples intact.
use super::{Result, Value, escape, number, record_id};
use std::fmt::Write as _;

const REQUESTS: usize = 0;
const SENT: usize = 3;
const RECEIVED: usize = 4;
fn bytes(n: u64) -> String {
    if n < 1024 {
        return format!("{n} B");
    }
    let mut v = n as f64;
    let mut suffix = "";
    for unit in ["KiB", "MiB", "GiB", "TiB", "PiB"] {
        v /= 1024.;
        suffix = unit;
        if v < 1024. {
            break;
        }
    }
    format!("{v:.1} {suffix}")
}
fn received(n: u64) -> String {
    format!("{:.2} MiB", n as f64 / 1048576.)
}

struct Span {
    start: u64,
    step: u64,
    days: u8,
}
struct Bar<'a> {
    html: &'a mut String,
    peak: u64,
    filled: u64,
}
impl Bar<'_> {
    fn segment(&mut self, n: u64, color: &str, detail: Option<&str>) -> Result<()> {
        if n == 0 {
            return Ok(());
        }
        self.filled = self.filled.saturating_add(n).min(self.peak);
        let y = 100. * ((self.peak - self.filled) as f64) / self.peak as f64;
        let h = 100. * n as f64 / self.peak as f64;
        write!(
            self.html,
            r#"<rect x="0" y="{y:.4}" width="100" height="{h:.4}" fill="{color}""#
        )?;
        if let Some(detail) = detail {
            write!(self.html, r#" data-detail="{}""#, escape(detail))?;
        }
        self.html.push_str("/>");
        Ok(())
    }
}
impl Span {
    fn draw(
        &self,
        html: &mut String,
        report: &str,
        values: &[u64],
        traffic: bool,
        describe: impl Fn(usize, u64) -> String,
        mut draw: impl FnMut(usize, &mut Bar<'_>) -> Result<()>,
    ) -> Result<()> {
        let peak = values.iter().copied().max().unwrap_or_default();
        if peak == 0 {
            html.push_str(r#"<div class="text-secondary mt-3">No host traffic recorded in this period.</div>"#);
            return Ok(());
        }
        let label = if traffic {
            bytes(peak)
        } else {
            peak.to_string()
        };
        write!(
            html,
            r#"<div class="usage-chart d-flex gap-2 mt-3">
<div class="small text-end text-secondary d-flex flex-column justify-content-between"><span>{label}</span><span>0</span></div>
<div class="usage-bars d-flex flex-fill border-bottom border-top">"#
        )?;
        for (i, n) in values.iter().copied().enumerate() {
            let at = self.start + self.step * i as u64;
            let title = describe(i, n);
            write!(
                html,
                r#"<button type="button" class="border-0 p-0 bg-transparent" aria-controls="{report}" data-traffic="{at}" data-report="{title}" aria-label="{} · {title}"><svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">"#,
                ysnp::logbook::stamp(at as i64)?
            )?;
            draw(
                i,
                &mut Bar {
                    html,
                    peak,
                    filled: 0,
                },
            )?;
            html.push_str("</svg></button>");
        }
        html.push_str(r#"</div></div><div class="d-flex justify-content-between text-secondary small mt-1 ps-4" aria-hidden="true">"#);
        let indices: &[u64] = if self.days == 7 {
            &[0, 2, 4, 6]
        } else {
            &[0, 6, 12, 18, 23]
        };
        for index in indices {
            let at = self.start + self.step * index;
            let t = ysnp::logbook::stamp(at as i64)?;
            let fallback = if self.days == 7 {
                &t[5..10]
            } else {
                &t[11..16]
            };
            write!(
                html,
                r#"<span data-axis="{at}" data-unit="{}">{fallback}</span>"#,
                self.days
            )?;
        }
        write!(
            html,
            r#"</div><output class="d-block mt-3 small overflow-auto text-break" id="{report}">Select a bar for interval details.</output>"#
        )?;
        Ok(())
    }
}
fn request_counts(row: &Value) -> String {
    format!(
        "{} requests · {} × 4xx · {} × 5xx",
        number(&row[0]),
        number(&row[1]),
        number(&row[2])
    )
}

pub(super) fn render(view: &Value) -> Result<String> {
    if view["enabled"] != true {
        return Ok(
            r#"<p class="text-secondary">Monitoring is off. New access events are paused.</p>"#
                .into(),
        );
    }
    let rows = view["totals"].as_array().ok_or("missing history")?;
    let step = number(&view["step"]);
    let days = if step == 86400 { 7 } else { 1 };
    let span = Span {
        start: number(&view["start"]),
        step,
        days,
    };
    let mut html = String::from(
        r#"<div class="card-header d-flex flex-wrap gap-2">
<h2 class="card-title" id="usage-heading">Angie · HTTP history without Management Console</h2>
<div class="ms-auto btn-group" aria-label="Time range">"#,
    );
    let mut duration = "";
    for (period, count, name) in [("day", 1, "24 hours"), ("week", 7, "7 days")] {
        let attr = if count == days {
            duration = name;
            r#" active" aria-current="page"#
        } else {
            ""
        };
        write!(
            html,
            r#"<a data-period href="/?period={period}" class="btn btn-sm{attr}">{name}</a>"#
        )?;
    }
    html.push_str(r#"</div></div><div class="card-body"><div class="row g-2">"#);
    let mut totals = [0u64; 5];
    for row in rows {
        for (i, total) in totals.iter_mut().enumerate() {
            *total = total.saturating_add(number(&row[i]));
        }
    }
    for (label, value) in [
        ("Requests", totals[0].to_string()),
        ("Received", received(totals[RECEIVED])),
        ("Sent", bytes(totals[SENT])),
        ("4xx responses", totals[1].to_string()),
        ("5xx responses", totals[2].to_string()),
    ] {
        write!(
            html,
            r#"<div class="col-6 col-md"><div class="subheader">{label}</div><div class="h2 mb-0 mt-1">{value}</div></div>"#
        )?;
    }
    html.push_str("</div>");
    if totals[REQUESTS] == 0 {
        html.push_str(r#"<div class="text-secondary mt-4 border-top pt-3">No HTTP traffic recorded for these services in this period.</div>"#)
    } else {
        html.push_str(
            r#"<div class="mt-4 d-flex flex-wrap gap-3 small" aria-hidden="true">
<span><span class="status-dot bg-blue me-1"></span>1xx–3xx</span>
<span><span class="status-dot bg-yellow me-1"></span>4xx</span>
<span><span class="status-dot bg-red me-1"></span>5xx</span></div>"#,
        );
        let requests: Vec<_> = rows.iter().map(|r| number(&r[REQUESTS])).collect();
        span.draw(
            &mut html,
            "traffic-report",
            &requests,
            false,
            |i, _| {
                format!(
                    "{} · {} received · {} sent",
                    request_counts(&rows[i]),
                    received(number(&rows[i][RECEIVED])),
                    bytes(number(&rows[i][SENT]))
                )
            },
            |i, bar| {
                let client = number(&rows[i][1]);
                let server = number(&rows[i][2]);
                let ordinary = requests[i].saturating_sub(client).saturating_sub(server);
                bar.segment(ordinary, "var(--tblr-blue)", None)?;
                bar.segment(client, "var(--tblr-yellow)", None)?;
                bar.segment(server, "var(--tblr-red)", None)
            },
        )?;
    }
    write!(
        html,
        r#"<div class="mt-3 d-flex align-items-center gap-2 justify-content-between flex-wrap">
<span class="text-secondary small">Assigned hosts and stream portals only · Excludes management and unassigned requests · {} · Includes current interval · Totals saved every minute</span>
<a class="small" href="/logs?log=access">View HTTP log</a></div></div>"#,
        if days == 1 {
            "Hourly totals"
        } else {
            "UTC calendar days"
        }
    )?;
    let mut hosts = Vec::new();
    for (scope, label) in view["names"].as_object().into_iter().flatten() {
        let Some(n) = scope.strip_prefix("hosts:") else {
            continue;
        };
        let id = record_id(n)?;
        let name = label
            .as_str()
            .unwrap_or_default()
            .trim_end_matches(&format!(" · {scope}"));
        let hue = (210.0 + (id - 1) as f64 * 137.508) % 360.;
        hosts.push((
            id,
            name,
            format!("hsl({hue:.3} 68% 47%)"),
            &view["services"][scope],
        ));
    }
    if hosts.is_empty() {
        return Ok(html);
    }
    hosts.sort_by_cached_key(|(id, name, ..)| (name.to_lowercase(), *id));
    for (key, index, heading) in [
        ("requests", REQUESTS, "HTTP history by host"),
        ("sent", SENT, "HTTP traffic by host Sent"),
        ("received", RECEIVED, "HTTP traffic by host Received"),
    ] {
        write!(
            html,
            r#"<section class="card-body border-top" aria-labelledby="host-{key}-heading">
<div class="d-flex flex-wrap gap-2 align-items-center"><h3 class="card-title mb-0" id="host-{key}-heading">Angie · {heading}</h3>
<span class="ms-auto small text-secondary">{duration}</span></div>"#
        )?;
        let mut values = vec![0u64; rows.len()];
        for (_, _, _, series) in &hosts {
            for (value, point) in values
                .iter_mut()
                .zip(series.as_array().into_iter().flatten())
            {
                *value = value.saturating_add(number(&point[index]));
            }
        }
        let traffic = index != REQUESTS;
        span.draw(
            &mut html,
            &format!("host-{key}-report"),
            &values,
            traffic,
            |_, n| {
                if traffic {
                    format!("{} {key}", bytes(n))
                } else {
                    format!("{n} requests")
                }
            },
            |i, bar| {
                for (_, name, color, series) in &hosts {
                    let point = &series[i];
                    let n = number(&point[index]);
                    if n == 0 {
                        continue;
                    }
                    let detail = if traffic {
                        format!("{} {key}", bytes(n))
                    } else {
                        request_counts(point)
                    };
                    bar.segment(n, color, Some(&format!("{name} · {detail}")))?;
                }
                Ok(())
            },
        )?;
        html.push_str("</section>");
    }
    Ok(html)
}

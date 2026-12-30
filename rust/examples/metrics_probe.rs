//! Run only inside the disposable VM, after gateway_probe, with the synthetic
//! snapshot mounted read-only and YSNP_RUST_METRICS=1. Use a private pipe or
//! redirect a mode-0600 fixture token into stdin. No token in argv or output.
use std::{
    collections::HashMap,
    io::{self, IsTerminal, Read, Write},
    net::TcpStream,
    time::Duration,
};
use ysnp::Result;

fn scrape(token: Option<&[u8]>, expected: u16) -> Result<String> {
    let timeout = Duration::from_secs(8);
    let mut conn = TcpStream::connect_timeout(&([127, 0, 0, 1], 8182).into(), timeout)?;
    conn.set_read_timeout(Some(timeout))?;
    conn.set_write_timeout(Some(timeout))?;
    conn.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n")?;
    if let Some(key) = token {
        conn.write_all(b"Authorization: Bearer ")?;
        conn.write_all(key)?;
        conn.write_all(b"\r\n")?;
    }
    conn.write_all(b"\r\n")?;
    let mut raw = Vec::new();
    const MAX: u64 = 1 << 20;
    conn.take(MAX + 1).read_to_end(&mut raw)?;
    if raw.len() > MAX as usize || token.is_some_and(|k| raw.windows(k.len()).any(|s| s == k)) {
        return Err("unacceptable metrics response".into());
    }
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut response = httparse::Response::new(&mut headers);
    let httparse::Status::Complete(offset) = response.parse(&raw)? else {
        return Err("incomplete scrape".into());
    };
    let body = &raw[offset..];
    let has = |name: &str, value: &[u8]| {
        response
            .headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case(name) && h.value == value)
    };
    if response.code != Some(expected)
        || !has("Content-Length", body.len().to_string().as_bytes())
        || !has("Cache-Control", b"no-store")
        || (expected == 403 && !body.is_empty())
        || (expected == 200 && !has("Content-Type", b"text/plain; version=0.0.4; charset=utf-8"))
    {
        return Err("unexpected metrics status, headers or body".into());
    }
    Ok(std::str::from_utf8(body)?.to_owned())
}

fn validate(text: &str) -> Result<()> {
    let mut samples = HashMap::new();
    for line in text.lines().filter(|s| !s.starts_with('#')) {
        let (key, value) = line.rsplit_once(' ').ok_or("malformed metric")?;
        let n = value.parse::<f64>()?;
        if !n.is_finite() || samples.insert(key, n).is_some() {
            return Err("duplicate or nonfinite metric".into());
        }
    }
    let get = |key: &str| {
        samples
            .get(key)
            .copied()
            .ok_or_else(|| format!("missing {key}"))
    };
    for key in ["angie_up", "angie_native_metrics_up"] {
        if get(key)? != 1.0 {
            return Err("Angie data unavailable".into());
        }
    }
    for key in [
        "angie_connections_active",
        "angie_tls_handshaked_total",
        "angie_upstream_failures_total",
        "angie_slab_pages{state=\"used\"}",
        "angie_standing_connections_active{type=\"websocket\"}",
        "angie_standing_connections_active{type=\"stream\"}",
    ] {
        if get(key)? < 0. {
            return Err("negative counter or gauge".into());
        }
    }
    for key in [
        "youshallnotpass_last_sample_timestamp_seconds",
        "angie_http_listener_requests_total",
        "angie_http_requests_total{scope=\"hosts_5\"}",
        "angie_http_wire_bytes_sent_total{scope=\"hosts_5\"}",
    ] {
        if get(key)? <= 0. {
            return Err(format!("expected fixture traffic for {key}").into());
        }
    }
    let mut traffic = 0.;
    for protocol in ["http", "https", "http2", "http3"] {
        traffic += get(&format!(
            "angie_http_protocol_requests_total{{protocol=\"{protocol}\"}}"
        ))?;
    }
    if traffic <= 0.
        || !samples
            .keys()
            .any(|s| s.starts_with("youshallnotpass_certificate_status{certificate_id=\"12\","))
    {
        return Err("missing fixture traffic or certificate status".into());
    }
    for name in ["request", "upstream"] {
        let prefix = format!("angie_{name}_duration_seconds");
        let count = get(&format!("{prefix}_count"))?;
        if count <= 0.
            || count != get(&format!("{prefix}_bucket{{le=\"+Inf\"}}"))?
            || get(&format!("{prefix}_sum"))? < 0.
        {
            return Err("inconsistent latency histogram".into());
        }
    }
    Ok(())
}

fn main() -> Result<()> {
    if std::env::args_os().len() != 1 || io::stdin().is_terminal() {
        return Err("supply the synthetic fixture token on protected stdin".into());
    }
    let mut key = Vec::new();
    io::stdin().take(131).read_to_end(&mut key)?;
    if key.last() == Some(&b'\n') {
        key.pop();
        if key.last() == Some(&b'\r') {
            key.pop();
        }
    }
    if !(32..=128).contains(&key.len())
        || !key
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(b))
    {
        return Err("invalid synthetic token input".into());
    }
    scrape(None, 403)?;
    let first = key[0];
    key[0] = if first == b'X' { b'Y' } else { b'X' };
    scrape(Some(&key), 403)?;
    key[0] = first;
    let body = scrape(Some(&key), 200);
    key.fill(0);
    validate(&body?)?;
    println!(
        "Metrics passed: missing and incorrect credentials denied, native and certificate samples verified"
    );
    Ok(())
}

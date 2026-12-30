//! Resolve only saved destination hostnames during configuration preparation.
//! No request header, path or DNS answer can supply Angie directives.
use super::{GatewayData, HashMap, IpAddr, Result, Value};
use std::net::ToSocketAddrs;

fn dns(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 253
        && !key.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && key.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn resolve(name: &str) -> Option<IpAddr> {
    (name, 0)
        .to_socket_addrs()
        .ok()?
        .map(|a| a.ip().to_canonical())
        .filter(|ip| {
            !ip.is_multicast()
                && !ip.is_unspecified()
                && !ip.is_loopback()
                && match ip {
                    IpAddr::V4(v) => !v.is_link_local() && !v.is_broadcast() && v.octets()[0] != 0,
                    IpAddr::V6(v) => !v.is_unicast_link_local(),
                }
        })
        .min()
}

fn destination(
    row: &mut Value,
    field: &str,
    tls: &str,
    cache: &mut HashMap<String, Option<IpAddr>>,
) {
    if field != "target" {
        row.as_object_mut().unwrap().remove(tls);
    }
    let Some(raw) = row[field].as_str() else {
        return;
    };
    let (source, path) = raw.split_at(raw.find('/').unwrap_or(raw.len()));
    if source.parse::<IpAddr>().is_ok() || !dns(source) {
        return;
    }
    let name = source.to_ascii_lowercase();
    let Some(ip) = *cache.entry(name.clone()).or_insert_with(|| resolve(&name)) else {
        return;
    };
    row[field] = Value::String(format!("{ip}{path}"));
    if !tls.is_empty() && (row.get(tls).is_none() || row[tls] == "") {
        row[tls] = Value::String(name);
    }
}

pub(super) fn prepare(data: &mut GatewayData) -> Result<HashMap<String, String>> {
    let mut cache = HashMap::new();
    let mut ca = HashMap::new();
    for row in &mut data.hosts {
        if row["enabled"] != true {
            continue;
        }
        if row["type"] == "proxy" {
            destination(row, "target", "upstream_tls_name", &mut cache);
            if let Some(locations) = row.get_mut("locations").and_then(Value::as_array_mut) {
                for route in locations {
                    let fields = route.as_object_mut().ok_or("invalid location")?;
                    fields.remove("ysnp_name");
                    destination(route, "target", "ysnp_name", &mut cache);
                }
            }
        }
        for mode in ["maintenance", "offline"] {
            let tls = format!("{mode}_tls_name");
            row.as_object_mut()
                .ok_or("invalid host record")?
                .remove(&tls);
            if row[format!("{mode}_action")] == "target" {
                destination(row, &format!("{mode}_target"), &tls, &mut cache);
            }
        }
        if let Some(raw) = row
            .as_object_mut()
            .ok_or("invalid host record")?
            .remove("upstream_ca_pem")
        {
            let raw = raw.as_str().ok_or("invalid private CA bundle")?;
            if !raw.trim().is_empty() {
                let name = ysnp::live_certs::ca_bundle(raw.as_bytes())
                    .map_err(|_| "invalid private CA bundle")?;
                row["upstream_ca_pem"] = Value::String(format!("/run/config/{name}"));
                ca.entry(name).or_insert_with(|| raw.to_string());
            }
        }
    }
    for row in &mut data.streams {
        if row["enabled"] == true {
            destination(row, "target", "", &mut cache);
        }
    }
    Ok(ca)
}

#[test]
fn pins_the_endpoint_and_preserves_tls_identity_and_path() {
    use serde_json::json;
    let mut cache = HashMap::from([("service.test".into(), Some("192.0.2.2".parse().unwrap()))]);
    let mut row = json!({"target":"Service.test/a","offline_target":"service.test","offline_tls_name":"spoof.test"});
    destination(&mut row, "target", "upstream_tls_name", &mut cache);
    destination(&mut row, "offline_target", "offline_tls_name", &mut cache);
    assert_eq!(row["target"], "192.0.2.2/a");
    assert_eq!(row["upstream_tls_name"], "service.test");
    assert_eq!(row["offline_tls_name"], "service.test");
    let mut other = json!({"target":"service.test","upstream_tls_name":"expected.test"});
    destination(&mut other, "target", "upstream_tls_name", &mut cache);
    assert_eq!(other["upstream_tls_name"], "expected.test");
    for invalid in [
        "",
        "1024.1",
        "1.2.3.4",
        "::1",
        "a;return",
        "bad-.test",
        "a..test",
        "a\n.example",
        "a.test:80",
        "$host",
    ] {
        assert!(!dns(invalid));
    }
}

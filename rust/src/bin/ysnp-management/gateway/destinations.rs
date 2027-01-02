//! Resolve only saved destination hostnames during configuration preparation.
//! No request header, path or DNS answer can supply Angie directives.
use super::{GatewayData, HashMap, IpAddr, Result, Value};
use std::net::ToSocketAddrs;
use ysnp::routes::{LocalAddresses, link_local, live_port};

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

// Pins are private metadata alongside the active configuration on tmpfs.
// A stream-only commit must not block on DNS for unrelated HTTP hosts, or
// move their already-validated backends. Reload and host edits resolve anew.
pub(super) const PINS: &str = ".http-addresses";
const MAX_PINS: u64 = 512 * 1024;
type Pins = std::collections::BTreeMap<String, IpAddr>;

fn valid(ip: &IpAddr) -> bool {
    !link_local(*ip)
        && !ip.is_multicast()
        && !ip.is_unspecified()
        && !ip.is_loopback()
        && match ip {
            IpAddr::V4(v) => !v.is_broadcast() && v.octets()[0] != 0,
            IpAddr::V6(v) => v.to_ipv4_mapped().is_none(),
        }
}

fn previous() -> Result<Pins> {
    use std::{
        fs::File,
        io::Read,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
        path::Path,
    };
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(Path::new(super::CONFIG).join(".previous").join(PINS))?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != 0
        || meta.gid() != 101
        || meta.nlink() != 1
        || meta.mode() & 0o7777 != 0o400
        || meta.len() > MAX_PINS
    {
        return Err("invalid upstream address table".into());
    }
    let mut raw = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_PINS).read_to_end(&mut raw)?;
    let table: Pins = serde_json::from_slice(&raw)?;
    if !table.iter().all(|(name, ip)| dns(name) && valid(ip)) {
        return Err("invalid upstream pin".into());
    }
    Ok(table)
}

fn resolve(name: &str, local: &LocalAddresses) -> Option<IpAddr> {
    (name, 0)
        .to_socket_addrs()
        .ok()?
        .map(|a| a.ip().to_canonical())
        .filter(valid)
        // Prefer a remote address if the name also resolves to this gateway.
        .min_by_key(|&ip| (local.contains(ip), ip))
}

fn destination(
    row: &mut Value,
    field: &str,
    tls: &str,
    cache: &mut HashMap<String, Option<IpAddr>>,
    local: &LocalAddresses,
) -> Result<()> {
    if field != "target" {
        row.as_object_mut().unwrap().remove(tls);
    }
    let Some(raw) = row[field].as_str() else {
        return Ok(());
    };
    let (source, path) = raw.split_at(raw.find('/').unwrap_or(raw.len()));
    if let Ok(ip) = source.parse::<IpAddr>() {
        return if link_local(ip) {
            Err("link-local HTTP destination".into())
        } else {
            Ok(())
        };
    }
    if !dns(source) {
        return Ok(());
    }
    let name = source.to_ascii_lowercase();
    let Some(ip) = *cache
        .entry(name.clone())
        .or_insert_with(|| resolve(&name, local))
    else {
        return Ok(());
    };
    if link_local(ip) {
        return Err("link-local HTTP destination".into());
    }
    // Pins from a previous configuration can now belong to this container.
    // The renderer also checks literal IPs, ACME and stream listeners.
    let port_key = match field {
        "offline_target" => "offline_port",
        "maintenance_target" => "maintenance_port",
        _ => "port",
    };
    if local.contains(ip)
        && row[port_key]
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .is_some_and(live_port)
    {
        return Err("recursive upstream destination".into());
    }
    row[field] = Value::String(format!("{ip}{path}"));
    if !tls.is_empty() && (row.get(tls).is_none() || row[tls] == "") {
        row[tls] = Value::String(name);
    }
    Ok(())
}

pub(super) fn prepare(
    data: &mut GatewayData,
    pins: &mut Vec<u8>,
) -> Result<HashMap<String, String>> {
    let saved = if std::mem::take(&mut data.stream_edit) {
        previous().unwrap_or_default()
    } else {
        Pins::new()
    };
    project(data, pins, saved)
}

fn project(
    data: &mut GatewayData,
    pins: &mut Vec<u8>,
    saved: Pins,
) -> Result<HashMap<String, String>> {
    let local = LocalAddresses::read()?;
    let reuse = !saved.is_empty();
    let mut cache = saved
        .into_iter()
        .map(|(key, value)| (key, Some(value)))
        .collect();
    let mut ca = HashMap::new();
    for row in &mut data.hosts {
        if row["enabled"] != true {
            continue;
        }
        if row["type"] == "proxy" {
            destination(row, "target", "upstream_tls_name", &mut cache, &local)?;
            if let Some(locations) = row.get_mut("locations").and_then(Value::as_array_mut) {
                for route in locations {
                    let fields = route.as_object_mut().ok_or("invalid location")?;
                    fields.remove("ysnp_name");
                    destination(route, "target", "ysnp_name", &mut cache, &local)?;
                }
            }
        }
        for mode in ["maintenance", "offline"] {
            let tls = format!("{mode}_tls_name");
            row.as_object_mut()
                .ok_or("invalid host record")?
                .remove(&tls);
            if row[format!("{mode}_action")] == "target" {
                destination(row, &format!("{mode}_target"), &tls, &mut cache, &local)?;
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
    // Only positive results from the host projection belong in this file.
    // Stream targets are always resolved when applying their listeners.
    if !cache.is_empty() {
        let addresses = cache
            .iter()
            .filter_map(|(name, addr)| addr.map(|ip| (name, ip)))
            .collect::<std::collections::BTreeMap<_, _>>();
        if !addresses.is_empty() {
            let bytes = serde_json::to_vec(&addresses)?;
            if bytes.len() as u64 <= MAX_PINS {
                *pins = bytes;
            }
        }
    }
    if reuse {
        cache.clear();
    }
    for row in &mut data.streams {
        if row["enabled"] == true {
            destination(row, "target", "", &mut cache, &local)?;
        }
    }
    Ok(ca)
}

#[test]
fn pins_the_endpoint_and_preserves_tls_identity_and_path() -> Result<()> {
    use serde_json::json;
    let local = LocalAddresses::read()?;
    let mut cache = HashMap::from([("service.test".into(), Some("192.0.2.2".parse().unwrap()))]);
    let mut row = json!({"target":"Service.test/a","offline_target":"service.test","offline_tls_name":"spoof.test"});
    destination(&mut row, "target", "upstream_tls_name", &mut cache, &local)?;
    destination(
        &mut row,
        "offline_target",
        "offline_tls_name",
        &mut cache,
        &local,
    )?;
    assert_eq!(row["target"], "192.0.2.2/a");
    assert_eq!(row["upstream_tls_name"], "service.test");
    assert_eq!(row["offline_tls_name"], "service.test");
    let mut other = json!({"target":"service.test","upstream_tls_name":"expected.test"});
    destination(
        &mut other,
        "target",
        "upstream_tls_name",
        &mut cache,
        &local,
    )?;
    assert_eq!(other["upstream_tls_name"], "expected.test");
    let mut pinned = json!({"target":"origin.test/a","port":443});
    cache.insert("origin.test".into(), Some("127.0.0.1".parse().unwrap()));
    assert!(
        destination(
            &mut pinned,
            "target",
            "upstream_tls_name",
            &mut cache,
            &local,
        )
        .is_err()
    );
    assert_eq!(pinned["target"], "origin.test/a");
    assert!(pinned.get("upstream_tls_name").is_none());
    for address in ["169.254.1.1", "::ffff:169.254.1.1", "fe80::1"] {
        cache.insert("origin.test".into(), Some(address.parse()?));
        for target in [address, "origin.test"] {
            let mut item = json!({"target":format!("{target}/assets"),"port":8080});
            assert!(
                destination(&mut item, "target", "upstream_tls_name", &mut cache, &local).is_err()
            );
        }
    }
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
    Ok(())
}

#[test]
fn stream_projection_reuses_only_validated_http_destinations() -> Result<()> {
    use serde_json::json;
    let mut data: GatewayData = serde_json::from_value(json!({
        "settings":{}, "lists":[], "locks":[], "members":[], "certificates":[], "user_lists":[],
        "hosts":[{"id":1, "type":"proxy", "enabled":true, "target":"Origin.test/assets",
            "offline_action":"target", "offline_target":"alt.test",
            "locations":[{"target":"origin.test/a"}]}],
        "streams":[{"id":7,"enabled":true,"target":"10.1.1.1"}]
    }))?;
    let saved = Pins::from([
        ("origin.test".into(), "10.0.0.7".parse()?),
        ("alt.test".into(), "2001:db8::8".parse()?),
    ]);
    let expected = serde_json::to_vec(&saved)?;
    let mut pins = Vec::new();
    project(&mut data, &mut pins, saved)?;
    assert_eq!(pins, expected);
    assert_eq!(data.hosts[0]["target"], "10.0.0.7/assets");
    assert_eq!(data.hosts[0]["locations"][0]["target"], "10.0.0.7/a");
    assert_eq!(data.hosts[0]["upstream_tls_name"], "origin.test");
    assert_eq!(data.hosts[0]["offline_target"], "2001:db8::8");
    assert_eq!(data.streams[0]["target"], "10.1.1.1");
    assert!(!ysnp::isolation::asset(PINS));
    for ip in [
        "127.0.0.1",
        "169.254.1.2",
        "::1",
        "::ffff:127.0.0.1",
        "ff02::1",
    ] {
        assert!(!valid(&ip.parse()?));
    }
    Ok(())
}

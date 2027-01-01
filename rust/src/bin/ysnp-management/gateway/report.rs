//! Explain the actual snapshot plan, not an independent authorization decision.
//! Output is restricted to fixed diagnostics, counts and validated numeric IDs.
//! In particular, never dump renderer, certificate or SQLite error messages.
use serde_json::Value;
use std::{
    collections::HashSet,
    io::{self, Write},
    net::IpAddr,
};
use ysnp::{Result, store::GatewayData};

fn id(row: &Value) -> Result<u64> {
    row["id"]
        .as_u64()
        .filter(|n| (1..=i64::MAX as u64).contains(n))
        .ok_or_else(|| "invalid snapshot service ID".into())
}
fn set(row: &Value, key: &str) -> bool {
    match row.get(key) {
        None | Some(Value::Null) => false,
        Some(Value::String(s)) => !s.trim().is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        _ => true,
    }
}
fn numeric(row: &Value, path: bool) -> bool {
    row["target"].as_str().is_some_and(|s| {
        let target = if path {
            s.split('/').next().unwrap_or("")
        } else {
            s
        };
        target.parse::<IpAddr>().is_ok()
    })
}

// Only invoked after the route compiler rejected this host. A certificate
// assignment is not by itself a reason to reject a route.
fn host_issue(settings: &Value, row: &Value, reason: &str) -> &'static str {
    if matches!(
        reason,
        "invalid certificate assignment" | "missing TLS listener"
    ) {
        return "certificate unavailable or invalid";
    }
    if row["migration_blocked"] == true {
        return "import requires review";
    }
    if row.get("login").is_some_and(|v| {
        v != "none" && v != "basic" && v != "gui" && v != "gui_totp" && v != "totp"
    }) {
        return "unsupported login method";
    }
    if row["login"] == "totp"
        && row["totp_keys"].as_array().is_none_or(|keys| {
            keys.is_empty()
                || keys.len() > ysnp::basic::MAX_HOST_KEYS
                || !keys.iter().any(|k| k["ysnp_totp_plain"].is_string())
        })
    {
        return "missing or invalid TOTP keys";
    }
    if set(settings, "advanced_http") || set(settings, "trusted_proxies") {
        return "global directives or trusted proxies require review";
    }
    if set(row, "advanced") || set(row, "locations") {
        return "custom directives or locations require review";
    }
    for (field, message) in [
        ("cloudflare_only", "Cloudflare policy needs a live feed"),
        ("cache", "response caching unavailable"),
    ] {
        if row[field] == true {
            return message;
        }
    }
    match reason {
        "wildcard authentication unavailable" => {
            "wildcards require anonymous access without authorization forwarding"
        }
        "invalid wildcard hostname" => "invalid wildcard hostname",
        "unsupported host type" => "unsupported host type",
        "invalid hostname or unsupported source folder"
        | "invalid hostname count"
        | "duplicate hostname"
        | "hostnames required"
        | "invalid hostname" => "invalid hostname or unsupported source folder",
        "invalid or recursive HTTP-01 destination"
        | "HTTP-01 passthrough requires a proxy destination" => {
            "invalid HTTP-01 passthrough destination"
        }
        "invalid or recursive destination"
        | "unsupported upstream path"
        | "invalid port or status"
        | "positive number required" => "invalid or reserved destination, port or path",
        "unsupported upstream protocol" => "unsupported upstream protocol or scheme",
        "explicit upstream TLS policy required" => {
            "review upstream TLS verification and exception flags"
        }
        "expected DNS name required" => "expected certificate DNS name required",
        "invalid upstream CA file" => "invalid private upstream CA",
        "invalid upstream keepalive settings" => {
            "keepalive requires plain HTTP/1.1 with proxy redirects and authorization forwarding disabled"
        }
        "invalid host tuning" | "unsupported proxy tuning" | "invalid tuning switch" => {
            "invalid or unsupported proxy tuning"
        }
        "invalid custom HTML" => "empty or oversized custom HTML",
        "invalid error page mode"
        | "invalid availability action"
        | "maintenance requires proxy" => "invalid error or maintenance page settings",
        "invalid alternative destination" => {
            "invalid or recursive alternative destination, or missing TLS name"
        }
        "unsupported redirect"
        | "missing redirect scheme"
        | "invalid redirect scheme"
        | "invalid redirect address"
        | "invalid redirect port"
        | "invalid redirect path" => "invalid redirect or unsupported redirect settings",
        "unsupported sign-in or invalid membership assignment"
        | "unsupported host or policy configuration" => {
            "unsupported sign-in or membership settings"
        }
        "invalid login delay" => "invalid login delay",
        _ if row["type"] == "proxy" && !numeric(row, true) => {
            "invalid or unresolved upstream address"
        }
        _ if set(row, "certificate_id") => "certificate unavailable or invalid",
        _ if row["login"] == "basic" => "check Basic membership and network policy",
        _ => "unsupported settings or invalid network policy",
    }
}
fn stream_issue(row: &Value, failed: bool) -> &'static str {
    if row["migration_blocked"] == true {
        return "import requires review";
    }
    if row.get("login").is_none_or(|v| !v.is_string()) {
        return "missing or invalid login setting";
    }
    if row["login"] != "none" {
        return "browser grants required even for login exceptions";
    }
    if row["stream_tls"] == true {
        return "stream TLS termination unavailable";
    }
    if ["default_rule", "conflict"]
        .iter()
        .any(|key| row.get(*key).is_some_and(|v| v != "allow" && v != "deny"))
    {
        return "invalid default or conflict rule";
    }
    if row["tcp"] != true && row["udp"] != true {
        return "TCP or UDP must be selected";
    }
    if row["cloudflare_only"] == true {
        return "Cloudflare policy unavailable";
    }
    if !numeric(row, false) {
        return "invalid or unresolved stream destination";
    }
    if failed {
        return "stream plan blocked";
    }
    "unsupported listener, destination or network policy"
}
fn plan_issue(reason: &str) -> &'static str {
    match reason {
        "invalid wildcard hostname" => "invalid wildcard hostname",
        "overlapping snapshot hostnames" => "overlapping hostnames, including disabled hosts",
        "route limit exceeded" => "route or configuration size limit exceeded",
        "upstream keepalive pool limit exceeded" => "more than 64 keepalive pools",
        "duplicate host id" => "duplicate host ID",
        "duplicate stream id" => "duplicate stream ID",
        "stream listener conflict" => "duplicate stream listener",
        "stream relay loop" => "stream relay loop",
        "invalid stream interval" => "invalid permission check interval",
        "invalid stream limit" => "invalid connection limit",
        "too many stream listeners" => "stream listener limit exceeded",
        _ => "invalid or unsupported snapshot configuration",
    }
}

fn write_report(data: &GatewayData, out: &mut impl Write) -> Result<()> {
    // The full planner can log omitted IDs. Reject malformed IDs before
    // invoking it, including on disabled records in mixed snapshots.
    for row in data.hosts.iter().chain(&data.streams) {
        id(row)?;
    }
    writeln!(
        out,
        "Compatibility report for private loopback tests only. Production cutover is blocked."
    )?;
    let hosts = super::plan(Some(data));
    if let Err(e) = &hosts {
        writeln!(out, "Host plan blocked: {}", plan_issue(&e.to_string()))?;
    }
    // prepare() validates each assigned keypair against every name sharing it.
    // A single invalid assignment prevents installation of the entire plan.
    let mut invalid = HashSet::new();
    if let Ok(plan) = &hosts {
        for (&number, names) in &plan.certificates {
            if super::certificate(data, number, names).is_err() {
                invalid.insert(number);
            }
        }
    }
    if !invalid.is_empty() {
        writeln!(out, "Host plan blocked: certificate unavailable or invalid")?;
    }
    let mut active = 0;
    let mut eligible = 0;
    for row in data.hosts.iter().filter(|v| v["enabled"] == true) {
        let number = id(row)?;
        active += 1;
        if hosts
            .as_ref()
            .is_ok_and(|plan| plan.hosts.contains_key(&format!("/hosts/{number}")))
        {
            if invalid.is_empty() {
                eligible += 1;
                writeln!(out, "Host #{number} included in loopback plan")?;
                if row["maintenance_enabled"] == true {
                    writeln!(
                        out,
                        "Host #{number} maintenance mode bypasses the primary application"
                    )?;
                } else if row["scheme"] == "https"
                    && row["upstream_verify"] == false
                    && row["upstream_insecure"] == true
                {
                    writeln!(
                        out,
                        "Host #{number} warning: upstream certificate verification is disabled"
                    )?;
                }
            } else if row["certificate_id"]
                .as_u64()
                .is_some_and(|id| invalid.contains(&id))
            {
                writeln!(
                    out,
                    "Host #{number} excluded: certificate unavailable or invalid"
                )?;
            } else {
                writeln!(out, "Host #{number} excluded: host plan blocked")?;
            }
            continue;
        }
        let reason = match super::compile(data, row) {
            Ok(_) => "host plan blocked",
            Err(e) => host_issue(&data.settings, row, &e.to_string()),
        };
        writeln!(out, "Host #{number} excluded: {reason}")?;
    }
    writeln!(
        out,
        "Hosts included: {eligible}/{active} active, {} inactive",
        data.hosts.len() - active
    )?;
    drop(hosts);
    let streams = super::streams::supported(data);
    if let Err(e) = &streams {
        writeln!(out, "Stream plan blocked: {}", plan_issue(&e.to_string()))?;
    }
    let mut active = 0;
    let mut eligible = 0;
    for row in data.streams.iter().filter(|v| v["enabled"] == true) {
        let number = id(row)?;
        active += 1;
        if streams
            .as_ref()
            .is_ok_and(|supported| supported.contains(&number))
        {
            eligible += 1;
            writeln!(out, "Stream #{number} included in loopback plan")?;
        } else {
            writeln!(
                out,
                "Stream #{number} excluded: {}",
                stream_issue(row, streams.is_err())
            )?;
        }
    }
    writeln!(
        out,
        "Streams included: {eligible}/{active} active, {} inactive",
        data.streams.len() - active
    )?;
    writeln!(
        out,
        "This snapshot check does not test sockets, upstream reachability or credentials."
    )?;
    writeln!(
        out,
        "Remaining migration work includes public routing, full multi-factor sign-in and stream grants, certificate issuance and renewal, DNS providers, full monitoring coverage, backups and restore."
    )?;
    Ok(())
}

pub(super) fn show(data: &GatewayData) -> Result<()> {
    write_report(data, &mut io::stdout().lock())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn sample() -> GatewayData {
        GatewayData {
            stream_edit: false,
            filters: vec![],
            settings: json!({}),
            hosts: vec![
                json!({"id":11,"enabled":true,"domains":["private.test"],"type":"proxy","target":"127.0.0.1","scheme":"http","port":20003}),
                json!({"id":12,"enabled":true,"domains":["internal.test"],"type":"proxy","target":"secret.service!","port":81}),
                json!({"id":13,"enabled":true,"domains":["login.test"],"login":"totp","totp_keys":["SECRET"]}),
                json!({"id":14,"enabled":false,"domains":["disabled.test"]}),
            ],
            streams: vec![
                json!({"id":21,"enabled":true,"login":"none","target":"127.0.0.1","port":20001,"tcp":true,"incoming_port":20011,"default_rule":"deny","allow_ids":[1]}),
                json!({"id":22,"enabled":true,"incoming_port":20012,"tcp":true,"login":"gui","auth_domain":"SECRET"}),
            ],
            lists: vec![json!({"id":1,"type":"ip","name":"SECRET","entries":["127.0.0.1"]})],
            locks: vec![],
            members: vec![],
            user_lists: vec![],
            certificates: vec![],
        }
    }
    #[test]
    fn report_counts_planned_routes_without_exposing_values() -> Result<()> {
        let mut output = Vec::new();
        write_report(&sample(), &mut output)?;
        let text = String::from_utf8(output)?;
        for required in [
            "Production cutover is blocked",
            "Host #11 included",
            "Host #12 excluded: invalid or unresolved upstream address",
            "Host #13 excluded: missing or invalid TOTP keys",
            "Hosts included: 1/3 active, 1 inactive",
            "Stream #21 included",
            "Stream #22 excluded: browser grants",
            "Streams included: 1/2 active",
        ] {
            assert!(text.contains(required), "{required}");
        }
        for hidden in [
            "SECRET",
            "secret.service",
            "127.0.0.1",
            ".test",
            "Host #14",
            "20001",
            "20011",
        ] {
            assert!(!text.contains(hidden));
        }
        Ok(())
    }
    #[test]
    fn static_deny_lists_are_supported_but_network_exceptions_still_need_browser_grants()
    -> Result<()> {
        let mut data = sample();
        data.streams[0]["default_rule"] = json!("allow");
        data.streams[0]["allow_ids"] = json!([]);
        data.streams[0]["deny_ids"] = json!([1]);
        data.streams[1]["bypass_ids"] = json!([1]);
        let mut output = Vec::new();
        write_report(&data, &mut output)?;
        let text = String::from_utf8(output)?;
        assert!(text.contains("Stream #21 included"));
        assert!(
            text.contains("Stream #22 excluded: browser grants required even for login exceptions")
        );
        assert!(text.contains("Streams included: 1/2 active"));
        Ok(())
    }
    #[test]
    fn global_errors_never_mark_individually_supported_rows_included() -> Result<()> {
        let mut data = sample();
        data.hosts[3]["domains"] = json!(["private.test"]);
        data.streams[1]["incoming_port"] = json!(20011);
        let mut output = Vec::new();
        write_report(&data, &mut output)?;
        let text = String::from_utf8(output)?;
        assert!(text.contains("overlapping hostnames"));
        assert!(text.contains("Hosts included: 0/3"));
        assert!(text.contains("Streams included: 0/2"));
        assert!(text.contains("Stream #21 excluded: stream plan blocked"));
        Ok(())
    }
    #[test]
    fn missing_assigned_certificate_blocks_otherwise_eligible_hosts() -> Result<()> {
        let mut data = sample();
        data.hosts[0]["certificate_id"] = json!(901);
        data.hosts[1]["target"] = json!("127.0.0.1");
        data.hosts[1]["port"] = json!(20003);
        data.hosts[1]["scheme"] = json!("http");
        let mut output = Vec::new();
        write_report(&data, &mut output)?;
        let text = String::from_utf8(output)?;
        assert!(text.contains("Host #11 excluded: certificate unavailable or invalid"));
        assert!(text.contains("Host #12 excluded: host plan blocked"));
        assert!(text.contains("Hosts included: 0/3"));
        assert!(!text.contains("901"));
        Ok(())
    }
    #[test]
    fn malformed_ids_and_unknown_errors_stay_private() {
        for value in [json!("SECRET"), json!(0), json!(-1), Value::Null] {
            let mut data = sample();
            data.hosts[2]["id"] = value;
            let mut output = Vec::new();
            assert!(write_report(&data, &mut output).is_err());
            assert!(output.is_empty());
        }
        let issue = host_issue(&json!({}), &json!({"certificate_id":19}), "SECRET");
        assert_eq!(issue, "certificate unavailable or invalid");
        assert!(!plan_issue("SECRET").contains("SECRET"));
        assert!(!host_issue(&json!({}), &json!({}), "SECRET").contains("SECRET"));
    }
}

//! Fast decisions run inside the same private auth_request as the gateway.
//! The parent keeps its normal access phase, error pages, limits and filters.
use crate::{
    Result,
    access::{Decision, NetworkPolicy, PolicyCompiler, Range},
    feeds, logbook,
    store::GatewayData,
};
use serde_json::Value;
use std::{collections::BTreeMap, fmt::Write, net::IpAddr};

const MAX_MAP_BYTES: usize = 512 * 1024;
const MAX_PREFIXES: usize = 4096;
const MAX_SOURCES: usize = 8;

// A missing DNS match is unknown, never evidence that a deny list is clear.
// Only an exact, unexpired positive match may replace the gateway lookup.
const COMMON: &str = r#"
map "$ysnp_mixed_cookie$http_x_forwarded_for$http_x_real_ip$http_cf_connecting_ip" $ysnp_direct_peer {
    default 0;
    "" 1;
}
map $ysnp_net_result $ysnp_check_reason {
    volatile;
    "" $upstream_http_x_gate_block;
    pass "";
    default $ysnp_net_result;
}
map $ysnp_net_result $ysnp_check_status {
    volatile;
    "" $upstream_status;
    pass 204;
    default 403;
}
"#;

pub(super) struct Maps<'a> {
    compiler: PolicyCompiler<'a>,
    settings: &'a Value,
    variables: BTreeMap<String, String>,
    config: String,
    prefixes: usize,
    dns: bool,
}

impl<'a> Maps<'a> {
    pub fn new(data: &'a GatewayData) -> Result<Self> {
        Ok(Self {
            compiler: PolicyCompiler::new(&data.settings, &data.lists, &data.locks, true)?,
            settings: &data.settings,
            variables: BTreeMap::new(),
            config: String::new(),
            prefixes: 0,
            dns: false,
        })
    }

    fn variable(&mut self, definition: String, prefixes: usize) -> Option<String> {
        if let Some(name) = self.variables.get(&definition) {
            return Some(name.clone());
        }
        if self.config.len() + definition.len() + 32 > MAX_MAP_BYTES
            || self.prefixes + prefixes > MAX_PREFIXES
            || self.variables.len() >= 256
        {
            return None;
        }
        let name = format!("$ysnp_net_{}", self.variables.len());
        self.config += &definition.replace('@', &name);
        self.variables.insert(definition, name.clone());
        self.prefixes += prefixes;
        Some(name)
    }

    fn geo(&mut self, ranges: &[Range], missing: &str) -> Option<String> {
        if ranges.is_empty() {
            return Some(missing.into());
        }
        let mut geo = format!("geo @ {{\ndefault {missing};\n");
        let mut count = 0;
        for &range in ranges {
            let ok = prefixes(range, |ip, prefix| {
                count += 1;
                if count > MAX_PREFIXES {
                    return false;
                }
                writeln!(geo, "{ip}/{prefix} 1;").unwrap();
                true
            });
            if !ok {
                return None;
            }
        }
        geo += "}\n";
        self.variable(geo, count)
    }

    fn check(&mut self, net: NetworkPolicy<'_>) -> Option<String> {
        let mut local = String::new();
        let mut inputs = String::from("$ysnp_direct_peer");
        let mut guarded = false;
        for (i, set) in net.sets.iter().enumerate() {
            let keys = &set.names;
            let value = self.geo(&set.ranges, if keys.is_empty() { "0" } else { "x" })?;
            // Separate variable names from following literal digits.
            inputs.push(':');
            if keys.is_empty() {
                inputs += &value;
            } else {
                self.dns = true;
                let dest = format!("$ysnp_match_{i}");
                inputs += &dest;
                writeln!(local, "set {dest} {value};").unwrap();
                for key in keys {
                    let token = feeds::native_dns_id(self.settings, key).ok()?;
                    let path = format!("/run/acl/{token}");
                    let required = net.requires_freshness(key);
                    if required {
                        if !guarded {
                            guarded = true;
                            local += "set $ysnp_sources_ok 1;\n";
                        }
                        local += "set $ysnp_fresh 0;\n";
                    } else {
                        writeln!(local, "set $ysnp_fresh {dest};").unwrap();
                    }
                    for slot in ["fine", "coarse"] {
                        writeln!(
                            local,
                            "if (-f {path}/{slot}-$ysnp_{slot}) {{ set $ysnp_fresh 1; }}"
                        )
                        .unwrap();
                    }
                    if required {
                        local += "if ($ysnp_fresh = 0) { set $ysnp_sources_ok 0; }\n";
                    }
                    writeln!(
                        local,
                        "if (-f {path}/ip-$remote_addr) {{ set {dest} $ysnp_fresh; }}"
                    )
                    .unwrap();
                }
            }
        }
        let mut map = format!("map \"{inputs}\" @ {{\nvolatile;\ndefault \"\";\n");
        for bits in 0..8 {
            let (g, a, d) = (bits >> 2, (bits >> 1) & 1, bits & 1);
            let decision = net.decide(g != 0, a != 0, d != 0);
            let result = match decision {
                Decision::Allow => "pass",
                Decision::Deny(_) => logbook::reason(decision),
                Decision::Login => return None,
            };
            if result.is_empty() {
                return None;
            }
            writeln!(map, "1:{g}:{a}:{d} {result};").unwrap();
        }
        map += "}\n";
        let result = self.variable(map, 0)?;
        writeln!(local, "set $ysnp_net_result {result};").unwrap();
        if guarded {
            local += "if ($ysnp_sources_ok = 0) { set $ysnp_net_result \"\"; }\n";
        }
        local += "if ($ysnp_net_result = pass) { return 204; }\nif ($ysnp_net_result) { return 403 'Blocked'; }\n";
        Some(local)
    }

    pub fn for_route(&mut self, policy: &Value, scope: &str) -> Result<String> {
        let policy = self.compiler.policy(Some(policy), scope)?;
        Ok(policy
            .network_policy(MAX_SOURCES)
            .and_then(|n| self.check(n))
            .unwrap_or_default())
    }

    pub fn config(self) -> String {
        if self.config.is_empty() {
            return String::new();
        }
        let mut maps = String::from(COMMON);
        if self.dns {
            maps += feeds::DNS_CLOCK;
        }
        maps + &self.config
    }
}

// Split an inclusive interval into aligned prefixes, including /0 and the
// last IPv6 address. Angie's "geo ranges" mode supports only IPv4.
fn prefixes(range: Range, mut emit: impl FnMut(IpAddr, u32) -> bool) -> bool {
    let (mut first, last, width) = match range {
        Range(IpAddr::V4(a), IpAddr::V4(b)) => {
            (u128::from(a.to_bits()), u128::from(b.to_bits()), 32)
        }
        Range(IpAddr::V6(a), IpAddr::V6(b)) => (a.to_bits(), b.to_bits(), 128),
        _ => return false,
    };
    loop {
        let remaining = (last - first).checked_add(1).map_or(128, |n| n.ilog2());
        // A geo default already occupies both /0 entries. Cover a whole
        // address family with two /1s, leaving the other default intact.
        let bits = first.trailing_zeros().min(remaining).min(width - 1);
        let ip = if width == 32 {
            IpAddr::V4((first as u32).into())
        } else {
            IpAddr::V6(first.into())
        };
        if !emit(ip, width - bits) {
            return false;
        }
        let Some(next) = 1u128
            .checked_shl(bits)
            .and_then(|step| first.checked_add(step))
        else {
            break;
        };
        if next > last {
            break;
        }
        first = next;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        access::{Policy, Ranges},
        routes::live,
    };
    use serde_json::json;

    fn fixture() -> GatewayData {
        serde_json::from_value(json!({
            "settings":{"ysnp_ipv6":false,"global_ids":[3]},
            "hosts":[{"id":7,"type":"proxy","domains":["proxy.test"], "login":"none","target":"192.0.2.90","port":8080,
                "allow_ids":[4],"deny_ids":[2],"default_rule":"deny","certificate_id":2,"force_ssl":true}],
            "lists":[{"id":1,"name":"allow","type":"mixed","entries":["192.0.2.1-192.0.2.5","2001:db8::/32"]},
                {"id":2,"name":"deny","type":"ip","entries":["192.0.2.4","192.0.2.20"]},
                {"id":3,"name":"global","type":"network","entries":["192.0.2.5/32"]},
                {"id":4,"name":"combined","type":"combined","list_ids":[1,5]},
                {"id":5,"name":"paused","type":"ip","enabled":false,"entries":["192.0.2.88"]}],
            "streams":[],"locks":[],"members":[],"user_lists":[],"certificates":[]
        })).unwrap()
    }

    #[test]
    fn exact_prefix_cover_in_both_families() -> Result<()> {
        for rule in [
            "0.0.0.0/0",
            "::/0",
            "10.0.1.13-10.0.3.8",
            "255.255.255.255",
            "::ffff:192.0.2.8",
            "2001:db8::7-2001:db8:0:1::a",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ] {
            let range = Range::parse(rule)?;
            let mut list = Vec::new();
            assert!(prefixes(range, |ip, len| {
                assert!(len > 0);
                list.push(format!("{ip}/{len}"));
                true
            }));
            assert!(Ranges::new(list.iter().map(String::as_str))?.0 == [range]);
        }
        Ok(())
    }

    #[test]
    fn all_native_combinations_follow_the_policy_and_log_reason() -> Result<()> {
        let mut data = fixture();
        for default in ["allow", "deny"] {
            for conflict in ["allow", "deny"] {
                let row = &mut data.hosts[0];
                row["default_rule"] = json!(default);
                row["conflict"] = json!(conflict);
                let policy =
                    Policy::current(&data.settings, Some(row), "hosts:7", &data.lists, &[])?;
                let net = policy.network_policy(MAX_SOURCES).unwrap();
                let config = live::render(&data, false)?.config;
                assert!(config.contains("auth_request_set $ysnp_reason $ysnp_check_reason;"));
                assert!(config.contains("auth_request_set $ysnp_auth_status $ysnp_check_status;"));
                assert!(config.contains("192.0.2.2/31 1;"));
                assert!(!config.contains("192.0.2.88"));
                for ip in [
                    "192.0.2.1",
                    "192.0.2.4",
                    "192.0.2.5",
                    "192.0.2.20",
                    "192.0.2.88",
                    "::ffff:192.0.2.4",
                    "2001:db8::2",
                    "::1",
                ] {
                    let ip = crate::access::address(ip)?;
                    let [g, a, d] = net
                        .sets
                        .each_ref()
                        .map(|set| set.ranges.iter().any(|r| r.0 <= ip && ip <= r.1));
                    assert!([g, a, d].iter().filter(|v| **v).count() <= 1);
                    let decision = policy.authorize_ip(ip, None, None, None, 1)?.decision;
                    let result = if decision == Decision::Allow {
                        "pass"
                    } else {
                        logbook::reason(decision)
                    };
                    assert_eq!(decision, net.decide(g, a, d));
                    assert!(
                        config
                            .contains(&format!("1:{}:{}:{} {result};", g as u8, a as u8, d as u8))
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn overlapping_lists_are_cleaned_per_host_without_changing_shared_records() -> Result<()> {
        let mut data = fixture();
        data.lists[0]["entries"] = json!([
            "192.0.2.0/28",
            "192.0.2.1",
            "::ffff:192.0.2.1",
            "192.0.2.12-192.0.2.20",
            "2001:db8::/124",
            "2001:db8::7",
            "2001:db8::f-2001:db8::1f"
        ]);
        data.lists[1]["type"] = json!("network");
        data.lists[1]["entries"] = json!(["192.0.2.4-192.0.2.12", "2001:db8::8/125"]);
        data.lists[2]["entries"] = json!(["192.0.2.7-192.0.2.8", "2001:db8::c"]);
        data.lists
            .push(json!({"id":6,"type":"network","name":"extra","entries":[
            "192.0.2.8/29","192.0.2.20-192.0.2.25","2001:db8::8/125"]}));
        data.hosts[0]["allow_ids"] = json!([4, 6]);
        let mut other = data.hosts[0].clone();
        other["id"] = json!(8);
        other["domains"] = json!(["second.test"]);
        other["conflict"] = json!("allow");
        data.hosts.push(other);
        let original = data.lists.clone();
        let compiler = PolicyCompiler::new(&data.settings, &data.lists, &[], true)?;
        for row in &data.hosts {
            let policy = compiler.policy(Some(row), &format!("hosts:{}", row["id"]))?;
            let net = policy.network_policy(MAX_SOURCES).unwrap();
            for n in 0..=40 {
                for address in [format!("192.0.2.{n}"), format!("2001:db8::{n:x}")] {
                    let ip = address.parse()?;
                    let [g, a, d] = net
                        .sets
                        .each_ref()
                        .map(|set| set.ranges.iter().any(|r| r.0 <= ip && ip <= r.1));
                    assert!([g, a, d].into_iter().filter(|v| *v).count() <= 1);
                    assert_eq!(net.decide(g, a, d), policy.check_ip(ip, 1));
                    if address == "192.0.2.4" {
                        assert_eq!(a, row["conflict"] == "allow");
                        assert_eq!(d, !a);
                    }
                }
            }
        }
        let config = live::render(&data, false)?.config;
        assert_eq!(config.matches("set $ysnp_net_result ").count(), 2);
        assert_eq!(data.lists, original);
        Ok(())
    }

    #[test]
    fn repeated_dns_names_count_once_per_route_and_keep_the_winning_role() -> Result<()> {
        let mut data = fixture();
        data.lists[0]["entries"] = json!(vec!["Office.Example.org"; 20]);
        data.lists[1]["type"] = json!("dns");
        data.lists[1]["entries"] = json!(["office.example.org"]);
        for (conflict, index) in [("deny", 2), ("allow", 1)] {
            data.hosts[0]["conflict"] = json!(conflict);
            let config = live::render(&data, false)?.config;
            assert_eq!(config.matches("/ip-$remote_addr").count(), 1);
            assert!(config.contains(&format!("set $ysnp_match_{index} x;")));
            assert_eq!(
                config.contains("if ($ysnp_sources_ok = 0)"),
                conflict == "allow"
            );
        }
        data.lists[2]["type"] = json!("dns");
        data.lists[2]["entries"] = json!(["office.example.org"]);
        let config = live::render(&data, false)?.config;
        assert_eq!(config.matches("/ip-$remote_addr").count(), 1);
        assert!(config.contains("set $ysnp_match_0 x;"));
        Ok(())
    }

    #[test]
    fn unsafe_or_unsupported_scopes_stay_on_the_gateway() -> Result<()> {
        let data = fixture();
        let fallback = |d: &GatewayData| -> Result<()> {
            let conf = live::render(d, false)?.config;
            assert!(!conf.contains("set $ysnp_net_result "));
            assert!(conf.contains("checks.sock:/hosts/7;"));
            Ok(())
        };
        let mut d = fixture();
        for target in ["global", "hosts:7"] {
            for kind in ["soft", "hard", "white"] {
                d.locks = vec![
                    json!({"scope":target,"type":kind,"rule":"192.0.2.1","expires_at":1999999999}),
                ];
                fallback(&d)?;
            }
        }
        d.locks = vec![json!({"scope":"hosts:8","type":"hard","rule":"192.0.2.1"})];
        assert!(
            live::render(&d, false)?
                .config
                .contains("set $ysnp_net_result ")
        );
        for trust in ["10.0.0.0/8", "trusted.test"] {
            let mut d = fixture();
            d.settings["trusted_proxies"] = json!([trust]);
            fallback(&d)?;
        }
        for login in ["basic", "gui", "gui_totp", "totp"] {
            let mut d = fixture();
            d.hosts[0]["login"] = json!(login);
            fallback(&d)?;
        }
        let mut d = fixture();
        d.hosts[0]["cloudflare_only"] = json!(true);
        fallback(&d)?;
        d = fixture();
        d.lists[0] = json!({"id":1,"name":"country","type":"country","entries":["AT"]});
        fallback(&d)?;
        d = fixture();
        d.lists[0]["entries"] = json!(["bad address!"]);
        assert!(live::render(&d, false).is_err());
        d = fixture();
        d.lists[0]["entries"] = json!(
            (0..=MAX_PREFIXES)
                .map(|i| format!("2001:db8::{:x}", 2 * i))
                .collect::<Vec<_>>()
        );
        fallback(&d)?;
        assert!(!live::previous_gateway_config(&data)?.contains("set $ysnp_net_result "));
        Ok(())
    }

    #[test]
    fn shared_maps_keep_filtered_paths_and_activation_in_sync() -> Result<()> {
        let mut data = fixture();
        data.hosts[0]["filter_ids"] = json!([20]);
        data.filters = vec![
            json!({"id":20,"name":"paths","filter_epoch":"0123456789abcdef",
            "filter_default":"allow","filter_rules":[{"action":"deny","case_sensitive":false,"pattern":"*.php"}]}),
        ];
        let before = live::render(&data, false)?.config;
        let mut other = data.hosts[0].clone();
        other["id"] = json!(8);
        other["domains"] = json!(["other.test"]);
        data.hosts.push(other);
        let both = live::render(&data, false)?.config;
        assert_eq!(
            before.matches("geo $ysnp_net_").count(),
            both.matches("geo $ysnp_net_").count()
        );
        assert_eq!(both.matches("set $ysnp_net_result ").count(), 2);
        assert_eq!(
            both.matches("location = /_nrg/filter/0 {\ninternal;\nauth_request /_nrg/check/0;")
                .count(),
            2
        );
        assert_eq!(
            both.matches("auth_request_set $ysnp_reason $ysnp_check_reason;")
                .count(),
            4
        );
        // A static change must trigger normal Angie activation. With a lock
        // the affected scope must immediately lose its local decision.
        data.lists[1]["entries"] = json!(["192.0.2.19"]);
        let changed = live::render(&data, false)?.config;
        assert_ne!(changed, both);
        assert!(changed.contains("192.0.2.19/32 1;"));
        data.locks = vec![json!({"scope":"hosts:8","type":"hard","rule":"192.0.2.1"})];
        let locked = live::render(&data, false)?.config;
        assert_eq!(locked.matches("set $ysnp_net_result ").count(), 1);
        assert!(locked.contains("checks.sock:/hosts/8;"));
        Ok(())
    }

    #[test]
    fn own_location_and_dns_proofs_do_not_change_login_or_upgrade_checks() -> Result<()> {
        let mut data = fixture();
        data.lists[0]["entries"] = json!(["home.example.org", "203.0.113.1"]);
        data.hosts[0]["locations"] = json!([{"path":"/private","target":"192.0.2.90","port":8080,
            "access":{"login":"basic","user_list_ids":[99]}}]);
        let raw = live::render(&data, false)?.config;
        let token = feeds::native_dns_id(&data.settings, "dns:home.example.org")?;
        assert!(raw.contains(&format!("/run/acl/{token}/ip-$remote_addr")));
        assert!(raw.contains("default x;"));
        assert!(!raw.contains("home.example.org"));
        assert_eq!(raw.matches("set $ysnp_net_result ").count(), 1);
        assert!(raw.contains("checks.sock:/hosts/7/1;"));
        assert!(raw.contains("proxy_set_header X-Gate-Redirect 1;"));
        assert!(raw.contains("proxy_set_header X-Gate-Cookie $ysnp_mixed_cookie;"));
        assert!(raw.contains("auth_request_set $ysnp_cookie $ysnp_clean_cookie;"));
        assert!(raw.contains("limit_req zone=ysnp_requests"));
        assert!(raw.contains("if ($ssl_server_name != $host)"));
        Ok(())
    }
}

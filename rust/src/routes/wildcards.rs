//! Reserve names before filtering inactive and unsupported records. A
//! wildcard must never recover a deliberately omitted host or sign-in page.
use crate::Result;
use serde_json::Value;
use std::{
    collections::{BTreeSet, HashSet},
    fmt::Write,
};

fn authority(raw: &str) -> String {
    raw.split('/')
        .next()
        .unwrap_or("")
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

pub fn check_overlap(hosts: &[Value], streams: &[Value], settings: &Value) -> Result<()> {
    let mut names = HashSet::new();
    let mut suffixes = HashSet::new();
    for row in hosts {
        let mut own = HashSet::new();
        for raw in row["domains"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            let base = authority(raw);
            if let Some(suffix) = base.strip_prefix("*.") {
                if !suffix.contains('.') || super::name(&base, true).is_err() {
                    return Err("invalid wildcard hostname".into());
                }
                suffixes.insert(suffix.to_owned());
            } else if base.contains('*') {
                return Err("invalid wildcard hostname".into());
            }
            if own.insert(base.clone()) && !names.insert(base) {
                return Err("overlapping snapshot hostnames".into());
            }
        }
    }
    if suffixes.is_empty() {
        return Ok(());
    }
    // Check complete DNS labels, including nested wildcard suffixes. The
    // apex itself is not a match. Avoid quadratic pairwise comparisons.
    for raw in streams
        .iter()
        .map(|s| &s["auth_domain"])
        .chain([&settings["management_domain"]])
    {
        if let Some(raw) = raw.as_str().filter(|s| !s.is_empty()) {
            let base = authority(raw);
            if suffixes.contains(base.strip_prefix("*.").unwrap_or("")) {
                return Err("overlapping snapshot hostnames".into());
            }
            names.insert(base);
        }
    }
    for name in names {
        let base = name.strip_prefix("*.").unwrap_or(&name);
        for (i, _) in base.match_indices('.') {
            if suffixes.contains(&base[i + 1..]) {
                return Err("overlapping snapshot hostnames".into());
            }
        }
    }
    Ok(())
}

#[derive(Default)]
pub(super) struct Guard {
    pub(super) map: String,
    pub(super) common: String,
    pub(super) tls: &'static str,
}

pub(super) fn guard(host: &Value, id: i64, names: &BTreeSet<String>) -> Result<Guard> {
    guard_for(host, id, names, false)
}
pub(super) fn guard_for(
    host: &Value,
    id: i64,
    names: &BTreeSet<String>,
    live: bool,
) -> Result<Guard> {
    if !names.iter().any(|s| s.starts_with("*.")) {
        return Ok(Guard::default());
    }
    if !live
        && (super::field(host, "login", "none")? != "none"
            || super::flag(host, "forward_auth", false)?)
    {
        return Err("wildcard authentication unavailable".into());
    }
    // Angie wildcard server names can match multiple labels. Match the TLS
    // certificate's single-label semantics on the normalized request host,
    // and reject a switch of authority on an existing TLS connection.
    let mut map = format!("map $host $ysnp_authority_{id} {{\n    default 0;\n");
    for name in names {
        let pattern = if let Some(suffix) = name.strip_prefix("*.") {
            if !suffix.contains('.') {
                return Err("invalid wildcard hostname".into());
            }
            format!(
                r#"[a-z0-9_](?:[a-z0-9_-]{{0,61}}[a-z0-9_])?[.]{}"#,
                suffix.replace('.', "[.]")
            )
        } else {
            name.replace('.', "[.]")
        };
        writeln!(map, r#"    "~*^{pattern}$" 1;"#)?;
    }
    map.push_str("}\n");
    Ok(Guard {
        map,
        common: format!(
            r#"if ($http_host = "") {{ return 444; }}
if ($request ~* "^[^ ]+ [a-z]+:") {{ return 444; }}
if ($ysnp_authority_{id} = 0) {{ return 444; }}
"#
        ),
        tls: "if ($ssl_server_name != $host) { return 421 'Request failed'; }\n",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn disabled_names_portals_and_subtrees_are_reserved_in_any_order() -> Result<()> {
        let wildcard = json!({"domains":["*.lab.example.org"]});
        for name in [
            "Admin.LAB.Example.ORG./private",
            "a.b.lab.example.org",
            "*.b.lab.example.org",
            "*.example.org",
            "*.lab.example.org",
        ] {
            let exact = json!({"enabled":false,"domains":[name]});
            assert!(check_overlap(&[wildcard.clone(), exact.clone()], &[], &json!({})).is_err());
            assert!(check_overlap(&[exact, wildcard.clone()], &[], &json!({})).is_err());
        }
        let hosts = [
            wildcard,
            json!({"domains":["lab.example.org","otherlab.example.org"]}),
        ];
        check_overlap(&hosts, &[], &json!({}))?;
        assert!(
            check_overlap(
                &hosts,
                &[json!({"auth_domain":"ssh.lab.example.org"})],
                &json!({})
            )
            .is_err()
        );
        assert!(
            check_overlap(
                &hosts,
                &[],
                &json!({"management_domain":"admin.lab.example.org"})
            )
            .is_err()
        );
        Ok(())
    }
}

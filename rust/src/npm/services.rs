use super::*;

pub(super) fn reference(value: &V) -> Result<i64> {
    let n = match value {
        V::Null => 0,
        V::Number(num) => num.as_i64().ok_or("invalid source reference")?,
        V::String(s) if s.bytes().all(|c| c.is_ascii_digit()) => s.parse()?,
        _ => return Err("invalid source reference".into()),
    };
    if n < 0 {
        return Err("invalid source reference".into());
    }
    Ok(n)
}

fn literal_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.contains("//")
        && !path.split('/').any(|p| matches!(p, "." | ".."))
        && path
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._~+/@=-".contains(&c))
}

fn location_target(value: &str) -> bool {
    let (host, suffix) = value.split_at(value.find('/').unwrap_or(value.len()));
    (suffix.is_empty() || literal_path(suffix))
        && (host.parse::<Ipv6Addr>().is_ok()
            || host.len() <= 253
                && host.split('.').all(|label| {
                    (1..=63).contains(&label.len())
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
                }))
}

fn review(rec: &mut V, reason: &str) {
    let reasons = rec["npm_review_reasons"]
        .as_array_mut()
        .expect("internal review fields");
    if !reasons.iter().any(|r| r == reason) {
        reasons.push(json!(reason));
    }
}

// Carefully copy the allowed fields only. Missing policies must remain blocked
// even after a later administrator clears the service-level review flag.
impl Plan<'_> {
    pub(super) fn locations(
        &mut self,
        host: &V,
        rec: &mut V,
        lists: &HashMap<i64, V>,
    ) -> Result<()> {
        let mut routes = vec![];
        let mut paths = HashSet::new();
        let source = array(&host["locations"])?;
        let parent = reference(&host["access_list_id"])?;
        let origin = rec["npm_origin"].as_str().unwrap_or_default().to_owned();
        for row in source.as_array().unwrap() {
            let path = row["path"]
                .as_str()
                .ok_or("missing NPM custom location path")?;
            if !literal_path(path)
                || ["/_gate", "/_nrg", "/.well-known/acme-challenge"]
                    .iter()
                    .any(|reserved| {
                        path.strip_prefix(reserved)
                            .is_some_and(|s| s.is_empty() || s.starts_with('/'))
                    })
                || !paths.insert(path)
            {
                return Err("unsafe, reserved or duplicate NPM custom location path".into());
            }
            let target = if row["forward_host"].is_null() {
                &row["forward_ip"]
            } else {
                &row["forward_host"]
            };
            let target = target
                .as_str()
                .filter(|s| location_target(s))
                .ok_or("invalid NPM custom location target")?;
            let port = u16::try_from(reference(&row["forward_port"])?)?;
            let scheme = match &row["forward_scheme"] {
                V::Null => "http",
                v if v == "http" || v == "https" => v.as_str().unwrap(),
                _ => return Err("invalid NPM custom location scheme".into()),
            };
            if port == 0 {
                return Err("invalid NPM custom location port".into());
            }
            let mut route =
                json!({"target":target,"port":port,"scheme":scheme,"path":path,"advanced":""});
            let key = reference(&row["access_list_id"])?;
            if key > 0 && key != parent {
                route["npm_access_list_id"] = json!(key);
                if let Some(policy) = lists.get(&key) {
                    route["access"] = policy.clone();
                    review(rec, "Location access override");
                    self.warnings.push(format!(
                        "{origin}: custom location overrides ACL with list #{key}"
                    ));
                } else {
                    route["access"] = json!({"blocked":true});
                    review(rec, "Unresolved location access");
                    self.warnings
                        .push(format!("{origin}: unresolved location ACL #{key} blocked"));
                }
            }
            if let Some(raw) = row["advanced_config"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
            {
                route["advanced"] = json!(directives(raw, rec, false, &mut self.warnings));
            }
            routes.push(route);
        }
        rec["locations"] = V::Array(routes);
        Ok(())
    }
}

fn covers(pattern: &str, host: &str) -> bool {
    let p = pattern.trim_end_matches('.').to_ascii_lowercase();
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    p == h
        || p.strip_prefix("*.").is_some_and(|suffix| {
            h.split_once('.')
                .is_some_and(|(label, rest)| !label.is_empty() && rest == suffix)
        })
}

pub(super) fn attach_plan(
    rec: &mut V,
    inventory: &mut [V],
    plans: &HashMap<i64, (i64, usize)>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    let cert = reference(&rec["npm_certificate_id"])?;
    if cert == 0 {
        rec["npm_certificate_id"] = V::Null;
        return Ok(());
    }
    rec["npm_certificate_id"] = json!(cert);
    if rec["tcp"] == true {
        rec["stream_tls"] = json!(true);
    }
    let origin = rec["npm_origin"].as_str().unwrap_or_default().to_owned();
    if let Some(&(plan, index)) = plans.get(&cert) {
        if plan > 0 {
            rec["certificate_plan_id"] = json!(plan);
        }
        if inventory[index]["available"] != true {
            warnings.push(format!(
                "{origin}: assign a certificate for NPM certificate #{cert}"
            ));
        }
        let info = &mut inventory[index];
        info["references"] = json!(info["references"].as_u64().unwrap_or_default() + 1);
        let patterns = info["domains"].as_array().unwrap();
        if let Some(domains) = rec["domains"].as_array()
            && !domains.iter().all(|d| {
                d.as_str().is_some_and(|h| {
                    patterns
                        .iter()
                        .any(|p| p.as_str().is_some_and(|s| covers(s, h)))
                })
            })
        {
            rec["npm_tls_mismatch"] = json!(true);
            review(rec, "Certificate name mismatch");
            warnings.push(format!(
                "{origin}: recorded certificate names do not cover the host"
            ));
        }
    } else {
        review(rec, "Unknown NPM certificate");
    }
    Ok(())
}

#[derive(Default)]
pub(super) struct Sources {
    domains: HashSet<String>,
    ports: HashSet<i64>,
}

impl Sources {
    pub(super) fn new(target: Option<&Connection>) -> Result<Self> {
        let mut known = Self::default();
        if let Some(db) = target {
            let mut st = db.prepare(
                "SELECT json_extract(payload,'$.domains'),json_extract(payload,'$.auth_domain'),
                json_extract(payload,'$.management_domain'),json_extract(payload,'$.incoming_port')
                FROM records WHERE kind IN ('hosts','streams','settings')",
            )?;
            let mut rows = st.query([])?;
            while let Some(row) = rows.next()? {
                if let Some(json) = row.get::<_, Option<String>>(0)? {
                    for domain in serde_json::from_str::<Vec<String>>(&json)? {
                        known.domains.insert(Self::authority(&domain));
                    }
                }
                for index in [1, 2] {
                    if let Some(domain) = row.get::<_, Option<String>>(index)? {
                        known.domains.insert(Self::authority(&domain));
                    }
                }
                if let Some(port) = row.get::<_, Option<i64>>(3)? {
                    known.ports.insert(port);
                }
            }
        }
        Ok(known)
    }

    fn authority(domain: &str) -> String {
        domain
            .split('/')
            .next()
            .unwrap_or("")
            .trim_end_matches('.')
            .to_ascii_lowercase()
    }

    pub(super) fn track(&mut self, rec: &V, warnings: &mut Vec<String>) {
        let origin = rec["npm_origin"].as_str().unwrap_or_default();
        if let Some(port) = rec["incoming_port"].as_i64()
            && !self.ports.insert(port)
        {
            warnings.push(format!("{origin}: duplicate stream port"));
        }
        if let Some(domains) = rec["domains"].as_array() {
            for domain in domains.iter().filter_map(V::as_str) {
                if !self.domains.insert(Self::authority(domain)) {
                    warnings.push(format!("{origin}: domain conflicts with another service"));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_unsafe_or_ambiguous_locations() {
        for path in [
            "/_gate",
            "/_nrg/check",
            "/.well-known/acme-challenge/demo",
            "/a/..",
            "/a/%2e%2e",
            "/a//b",
            "/x;",
        ] {
            let host = json!({"locations": json!([{"path":path,"forward_host":"app","forward_port":80}]).to_string()});
            assert!(
                Plan::default()
                    .locations(&host, &mut json!({}), &HashMap::new())
                    .is_err()
            );
        }
        let route = json!({"path":"/private","forward_host":"app","forward_port":80});
        let duplicate = json!({"locations":json!([route,route]).to_string()});
        assert!(
            Plan::default()
                .locations(&duplicate, &mut json!({}), &HashMap::new())
                .is_err()
        );
        for (field, bad) in [
            ("forward_scheme", json!("tcp")),
            ("forward_host", json!("app;")),
            ("forward_port", json!(65536)),
            ("access_list_id", json!("bad")),
        ] {
            let mut loc = route.clone();
            loc[field] = bad;
            let source = json!({"locations":json!([loc]).to_string()});
            assert!(
                Plan::default()
                    .locations(&source, &mut json!({}), &HashMap::new())
                    .is_err()
            );
        }
    }

    #[test]
    fn single_label_wildcards_only() {
        assert!(covers("*.example.test", "ONE.example.test."));
        assert!(!covers("*.example.test", "example.test"));
        assert!(!covers("*.example.test", "one.two.example.test"));
        assert!(!covers("*.example.test", "one.example.test.invalid"));
    }
}

/// Carry legacy logging and Cloudflare decisions into explicit flags. Retain
/// reviewable HTTP settings only. Scripting, file and routing directives from
/// the source are always excluded, including inside nested blocks.
pub(super) fn directives(raw: &str, rec: &mut V, host: bool, warnings: &mut Vec<String>) -> String {
    let mut result = String::new();
    let mut disabled = false;
    for line in raw.lines() {
        let text = line.split('#').next().unwrap_or("");
        for directive in text.split_inclusive(';') {
            if directive.ends_with(';')
                && directive
                    .trim_end_matches(';')
                    .split_whitespace()
                    .map(str::to_ascii_lowercase)
                    .eq(["access_log", "off"].map(String::from))
            {
                disabled = true;
            } else {
                result.push_str(directive)
            }
        }
        result.push('\n')
    }
    let origin = rec["npm_origin"].as_str().unwrap_or_default().to_owned();
    if disabled {
        rec["access_log"] = json!(false);
        review(rec, "HTTP logging disabled by source");
    }
    let compact = result
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    if compact.is_empty() {
        return String::new();
    }
    review(rec, "Custom proxy directives");
    if [
        "set_real_ip_from",
        "real_ip_header",
        "real_ip_recursive",
        "http_cf_connecting_ip",
    ]
    .iter()
    .any(|key| compact.contains(key))
    {
        review(rec, "Client IP trust settings");
        if host
            && ["\"\"", "''"].iter().any(|quote| {
                ["403", "444"].iter().any(|code| {
                    compact.contains(&format!(
                        "if($http_cf_connecting_ip={quote}){{return{code};"
                    ))
                })
            })
        {
            rec["cloudflare_only"] = json!(true);
            review(rec, "Cloudflare peer check added");
        }
    }
    if crate::routes::importable(&result) {
        warnings.push(format!(
            "{origin}: review imported HTTP directives before activation"
        ));
        result
    } else {
        warnings.push(format!("{origin}: unsupported custom directives excluded"));
        String::new()
    }
}

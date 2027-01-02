// Offline NPM snapshot import. Only selected columns cross the trust boundary.
mod accounts;
mod history;
mod material;
pub use material::token;
pub mod review;
mod services;
use crate::{Result, identity, store};
use rusqlite::{Connection, OpenFlags, types::ValueRef};
use serde_json::{Value as V, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::Path,
};

fn flag(v: &V) -> bool {
    v == true || v == 1 || v == "1" || v == "true"
}
fn id(row: &V) -> Result<i64> {
    Ok(row["id"]
        .as_i64()
        .filter(|n| *n > 0)
        .ok_or("bad source id")?)
}
fn array(v: &V) -> Result<V> {
    if v.is_null() || v == "" {
        return Ok(json!([]));
    }
    let x: V = serde_json::from_str(v.as_str().ok_or("invalid array")?)?;
    if !x.is_array() {
        return Err("array expected".into());
    }
    Ok(x)
}
fn contains(db: &Connection, t: &str) -> Result<bool> {
    Ok(db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name=? AND type='table' AND sql LIKE 'CREATE TABLE %')",[t],|r|r.get(0))?)
}
fn rows(db: &Connection, table: &str, fields: &str) -> Result<Vec<V>> {
    if !contains(db, table)? {
        return Ok(vec![]);
    }
    let columns = db
        .prepare("SELECT name FROM pragma_table_info(?)")?
        .query_map([table], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<HashSet<_>>>()?;
    if !columns.contains("id") {
        return Err("missing source ID".into());
    }
    // Both identifiers and column lists are fixed by the importer.
    let mut names = vec!["id"];
    names.extend(
        "is_deleted"
            .split_whitespace()
            .chain(fields.split_whitespace())
            .filter(|f| columns.contains(*f)),
    );
    let mut fields = names.clone();
    if let Some(index) = names.iter().position(|name| *name == "meta") {
        // Never materialize DNS credentials, API tokens or unrelated account metadata.
        fields[index] = match table {
            "certificate" => "CASE WHEN json_valid(meta) THEN json_extract(meta, '$.dns_provider') END",
            "auth" => "CASE WHEN meta IS NULL OR meta='' THEN NULL WHEN json_valid(meta) THEN
                       CASE WHEN json_type(meta)='object' THEN json_object('totp_enabled',json_extract(meta,'$.totp_enabled'),
                                'totp_secret',json_extract(meta,'$.totp_secret')) ELSE 'invalid' END
                       ELSE 'invalid' END",
            _ => return Err("unexpected metadata column".into()),
        };
    }
    let restriction = if table == "auth" {
        if !columns.contains("type") {
            return Err("invalid NPM auth schema".into());
        }
        " WHERE type='password'"
    } else {
        ""
    };
    let mut st = db.prepare(&format!(
        "SELECT {} FROM \"{table}\"{restriction} ORDER BY id",
        fields.join(",")
    ))?;
    let mut cursor = st.query([])?;
    let mut result = vec![];
    let mut last = 0;
    while let Some(row) = cursor.next()? {
        let mut v = json!({});
        for (i, key) in names.iter().enumerate() {
            v[*key] = match row.get_ref(i)? {
                ValueRef::Null => V::Null,
                ValueRef::Integer(n) => json!(n),
                ValueRef::Text(s) => V::String(std::str::from_utf8(s)?.to_string()),
                _ => return Err("unsupported column type".into()),
            };
        }
        if flag(&v["is_deleted"]) {
            continue;
        }
        if id(&v)? <= last {
            return Err("ambiguous source ID".into());
        }
        last = id(&v)?;
        result.push(v)
    }
    Ok(result)
}

fn interval(cidr: &str) -> Result<(bool, u128, u128)> {
    let (ip, prefix) = cidr
        .split_once('/')
        .map_or((cidr, None), |(a, b)| (a, Some(b)));
    let (v4, n, bits) = match ip.parse()? {
        IpAddr::V4(v) => (true, u32::from(v) as u128, 32u32),
        IpAddr::V6(v) => (false, u128::from(v), 128u32),
    };
    let ones = match prefix {
        Some(s) => s.parse()?,
        None => bits,
    };
    let shift = bits.checked_sub(ones).ok_or("bad prefix")?;
    let mask = if shift == 128 {
        u128::MAX
    } else {
        (1u128 << shift) - 1
    };
    Ok((v4, n & !mask, n | mask))
}

// NPM is first-match. Exclude mapped peers before subtracting preceding ranges.
pub(crate) fn rules(input: &[&V]) -> Result<V> {
    let mut used = vec![interval("::ffff:0:0/96")?];
    let mut out = json!({"allow":[],"deny":[]});
    for row in input {
        let action = match row["directive"].as_str() {
            Some(v @ ("allow" | "deny")) => v,
            _ => return Err("unknown ACL action".into()),
        };
        let value = row["address"].as_str().ok_or("missing network")?;
        let cidrs = if value == "all" {
            vec!["0.0.0.0/0", "::/0"]
        } else {
            vec![value]
        };
        for cidr in cidrs {
            let (family, start, end) = interval(cidr)?;
            let mut left = vec![(start, end)];
            for &(f, x, y) in &used {
                if family != f {
                    continue;
                }
                let mut next = vec![];
                for (a, b) in left {
                    if x > b || y < a {
                        next.push((a, b));
                        continue;
                    }
                    if a < x {
                        next.push((a, x - 1))
                    }
                    if b > y {
                        next.push((y + 1, b))
                    }
                }
                left = next;
                if left.is_empty() {
                    break;
                }
            }
            let fmt = |n: u128| {
                if family {
                    Ipv4Addr::from(n as u32).to_string()
                } else {
                    Ipv6Addr::from(n).to_string()
                }
            };
            for (a, b) in left {
                used.push((family, a, b));
                let text = if a == b {
                    fmt(a)
                } else {
                    format!("{}-{}", fmt(a), fmt(b))
                };
                out[action].as_array_mut().unwrap().push(json!(text));
            }
        }
    }
    Ok(out)
}

fn by_access_list(rows: &[V]) -> Result<HashMap<i64, Vec<&V>>> {
    let mut groups = HashMap::<i64, Vec<&V>>::new();
    for row in rows {
        let key = services::reference(&row["access_list_id"])?;
        if key == 0 {
            return Err("invalid NPM access list reference".into());
        }
        groups.entry(key).or_default().push(row);
    }
    Ok(groups)
}

#[derive(Default)]
struct Plan<'a> {
    target: Option<&'a Connection>,
    counts: BTreeMap<String, usize>,
    warnings: Vec<String>,
    seq: i64,
}
impl Plan<'_> {
    fn save(&mut self, kind: &str, mut v: V) -> Result<i64> {
        *self.counts.entry(kind.into()).or_default() += 1;
        self.seq += 1;
        let Some(db) = self.target else {
            return Ok(self.seq);
        };
        db.execute(
            "INSERT INTO records(kind,payload,updated) VALUES(?,'{}',unixepoch())",
            [kind],
        )?;
        let key = db.last_insert_rowid();
        v["id"] = json!(key);
        db.execute(
            "UPDATE records SET payload=? WHERE id=?",
            rusqlite::params![v.to_string(), key],
        )?;
        Ok(key)
    }
    fn lists(&mut self, src: &Connection) -> Result<HashMap<i64, V>> {
        let mut lists = HashMap::new();
        if contains(src, "access_list")? && !contains(src, "access_list_auth")? {
            return Err("incomplete access lists".into());
        }
        let accounts = rows(src, "access_list_auth", "access_list_id username password")?;
        let networks = rows(
            src,
            "access_list_client",
            "access_list_id directive address",
        )?;
        let mut by_account = by_access_list(&accounts)?;
        let mut by_network = by_access_list(&networks)?;
        let mut seen = HashMap::new();
        for l in rows(src, "access_list", "name pass_auth satisfy_any")? {
            let key = id(&l)?;
            let users = by_account.remove(&key).unwrap_or_default();
            let ips = by_network.remove(&key).unwrap_or_default();
            let mut policy = json!({
                "login":if users.is_empty(){"none"}else{"basic"},
                "user_list_ids":[],"allow_ids":[],"deny_ids":[],
                "forward_auth":users.is_empty()||flag(&l["pass_auth"]),
                "default_rule":if ips.is_empty(){"allow"}else{"deny"},
                "logic":if !users.is_empty()&&!ips.is_empty()&&flag(&l["satisfy_any"]){"or"}else{"and"},
                "conflict":"deny"
            });
            if !users.is_empty() {
                let mut here = HashSet::new();
                let lid=self.save("user_lists",json!({"type":"local","name":l["name"],"enabled":false,"npm_access_list_id":key}))?;
                policy["user_list_ids"] = json!([lid]);
                for user in users {
                    let name = user["username"].as_str().ok_or("missing Basic username")?;
                    let pass = user["password"].as_str().ok_or("missing Basic password")?;
                    if !(1..=128).contains(&name.chars().count())
                        || name.contains([':', '\0'])
                        || name.chars().any(|c| c.is_whitespace() || c.is_control())
                        || !(1..=512).contains(&pass.len())
                        || !here.insert(name.to_lowercase())
                    {
                        return Err("ambiguous or invalid Basic account within list".into());
                    }
                    if seen
                        .insert(name.to_lowercase(), pass)
                        .is_some_and(|p| p != pass)
                    {
                        self.warnings.push(format!(
                            "List {key}: conflicting Basic passwords kept separate"
                        ))
                    }
                    let reset =
                        pass.chars().count() <= 3 && pass.chars().all(|c| pass.starts_with(c));
                    if pass.chars().count() < 10 {
                        self.warnings
                            .push(format!("List {key}: rotate short Basic password"))
                    }
                    let hash = if self.target.is_some() && !reset {
                        identity::hash_imported(pass)?
                    } else {
                        String::new()
                    };
                    self.save("members",json!({"name":name,"username":name,"email":"","list_id":lid,"enabled":!reset,"npm_reset_required":reset,"password_hash":hash,"totp_required":false,"force_change":false}))?;
                }
            }
            let ranges = rules(&ips)?;
            let mut mapped = json!({});
            for mode in ["allow", "deny"] {
                if !ranges[mode].as_array().unwrap().is_empty() {
                    let lid=self.save("lists",json!({"type":"network","name":format!("{} · {mode}",l["name"].as_str().unwrap_or("NPM")),"enabled":true,"entries":ranges[mode],"list_ids":[]}))?;
                    policy[format!("{mode}_ids")] = json!([lid]);
                    mapped[mode] = json!(lid);
                }
            }
            let basic = policy["login"] == "basic";
            if basic || !ips.is_empty() {
                let clients: Vec<_> = ips
                    .iter()
                    .map(|r| json!({"address":r["address"],"directive":r["directive"]}))
                    .collect();
                let acl = self.save("api_acls", json!({
                    "name":l["name"],"pass_auth":flag(&l["pass_auth"]),"satisfy_any":flag(&l["satisfy_any"]),
                    "networks":mapped,"entries":ranges,"clients":clients,"has_items":basic,"list_id":policy["user_list_ids"][0]
                }))?;
                policy["api_acl_id"] = json!(acl);
            }
            lists.insert(key, policy);
        }
        if !by_account.is_empty() || !by_network.is_empty() {
            self.warnings
                .push("Skipped NPM access rules belonging to deleted or missing lists".into());
        }
        Ok(lists)
    }
}
fn digest(p: &Path) -> Result<String> {
    let mut file = fs::File::open(p)?;
    let mut hash = Sha256::new();
    std::io::copy(&mut file, &mut hash)?;
    Ok(format!("{:x}", hash.finalize()))
}
fn snapshot(root: &Path) -> Result<std::path::PathBuf> {
    let root = root.canonicalize()?;
    let paths: Vec<_> = ["data/database.sqlite", "database.sqlite"]
        .iter()
        .map(|n| root.join(n))
        .filter(|p| p.is_file())
        .collect();
    if paths.len() != 1 || paths[0].canonicalize()? != paths[0] {
        return Err("mount a single regular NPM snapshot".into());
    }
    for suffix in ["sqlite-wal", "sqlite-journal", "sqlite-shm"] {
        if paths[0].with_extension(suffix).try_exists()? {
            return Err("use a consistent offline SQLite backup".into());
        }
    }
    Ok(paths[0].clone())
}
pub fn run(root: &Path, data: &Path, reviewed: Option<&str>) -> Result<V> {
    let lease = reviewed
        .map(|_| store::managed::Lease::operator(data))
        .transpose()?;
    process(root, data, reviewed, lease.as_ref(), None)
}

/// The running supervisor already holds the same exclusive installation lock.
/// Imports use the authenticated actor, never an identity from the source.
pub fn process(
    root: &Path,
    data: &Path,
    reviewed: Option<&str>,
    lease: Option<&store::managed::Lease>,
    actor: Option<&str>,
) -> Result<V> {
    let path = snapshot(root)?;
    let sha = digest(&path)?;
    if reviewed.is_some_and(|s| !token(s) || s.split_once('.').is_none_or(|(a, _)| a != sha)) {
        return Err("source changed, preview again".into());
    }
    let src = Connection::open_with_flags(
        &path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    src.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; BEGIN;")?;
    if src.query_row("PRAGMA quick_check", [], |r| r.get::<_, String>(0))? != "ok"
        || !contains(&src, "proxy_host")?
    {
        return Err("invalid NPM database".into());
    }
    let certs = rows(
        &src,
        "certificate",
        "provider nice_name domain_names expires_on meta",
    )?;
    let base = root.canonicalize()?;
    let bundle = material::bundle(&base, &certs)?;
    let snapshot_id = format!("{sha}.{bundle}");
    if reviewed.is_some_and(|s| s != snapshot_id) {
        return Err("certificate files changed, preview again".into());
    }
    let mut changes = crate::certificates::ImportBatch::default();
    let mut observed = Sha256::new();
    let mut issued = HashMap::new();
    let mut target;
    let mut transaction = None;
    let mut plan = Plan {
        warnings: vec![
            "Review disabled services, lists and users. Check HTTPS before activation.".into(),
        ],
        ..Plan::default()
    };
    if reviewed.is_some() {
        lease.ok_or("writable installation required")?.check(data)?;
        store::inspect(data)?;
        target = Connection::open_with_flags(
            data.join("gate.sqlite"),
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        target.execute_batch("PRAGMA trusted_schema=OFF;")?;
        let tx = target.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if !tx.query_row("SELECT EXISTS(SELECT 1 FROM records WHERE kind='users' AND json_type(payload,'$.enabled')='true' AND json_type(payload,'$.admin')='true')",[],|r|r.get::<_,bool>(0))?{return Err("complete administrator setup before import".into())}
        if tx.query_row("SELECT EXISTS(SELECT 1 FROM records WHERE kind='imports' AND substr(json_extract(payload,'$.snapshot'),1,64)=?)",[&sha],|r|r.get::<_,bool>(0))?{return Err("snapshot already imported".into())}
        if let Some(name) = actor {
            store::managed::admin(&tx, name)?;
            store::managed::audit(&tx, name, "Imported disabled NPM records", "imports")?;
        }
        transaction = Some(tx);
        plan.target = transaction.as_deref();
    }
    let lists = plan.lists(&src)?;
    let mut inventory = vec![];
    let mut plans = HashMap::new();
    let mut services = vec![];
    let mut conflicts = services::Sources::new(plan.target)?;
    for c in &certs {
        let provider = c["meta"].as_str().filter(|s| {
            (1..=60).contains(&s.len())
                && s.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        });
        let n = id(&c)?;
        let expiry = c["expires_on"]
            .as_str()
            .and_then(|s| s.get(..10))
            .filter(|s| {
                s.bytes().enumerate().all(|(i, b)| match i {
                    4 | 7 => b == b'-',
                    _ => b.is_ascii_digit(),
                })
            });
        let name = c["nice_name"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("NPM certificate {n}"));
        let mut item = json!({
            "number":n,"domains":array(&c["domain_names"])?,"name":name,
            "provider":if c["provider"]=="letsencrypt"{"acme"}else{"import"},
            "dns_provider":provider,"available":false,"source":sha,"expiry":expiry
        });
        let le = c["provider"] == "letsencrypt";
        match material::pair(&base, c, &mut observed)? {
            Some(pair) => {
                if let Some(current) =
                    changes.stage(data, plan.target, &name, &item["domains"], pair)?
                {
                    item["available"] = json!(true);
                    *plan.counts.entry("certificates".into()).or_default() += 1;
                    issued.insert(n, current);
                    if le {
                        plan.warnings.push(format!(
                            "Certificate #{n} requires a new ACME renewal configuration."
                        ))
                    }
                } else {
                    plan.warnings.push(format!(
                        "Certificate #{n} rejected. Check expiry, names and key pair."
                    ))
                }
            }
            None => plan.warnings.push(format!(
                "Certificate #{n} missing. Review certificate assignments."
            )),
        }
        let key = if item["available"] == true && !le {
            0
        } else {
            plan.save("certificate_plans", item.clone())?
        };
        plans.insert(n, (key, inventory.len()));
        let mut info = item;
        info["references"] = json!(0);
        if reviewed.is_some() && key != 0 {
            info["plan_id"] = json!(key);
        }
        inventory.push(info);
    }
    plan.management(&src, data)?;
    for (table, kind) in [
        ("proxy_host", "proxy"),
        ("redirection_host", "redirect"),
        ("dead_host", "dead"),
        ("stream", "stream"),
    ] {
        for h in rows(
            &src,
            table,
            "domain_names enabled trust_forwarded_proto owner_user_id forward_host forward_ip forward_port forward_scheme incoming_port forwarding_host forwarding_port tcp_forwarding udp_forwarding access_list_id certificate_id ssl_forced http2_support hsts_enabled hsts_subdomains caching_enabled block_exploits allow_websocket_upgrade forward_domain_name forward_http_code preserve_path advanced_config locations proxy_buffering proxy_request_buffering",
        )? {
            let n = id(&h)?;
            let mut rec = json!({
                "enabled":false,"migration_blocked":true,
                "npm_snapshot":sha,"npm_origin":format!("{table} #{n}"),"npm_id":n,
                "npm_enabled":flag(&h["enabled"]),"npm_owner_user_id":h["owner_user_id"],
                "npm_review_reasons":["Review imported service"],"manager_ids":[],
                "bypass_ids":[],"otp_bypass_ids":[],"allow_ids":[],"deny_ids":[],"user_list_ids":[],
                "default_rule":"deny","logic":"and","login":"none","conflict":"deny",
                "npm_certificate_id":h["certificate_id"]
            });
            if kind == "stream" {
                rec["name"] = json!(format!("Stream {}", h["incoming_port"]));
                for (k, v) in [
                    ("incoming_port", "incoming_port"),
                    ("target", "forwarding_host"),
                    ("port", "forwarding_port"),
                ] {
                    rec[k] = h[v].clone()
                }
                rec["tcp"] = json!(flag(&h["tcp_forwarding"]));
                rec["udp"] = json!(flag(&h["udp_forwarding"]));
                rec["timeout"] = json!(30);
            } else {
                let domains = array(&h["domain_names"])?;
                rec["name"] = domains[0].clone();
                rec["domains"] = domains;
                rec["forward_auth"] = json!(true);
                rec["type"] = json!(kind);
                for (k, v) in [
                    ("force_ssl", "ssl_forced"),
                    ("hsts", "hsts_enabled"),
                    ("hsts_subdomains", "hsts_subdomains"),
                    ("cache", "caching_enabled"),
                    ("block_exploits", "block_exploits"),
                    ("websockets", "allow_websocket_upgrade"),
                    ("preserve_path", "preserve_path"),
                ] {
                    rec[k] = json!(flag(&h[v]))
                }
                rec["http2"] = json!(h["http2_support"].is_null() || flag(&h["http2_support"]));
                if kind == "redirect" {
                    let scheme = match h["forward_scheme"].as_str() {
                        None | Some("auto") => "$scheme",
                        Some(s @ ("http" | "https")) => s,
                        _ => return Err("invalid redirect scheme".into()),
                    };
                    rec["redirect_url"] = json!(format!(
                        "{scheme}://{}",
                        h["forward_domain_name"]
                            .as_str()
                            .ok_or("missing redirect")?
                    ));
                    rec["redirect_code"] = json!(h["forward_http_code"].as_u64().unwrap_or(302));
                } else if kind == "proxy" {
                    for key in crate::routes::BUFFER_FLAGS {
                        rec[key] = json!(
                            flag(&h[key])
                                || h[key]
                                    .as_str()
                                    .is_some_and(|s| s.eq_ignore_ascii_case("on"))
                        );
                    }
                    rec["upstream_verify"] = json!(true);
                    rec["target"] = h["forward_host"].clone();
                    rec["port"] = h["forward_port"].clone();
                    rec["scheme"] = json!(h["forward_scheme"].as_str().unwrap_or("http"));
                    plan.locations(&h, &mut rec, &lists)?;
                }
            }
            if rec["target"].is_null() && !h["forward_ip"].is_null() {
                rec["target"] = h["forward_ip"].clone()
            }
            if kind != "stream"
                && let Some(raw) = h["advanced_config"]
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
            {
                let directives = services::directives(raw, &mut rec, true, &mut plan.warnings);
                rec["advanced"] = json!(directives);
            }
            if flag(&h["trust_forwarded_proto"]) {
                plan.warnings
                    .push(format!("{table} #{n}: review forwarded protocol trust"));
            }
            let acl = services::reference(&h["access_list_id"])?;
            if acl > 0 {
                let policy = lists.get(&acl).ok_or("unresolved access list")?;
                rec.as_object_mut()
                    .unwrap()
                    .extend(policy.as_object().unwrap().clone());
            } else {
                rec["default_rule"] = json!("allow");
            }
            conflicts.track(&rec, &mut plan.warnings);
            services::attach_plan(&mut rec, &mut inventory, &plans, &mut plan.warnings)?;
            if let Some(key) = rec["npm_certificate_id"]
                .as_i64()
                .and_then(|n| issued.get(&n))
            {
                rec["certificate_id"] = json!(key);
            }
            let category = if kind == "stream" { "streams" } else { "hosts" };
            let mut summary = json!({
                "kind":category,"origin":rec["npm_origin"],"source_id":n,"name":rec["name"],
                "active":rec["npm_enabled"],"login":rec["login"],
                "locations":rec["locations"].as_array().map_or(0,Vec::len),
                "review":rec["npm_review_reasons"],"certificate":rec["npm_certificate_id"],
                "missing":services::reference(&rec["npm_certificate_id"])? > 0 && rec["certificate_id"].is_null(),
                "mismatch":rec["npm_tls_mismatch"]==true
            });
            let saved = plan.save(category, rec)?;
            if reviewed.is_some() {
                summary["id"] = json!(saved);
            }
            services.push(summary);
        }
    }
    plan.audit(&src)?;
    let default_site = history::default_site(&src, &mut plan.warnings)?;
    if format!("{:x}", observed.finalize()) != bundle
        || material::bundle(&base, &certs)? != bundle
        || snapshot(root)? != path
        || digest(&path)? != sha
    {
        return Err("source changed during import".into());
    }
    let mut report = json!({"default_site":default_site,"snapshot":snapshot_id,"counts":plan.counts,"warnings":plan.warnings,"inventory":inventory,"services":services});
    if reviewed.is_some() {
        let report_id = plan.save("imports", report.clone())?;
        report["id"] = json!(report_id);
        transaction.unwrap().commit()?;
        changes.commit();
        if data == std::path::Path::new("/data") {
            crate::logbook::notice(crate::logbook::Notice::Audit);
        }
    }
    Ok(report)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn first_match() -> Result<()> {
        let a = json!({"address":"10.0.0.0/24","directive":"deny"});
        let b = json!({"address":"all","directive":"allow"});
        let res = rules(&[&a, &b])?;
        assert_eq!(res["deny"], json!(["10.0.0.0-10.0.0.255"]));
        assert_eq!(res["allow"][0], "0.0.0.0-9.255.255.255");
        assert_eq!(res["allow"][1], "10.0.1.0-255.255.255.255");
        assert_eq!(res["allow"].as_array().unwrap().len(), 4);
        Ok(())
    }
    #[test]
    fn ambiguous_members_rejected() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch("CREATE TABLE access_list(id INTEGER,name TEXT);
            INSERT INTO access_list VALUES(1,'A');
            CREATE TABLE access_list_auth(id INTEGER,access_list_id TEXT,username TEXT,password TEXT);
            INSERT INTO access_list_auth VALUES(1,'1','user','legacyA'),(2,'1','User','legacyB');")?;
        assert!(Plan::default().lists(&db).is_err());
        db.execute("DELETE FROM access_list_auth WHERE id=2", [])?;
        assert_eq!(Plan::default().lists(&db)?[&1]["login"], "basic");
        db.execute("UPDATE access_list_auth SET access_list_id=NULL", [])?;
        assert!(Plan::default().lists(&db).is_err());
        Ok(())
    }

    #[test]
    fn offline_import() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("ysnp-case-{}", std::process::id()));
        fs::create_dir(&dir)?;
        let src = dir.join("database.sqlite");
        let npm = Connection::open(&src)?;
        npm.execute_batch(
            "CREATE TABLE proxy_host(id INTEGER,domain_names TEXT,access_list_id INTEGER);
 INSERT INTO proxy_host VALUES (1,'[\"app.example\"]',1),(2,'[\"two.example\"]',2);
 CREATE TABLE access_list(id INTEGER,name TEXT);
 INSERT INTO access_list VALUES(1,'A'),(2,'B');
 CREATE TABLE access_list_auth(id INTEGER,access_list_id INTEGER,username TEXT,password TEXT);
 INSERT INTO access_list_auth VALUES(1,1,'user','legacyA'),(2,2,'user','legacyB');",
        )?;
        let key = [42; 32];
        fs::write(dir.join("master.key"), key)?;
        let secrets = store::Secrets::new(&key)?;
        let db = Connection::open(dir.join("gate.sqlite"))?;
        db.execute_batch(
            "CREATE TABLE records(id INTEGER PRIMARY KEY,kind TEXT,payload TEXT,updated INTEGER);
 CREATE TABLE metrics_auth(id INTEGER PRIMARY KEY,encrypted_key TEXT);
 INSERT INTO records VALUES (2,'users','{\"id\":2,\"admin\":true,\"enabled\":true}',1)",
        )?;
        db.execute(
            "INSERT INTO records VALUES(1,'settings',?,1)",
            [json!({"id":1,"check":secrets.encrypt(b"gate")?}).to_string()],
        )?;
        db.execute(
            "INSERT INTO metrics_auth VALUES(1,?)",
            [secrets.encrypt(b"token")?],
        )?;
        let hash = bcrypt::hash("management password", 4)?;
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        npm.execute_batch(r#"
            ALTER TABLE proxy_host ADD COLUMN forward_host TEXT DEFAULT '192.0.2.20';
            ALTER TABLE proxy_host ADD COLUMN forward_port INTEGER DEFAULT 81;
            ALTER TABLE proxy_host ADD COLUMN forward_scheme TEXT DEFAULT 'http';
            ALTER TABLE proxy_host ADD COLUMN locations TEXT;
            ALTER TABLE proxy_host ADD COLUMN certificate_id INTEGER;
            ALTER TABLE proxy_host ADD COLUMN proxy_buffering INTEGER;
            ALTER TABLE proxy_host ADD COLUMN advanced_config TEXT;
            UPDATE proxy_host SET proxy_buffering=1, advanced_config='proxy_request_buffering on;' WHERE id=2;
            UPDATE proxy_host SET locations = '[
                {"path":"/private","access_list_id":"2","forward_host":"app/internal","forward_port":"443","forward_scheme":"https","advanced_config":"EXCLUDED"},
                {"path":"/blocked","access_list_id":99,"forward_ip":"::1","forward_port":80},
                {"path":"/inherit","access_list_id":1,"forward_host":"app","forward_port":80}]' WHERE id=1;
            UPDATE proxy_host SET certificate_id=4;
            CREATE TABLE certificate(id INTEGER, provider TEXT, domain_names TEXT, meta TEXT);
            INSERT INTO certificate VALUES (4, 'letsencrypt', '["app.example"]','{"dns_provider":"route53","dns_provider_credentials":"EXCLUDED"}');
            CREATE TABLE user(id INTEGER, name TEXT, email TEXT, roles TEXT);
            INSERT INTO user VALUES (1,'Alice','alice@example.test','["admin"]');
            CREATE TABLE user_permission(id INTEGER, user_id INTEGER, visibility TEXT, streams TEXT, meta TEXT);
            INSERT INTO user_permission VALUES (2,1,'all','manage','EXCLUDED');
            CREATE TABLE auth(id INTEGER, user_id INTEGER, type TEXT, secret TEXT, meta TEXT);
            INSERT INTO auth VALUES (1,1,'token','EXCLUDED', 'EXCLUDED');
            CREATE TABLE audit_log(id INTEGER,created_on TEXT,user_id INTEGER,action TEXT,object_type TEXT,object_id INTEGER, meta TEXT);
            INSERT INTO audit_log VALUES (2,'2026-03-01 19:29:12',2,'update','proxy-host',7,'EXCLUDED');
            CREATE TABLE setting(id TEXT,value TEXT);
            INSERT INTO setting VALUES ('default-site','444');
        "#)?;
        npm.execute(
            "INSERT INTO auth VALUES (2,1,'password',?,?)",
            rusqlite::params![
                hash,
                json!({"totp_enabled":true,"totp_secret":secret}).to_string()
            ],
        )?;
        let preview = run(&dir, &dir, None)?;
        assert_eq!(preview["inventory"][0]["dns_provider"], "route53");
        assert_eq!(preview["inventory"][0]["references"], 2);
        assert_eq!(preview["services"][0]["locations"], 3);
        assert_eq!(preview["services"][0]["mismatch"], false);
        assert_eq!(preview["services"][1]["mismatch"], true);
        assert_eq!(preview["default_site"], "444");
        for excluded in [secret, &hash, "EXCLUDED"] {
            assert!(!preview.to_string().contains(excluded));
        }
        assert!(!preview.to_string().contains("legacyA"));
        assert!(run(&dir, &dir, Some("wrong")).is_err());
        npm.execute_batch("UPDATE proxy_host SET access_list_id=3 WHERE id=2")?;
        assert!(run(&dir, &dir, Some(&digest(&src)?)).is_err());
        assert_eq!(store::inspect(&dir)?, 2);
        npm.execute_batch("UPDATE proxy_host SET access_list_id=2 WHERE id=2")?;
        let sha = digest(&src)?;
        let reviewed = run(&dir, &dir, None)?["snapshot"]
            .as_str()
            .unwrap()
            .to_string();
        let report = run(&dir, &dir, Some(&reviewed))?;
        assert_eq!(digest(&src)?, sha);
        assert_eq!(report["counts"]["members"], 2);
        assert_eq!(preview["counts"], report["counts"]);
        let records = |kind: &str| -> Result<Vec<V>> {
            let mut query = db.prepare("SELECT payload FROM records WHERE kind=? ORDER BY id")?;
            let mut rows = query.query([kind])?;
            let mut result = vec![];
            while let Some(row) = rows.next()? {
                result.push(serde_json::from_str(&row.get::<_, String>(0)?)?);
            }
            Ok(result)
        };
        let users = records("users")?;
        let account = &users[1];
        assert_eq!(account["admin"], false);
        assert_eq!(account["enabled"], false);
        assert_eq!(account["npm_permissions"]["streams"], "manage");
        assert_eq!(account["npm_roles"], json!(["admin"]));
        assert_eq!(account["totp_required"], true);
        assert_eq!(account["password_hash"], hash);
        assert_eq!(
            secrets.decrypt(account["totp_secret"].as_str().unwrap())?,
            secret.as_bytes()
        );
        let hosts = records("hosts")?;
        assert!(hosts.iter().all(|host| host["upstream_verify"] == true));
        assert_eq!(hosts[0]["proxy_request_buffering"], false);
        assert_eq!(hosts[0]["proxy_buffering"], false);
        assert_eq!(hosts[1]["proxy_buffering"], true);
        let imported = crate::management::public("hosts", &hosts[1], true);
        assert_eq!(imported["proxy_request_buffering"], true);
        assert_eq!(hosts[0]["manager_ids"], json!([]));
        assert_eq!(
            hosts[0]["certificate_plan_id"],
            report["inventory"][0]["plan_id"]
        );
        let locations = &hosts[0]["locations"];
        assert_eq!(locations[0]["access"]["api_acl_id"], hosts[1]["api_acl_id"]);
        assert_eq!(
            locations[0]["access"]["user_list_ids"],
            hosts[1]["user_list_ids"]
        );
        assert_eq!(locations[0]["port"], 443);
        assert_eq!(locations[1]["access"], json!({"blocked":true}));
        assert!(locations[2].get("access").is_none());
        assert_eq!(records("audit")?[0]["action"], "NPM update proxy-host #7");
        for excluded in [secret, "EXCLUDED"] {
            assert_eq!(
                db.query_row(
                    "SELECT COUNT(*) FROM records WHERE instr(payload,?)>0",
                    [excluded],
                    |r| r.get::<_, i64>(0)
                )?,
                0
            );
        }
        assert!(run(&dir, &dir, Some(&reviewed)).is_err());
        let hashes=db.prepare("SELECT json_extract(payload,'$.password_hash') FROM records WHERE kind='members' ORDER BY id")?.query_map([],|r|r.get::<_,String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
        let v = identity::Verifier::new()?;
        assert!(v.matches(Some(&hashes[0]), "legacyA"));
        assert!(!v.matches(Some(&hashes[1]), "legacyA"));
        assert!(v.matches(Some(&hashes[1]), "legacyB"));
        assert_eq!(db.query_row("SELECT COUNT(*) FROM records WHERE kind='hosts' AND json_extract(payload,'$.enabled')=0 AND json_extract(payload,'$.migration_blocked')=1",[],|r|r.get::<_,i64>(0))?,2);
        // A scheme-only update must retain verification and the review lock.
        let actor = json!({"admin":true,"enabled":true,"username":"admin","id":2});
        let ctx = crate::management::Context {
            db: &db,
            key: &secrets,
            dir: &dir,
            user: &actor,
        };
        let edited = ctx.put(
            "hosts",
            json!({"id":hosts[1]["id"],"scheme":"https","port":5001}),
            false,
            true,
        )?;
        assert_eq!(edited["upstream_verify"], true);
        assert_eq!(edited["enabled"], false);
        assert_eq!(edited["migration_blocked"], true);
        assert_eq!(digest(&src)?, sha);
        fs::remove_dir_all(dir)?;
        Ok(())
    }
}

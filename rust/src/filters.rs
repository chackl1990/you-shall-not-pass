//! Request path rules. The editor and the Angie renderer share one compiler.
//! Production requests never pass through the Rust regular expression engine.
use crate::{Result, management, store::managed};
use regex_lite::RegexBuilder;
use rusqlite::Connection;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

pub const MAX_SETS: usize = 256;
const MAX_RULES: usize = 64;
const MAX_CHAIN: usize = 16;
pub const CODES: &[u16] = &[403, 404, 410, 418, 429, 444, 451, 503];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    pattern: String,
    case_sensitive: bool,
    action: String,
    #[serde(default)]
    target: String,
}

fn class(chars: &mut std::iter::Peekable<std::str::Chars<'_>>, glob: bool) -> Result<String> {
    let mut result = String::from("[");
    let negative = chars.next_if(|c| *c == '^' || glob && *c == '!').is_some();
    if negative {
        result.push('^');
        if glob {
            result.push('/');
        }
    }
    let mut count = 0;
    let mut previous: Option<char> = None;
    while let Some(c) = chars.next() {
        if c == ']' && count > 0 {
            result.push(']');
            return Ok(result);
        }
        if !c.is_ascii_alphanumeric() && !"_-. ".contains(c) {
            return Err("Use letters, digits, dot, space, underscore or ranges in classes.".into());
        }
        // A range spanning punctuation could silently include '/'.
        if c == '-'
            && let (Some(a), Some(&b)) = (previous, chars.peek())
            && b != ']'
        {
            let range = |v: char| match v {
                'a'..='z' => 1,
                'A'..='Z' => 2,
                '0'..='9' => 3,
                _ => 0,
            };
            if a > b || range(a) == 0 || range(a) != range(b) {
                return Err("Use ranges within a-z, A-Z or 0-9.".into());
            }
        }
        previous = Some(c);
        count += 1;
        result.push(c);
    }
    Err("Unclosed path character class.".into())
}

fn expression(pattern: &str) -> Result<String> {
    if !(1..=256).contains(&pattern.len())
        || !pattern.is_ascii()
        || pattern.bytes().any(|b| b.is_ascii_control())
    {
        return Err("Use a printable ASCII path pattern of 1–256 characters.".into());
    }
    let mut out = String::new();
    let mut repeats = 0;
    if let Some(raw) = pattern.strip_prefix('~') {
        // A shared subset of PCRE and regex-lite. No backreferences, inline
        // modes, groups, nested quantifiers or Angie variable interpolation.
        let raw = raw.trim_start();
        if raw.is_empty() {
            return Err("Missing regular expression.".into());
        }
        let mut chars = raw.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '[' => out += &class(&mut chars, false)?,
                '^' if out.is_empty() => out.push(c),
                '$' if chars.peek().is_none() => out.push(c),
                '\\' => {
                    let v = chars
                        .next()
                        .filter(|v| ".+*?[]dws".contains(*v))
                        .ok_or("Unsupported regex escape.")?;
                    write!(out, "\\{v}")?;
                }
                '*' | '+' | '?' if !out.ends_with(['*', '+', '?']) => {
                    repeats += 1;
                    out.push(c);
                }
                _ if c.is_ascii_alphanumeric() || "/._-:@% =!,".contains(c) => out.push(c),
                _ => {
                    return Err(
                        "Unsupported regex. Use anchors, character classes and simple quantifiers."
                            .into(),
                    );
                }
            }
        }
    } else {
        out.push('^');
        if !pattern.starts_with('/') {
            out.push_str("/(?:.*/)?");
        }
        let mut chars = pattern.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '*' => {
                    repeats += 1;
                    if chars.next_if_eq(&'*').is_some() {
                        if chars.next_if_eq(&'/').is_some() {
                            out.push_str("(?:.*/)?");
                        } else {
                            out.push_str(".*");
                        }
                    } else if out.ends_with('/') && matches!(chars.peek(), None | Some('/')) {
                        out.push_str("[^/]+");
                    } else {
                        out.push_str("[^/]*");
                    }
                }
                '?' => out.push_str("[^/]"),
                '[' => out += &class(&mut chars, true)?,
                '.' | '+' | '(' | ')' | '|' | '^' => write!(out, "\\{c}")?,
                _ if c.is_ascii_alphanumeric() || "/_-:@% =!,~".contains(c) => out.push(c),
                _ => return Err("Unsupported character in path glob.".into()),
            }
        }
        out.push('$');
    }
    if repeats > 8 {
        return Err("Use at most eight repetitions in a pattern.".into());
    }
    Ok(out)
}

fn check_target(rule: &Rule) -> Result<()> {
    match rule.action.as_str() {
        "allow" | "deny" | "log" | "drop" | "not_found" if rule.target.is_empty() => Ok(()),
        "redirect" if management::allowed_path(&rule.target) => Ok(()),
        "redirect"
            if rule.target.starts_with("https://")
                && rule.target.len() <= 1024
                && rule
                    .target
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"/_-.:~+?=&%".contains(&c)) =>
        {
            let uri = rule.target.parse::<http::Uri>()?;
            if !uri.host().is_some_and(|s| management::valid_host(s, false)) {
                return Err("Invalid HTTPS target.".into());
            }
            Ok(())
        }
        _ => Err("Choose an action and use a local path or HTTPS URL for redirects only.".into()),
    }
}

// Blocking rules must cover every spelling a backend may still resolve to the
// same resource. Allow and Log only keep their exact scope. So does Redirect,
// where /Docs may lead to /docs and a wider match would never end.
fn blocks(action: &str) -> bool {
    matches!(action, "deny" | "not_found" | "drop")
}

// Application servers can run /index.php for /index.php/extra (PATH_INFO).
// A glob whose last segment ends in a file extension names such a resource.
fn names_file(pattern: &str) -> bool {
    let last = pattern.rsplit('/').next().unwrap_or_default();
    !pattern.starts_with('~')
        && !last.contains("**")
        && last.rsplit_once('.').is_some_and(|(stem, extension)| {
            !stem.is_empty()
                && extension.starts_with(|c: char| c.is_ascii_alphabetic() || "[?".contains(c))
        })
}

struct Compiled {
    rule: Rule,
    regex: String,
}

fn compile(row: &Value, verify: bool) -> Result<Vec<Compiled>> {
    if !matches!(row["filter_default"].as_str(), Some("allow" | "deny")) {
        return Err("Invalid filter default.".into());
    }
    let rules = row["filter_rules"]
        .as_array()
        .filter(|a| (1..=MAX_RULES).contains(&a.len()))
        .ok_or("Provide 1–64 rules.")?;
    rules
        .iter()
        .enumerate()
        .map(|(i, raw)| {
            let parse = || -> Result<Compiled> {
                let mut rule: Rule = serde_json::from_value(raw.clone())?;
                // Apply the same semantics to drafts and previously saved sets.
                if blocks(&rule.action) {
                    rule.case_sensitive = false;
                }
                check_target(&rule)?;
                let mut regex = expression(&rule.pattern)?;
                if blocks(&rule.action) && names_file(&rule.pattern) {
                    regex.pop();
                    regex.push_str("(?:/|$)");
                }
                if verify {
                    matcher(&regex, rule.case_sensitive)?;
                }
                Ok(Compiled { rule, regex })
            };
            parse().map_err(|e| format!("Rule {}: {e}", i + 1).into())
        })
        .collect()
}
fn matcher(pattern: &str, case: bool) -> Result<regex_lite::Regex> {
    RegexBuilder::new(pattern)
        .size_limit(128 * 1024)
        .case_insensitive(!case)
        .build()
        .map_err(|_| "Invalid path expression.".into())
}

pub fn validate(row: &Value) -> Result<()> {
    if !row["name"].as_str().is_some_and(|name| {
        !name.trim().is_empty()
            && name.len() <= 80
            && name
                .chars()
                .all(|c| c.is_alphanumeric() || " ._-".contains(c))
    }) {
        return Err("Use a filter name up to 80 bytes with letters, numbers, spaces, dots, underscores or hyphens.".into());
    }
    compile(row, true)?;
    Ok(())
}

pub fn ids(row: &Value) -> Result<Vec<i64>> {
    let Some(value) = row.get("filter_ids") else {
        return Ok(vec![]);
    };
    let mut ids = Vec::new();
    for v in value.as_array().ok_or("invalid filter order")? {
        let n = v.as_i64().filter(|n| *n > 0).ok_or("invalid filter id")?;
        if ids.len() >= MAX_CHAIN || ids.contains(&n) {
            return Err("Select up to 16 different filter sets.".into());
        }
        ids.push(n);
    }
    Ok(ids)
}
pub fn code(row: &Value) -> Result<u16> {
    match row.get("filter_code") {
        None => Ok(403),
        Some(v) => v
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .filter(|n| CODES.contains(n))
            .ok_or_else(|| "invalid request filter response".into()),
    }
}

// Read-only tester. Paths are normalized, decoded paths as seen in $uri.
pub fn test(db: &Connection, input: &Value) -> Result<Value> {
    let path = input["path"]
        .as_str()
        .filter(|p| {
            p.starts_with('/')
                && p.is_ascii()
                && p.len() <= 2048
                && !p.contains("//")
                && !p.split('/').any(|s| matches!(s, "." | ".."))
                && !p.chars().any(|c| c.is_control())
                && !p.contains(['?', '#'])
        })
        .ok_or("Enter a normalized path without query or fragment.")?;
    let status = code(input)?;
    let draft = input.get("filter_rules").is_some();
    let sets = if draft {
        vec![input.clone()]
    } else {
        ids(input)?
            .into_iter()
            .map(|id| managed::get(db, "filters", id))
            .collect::<Result<Vec<_>>>()?
    };
    for set in sets {
        let mut action = "deny";
        let mut index = 0;
        let mut target = String::new();
        let rules = compile(&set, false)?;
        for (i, c) in rules.iter().enumerate() {
            if matcher(&c.regex, c.rule.case_sensitive)?.is_match(path) {
                index = i + 1;
                action = &c.rule.action;
                target = c.rule.target.clone();
                break;
            }
        }
        if index == 0 && set["filter_default"] == "allow" {
            continue;
        }
        let result = match action {
            "deny" if draft => "Deny · host response (default 403)".into(),
            "deny" => format!("Deny · {status}"),
            "drop" => "444".into(),
            "not_found" => "404".into(),
            "redirect" => format!("302 → {target}"),
            "log" => "Log only · Continue".into(),
            _ => "Allow".into(),
        };
        let name = set["name"].as_str().unwrap_or("This set");
        let label = if index == 0 {
            "Default".into()
        } else {
            format!("Rule {index}")
        };
        return Ok(
            json!({"result":format!("{name} · {label} · {result}"),"rule":index,"action":action}),
        );
    }
    Ok(json!({"result":"No matching rule · Continue","action":"allow"}))
}

#[derive(Default)]
pub(crate) struct Maps {
    // Shared across hosts. A chain refers to its tail only on a miss.
    chains: BTreeMap<Vec<i64>, String>,
    pub config: String,
    pub redirects: String,
    known: BTreeSet<i64>,
}
impl Maps {
    pub fn new(sets: &[Value], hosts: &[Value]) -> Result<Self> {
        let mut result = Self::default();
        for host in hosts.iter().filter(|h| h["enabled"] != false) {
            let chain = ids(host)?;
            code(host)?;
            if host["type"] == "management" && !chain.is_empty() {
                return Err("cannot filter the management console".into());
            }
            result.chain(&chain)?;
            for loc in host["locations"].as_array().into_iter().flatten() {
                result.chain(&ids(loc)?)?;
            }
        }
        if result.known.is_empty() {
            return Ok(result);
        }
        let mut maps = String::from("map $request $ysnp_filter { default \"\"; }\n");
        let mut redirects = String::new();
        for row in sets {
            let id = management::id(row)?;
            if !result.known.remove(&id) {
                continue;
            }
            let epoch = epoch(row)?;
            let mut rules = String::new();
            if row["filter_default"] == "deny" {
                writeln!(rules, "default deny_{id}_0_{epoch};")?;
            } else {
                rules += "default \"\";\n";
            }
            for (i, c) in compile(row, false)?.iter().enumerate() {
                let mode = if c.rule.case_sensitive { "~" } else { "~*" };
                let token = format!("{}_{id}_{}_{epoch}", c.rule.action, i + 1);
                writeln!(
                    rules,
                    "\"{mode}{}\" {token};",
                    c.regex.replace('\\', "\\\\")
                )?;
                if c.rule.action == "redirect" {
                    writeln!(redirects, "{token} \"{}\";", c.rule.target)?;
                }
            }
            // On ordinary requests reuse the original result, without running
            // any rules twice. Only the original result is logged and counted.
            writeln!(maps, "map $uri $ysnp_rf_{id} {{\n{rules}}}")?;
            writeln!(
                maps,
                "map $ysnp_policy_path $ysnp_clean_rf_{id} {{\n\"\" $ysnp_rf_{id};\n{rules}}}"
            )?;
            if maps.len() + redirects.len() + result.config.len() > 6 * 1024 * 1024 {
                return Err("generated route limit exceeded".into());
            }
        }
        if !result.known.is_empty() {
            return Err("missing request filter".into());
        }
        // Treat an explicit allow and falling through to allow identically.
        // Redirects must agree on the destination as well as the action.
        maps += "map $request $ysnp_clean_filter { default \"\"; }\n";
        for prefix in ["", "clean_"] {
            writeln!(
                maps,
                "map $ysnp_{prefix}filter $ysnp_{prefix}action {{\n{redirects}~^allow_ pass;\n~^log_ log;\n~^deny_ deny;\n~^drop_ drop;\n~^not_found_ not_found;\ndefault pass;\n}}"
            )?;
        }
        if !redirects.is_empty() {
            writeln!(
                maps,
                "map $ysnp_filter $ysnp_filter_target {{\ndefault \"\";\n{redirects}}}"
            )?;
            result.redirects =
                "if ($ysnp_filter ~ ^redirect_) { return 302 $ysnp_filter_target; }\n".into();
        }
        maps += &result.config;
        result.config = maps;
        Ok(result)
    }
    fn chain(&mut self, ids: &[i64]) -> Result<()> {
        let mut tail = String::new();
        for (i, n) in ids.iter().enumerate().rev() {
            self.known.insert(*n);
            if let Some(var) = self.chains.get(&ids[i..]) {
                tail = var.clone();
                continue;
            }
            if self.chains.len() >= 8192 {
                return Err("too many different request filter orders".into());
            }
            if tail.is_empty() {
                tail = format!("$ysnp_rf_{n}");
            } else {
                let var = format!("$ysnp_chain_{}", self.chains.len());
                writeln!(
                    self.config,
                    "map $ysnp_rf_{n} {var} {{ \"\" {tail}; default $ysnp_rf_{n}; }}"
                )?;
                let clean_tail = tail.replacen("$ysnp_", "$ysnp_clean_", 1);
                writeln!(
                    self.config,
                    "map $ysnp_clean_rf_{n} $ysnp_clean_chain_{} {{ \"\" {clean_tail}; default $ysnp_clean_rf_{n}; }}",
                    self.chains.len()
                )?;
                tail = var;
            }
            self.chains.insert(ids[i..].to_vec(), tail.clone());
        }
        Ok(())
    }
    pub fn var(&self, host: &Value, loc: &Value) -> Result<Option<&str>> {
        let mut order = ids(loc)?;
        if order.is_empty() {
            order = ids(host)?;
        }
        if order.is_empty() {
            return Ok(None);
        }
        Ok(Some(self.chains.get(&order).ok_or("unknown filter chain")?))
    }
}
pub(crate) fn epoch(row: &Value) -> Result<&str> {
    row["filter_epoch"]
        .as_str()
        .filter(|v| v.len() == 16 && v.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| "invalid filter revision".into())
}

// Counter writes are batched by the existing event collector. Separate
// storage keeps traffic from invalidating an open editor's revision.
pub(crate) fn prepare_set(db: &Connection, row: &mut Value, old: &Value) -> Result<()> {
    validate(row)?;
    if old.is_null()
        && db.query_row(
            "SELECT count(*) FROM records WHERE kind='filters'",
            [],
            |r| r.get::<_, usize>(0),
        )? >= MAX_SETS
    {
        return Err("too many request filters".into());
    }
    // Also works when a new application runs under an older image supervisor.
    db.execute_batch("CREATE TABLE IF NOT EXISTS filter_hits(filter_id INTEGER NOT NULL,rule INTEGER NOT NULL,hits INTEGER NOT NULL,PRIMARY KEY(filter_id,rule))")?;
    if old["filter_rules"] != row["filter_rules"] || old["filter_default"] != row["filter_default"]
    {
        row["filter_epoch"] = json!(managed::random_hex::<8>()?);
        if !old.is_null() {
            db.execute(
                "DELETE FROM filter_hits WHERE filter_id=?",
                [management::id(old)?],
            )?;
        }
    }
    Ok(())
}

pub(crate) fn counts(db: &Connection, id: i64) -> Result<Value> {
    let mut total = 0u64;
    let mut counts = json!({});
    let mut q = db.prepare_cached("SELECT rule,hits FROM filter_hits WHERE filter_id=?")?;
    let mut rows = q.query([id])?;
    while let Some(row) = rows.next()? {
        let n: u64 = row.get(1)?;
        total = total.saturating_add(n);
        counts[row.get::<_, u64>(0)?.to_string()] = json!(n);
    }
    counts["total"] = json!(total);
    Ok(counts)
}

pub(crate) type Hits = BTreeMap<(i64, usize, String), u64>;

pub(crate) fn flush(db: &Connection, hits: &Hits) -> Result<()> {
    if hits.is_empty() {
        return Ok(());
    }
    let mut q=db.prepare("INSERT INTO filter_hits(filter_id,rule,hits)
        SELECT id,?,? FROM records WHERE id=? AND kind='filters' AND json_extract(payload,'$.filter_epoch')=?
        ON CONFLICT(filter_id,rule) DO UPDATE SET hits=hits+excluded.hits")?;
    for ((id, index, epoch), n) in hits {
        q.execute((index, n, id, epoch))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn path_boundaries_and_case() -> Result<()> {
        for (pat, path, case, matched) in [
            ("*.php", "/one/index.php", true, true),
            ("*.php", "/ONE.PHP", false, true),
            ("*.php", "/ONE.PHP", true, false),
            ("/*.php", "/one/index.php", false, false),
            ("/*.php", "/index.php", true, true),
            ("/*", "/", true, false),
            ("/*", "/x", true, true),
            ("/*", "/x/y", true, false),
            ("/**", "/x/y", true, true),
            ("/**", "/", true, true),
            ("/foo/**/a?.[ch]", "/foo/ab.h", true, true),
            ("/foo/[!a-z]", "/foo/5", true, true),
            ("/foo/*", "/foobar/a", true, false),
            ("/foo/*", "/foo/x/y", true, false),
            ("~ ^/api/v[0-9]+/", "/api/v12/test", true, true),
            ("/a.b", "/axb", true, false),
        ] {
            assert_eq!(
                matcher(&expression(pat)?, case)?.is_match(path),
                matched,
                "{pat} {path}"
            );
        }
        Ok(())
    }
    #[test]
    fn deny_ignores_case_without_widening_allow_exceptions() -> Result<()> {
        let db = Connection::open_in_memory()?;
        let mut draft = json!({"filter_default":"allow","filter_rules":[
            {"action":"allow","case_sensitive":true,"pattern":"/health.php"},
            {"action":"deny","case_sensitive":true,"pattern":"*.php"},
            {"action":"deny","case_sensitive":true,"pattern":"/Admin/**"},
            {"action":"deny","case_sensitive":true,"pattern":"~ ^/private/"}
        ]});
        for path in [
            "/index.php",
            "/INDEX.PHP",
            "/sub/page.PhP",
            "/HEALTH.PHP",
            "/admin/x",
            "/PRIVATE/x",
        ] {
            draft["path"] = json!(path);
            assert_eq!(test(&db, &draft)?["action"], "deny", "{path}");
        }
        for path in ["/health.php", "/index.php.txt", "/app/index.html"] {
            draft["path"] = json!(path);
            assert_eq!(test(&db, &draft)?["action"], "allow", "{path}");
        }
        Ok(())
    }

    #[test]
    fn every_blocking_action_covers_letter_case_and_appended_paths() -> Result<()> {
        let db = Connection::open_in_memory()?;
        let run = |action: &str, pattern: &str, path: &str| -> Result<bool> {
            let mut rule = json!({"action":action,"case_sensitive":true,"pattern":pattern});
            if action == "redirect" {
                rule["target"] = json!("/new");
            }
            let set = json!({"filter_default":"allow","filter_rules":[rule],"path":path});
            Ok(test(&db, &set)?["rule"] == 1)
        };
        for action in ["deny", "not_found", "drop"] {
            for (pattern, path) in [
                ("/admin/**", "/ADMIN/users"),
                ("~ ^/private/", "/Private/x"),
                ("*.php", "/secret.php/"),
                ("*.php", "/app/SECRET.PHP/x/y"),
                ("/*.php", "/index.php/x"),
                ("*.php[3-8]", "/index.php5/x"),
                ("*.ph*", "/index.phtml/x"),
            ] {
                assert!(run(action, pattern, path)?, "{action} {pattern} {path}");
            }
            for (pattern, path) in [
                ("*.php", "/index.php.txt"),
                ("*.php", "/index.phpx/y"),
                ("/*.php", "/app/index.php/x"),
                ("/login", "/login/x"),
                ("/v1.0", "/v1.0/users"),
                ("*.*", "/v1.0/users"),
                ("/.well-known", "/.well-known/x"),
                ("~ [.]php$", "/index.php/x"),
            ] {
                assert!(!run(action, pattern, path)?, "{action} {pattern} {path}");
            }
        }
        for action in ["allow", "log", "redirect"] {
            assert!(run(action, "/health.php", "/health.php")?);
            for path in ["/HEALTH.PHP", "/health.php/x", "/health.php/"] {
                assert!(!run(action, "/health.php", path)?, "{action} {path}");
            }
        }
        Ok(())
    }

    #[test]
    fn invalid_patterns_targets_and_orders() {
        let mut row = json!({"name":"Test","filter_default":"allow","filter_rules":[{"action":"deny","case_sensitive":true,"pattern":""}]});
        for bad in [
            "", "[abc", "~ (a+)+", "/x$uri", "/a\";", "/a\nb", "[.-0]", "~ ^/x.*;", "~ [z-a]",
        ] {
            row["filter_rules"][0]["pattern"] = json!(bad);
            assert!(validate(&row).is_err(), "{bad}");
        }
        let rule = &mut row["filter_rules"][0];
        rule["pattern"] = json!("*.php");
        rule["action"] = json!("redirect");
        for bad in [
            "//other",
            "/x/../y",
            "http://example.test",
            "https://bad.test/$uri",
            "/a\";",
        ] {
            row["filter_rules"][0]["target"] = json!(bad);
            assert!(validate(&row).is_err(), "{bad}");
        }
        assert!(ids(&json!({"filter_ids":[1,1]})).is_err());
        assert!(code(&json!({"filter_code":200})).is_err());
    }
    #[test]
    fn tester_and_revision_safe_hit_counts() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch(
            "CREATE TABLE records(id INTEGER PRIMARY KEY,kind TEXT,payload TEXT,updated INTEGER)",
        )?;
        let mut a = json!({"name":"Public","filter_default":"allow","filter_rules":[{"action":"allow","case_sensitive":true,"pattern":"/safe.php"}]});
        let mut b = json!({"name":"Block","filter_default":"deny","filter_rules":[{"action":"deny","case_sensitive":false,"pattern":"*.php"}]});
        prepare_set(&db, &mut a, &Value::Null)?;
        prepare_set(&db, &mut b, &Value::Null)?;
        let x = managed::save(&db, "filters", &mut a)?;
        let y = managed::save(&db, "filters", &mut b)?;
        let mut input = json!({"filter_code":410,"filter_ids":[x,y],"path":"/safe.php"});
        assert_eq!(test(&db, &input)?["action"], "allow");
        input["filter_ids"] = json!([y, x]);
        assert_eq!(test(&db, &input)?["result"], "Block · Rule 1 · Deny · 410");
        input["path"] = json!("/other");
        assert_eq!(test(&db, &input)?["rule"], 0);
        input["path"] = json!("/other?file=test.php");
        assert!(test(&db, &input).is_err());
        assert_eq!(counts(&db, y)?["total"], 0);
        let epoch = epoch(&b)?.to_string();
        let hits = Hits::from([((y, 0, epoch.clone()), 2), ((y, 1, epoch), 3)]);
        flush(&db, &hits)?;
        flush(&db, &hits)?;
        assert_eq!(counts(&db, y)?, json!({"0":4,"1":6,"total":10}));
        let old = b.clone();
        b["filter_default"] = json!("allow");
        prepare_set(&db, &mut b, &old)?;
        managed::save(&db, "filters", &mut b)?;
        flush(&db, &hits)?;
        assert_eq!(counts(&db, y)?["total"], 0);
        Ok(())
    }
}

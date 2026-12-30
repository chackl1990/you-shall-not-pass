use super::{Result, Value, archive, counters, recent_http, search, stamp};
use crate::{
    management::{administrator, assigned, id},
    store::managed::{self, all, get, now},
};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct Query {
    pub log: String,
    pub scope: String,
    pub ip: String,
    pub search: String,
    pub format: String,
    pub window: String,
    pub cursor: String,
    pub page: String,
    pub before: String,
}
impl Query {
    fn matches(&self, line: &str) -> bool {
        (self.ip.is_empty() || line.split_ascii_whitespace().any(|w| w == self.ip))
            && (self.search.is_empty() || line.to_lowercase().contains(&self.search.to_lowercase()))
    }
}
fn assigned_services(db: &Connection, user: &Value) -> Result<BTreeMap<String, String>> {
    let mut labels = BTreeMap::new();
    for kind in ["hosts", "streams"] {
        for row in all(db, kind)? {
            if !administrator(user) && !assigned(user, kind, &row) {
                continue;
            }
            let scope = format!("{kind}:{}", id(&row)?);
            let name = row["name"]
                .as_str()
                .filter(|s| !s.is_empty())
                .or_else(|| row["domains"][0].as_str())
                .unwrap_or("Service");
            labels.insert(scope.clone(), format!("{name} · {scope}"));
        }
    }
    Ok(labels)
}
fn format(row: &Value) -> Result<String> {
    let time = stamp(row["at"].as_i64().unwrap_or_default())?;
    let field = |k: &str| row[k].as_str().unwrap_or_default();
    let mut parts = vec![time];
    for key in [
        "scope",
        "scheme",
        "ip",
        "country",
        "method",
        "status",
        "bytes",
        "source",
        "block",
        "reason",
        "url",
        "requested_host",
        "sni",
        "severity",
        "category",
        "detail",
        "phase",
        "hint",
        "message",
        "actor",
        "action",
        "success",
    ] {
        if !field(key).is_empty() {
            parts.push(
                field(key)
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(1400)
                    .collect(),
            )
        } else if row[key].is_boolean() || row[key].is_number() {
            parts.push(row[key].to_string())
        }
    }
    Ok(parts.join(" "))
}
fn paginate_files(
    q: &Query,
    scopes: &BTreeSet<String>,
    lines: &mut Vec<String>,
    actor: &str,
    admin: bool,
) -> Result<Option<String>> {
    let kind = if q.log == "saved_access" {
        "access"
    } else {
        q.log.as_str()
    };
    let files = archive::files(kind, scopes)?;
    let access = matches!(kind, "access" | "default");
    let filter = search::Search::parse(if access { &q.search } else { "" })?;
    let mut end = u64::MAX;
    let mut start = 0;
    let today = super::day(now())?;
    if !q.cursor.is_empty() {
        let (key, pos) = q.cursor.split_once('.').ok_or("invalid log cursor")?;
        end = pos.parse()?;
        start = files
            .iter()
            .position(|(_, _, p)| {
                crate::management::account::hash(p.to_string_lossy().as_ref()) == key
            })
            .ok_or("log rotated")?;
    }
    let mut budget = 4 * 1024 * 1024;
    for (_, scope, path) in files.into_iter().skip(start) {
        if q.log != "saved_access"
            && q.format != "history"
            && q.cursor.is_empty()
            && !(path.file_name().unwrap().to_string_lossy().contains(&today)
                || archive::source(kind).is_some_and(|s| path.ends_with(format!("{s}.log"))))
        {
            continue;
        }
        let token = crate::management::account::hash(path.to_string_lossy().as_ref());
        if budget < 4096 || lines.len() >= 500 {
            return Ok(Some(format!("{token}.{end}")));
        }
        let (begin, rows) = archive::tail(&path, end, budget)?;
        let label = path
            .parent()
            .and_then(|v| v.file_name())
            .and_then(|s| s.to_str())
            .and_then(|s| s.rsplit_once("-#"))
            .map(|(s, _)| s);
        let mut last = begin;
        for (at, line) in rows {
            if lines.len() >= 500 {
                return Ok(Some(format!("{token}.{last}")));
            }
            last = at;
            budget = budget.saturating_sub(line.len() + 1);
            if line.chars().any(|c| c.is_control() && c != '\t') {
                continue;
            }
            if access {
                let Some(row) = search::Fields::parse(&line) else {
                    continue;
                };
                if kind == "access" && !row.allowed(scopes, &scope, label)
                    || !q.ip.is_empty() && q.ip != row.ip
                    || !filter.matches(&row, &line)
                {
                    continue;
                }
                lines.push(line);
            } else if kind == "audit" {
                if let Some(safe) = search::audit(&line, admin, actor, scopes, &q.scope)
                    && q.matches(&safe)
                {
                    lines.push(safe)
                }
            } else if q.matches(&line) {
                lines.push(line)
            }
        }
        if begin > 0 {
            return Ok(Some(format!("{token}.{last}")));
        }
        end = u64::MAX;
    }
    Ok(None)
}
pub fn activity(db: &Connection, actor: &str, q: &Query) -> Result<Value> {
    let user = managed::actor(db, actor)?;
    let admin = administrator(&user);
    let scope_labels = assigned_services(db, &user)?;
    let mut allowed: BTreeSet<_> = scope_labels.keys().cloned().collect();
    if !q.scope.is_empty() {
        if !allowed.contains(&q.scope)
            && !(admin
                && (search::service(&q.scope)
                    || matches!(q.scope.as_str(), "admin" | "global" | "default" | "metrics")))
        {
            return Err("scope denied".into());
        }
        allowed.retain(|s| s == &q.scope);
        if admin && search::service(&q.scope) {
            allowed.insert(q.scope.clone());
        }
    }
    if q.search.chars().count() > 256
        || !q.ip.is_empty() && crate::access::address(&q.ip).is_err()
        || !matches!(q.format.as_str(), "" | "lines" | "history")
        || q.cursor.len() > 100
    {
        return Err("invalid log filter".into());
    }
    let mut lines = vec![];
    let mut cursor = None;
    let enabled = get(db, "settings", 1)?["monitoring_enabled"] != false;
    let kind = q.log.as_str();
    let visible = |v: &Value| {
        v["scope"].as_str().is_some_and(|s| {
            if q.scope.is_empty() {
                admin || allowed.contains(s)
            } else {
                s == q.scope
            }
        })
    };
    match kind {
        "audit" => {
            cursor = paginate_files(q, &allowed, &mut lines, actor, admin)?;
        }
        "login" | "logins" | "login_logs" => {
            let records = "login_logs";
            let end = if q.cursor.is_empty() {
                q.before.parse::<i64>().unwrap_or(i64::MAX)
            } else {
                q.cursor.parse()?
            };
            let mut query = db.prepare(
                "SELECT id,payload FROM records WHERE kind=? AND id<? ORDER BY id DESC LIMIT 20000",
            )?;
            let mut rows = query.query((records, end))?;
            let mut position = end;
            while let Some(row) = rows.next()? {
                if lines.len() >= 500 {
                    cursor = Some(position.to_string());
                    break;
                }
                position = row.get(0)?;
                let record: Value = serde_json::from_str(row.get_ref(1)?.as_str()?)?;
                if !visible(&record) {
                    continue;
                }
                let line = format(&record)?;
                if q.matches(&line) {
                    lines.push(line);
                }
            }
        }
        "access" | "saved_access"
            if kind == "saved_access" || q.format == "history" || q.window == "1" =>
        {
            cursor = paginate_files(q, &allowed, &mut lines, actor, admin)?;
        }
        "" | "access" => {
            let filter = search::Search::parse(&q.search)?;
            for row in recent_http()?.into_iter().filter(visible) {
                let line = format(&row)?;
                let status = row["status"].to_string();
                let fields = search::Fields::from_value(&row, &status);
                if (q.ip.is_empty() || fields.ip == q.ip) && filter.matches(&fields, &line) {
                    lines.push(line);
                }
                if lines.len() >= 500 {
                    break;
                }
            }
        }
        "error_counts" if admin => {
            let mut query=db.prepare("SELECT at,severity,category,occurrences FROM nginx_errors ORDER BY at DESC LIMIT 500")?;
            let mut rows = query.query([])?;
            while let Some(row) = rows.next()? {
                let line = format!(
                    "{} [{}] {} ({} occurrences)",
                    stamp(row.get(0)?)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?
                );
                if q.matches(&line) {
                    lines.push(line)
                }
            }
        }
        kind if admin && archive::source(kind).is_some() => {
            cursor = paginate_files(q, &allowed, &mut lines, actor, admin)?;
        }
        _ => return Err("access denied".into()),
    }
    lines.reverse();
    Ok(
        json!({"lines":lines,"cursor":cursor,"day":super::day(now())?,"scopes":scope_labels,"enabled":enabled}),
    )
}
pub fn history(db: &Connection, actor: &str, days: i64) -> Result<Value> {
    let user = managed::actor(db, actor)?;
    let mut series = BTreeMap::new();
    let labels = assigned_services(db, &user)?;
    let (size, count) = if days == 7 { (86400, 7) } else { (3600, 24) };
    let start = (now() / size - count + 1) * size;
    let mut totals = vec![[0i64; 5]; count as usize];
    let mut query=db.prepare("SELECT at,scope,requests,client_errors,server_errors,bytes,received FROM http_hours WHERE at>=? AND at<=? ORDER BY at")?;
    let mut rows = query.query((start, now()))?;
    while let Some(row) = rows.next()? {
        let at: i64 = row.get(0)?;
        let key: String = row.get(1)?;
        if !labels.contains_key(&key) {
            continue;
        }
        let i = ((at - start) / size) as usize;
        if i >= totals.len() {
            continue;
        }
        let table = series
            .entry(key)
            .or_insert_with(|| vec![[0i64; 5]; count as usize]);
        for j in 0..5 {
            let value = row.get::<_, i64>(j + 2)?;
            totals[i][j] = totals[i][j].saturating_add(value);
            table[i][j] = table[i][j].saturating_add(value);
        }
    }
    let mut metrics = counters();
    let mut counts = json!({"hosts":0,"streams":0,"active":0,"locks":0});
    for kind in ["hosts", "streams"] {
        for row in all(db, kind)? {
            if labels.contains_key(&format!("{kind}:{}", id(&row)?)) {
                counts[kind] = json!(counts[kind].as_i64().unwrap_or_default() + 1);
                if row["enabled"] != false {
                    counts["active"] = json!(counts["active"].as_i64().unwrap_or_default() + 1)
                }
            }
        }
    }
    counts["locks"] = json!(
        all(db, "locks")?
            .iter()
            .filter(|l| l["type"] != "white"
                && (administrator(&user)
                    || l["scope"].as_str().is_some_and(|s| labels.contains_key(s)))
                && l["expires_at"].as_i64().is_none_or(|t| t > now()))
            .count()
    );
    let enabled = get(db, "settings", 1)?["monitoring_enabled"] != false;
    if !administrator(&user) {
        metrics = Value::Null;
    }
    Ok(
        json!({"enabled":enabled,"counts":counts,"start":start,"step":size,"totals":totals,"services":series,"names":labels,"metrics":metrics}),
    )
}

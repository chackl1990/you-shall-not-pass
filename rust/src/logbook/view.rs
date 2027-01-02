use super::{Result, Value, archive, search, stamp};
use crate::{
    management::{administrator, assigned, id},
    store::managed::{self, all, get, now},
};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct Query {
    pub log: String,
    pub scope: String,
    pub ip: String,
    pub result: String,
    pub search: String,
    pub format: String,
    pub window: String,
    pub cursor: String,
    pub revision: String,
    pub page: String,
    pub before: String,
    pub position: Option<Position>,
}
impl Query {
    pub fn is_access(&self) -> bool {
        matches!(
            self.log.as_str(),
            "access" | "saved_access" | "access_allow" | "access_blocked"
        )
    }

    fn matches(&self, line: &str) -> bool {
        (self.ip.is_empty() || line.split_ascii_whitespace().any(|w| w == self.ip))
            && (self.search.is_empty() || line.to_lowercase().contains(&self.search.to_lowercase()))
    }
}
fn assigned_services(
    db: &Connection,
    user: &Value,
    access_only: bool,
    mut visible: impl FnMut(&str, &Value),
) -> Result<BTreeMap<String, String>> {
    let mut labels = BTreeMap::new();
    for kind in ["hosts", "streams"] {
        for row in all(db, kind)? {
            if access_only && kind == "hosts" && row["type"] == "management" {
                continue;
            }
            if !administrator(user) && !assigned(user, kind, &row) {
                continue;
            }
            let scope = format!("{kind}:{}", id(&row)?);
            visible(kind, &row);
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
        "filter",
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
// A cryptographically random handle is allocated by the console. Only it can
// supply a saved position. Workers rebuild and authorize the file list for
// each page. The handle never confers access to either a service or a path.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Position {
    pub day: String,
    pub live: bool,
    pub ends: BTreeMap<String, u64>,
}
fn checked_line(
    q: &Query,
    scopes: &BTreeSet<String>,
    actor: &str,
    admin: bool,
    file: &archive::LogFile,
    filter: &search::Search,
    line: String,
) -> Option<String> {
    if line.chars().any(|c| c.is_control() && c != '\t') {
        return None;
    }
    if q.log == "management" && !search::management_line(&line) {
        return None;
    }
    if q.is_access() || q.log == "default" {
        let (scope, line) = match file.scope.as_str() {
            "management" | "admin" if !admin || !scopes.contains("admin") => return None,
            "management" => ("admin", search::legacy_console(&line)?),
            scope => (scope, line),
        };
        let row = search::Fields::parse(&line)?;
        let label = file
            .path
            .parent()
            .and_then(|v| v.file_name())
            .and_then(|s| s.to_str())
            .and_then(|s| s.rsplit_once("-#"))
            .map(|(s, _)| s);
        if q.log != "default" && !row.authorized(scopes, scope, label, admin && q.scope.is_empty())
            || !q.ip.is_empty() && !row.ip.contains(&q.ip)
            || q.log == "access_allow" && row.blocked()
            || q.log == "access_blocked" && !row.blocked()
            || !filter.matches(&row, &line)
        {
            return None;
        }
        Some(line)
    } else if q.log == "audit" {
        search::audit(&line, admin, actor, scopes, &q.scope).filter(|s| q.matches(s))
    } else {
        q.matches(&line).then_some(line)
    }
}
struct Candidates {
    key: String,
    file: archive::LogFile,
    window: archive::Window,
    head: Option<(u64, String)>,
}
impl Candidates {
    fn advance(
        &mut self,
        budget: &mut usize,
        checked: &mut impl FnMut(&archive::LogFile, String) -> Option<String>,
    ) -> Result<Option<String>> {
        while let Some((at, line)) = self.window.next_line(budget)? {
            if let Some(line) = checked(&self.file, line) {
                let timestamp = line.get(..20).unwrap_or_default().to_owned();
                self.head = Some((at, line));
                return Ok(Some(timestamp));
            }
        }
        Ok(None)
    }
}

fn merge_page(
    files: Vec<archive::LogFile>,
    page: &mut Position,
    lines: &mut Vec<String>,
    mut checked: impl FnMut(&archive::LogFile, String) -> Option<String>,
) -> Result<()> {
    // Keep only one matching line per source. Only advance the source
    // selected by the merge, preserving tie order and the original offsets.
    let mut budget = super::MAX_BYTES as usize;
    let previous = std::mem::take(&mut page.ends);
    let mut sources = Vec::new();
    let mut newest = std::collections::BinaryHeap::new();
    for file in files {
        let key = file.key();
        let end = if previous.is_empty() {
            u64::MAX
        } else if let Some(end) = previous.get(&key) {
            *end
        } else {
            continue;
        };
        if budget < 16384 {
            let end = if end == u64::MAX && file.path.extension().is_none_or(|ext| ext != "gz") {
                file.path.symlink_metadata().map_or(0, |s| s.len())
            } else {
                end
            };
            if end > 0 {
                page.ends.insert(key, end);
            }
            continue;
        }
        // A missing, corrupt or oversized historical part cannot prevent
        // access to the other authorized sources or earlier days.
        let Ok(window) = archive::tail(&file.path, end, &mut budget) else {
            continue;
        };
        let mut source = Candidates {
            key,
            file,
            window,
            head: None,
        };
        if let Some(timestamp) = source
            .advance(&mut budget, &mut checked)
            .unwrap_or_else(|_| {
                source.window.next = 0;
                None
            })
        {
            page.ends.insert(source.key.clone(), source.window.end);
            newest.push((timestamp, sources.len()));
            sources.push(source);
        } else if source.window.next > 0 {
            page.ends.insert(source.key, source.window.next);
        }
    }
    while lines.len() < 500 {
        let Some((_, i)) = newest.pop() else { break };
        let source = &mut sources[i];
        let (offset, line) = source.head.take().ok_or("missing log position")?;
        lines.push(line);
        let end = if let Some(timestamp) =
            source
                .advance(&mut budget, &mut checked)
                .unwrap_or_else(|_| {
                    source.window.next = 0;
                    None
                }) {
            newest.push((timestamp, i));
            offset
        } else {
            source.window.next
        };
        if end > 0 {
            *page.ends.get_mut(&source.key).ok_or("missing log cursor")? = end;
        } else {
            page.ends.remove(&source.key);
        }
    }
    if page.ends.len() > 16384 {
        return Err("too many log files".into());
    }
    Ok(())
}
// Only the currently authorized input set participates. No log text is
// cached, and changed permissions always invalidate a live window.
fn live_revision(
    files: &[archive::LogFile],
    day: &str,
    q: &Query,
    scopes: &BTreeSet<String>,
    actor: &str,
    admin: bool,
) -> Result<String> {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::MetadataExt;
    let mut hash = Sha256::new();
    serde_json::to_writer(
        &mut hash,
        &(
            actor, admin, scopes, day, &q.log, &q.scope, &q.ip, &q.search,
        ),
    )?;
    for file in files {
        let Ok(st) = file.path.symlink_metadata() else {
            continue;
        };
        if !st.is_file() || st.nlink() != 1 {
            continue;
        }
        serde_json::to_writer(
            &mut hash,
            &(
                &file.path,
                st.dev(),
                st.ino(),
                st.len(),
                st.mtime(),
                st.mtime_nsec(),
                st.ctime(),
                st.ctime_nsec(),
            ),
        )?;
    }
    Ok(format!("{:x}", hash.finalize()))
}

fn paginate_files(
    q: &Query,
    scopes: &BTreeSet<String>,
    lines: &mut Vec<String>,
    actor: &str,
    admin: bool,
    cutoff: &str,
) -> Result<(Value, String, String)> {
    let kind = if q.is_access() {
        "access"
    } else {
        q.log.as_str()
    };
    let filter = search::Search::parse(if matches!(kind, "access" | "default") {
        &q.search
    } else {
        ""
    })?;
    let today = super::day(now())?;
    let live_day = (q.format != "history" && q.position.is_none()).then_some(today.as_str());
    let mut files = archive::files(kind, scopes, admin && q.scope.is_empty(), live_day)?;
    files.retain(|f| f.day.as_str() >= cutoff);
    let mut page = if let Some(pos) = &q.position {
        if pos.day.as_str() < cutoff || pos.ends.is_empty() {
            return Err("log position expired".into());
        }
        if !files
            .iter()
            .any(|f| f.day == pos.day && pos.ends.contains_key(&f.key()))
        {
            return Err("log rotated".into());
        }
        pos.clone()
    } else if q.format == "history" {
        let before = if q.cursor.is_empty() {
            &today
        } else {
            q.cursor
                .strip_prefix("archives:")
                .filter(|d| d.len() == 10 && *d <= today.as_str())
                .ok_or("invalid cursor")?
        };
        files.retain(|f| !f.current && f.day.as_str() < before);
        let Some(first) = files.first() else {
            return Ok((Value::Null, String::new(), String::new()));
        };
        Position {
            day: first.day.clone(),
            live: false,
            ends: BTreeMap::new(),
        }
    } else {
        files.retain(|f| f.day == today || f.current);
        let day = files
            .first()
            .map_or_else(|| today.clone(), |f| f.day.clone());
        Position {
            day,
            live: true,
            ends: BTreeMap::new(),
        }
    };
    let more = !page.live && files.iter().any(|f| !f.current && f.day < page.day);
    files.retain(|f| f.day == page.day);
    let revision = if page.live && q.position.is_none() && q.window == "1" && q.format != "history"
    {
        let rev = live_revision(&files, &page.day, q, scopes, actor, admin)?;
        if q.format == "lines" && q.revision == rev {
            return Ok((Value::Null, page.day, rev));
        }
        rev
    } else {
        String::new()
    };
    merge_page(files, &mut page, lines, |file, line| {
        checked_line(q, scopes, actor, admin, file, &filter, line)
    })?;
    let cursor = if !page.ends.is_empty() {
        serde_json::to_value(&page)?
    } else if page.live || more {
        json!(format!("archives:{}", page.day))
    } else {
        Value::Null
    };
    Ok((cursor, page.day, revision))
}
#[derive(PartialEq)]
pub(super) struct Permissions {
    pub admin: bool,
    pub scope_labels: BTreeMap<String, String>,
    pub allowed: BTreeSet<String>,
}
pub(super) fn permissions(db: &Connection, actor: &str, q: &Query) -> Result<Permissions> {
    let user = managed::actor(db, actor)?;
    let admin = administrator(&user);
    let mut scope_labels = if q.scope.is_empty()
        && !q.is_access()
        && !matches!(
            q.log.as_str(),
            "" | "login" | "logins" | "login_logs" | "audit"
        ) {
        BTreeMap::new()
    } else {
        assigned_services(db, &user, q.is_access(), |_, _| {})?
    };
    if admin {
        if q.is_access() {
            scope_labels.insert("admin".into(), "Management".into());
        } else {
            scope_labels.insert("admin".into(), "Administration".into());
            scope_labels.insert("global".into(), "Global".into());
        }
    }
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
        || q.ip.len() > 64
        || !q
            .ip
            .bytes()
            .all(|c| c.is_ascii_hexdigit() || matches!(c, b'.' | b':'))
        || !matches!(q.result.as_str(), "" | "success" | "failed")
        || !matches!(q.format.as_str(), "" | "lines" | "history")
        || q.cursor.len() > 100
        || q.revision.len() > 64
    {
        return Err("invalid log filter".into());
    }
    Ok(Permissions {
        admin,
        scope_labels,
        allowed,
    })
}
pub fn activity(db: &Connection, actor: &str, q: &Query) -> Result<Value> {
    activity_with_settings(db, actor, q, &get(db, "settings", 1)?)
}
pub(super) fn activity_with_settings(
    db: &Connection,
    actor: &str,
    q: &Query,
    settings: &Value,
) -> Result<Value> {
    let Permissions {
        admin,
        scope_labels,
        allowed,
    } = permissions(db, actor, q)?;
    let mut lines = vec![];
    let mut logins = vec![];
    let mut cursor = Value::Null;
    let mut revision = String::new();
    let mut date = super::day(now())?;
    let enabled = settings["monitoring_enabled"] != false;
    let cutoff =
        super::day(now() - 86400 * settings["retention"].as_i64().unwrap_or(30).clamp(1, 365))?;
    let interval = settings["log_interval"].as_u64().unwrap_or(30).clamp(1, 60);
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
            (cursor, date, revision) =
                paginate_files(q, &allowed, &mut lines, actor, admin, &cutoff)?;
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
                    cursor = Value::String(position.to_string());
                    break;
                }
                position = row.get(0)?;
                let record: Value = serde_json::from_str(row.get_ref(1)?.as_str()?)?;
                if !visible(&record)
                    || !record["ip"].as_str().is_some_and(|ip| ip.contains(&q.ip))
                    || !q.result.is_empty() && record["success"] != (q.result == "success")
                {
                    continue;
                }
                // Do not forward submitted names, identities or challenge data.
                logins.push(
                    json!({"at":record["at"],"scope":record["scope"],"ip":record["ip"],
                    "success":record["success"]==true,"setup":record["setup"]==true}),
                );
                lines.push(format(&record)?);
            }
        }
        _ if q.is_access()
            && (kind != "access"
                || q.format == "history"
                || q.window == "1"
                || q.format == "lines") =>
        {
            (cursor, date, revision) =
                paginate_files(q, &allowed, &mut lines, actor, admin, &cutoff)?;
        }
        "" | "access" => {
            let filter = search::Search::parse(&q.search)?;
            super::visit_recent(|row| {
                if !visible(&row) {
                    return Ok(true);
                }
                let line = format(&row)?;
                let status = row["status"].to_string();
                let fields = search::Fields::from_value(&row, &status);
                if (q.ip.is_empty() || fields.ip == q.ip) && filter.matches(&fields, &line) {
                    lines.push(line);
                }
                Ok(lines.len() < 500)
            })?;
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
        kind if admin && kind != "admin" && archive::source(kind).is_some() => {
            (cursor, date, revision) =
                paginate_files(q, &allowed, &mut lines, actor, admin, &cutoff)?;
        }
        _ => return Err("access denied".into()),
    }
    if !revision.is_empty() && q.format == "lines" && q.revision == revision {
        return Ok(json!({"unchanged":true,"enabled":enabled}));
    }
    lines.reverse();
    Ok(
        json!({"revision":revision,"lines":lines,"logins":logins,"cursor":cursor,"day":date,"scopes":scope_labels,"enabled":enabled,"interval":interval}),
    )
}
// Read only the fields needed for counters and change detection on each
// three-second poll. Keep credentials and unassigned activity out of the
// projection. Fetch the tables and charts only when their inputs change.
pub fn overview_state(db: &Connection, actor: &Value) -> Result<Value> {
    let admin = administrator(actor);
    let at = now();
    let mut services = db.prepare_cached(
        "SELECT kind,id,updated,json_type(payload,'$.enabled') IS NOT 'false'
         FROM records WHERE kind IN ('hosts','streams') AND
           (?1 OR (COALESCE(json_extract(payload,'$.type'),'')<>'management' AND
            json_type(payload,'$.manager_ids')='array' AND
            EXISTS(SELECT 1 FROM json_each(records.payload,'$.manager_ids')
                   WHERE type='integer' AND value=?2))) ORDER BY id",
    )?;
    let mut scopes = BTreeSet::new();
    let mut versions = Vec::new();
    let (mut hosts, mut streams, mut active) = (0, 0, 0);
    let mut rows = services.query((admin, id(actor)?))?;
    while let Some(row) = rows.next()? {
        let kind = row.get_ref(0)?.as_str()?;
        let key = format!("{kind}:{}", row.get::<_, i64>(1)?);
        if kind == "hosts" {
            hosts += 1;
        } else {
            streams += 1;
        }
        let enabled = row.get::<_, bool>(3)?;
        active += i64::from(enabled);
        versions.push((key.clone(), row.get::<_, i64>(2)?, enabled));
        scopes.insert(key);
    }
    let mut locks = db.prepare_cached(
        "SELECT json_extract(payload,'$.scope') FROM records WHERE kind='locks'
        AND json_extract(payload,'$.type') IS NOT 'white' AND
        (json_type(payload,'$.expires_at') IS NOT 'integer' OR json_extract(payload,'$.expires_at')>?1)"
    )?;
    let mut blocks = locks.query([at])?;
    let mut count = 0;
    while let Some(row) = blocks.next()? {
        if admin
            || row
                .get_ref(0)?
                .as_str()
                .is_ok_and(|scope| scopes.contains(scope))
        {
            count += 1;
        }
    }

    let remote = super::victoria::remote_reads(db)?;
    let latest: Option<i64> = if remote {
        None
    } else if admin {
        db.prepare_cached("SELECT max(id) FROM records WHERE kind='login_logs'")?
            .query_row([], |r| r.get(0))?
    } else {
        db.prepare_cached(
            "SELECT max(id) FROM records WHERE kind='login_logs'
             AND json_extract(payload,'$.scope') IN (SELECT value FROM json_each(?1))",
        )?
        .query_row([serde_json::to_string(&scopes)?], |r| r.get(0))?
    };
    let hour = at / 3600 * 3600;
    let mut history =
        db.prepare_cached("SELECT scope,requests FROM http_hours WHERE at>=?1 AND at<=?2")?;
    let mut saved = 0i64;
    let mut rows = history.query((hour - 3600, hour))?;
    while let Some(row) = rows.next()? {
        if scopes.contains(row.get_ref(0)?.as_str()?) {
            saved = saved.saturating_add(row.get(1)?);
        }
    }
    let services = crate::management::digest(&json!(versions));
    Ok(json!({"admin":admin,"scopes":scopes,"remote":remote,
        "counts":{"hosts":hosts,"streams":streams,"active":active,"locks":count},
        "revision":crate::management::digest(&json!([services,latest,remote])),
        "history_revision":crate::management::digest(&json!([services,hour,saved]))}))
}

pub fn history(db: &Connection, actor: &str, days: i64) -> Result<Value> {
    let user = managed::actor(db, actor)?;
    let mut series = BTreeMap::new();
    let state = overview_state(db, &user)?;
    let mut recent = std::collections::VecDeque::with_capacity(10);
    let labels = assigned_services(db, &user, false, |kind, row| {
        if recent.len() == 10 {
            recent.pop_back();
        }
        recent.push_front(json!({"kind":kind,"id":row["id"],"name":row["name"],
            "active":row["enabled"]!=false,"port":row["incoming_port"],
            "domains":row["domains"],"login":row["login"]}));
    })?;
    let admin = administrator(&user);
    let mut attempts = vec![];
    if state["remote"] != true {
        let mut events = db.prepare(
            "SELECT payload FROM records WHERE kind='login_logs' ORDER BY id DESC LIMIT 20000",
        )?;
        let mut logins = events.query([])?;
        while let Some(row) = logins.next()? {
            let v: Value = serde_json::from_str(row.get_ref(0)?.as_str()?)?;
            if admin || v["scope"].as_str().is_some_and(|s| labels.contains_key(s)) {
                attempts.push(json!({"at":v["at"],"ip":v["ip"],"success":v["success"]==true}));
                if attempts.len() == 6 {
                    break;
                }
            }
        }
    }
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
    let settings = get(db, "settings", 1)?;
    let enabled = settings["monitoring_enabled"] != false;

    Ok(
        json!({"enabled":enabled,"native":administrator(&user) && settings["native_metrics"]!=false,
            "window":settings["log_interval"],"counts":state["counts"],"revision":state["revision"],
            "history_revision":state["history_revision"],"start":start,"step":size,"totals":totals,"services":series,"names":labels,"recent":recent,"attempts":attempts,"remote":state["remote"]}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{File, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    #[test]
    fn live_window_revalidates_inputs_and_file_identity() -> Result<()> {
        let path = std::env::temp_dir().join(format!("log-{}.log", managed::random_hex::<12>()?));
        let mut out = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)?;
        let files = [archive::LogFile {
            day: "2027-01-01".into(),
            path: path.clone(),
            current: true,
            scope: "hosts:1".into(),
        }];
        let q = Query {
            log: "access".into(),
            window: "1".into(),
            ..Default::default()
        };
        let allowed = BTreeSet::from(["hosts:1".into()]);
        let revision = |query: &Query, scopes: &BTreeSet<String>, admin: bool| {
            live_revision(&files, "2027-01-01", query, scopes, "operator", admin)
        };
        let first = revision(&q, &allowed, false)?;
        let mut poll = q.clone();
        poll.format = "lines".into();
        poll.revision = first.clone();
        assert_eq!(first, revision(&poll, &allowed, false)?);
        assert_ne!(first, revision(&poll, &BTreeSet::new(), false)?);
        assert_ne!(first, revision(&poll, &allowed, true)?);
        poll.search = "403".into();
        assert_ne!(first, revision(&poll, &allowed, false)?);
        writeln!(out, "changed")?;
        let second = revision(&q, &allowed, false)?;
        assert_ne!(first, second);
        std::fs::remove_file(&path)?;
        std::fs::write(&path, "changed\n")?;
        assert_ne!(second, revision(&q, &allowed, false)?);
        std::fs::remove_file(path)?;
        Ok(())
    }

    #[test]
    fn overview_refresh_uses_current_assignments_and_visible_activity_only() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch(
            "CREATE TABLE records (id INTEGER PRIMARY KEY,kind TEXT,payload TEXT,updated INTEGER);
            CREATE TABLE http_hours (at INTEGER,scope TEXT,requests INTEGER);",
        )?;
        let add = |id: i64, kind: &str, row: Value| -> Result<()> {
            db.execute(
                "INSERT INTO records VALUES (?,?,?,1)",
                (id, kind, row.to_string()),
            )?;
            Ok(())
        };
        let manager = json!({"id":8,"enabled":true});
        let admin = json!({"id":9,"admin":true,"enabled":true});
        add(
            1,
            "hosts",
            json!({"manager_ids":[8],"enabled":true,"token":"sensitive"}),
        )?;
        add(2, "hosts", json!({"manager_ids":[8],"type":"management"}))?;
        add(3, "streams", json!({"manager_ids":[8],"enabled":false}))?;
        add(4, "hosts", json!({"manager_ids":{"bad":8}}))?;
        add(5, "locks", json!({"scope":"hosts:1"}))?;
        add(6, "locks", json!({"scope":"hosts:1","type":"white"}))?;
        add(7, "locks", json!({"scope":"streams:3","expires_at":1}))?;
        add(8, "locks", json!({"scope":"hosts:2"}))?;
        let visible = overview_state(&db, &manager)?;
        assert_eq!(
            visible["counts"],
            json!({"hosts":1,"streams":1,"active":1,"locks":1})
        );
        assert_eq!(visible["scopes"], json!(["hosts:1", "streams:3"]));
        assert!(!visible.to_string().contains("sensitive"));
        assert_eq!(
            overview_state(&db, &admin)?["counts"],
            json!({"hosts":3,"streams":1,"active":3,"locks":2})
        );
        add(10, "login_logs", json!({"scope":"hosts:2"}))?;
        db.execute(
            "INSERT INTO http_hours VALUES(?,'hosts:2',1)",
            [now() / 3600 * 3600],
        )?;
        assert_eq!(visible, overview_state(&db, &manager)?);
        add(11, "login_logs", json!({"scope":"hosts:1"}))?;
        let signed = overview_state(&db, &manager)?;
        assert_ne!(visible["revision"], signed["revision"]);
        assert_eq!(visible["history_revision"], signed["history_revision"]);
        db.execute(
            "INSERT INTO http_hours VALUES(?,'hosts:1',1)",
            [now() / 3600 * 3600],
        )?;
        assert_ne!(
            signed["history_revision"],
            overview_state(&db, &manager)?["history_revision"]
        );
        db.execute("DELETE FROM records WHERE id=1", [])?;
        let reduced = overview_state(&db, &manager)?;
        assert_eq!(
            reduced["counts"],
            json!({"hosts":0,"streams":1,"active":0,"locks":0})
        );
        assert_ne!(reduced["revision"], signed["revision"]);
        Ok(())
    }

    #[test]
    fn management_access_is_an_admin_scope_even_for_older_console_files() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch(
            r#"CREATE TABLE records(id INTEGER PRIMARY KEY,kind TEXT,payload TEXT,updated INTEGER);
            INSERT INTO records VALUES
            (1,'users','{"id":1,"username":"root","admin":true,"enabled":true}',1),
            (2,'users','{"id":2,"username":"operator","admin":false,"enabled":true}',1),
            (3,'hosts','{"id":3,"name":"Site","manager_ids":[2]}',1),
            (4,'hosts','{"id":4,"type":"management","manager_ids":[2]}',1);"#,
        )?;
        let mut q = Query {
            log: "access".into(),
            ..Default::default()
        };
        let manager = permissions(&db, "operator", &q)?;
        assert_eq!(manager.allowed, BTreeSet::from(["hosts:3".into()]));
        let admin = permissions(&db, "root", &q)?;
        assert_eq!(admin.scope_labels["admin"], "Management");
        assert!(!admin.allowed.contains("hosts:4"));
        q.scope = "admin".into();
        assert!(permissions(&db, "operator", &q).is_err());
        let scoped = permissions(&db, "root", &q)?;
        assert_eq!(scoped.allowed, BTreeSet::from(["admin".into()]));
        let filter = search::Search::parse("AT 403")?;
        let current = "2027-01-02T00:00:00Z https1.1 management AT 192.0.2.2 GET 403 42 reason=hard_lock /settings";
        let old =
            "2027-01-02T00:00:00Z  https1.1 management AT 192.0.2.2 GET /settings 403 42 hard_lock";
        let notice = "2027-01-02T00:00:00Z  Management ready";
        for (scope, line) in [("admin", current), ("management", old)] {
            let file = archive::LogFile {
                scope: scope.into(),
                day: "2027-01-02".into(),
                current: false,
                path: "management/test.log".into(),
            };
            let visible = |q: &Query, p: &Permissions| {
                checked_line(q, &p.allowed, "test", p.admin, &file, &filter, line.into())
            };
            q.scope.clear();
            assert!(visible(&q, &manager).is_none());
            assert_eq!(visible(&q, &admin).as_deref(), Some(current));
            q.scope = "hosts:3".into();
            assert!(visible(&q, &permissions(&db, "root", &q)?).is_none());
            q.scope = "admin".into();
            q.log = "access_blocked".into();
            assert_eq!(visible(&q, &scoped).as_deref(), Some(current));
            q.log = "access_allow".into();
            assert!(visible(&q, &scoped).is_none());
            q.log = "access".into();
        }
        assert!(!search::management_line(old));
        assert!(search::management_line(notice));
        assert!(search::legacy_console(notice).is_none());
        Ok(())
    }

    #[test]
    fn split_access_views_apply_scope_and_search_to_both_outcomes() -> Result<()> {
        let file = archive::LogFile {
            day: "2026-12-10".into(),
            scope: "hosts:7".into(),
            path: "hosts/Managed-#7/access.log".into(),
            current: false,
        };
        let scopes = BTreeSet::from(["hosts:7".into()]);
        let filter = search::Search::parse("DE 403")?;
        for log in ["access_allow", "access_blocked", "access"] {
            let q = Query {
                log: log.into(),
                ..Default::default()
            };
            let visible = |scopes: &BTreeSet<String>, detail: &str| {
                checked_line(
                    &q,
                    scopes,
                    "manager",
                    false,
                    &file,
                    &filter,
                    format!("2026-12-10T00:00:00Z Managed DE 192.0.2.1 GET {detail}"),
                )
                .is_some()
            };
            assert_eq!(visible(&scopes, "403 0 upstream"), log != "access_blocked");
            assert_eq!(
                visible(&scopes, "403 0 access-denied"),
                log != "access_allow"
            );
            assert!(!visible(&scopes, "200 0"));
            assert!(!visible(&BTreeSet::new(), "403 0 upstream"));
            assert!(!visible(&BTreeSet::new(), "403 0 access-denied"));
        }
        Ok(())
    }

    // Port of the shared live-window and filtering cases in logbook_test.
    #[test]
    fn merged_live_offsets_survive_appends_and_keep_each_scoped_line_once() -> Result<()> {
        let root = std::env::temp_dir().join(format!("log-{}", managed::random_hex::<12>()?));
        archive::directory(&root, true)?;
        let mut expected = Vec::new();
        let mut files = Vec::new();
        let mut scopes = BTreeSet::new();
        for host in 1..=2 {
            let path = root.join(format!("{host}.log"));
            let scope = format!("hosts:{host}");
            scopes.insert(scope.clone());
            let mut out = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?;
            for i in 0..620 {
                let t = stamp(1800000000 + 2 * i + host)?;
                writeln!(out, "{t} {scope} 192.0.2.1 GET 200 0")?;
                let line = format!("{t} {scope} 192.0.2.1 GET 502 {i}");
                writeln!(out, "{line}")?;
                expected.push(line);
            }
            files.push(archive::LogFile {
                day: super::super::day(1800000000)?,
                scope,
                path,
                current: false,
            });
        }
        let mut broken = files[0].clone();
        broken.path = root.join("broken.log.gz");
        std::fs::write(&broken.path, b"bad")?;
        files.push(broken);
        let query = Query {
            log: "access".into(),
            ip: "192.0.2.1".into(),
            search: "5xx".into(),
            ..Default::default()
        };
        let filter = search::Search::parse(&query.search)?;
        let mut pos = Position {
            day: files[0].day.clone(),
            live: true,
            ends: BTreeMap::new(),
        };
        let mut result = vec![];
        for size in [500, 500, 240] {
            let mut lines = vec![];
            merge_page(files.clone(), &mut pos, &mut lines, |file, line| {
                checked_line(&query, &scopes, "operator", false, file, &filter, line)
            })?;
            assert_eq!(lines.len(), size);
            result.extend(lines);
            let mut out = File::options().append(true).open(&files[0].path)?;
            writeln!(out, "2027-01-15T10:00:00Z hosts:1 192.0.2.1 GET 502 9000")?;
        }
        assert!(pos.ends.is_empty());
        expected.sort_unstable_by(|a, b| b.cmp(a));
        assert_eq!(result, expected);
        std::fs::remove_dir_all(root)?;
        Ok(())
    }
}

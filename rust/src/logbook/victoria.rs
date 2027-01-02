//! Optional remote log transport. Only the isolated reader and log worker
//! open network connections. Credentials never enter the gateway config.
use super::{Result, Value, archive, search};
use crate::store::{Secrets, managed};
use base64::{Engine, engine::general_purpose::STANDARD};
use flate2::{Compression, write::GzEncoder};
use serde_json::json;
use std::{collections::BTreeMap, io::Write, time::Duration};
use ureq::tls::{Certificate, RootCerts, TlsConfig};

mod queue;
mod read;
pub(super) use queue::Queue;
pub use read::logs;

pub(crate) fn remote_reads(db: &rusqlite::Connection) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM records WHERE kind='settings' AND id=1
        AND json_extract(payload,'$.vl_enabled')=1 AND json_extract(payload,'$.vl_read')=1)",
        [],
        |r| r.get(0),
    )?)
}
pub const CATEGORIES: &[&str] = &[
    "access_allow",
    "access_blocked",
    "default",
    "tls_rejected",
    "errors",
    "login_logs",
    "audit",
    "acme",
    "management",
    "public",
    "relay",
];
fn text<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}
fn endpoint(raw: &str) -> Result<String> {
    let uri = raw.parse::<http::Uri>()?;
    if raw.len() > 2048
        || !matches!(uri.scheme_str(), Some("http" | "https"))
        || uri.host().is_none_or(str::is_empty)
        || uri.authority().is_none_or(|a| a.as_str().contains('@'))
        || raw.contains(['?', '#', '\\'])
        || raw.chars().any(char::is_whitespace)
    {
        return Err("invalid VictoriaLogs URL".into());
    }
    Ok(raw.trim_end_matches('/').to_owned())
}
pub(crate) fn configure(row: &mut Value, old: &Value, key: &Secrets, password: &str) -> Result<()> {
    for k in ["vl_url", "vl_read_url"] {
        if !text(row, k).is_empty() {
            endpoint(text(row, k))?;
        }
    }
    if !text(row, "vl_ca").is_empty() {
        crate::live_certs::ca_bundle(text(row, "vl_ca").as_bytes())?;
    }
    if !matches!(text(row, "vl_auth"), "" | "none" | "basic" | "bearer") {
        return Err("invalid authentication".into());
    }
    if matches!(text(row, "vl_auth"), "none" | "") {
        row.as_object_mut().unwrap().remove("vl_encrypted");
    } else if !password.is_empty() {
        if password.len() > 2048 || password.chars().any(char::is_control) {
            return Err("invalid credential".into());
        }
        row["vl_encrypted"] = json!(key.encrypt(password.as_bytes())?);
    } else if row["vl_encrypted"].is_string()
        && [
            "vl_url",
            "vl_read_url",
            "vl_username",
            "vl_auth",
            "vl_verify",
            "vl_ca",
            "vl_account",
            "vl_project",
        ]
        .iter()
        .any(|&k| {
            if k == "vl_verify" {
                (row[k] == false) != (old[k] == false)
            } else {
                text(row, k) != text(old, k)
            }
        })
    {
        return Err("re-enter credentials after changing the destination".into());
    }
    if row["vl_enabled"] == true {
        Client::new(row, key)?;
    }
    Ok(())
}

#[derive(Clone)]
pub(super) struct Client {
    agent: ureq::Agent,
    instance: String,
    write: String,
    read: String,
    headers: Vec<(&'static str, String)>,
    excluded: Vec<String>,
}
impl Client {
    fn new(v: &Value, key: &Secrets) -> Result<Self> {
        crate::tls_provider();
        let instance = text(v, "vl_instance");
        if instance.is_empty()
            || instance.len() > 128
            || !instance
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        {
            return Err("invalid VictoriaLogs instance".into());
        }
        let write = endpoint(text(v, "vl_url"))?;
        let read = match text(v, "vl_read_url") {
            "" => write.clone(),
            s => endpoint(s)?,
        };
        let mut headers = vec![];
        for (k, name) in [("vl_account", "AccountID"), ("vl_project", "ProjectID")] {
            if !text(v, k).is_empty() {
                headers.push((name, text(v, k).parse::<u32>()?.to_string()))
            }
        }
        let auth = text(v, "vl_auth");
        if !matches!(auth, "" | "none") {
            let secret =
                zeroize::Zeroizing::new(String::from_utf8(key.decrypt(text(v, "vl_encrypted"))?)?);
            let name = text(v, "vl_username");
            let value = match auth {
                "basic" if !name.is_empty() && !name.contains(':') => format!(
                    "Basic {}",
                    STANDARD.encode(format!("{name}:{}", secret.as_str()))
                ),
                "bearer" => format!("Bearer {}", secret.as_str()),
                _ => return Err("invalid authentication".into()),
            };
            http::HeaderValue::from_str(&value)?;
            headers.push(("Authorization", value));
        }
        let mut tls = TlsConfig::builder().disable_verification(v["vl_verify"] == false);
        let ca = text(v, "vl_ca");
        if !ca.is_empty() {
            crate::live_certs::ca_bundle(ca.as_bytes())?;
            let certs = pem::parse_many(ca)?
                .into_iter()
                .map(|p| Certificate::from_der(p.contents()).to_owned())
                .collect::<Vec<_>>();
            tls = tls.root_certs(RootCerts::from(certs));
        }
        let agent = ureq::Agent::config_builder()
            .tls_config(tls.build())
            .proxy(None)
            .max_redirects(0)
            .timeout_connect(Some(Duration::from_secs(2)))
            .timeout_global(Some(Duration::from_secs(5)))
            .max_response_header_size(32768)
            .build()
            .new_agent();
        let excluded = CATEGORIES
            .iter()
            .filter(|k| v[format!("vl_{k}")] == false)
            .map(|k| k.to_string())
            .collect();
        Ok(Self {
            agent,
            instance: instance.into(),
            write,
            read,
            headers,
            excluded,
        })
    }
    fn post(&self, write: bool, body: &[u8]) -> Result<ureq::Body> {
        let url = if write {
            format!(
                "{}/insert/jsonline?_stream_fields=instance,host,stream,log_type",
                self.write
            )
        } else {
            format!("{}/select/logsql/query", self.read)
        };
        let mut req = self.agent.post(url);
        for (name, value) in &self.headers {
            req = req.header(*name, value.as_str());
        }
        if write {
            req = req
                .header("Content-Encoding", "gzip")
                .header("Content-Type", "application/stream+json")
        } else {
            req = req.header("Content-Type", "application/x-www-form-urlencoded")
        }
        let r = req.send(body)?;
        if !r.status().is_success() {
            return Err("VictoriaLogs HTTP error".into());
        }
        Ok(r.into_body())
    }
    fn send(&self, bytes: &[u8]) -> Result<()> {
        let mut e = GzEncoder::new(Vec::new(), Compression::fast());
        e.write_all(bytes)?;
        self.post(true, &e.finish()?)?;
        Ok(())
    }
    fn accepts(&self, category: &str) -> bool {
        !self.excluded.iter().any(|c| c == category)
    }
    #[cfg(test)]
    fn encode(&self, row: &Value, labels: &BTreeMap<String, String>) -> Result<Option<Vec<u8>>> {
        let mut bytes = Vec::new();
        Ok(self
            .write_event(
                row,
                labels,
                &mut bytes,
                &mut String::new(),
                &mut super::Timestamp::default(),
            )?
            .then_some(bytes))
    }

    fn write_event(
        &self,
        row: &Value,
        labels: &BTreeMap<String, String>,
        bytes: &mut Vec<u8>,
        msg: &mut String,
        time: &mut super::Timestamp,
    ) -> Result<bool> {
        use serde::ser::{SerializeMap, Serializer};
        use std::fmt::Write as _;
        let kind = text(row, "scope");
        let access = kind == "admin" || search::service(kind);
        let scope = if access {
            kind
        } else if kind == "errors" {
            text(row, "service")
        } else {
            text(row, "resource")
        };
        let status = row["status"]
            .as_u64()
            .map(|s| s.to_string())
            .unwrap_or_default();
        let blocked = access && search::Fields::from_value(row, &status).blocked();
        let category = if !access {
            kind
        } else if blocked {
            "access_blocked"
        } else {
            "access_allow"
        };
        if !self.accepts(category) {
            return Ok(false);
        }
        let at = row["at"].as_i64().ok_or("missing time")?;
        let timestamp = time.get(at)?;
        msg.clear();
        if kind == "login_logs" {
            write!(
                msg,
                "{timestamp} {scope} {} {}",
                text(row, "ip"),
                if row["success"] == true {
                    "Successful"
                } else {
                    "Failed"
                }
            )?;
        } else {
            archive::render(row, labels, msg, timestamp)?;
        }
        if msg.is_empty() {
            return Ok(false);
        }
        // Serialize borrowed fields directly into the bounded sender batch.
        let id = managed::random_hex::<12>()?;
        let mut writer = serde_json::Serializer::new(&mut *bytes);
        let mut event = writer.serialize_map(None)?;
        event.serialize_entry("instance", &self.instance)?;
        event.serialize_entry("_time", timestamp)?;
        event.serialize_entry("ysnp_at", &at)?;
        event.serialize_entry("_msg", msg.trim_end())?;
        event.serialize_entry("log_type", if access { "access" } else { kind })?;
        event.serialize_entry("scope", scope)?;
        event.serialize_entry("event_id", &id)?;
        if access {
            event.serialize_entry("decision", if blocked { "blocked" } else { "allow" })?;
        }
        let label = labels.get(scope).map(String::as_str);
        if let Some(id) = scope.strip_prefix("streams:") {
            event.serialize_entry("stream", label.unwrap_or(id))?;
            event.serialize_entry("stream_id", id)?;
        } else if kind == "management" || scope == "admin" {
            event.serialize_entry("host", "management")?;
        } else if let Some(id) = scope.strip_prefix("hosts:") {
            event.serialize_entry("host", label.unwrap_or(scope))?;
            event.serialize_entry("host_id", id)?;
        } else {
            event.serialize_entry("host", "unassigned")?;
        }
        if !status.is_empty() {
            event.serialize_entry("code", &status)?
        }
        if let Some(method) = row["method"].as_str() {
            event.serialize_entry(
                "request",
                format!("{method} {}", text(row, "url")).trim_end(),
            )?;
        }
        if let Some(s) = row["scheme"].as_str() {
            let (front, back) = s.split_once('-').unwrap_or((s, ""));
            event.serialize_entry("protocol", front)?;
            if !back.is_empty() {
                event.serialize_entry("upstream_protocol", back)?
            }
        }
        for k in [
            "ip",
            "country",
            "bytes",
            "received",
            "filter",
            "reason",
            "block",
            "source",
            "severity",
            "category",
            "method",
            "url",
            "requested_host",
            "sni",
            "success",
            "setup",
            "certificate_id",
        ] {
            if k == "reason" && row.get("block").is_some() {
                continue;
            }
            if let Some(value) = row.get(k) {
                event.serialize_entry(
                    match k {
                        "ip" => "client_ip",
                        "block" => "reason",
                        _ => k,
                    },
                    value,
                )?;
            }
        }
        event.end()?;
        bytes.push(b'\n');
        Ok(true)
    }
}

pub(super) fn sender(v: &Value, key: &Secrets) -> Option<(String, Client)> {
    if v["vl_enabled"] != true || v["vl_send"] == false {
        return None;
    }
    let cfg: serde_json::Map<String, Value> = v
        .as_object()?
        .iter()
        .filter(|(k, _)| k.starts_with("vl_"))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let client = Client::new(v, key)
        .map_err(|_| eprintln!("VictoriaLogs sender unavailable. Check settings."))
        .ok()?;
    Some((crate::management::digest(&Value::Object(cfg)), client))
}

// Managed writers use temp_store=MEMORY. Stage only log records in the same
// transaction as their changes. A rollback must never produce a remote event.
pub(crate) fn volatile(db: &rusqlite::Connection, kind: &str, row: &Value) -> Result<bool> {
    if !matches!(kind, "audit" | "login_logs" | "certificate_events") {
        return Ok(false);
    }
    let off:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM records WHERE id=1 AND kind='settings' AND json_extract(payload,'$.vl_local')=0)",[],|r|r.get(0))?;
    if !off {
        return Ok(false);
    }
    db.execute_batch("CREATE TEMP TABLE IF NOT EXISTS vl_events(event TEXT NOT NULL)")?;
    db.execute(
        "INSERT INTO temp.vl_events VALUES(?)",
        [json!([kind, row]).to_string()],
    )?;
    Ok(true)
}
pub(crate) fn committed(db: &rusqlite::Connection) {
    let Ok(mut stmt) = db.prepare("SELECT event FROM temp.vl_events") else {
        return;
    };
    let Ok(sock) = std::os::unix::net::UnixDatagram::unbound() else {
        return;
    };
    if sock.set_nonblocking(true).is_err() {
        return;
    }
    if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
        for event in rows.flatten() {
            if event.len() > 8192 || sock.send_to(event.as_bytes(), super::SIGNAL).is_err() {
                eprintln!("VictoriaLogs event delivery unavailable.");
                break;
            }
        }
    }
}

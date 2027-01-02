//! Native and NPM-compatible management endpoints. Sessions use bearer
//! verifiers only. No cookie, application identity or proxy header is trusted.
mod acl;
mod auth;
mod certificates;
mod operations;
mod resources;
mod users;
use crate::{
    Result, identity,
    management::{
        self, Context,
        account::{fingerprint, hash},
        id,
    },
    store::{
        Secrets,
        managed::{self, Lease, all, get, now, save},
    },
};
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    net::IpAddr,
    path::Path,
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub ip: IpAddr,
    pub query: BTreeMap<String, String>,
    pub payload: Option<Value>,
    pub bearer: String,
    pub password: Option<String>,
    pub code: String,
    pub soft: bool,
    pub limited: bool,
}
impl Request {
    pub fn login(&self) -> bool {
        self.method == "POST"
            && matches!(
                self.path.as_str(),
                "/api/tokens" | "/api/tokens/2fa" | "/api/v1/tokens" | "/api/v1/tokens/2fa"
            )
    }
    fn login_identity(&self) -> Option<&str> {
        self.payload.as_ref()?.get("identity")?.as_str()
    }
    pub fn body(&self) -> Result<Value> {
        Ok(self
            .payload
            .as_ref()
            .filter(|v| v.is_object())
            .ok_or("JSON object required")?
            .clone())
    }
    fn get(&self) -> bool {
        self.method == "GET"
    }
    fn delete(&self) -> bool {
        self.method == "DELETE"
    }
    fn post(&self) -> bool {
        self.method == "POST"
    }
    fn put(&self) -> bool {
        self.method == "PUT"
    }
    fn filter(&self, rows: Vec<Value>, keys: &[&str]) -> Result<Vec<Value>> {
        let term = self
            .query
            .get("query")
            .map(|s| s.to_lowercase())
            .unwrap_or_default();
        require(term.len() <= 512, 422)?;
        if term.is_empty() {
            return Ok(rows);
        }
        Ok(rows
            .into_iter()
            .filter(|row| {
                keys.iter()
                    .any(|k| row[*k].to_string().to_lowercase().contains(&term))
            })
            .collect())
    }
    fn expand(&self, key: &str) -> bool {
        self.query
            .get("expand")
            .is_some_and(|s| s.split(',').any(|item| item == key))
    }
}
#[derive(Debug)]
struct Status(u16);
impl std::fmt::Display for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "API status {}", self.0)
    }
}
impl std::error::Error for Status {}
fn fail<T>(status: u16) -> Result<T> {
    Err(Box::new(Status(status)))
}
fn require(valid: bool, status: u16) -> Result<()> {
    if valid { Ok(()) } else { fail(status) }
}
pub fn error(status: u16) -> Value {
    let message = match status {
        401 => "Authentication required",
        403 => "Access denied",
        404 => "Unknown endpoint or resource",
        405 => "Unsupported method",
        429 => "Try again later",
        503 => "Service unavailable",
        _ => "Invalid request, unsupported field or unsafe configuration",
    };
    json!({"status":status,"body":{"error":{"code":status,"message":message}}})
}
fn pick(row: &Value, keys: &[&str]) -> Value {
    Value::Object(
        keys.iter()
            .filter_map(|&k| row.get(k).map(|v| (k.into(), v.clone())))
            .collect(),
    )
}
fn only(row: &Value, keys: &[&str]) -> Result<()> {
    require(
        row.as_object()
            .is_some_and(|obj| obj.keys().all(|k| keys.contains(&k.as_str()))),
        422,
    )
}
fn merge(row: &mut Value, attrs: Value) -> Result<()> {
    row.as_object_mut()
        .ok_or("not an object")?
        .extend(attrs.as_object().ok_or("not an object")?.clone());
    Ok(())
}
fn number(s: &str) -> Result<i64> {
    let n = s
        .parse::<i64>()
        .ok()
        .filter(|n| *n > 0 && n.to_string() == s && s.len() <= 17);
    n.ok_or_else(|| Status(404).into())
}
fn parse_id(raw: Option<&&str>) -> Result<Option<i64>> {
    raw.map(|s| number(s)).transpose()
}
fn iso(ts: i64) -> Result<String> {
    Ok(OffsetDateTime::from_unix_timestamp(ts)?.format(&Rfc3339)?)
}
fn flag(row: &Value, key: &str, default: bool) -> Result<bool> {
    row.get(key)
        .map(|v| v.as_bool().ok_or("expected boolean"))
        .transpose()
        .map(|v| v.unwrap_or(default))
        .map_err(Into::into)
}
fn text<'a>(row: &'a Value, k: &str) -> Result<&'a str> {
    row[k].as_str().ok_or_else(|| "string required".into())
}
fn found(db: &Connection, kind: &str, n: i64) -> Result<Value> {
    get(db, kind, n).map_err(|_| Status(404).into())
}
fn preview_enabled() -> bool {
    std::env::var("GATE_MANAGER_PREVIEW").as_deref() == Ok("1")
}

struct Work {
    status: Cell<u16>,
    attempt: Cell<Option<bool>>,
    proof: RefCell<Option<auth::Proof>>,
    refresh: Cell<bool>,
    apply: Cell<bool>,
    certificate: RefCell<Option<certificates::Task>>,
}
impl Work {
    fn new() -> Self {
        Self {
            status: Cell::new(200),
            attempt: Cell::new(None),
            proof: RefCell::new(None),
            refresh: Cell::new(false),
            apply: Cell::new(false),
            certificate: RefCell::new(None),
        }
    }
}
struct Session {
    actor: Value,
    owner: i64,
    verifier: String,
    expires: i64,
    absolute: i64,
    confirmed: i64,
    preview: bool,
}
struct Api<'a> {
    ctx: Context<'a>,
    request: &'a Request,
    session: &'a Session,
    work: &'a Work,
}
impl Api<'_> {
    fn db(&self) -> &Connection {
        self.ctx.db
    }
    fn actor(&self) -> &Value {
        self.ctx.user
    }
    fn admin(&self) -> bool {
        management::administrator(self.actor())
    }
    fn require_admin(&self) -> Result<()> {
        require(self.admin(), 403)
    }
    fn created(&self, n: Option<i64>) {
        if n.is_none() {
            self.work.status.set(201);
        }
    }
    fn visible(&self, kind: &str) -> Result<Vec<Value>> {
        Ok(all(self.db(), kind)?
            .into_iter()
            .filter(|row| management::permitted(self.db(), self.actor(), kind, row))
            .collect())
    }
    fn put(&self, kind: &str, attrs: Value) -> Result<Value> {
        if !self.admin() {
            require(management::resource(kind) && attrs.get("id").is_some(), 403)?;
            let old = self.ctx.require(kind, id(&attrs)?)?;
            require(
                !management::fields::ADMIN
                    .iter()
                    .any(|k| attrs.get(*k).is_some_and(|v| v != &old[*k])),
                403,
            )?;
        }
        let row = self.ctx.put(kind, attrs, false, true)?;
        if kind == "users" {
            self.work.refresh.set(true);
        } else {
            self.work.apply.set(true);
        }
        Ok(row)
    }
    fn remove(&self, kind: &str, n: i64, acl: Option<i64>) -> Result<()> {
        self.require_admin()?;
        self.ctx.remove(kind, n, acl)?;
        if kind == "users" {
            self.work.refresh.set(true);
        } else {
            self.work.apply.set(true);
        }
        Ok(())
    }
    fn route(&self, path: &[&str]) -> Result<Value> {
        let req = self.request;
        if self.session.preview {
            let allowed = match path {
                ["users", "me"]
                | ["v1", "users", "me"]
                | ["reports", "hosts"]
                | ["v1", "reports", "hosts"]
                | ["logs", "sources" | "tail"] => true,
                ["v1", "hosts" | "streams", tail @ ..]
                | [
                    "nginx",
                    "redirection-hosts" | "proxy-hosts" | "dead-hosts" | "streams",
                    tail @ ..,
                ] => tail.is_empty() || tail.len() == 1 && number(tail[0]).is_ok(),
                _ => false,
            };
            require(req.get() && allowed, 403)?;
        }
        match path {
            ["tokens"] | ["v1", "tokens"] if req.get() || req.delete() => self.rotate(),
            ["users", tail @ ..] => self.users(tail),
            [profile @ ("nginx" | "v1"), "certificates", tail @ ..] => {
                self.certificates(*profile == "v1", tail)
            }
            ["nginx", "access-lists", tail @ ..] if tail.len() <= 1 => {
                self.acls(parse_id(tail.first())?)
            }
            []
            | ["schema"]
            | ["version", "check"]
            | ["settings"]
            | ["settings", "default-site"]
            | ["logs", "sources" | "tail"] => self.operations(path),
            ["reports", "hosts"] | ["v1", "reports", "hosts"] if req.get() => {
                let rows = self.visible("hosts")?;
                let count = |kind: &str| rows.iter().filter(|r| r["type"] == kind).count();
                Ok(
                    json!({"proxy":count("proxy"),"dead":count("dead"),"redirection":count("redirect"),"stream":self.visible("streams")?.len()}),
                )
            }
            ["v1", "users", "me"] if req.get() => Ok(pick(
                self.actor(),
                &["id", "name", "username", "email", "admin"],
            )),
            ["audit-log", tail @ ..] if req.get() && tail.len() <= 1 => {
                self.index("audit-log", parse_id(tail.first())?)
            }
            ["v1", kind @ ("users" | "user_lists" | "audit"), tail @ ..]
                if req.get() && tail.len() <= 1 =>
            {
                self.index(kind, parse_id(tail.first())?)
            }
            ["v1", "lists", tail @ ..] if tail.len() <= 1 => self.lists(parse_id(tail.first())?),
            [profile @ ("v1" | "nginx"), collection, tail @ ..] if tail.len() <= 2 => {
                self.resources(profile, collection, tail)
            }
            _ => fail(404),
        }
    }
}

pub fn execute(dir: &Path, lease: &Lease, browser: &str, req: Request) -> Value {
    let work = Work::new();
    let run = |db: &Connection, key: &Secrets| {
        require(req.path.starts_with("/api/") || req.path == "/api", 404)?;
        if std::env::var("NPM_API").as_deref() == Ok("0") && !req.path.starts_with("/api/v1/") {
            return fail(404);
        }
        // A bearer or a pending token challenge must belong to the same
        // management account as the fully authenticated Public session.
        let owner = managed::actor(db, browser).map_err(|_| Status(403))?;
        let uid = id(&owner)?;
        if req.login() {
            return auth::login(db, key, &req, &work, uid).map(|r| (r, false));
        }
        let session = auth::lookup(db, &req)?;
        require(session.owner == uid, 403)?;
        let ctx = Context {
            db,
            key,
            dir,
            user: &session.actor,
        };
        let api = Api {
            ctx,
            session: &session,
            request: &req,
            work: &work,
        };
        let path: Vec<_> = req
            .path
            .strip_prefix("/api/")
            .unwrap_or("")
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        let reply = api.route(&path)?;
        Ok((reply, work.apply.get()))
    };
    let result = if req.get()
        && !matches!(req.path.as_str(), "/api/tokens" | "/api/v1/tokens")
        && !req.path.ends_with("/download")
    {
        lease.read(dir, |db, key| Ok(run(db, key)?.0))
    } else {
        let consume = !req.login()
            && req.password.is_some()
            && !req.code.is_empty()
            && !req.limited
            && !req.soft
            && req.path.starts_with("/api/")
            && (std::env::var("NPM_API").as_deref() != Ok("0") || req.path.starts_with("/api/v1/"));
        let proof = if consume {
            lease.write(dir, |db, key| auth::consume(db, key, browser, &req, &work))
        } else {
            Ok(None)
        };
        proof.and_then(|proof| {
            work.proof.replace(proof);
            lease.publish(dir, run)
        })
    };
    let outcome = result.and_then(|body| {
        if let Some(task) = work.certificate.take() {
            return task.complete(dir, lease, &work, &req);
        }
        let status = work.status.get();
        if status >= 400 {
            return Ok(error(status));
        }
        Ok(json!({"status":status,"body":body}))
    });
    let mut reply =
        outcome.unwrap_or_else(|e| error(e.downcast_ref::<Status>().map_or(422, |s| s.0)));
    if let Some(accepted) = work.attempt.get() {
        reply["attempt"] = json!(accepted);
    }
    if work.refresh.get() {
        reply["refresh"] = json!(true);
    }
    reply
}

#[cfg(test)]
mod tests;

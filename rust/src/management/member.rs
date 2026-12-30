//! Application self-service. This protocol has no account creation, admin
//! account lookup or path arguments. A single worker owns the installation
//! lock descriptor. Requests are bound to an existing service and member.
use super::*;
use std::net::IpAddr;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ticket {
    pub scope: String,
    pub uid: i64,
    pub name: String,
    pub ip: IpAddr,
    pub expires: i64,
    pub token: String,
    pub skip_otp: bool,
    #[serde(default)]
    pub stamp: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "action", rename_all = "snake_case")]
pub enum Job {
    Resume,
    StreamName {
        id: i64,
    },
    Attempt {
        scope: String,
        ip: IpAddr,
        verified: bool,
        code: Option<String>,
    },
    Login {
        ticket: Ticket,
        remember: bool,
    },
    Logout {
        scope: String,
        token: String,
        all: bool,
    },
    Credential {
        scope: String,
        uid: i64,
        stamp: String,
        op: Credential,
    },
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "action", rename_all = "snake_case")]
pub enum Credential {
    Rehash {
        password: String,
    },
    Verify {
        code: String,
    },
    Enroll {
        secret: String,
        code: String,
    },
    Change {
        current: String,
        new_password: String,
    },
}

// Include the encrypted enrollment. The worker rechecks against the current
// database record so a concurrent administrator's reset always wins.
pub fn stamp(m: &Value) -> String {
    digest(&json!([
        m["id"],
        m["list_id"],
        m["username"],
        m["password_hash"],
        m["totp_secret"],
        m["totp_required"],
        m["force_change"],
        m["enabled"]
    ]))
}
fn member(db: &Connection, scope: &str, uid: i64) -> Result<(Value, Value, Value)> {
    let (kind, n) = scope.split_once(':').ok_or("missing scope")?;
    let number = n.parse::<i64>()?;
    if number <= 0 || number.to_string() != n || !matches!(kind, "hosts" | "streams") || uid <= 0 {
        return Err("invalid scope".into());
    }
    let service = get(db, kind, number)?;
    let user = get(db, "members", uid)?;
    let list = get(
        db,
        "user_lists",
        user["list_id"].as_i64().ok_or("user list missing")?,
    )?;
    if service["enabled"] == false
        || service["migration_blocked"] == true
        || !matches!(
            service["login"].as_str(),
            Some("gui" | "gui_totp" | "basic")
        )
        || user["enabled"] != true
        || user["admin"] == true
        || user["npm_reset_required"] == true
        || list["type"] != "local"
        || list["enabled"] != true
        || !service["user_list_ids"]
            .as_array()
            .is_some_and(|ids| ids.contains(&list["id"]))
        || !user["password_hash"].as_str().is_some_and(basic::usable)
    {
        return Err("member unavailable".into());
    }
    Ok((service, user, list))
}
fn fingerprint(db: &Connection, ticket: &Ticket) -> Result<String> {
    let (resource, user, list) = member(db, &ticket.scope, ticket.uid)?;
    if resource["login"] == "basic"
        || user["force_change"] == true
        || user["username"] != ticket.name
    {
        return Err("inactive login".into());
    }
    let mut state = json!([
        ticket.scope,
        [
            ticket.skip_otp,
            [
                resource["login"],
                resource["totp_keys"],
                resource["domains"],
                resource["auth_domain"],
                resource["user_list_ids"]
            ],
            list
        ],
        [
            user["username"],
            user["password_hash"],
            user["totp_secret"],
            user["totp_required"],
            user["force_change"],
            user["admin"]
        ]
    ]);
    if ticket.scope.starts_with("streams:") {
        state
            .as_array_mut()
            .unwrap()
            .push(resource["grant_revision"].clone());
    }
    Ok(digest(&state))
}
fn credential(
    db: &Connection,
    key: &Secrets,
    scope: &str,
    uid: i64,
    expected: &str,
    op: Credential,
) -> Result<Value> {
    use Credential::*;
    let (service, mut user, _) = member(db, scope, uid)?;
    if stamp(&user) != expected {
        return Err("stale member".into());
    }
    let basic = service["login"] == "basic";
    let mut codes = Vec::new();
    let mut enroll = false;
    match op {
        Verify { code } if !basic => {
            return Ok(json!({"ok":account::verify(db,key,&user,&code,true)?}));
        }
        Enroll { secret, code }
            if !basic && (user["totp_required"] == true || service["login"] == "gui_totp") =>
        {
            let Some(recovery) = account::enroll(db, key, "members", &mut user, &secret, &code)?
            else {
                return Ok(json!({"ok":false}));
            };
            codes = recovery;
            enroll = true;
        }
        Change {
            current,
            new_password,
        } if !basic || user["force_change"] == true => {
            if new_password == current
                || !identity::Verifier::new()?.matches(user["password_hash"].as_str(), &current)
            {
                return Ok(json!({"ok":false}));
            }
            user["password_hash"] = json!(identity::hash_password(&new_password)?);
            user["force_change"] = json!(false);
            revoke(db, uid)?;
            save(db, "members", &mut user)?;
        }
        Rehash { password } => {
            if password.len() > 72
                || !user["password_hash"]
                    .as_str()
                    .is_some_and(|s| s.starts_with("$2"))
                || !identity::Verifier::new()?.matches(user["password_hash"].as_str(), &password)
            {
                return Ok(json!({"ok":false}));
            }
            user["password_hash"] = json!(identity::hash_imported(&password)?);
            save(db, "members", &mut user)?;
        }
        _ => return Err("invalid operation for login mode".into()),
    }
    Ok(
        json!({"ok":true,"stamp":stamp(&user),"hash":user["password_hash"],"enrolled":enroll,
        "forced":user["force_change"]==true,"codes":codes}),
    )
}

const CAPACITY: usize = 4096;
#[derive(Default)]
pub struct Service {
    // Short sessions survive a configuration reload but never a restart.
    sessions: std::collections::BTreeMap<String, Ticket>,
}

impl Service {
    pub fn execute(&mut self, data: &Path, lease: &Lease, request: Job) -> Result<Value> {
        use Job::*;
        let time = now();
        self.sessions.retain(|_, t| t.expires > time);
        match request {
            // Read a label only when an authenticated tab opens. Neither an
            // existing connection nor a periodic pulse needs this lookup.
            StreamName { id } => lease.read(data, |db, _| {
                let stream = managed::get(db, "streams", id)?;
                if !browser_login(&stream) || stream["enabled"] == false {
                    return Err("unavailable stream".into());
                }
                Ok(json!(stream["name"].as_str().unwrap_or("Stream")))
            }),
            Attempt {
                scope,
                ip,
                mut verified,
                code,
            } => {
                let (kind, id) = scope.split_once(':').ok_or("missing scope")?;
                if !matches!(kind, "streams" | "hosts") {
                    return Err("invalid service".into());
                }
                let id = id.parse::<i64>()?;
                lease.write(data, |db, key| {
                    let row = get(db, kind, id)?;
                    if row["enabled"] == false || row["migration_blocked"] == true {
                        return Err("inactive service".into());
                    }
                    if let Some(code) = code {
                        if row["login"] != "totp" || verified {
                            return Err("code-only service required".into());
                        }
                        for entry in row["totp_keys"]
                            .as_array()
                            .ok_or("authenticators unavailable")?
                            .iter()
                            .filter(|v| v["enabled"] != false)
                        {
                            let secret = String::from_utf8(
                                key.decrypt(entry["secret"].as_str().ok_or("no enrollment")?)?,
                            )?;
                            verified |= identity::accept_code(db, &secret, &code, time)?;
                        }
                    }
                    let outcome = crate::access::record_in(
                        db,
                        &scope,
                        &ip.to_string(),
                        verified,
                        false,
                        time,
                    )?;
                    Ok(json!({"ok":outcome.accepted,"locked":outcome.new_soft_lock}))
                })
            }
            Credential {
                scope,
                uid,
                stamp,
                op,
            } => {
                let changed = !matches!(op, self::Credential::Verify { .. });
                let result =
                    lease.write(data, |db, key| credential(db, key, &scope, uid, &stamp, op))?;
                if changed && result["ok"] == true {
                    self.sessions.retain(|_, t| t.uid != uid);
                }
                Ok(result)
            }
            Login {
                mut ticket,
                remember,
            } => {
                if !account::valid_digest(&ticket.token)
                    || ticket.uid <= 0
                    || ticket.expires <= time
                    || ticket.expires > time + if remember { 90 * 86400 } else { 86400 }
                    || remember && ticket.scope.starts_with("streams:")
                {
                    return Err("invalid session".into());
                }
                if remember {
                    lease.write(data,|db,_|{
                        ticket.stamp=fingerprint(db,&ticket)?;
                        db.execute("DELETE FROM identities WHERE expires<=?",[time])?;
                        let pending=json!([ticket.ip,ticket.skip_otp,ticket.name]).to_string();
                        db.execute("INSERT INTO identities(verifier,scope,uid,fingerprint,step,pending,boot,expires) VALUES(?,?,?,?,'active',?,NULL,?)",
                            (&ticket.token,&ticket.scope,ticket.uid,&ticket.stamp,pending,ticket.expires))?;
                        Ok(())
                    })?;
                } else {
                    ticket.stamp = lease.read(data, |db, _| fingerprint(db, &ticket))?;
                    if self.sessions.len() >= CAPACITY
                        && let Some(old) = self
                            .sessions
                            .values()
                            .min_by_key(|t| t.expires)
                            .map(|t| t.token.clone())
                    {
                        self.sessions.remove(&old);
                    }
                    self.sessions.insert(ticket.token.clone(), ticket);
                }
                Ok(json!(true))
            }
            Logout { scope, token, all } => {
                if !account::valid_digest(&token)
                    || !(scope.starts_with("hosts:") || scope.starts_with("streams:"))
                {
                    return Err("invalid logout".into());
                }
                let cached = self
                    .sessions
                    .get(&token)
                    .filter(|t| t.scope == scope)
                    .map(|t| t.uid);
                let uid=lease.write(data,|db,_|{
                    use rusqlite::OptionalExtension;
                    let uid=cached.or(db.query_row("SELECT uid FROM identities WHERE scope=? AND verifier=? AND expires>? AND step='active'",
                        (&scope,&token,time),|r|r.get::<_,Option<i64>>(0)).optional()?.flatten());
                    if all&&let Some(n)=uid {
                        // Never accept a raw uid for signing out every session.
                        get(db,"members",n)?;
                        db.execute("DELETE FROM identities WHERE uid=? AND scope<>'admin'",[n])?;
                    }else{
                        db.execute("DELETE FROM identities WHERE verifier=? AND scope=?",(&token,&scope))?;
                    }
                    Ok(uid)
                })?;
                self.sessions.retain(|key, t| {
                    !(key == &token && t.scope == scope || all && uid == Some(t.uid))
                });
                Ok(json!(true))
            }
            Resume => lease.read(data, |db, _| {
                let mut out = Vec::new();
                let mut q = db.prepare(
                    "SELECT verifier,scope,uid,fingerprint,pending,expires FROM identities
                    WHERE boot IS NULL AND expires>? AND scope LIKE 'hosts:%' AND step='active'
                    AND uid IS NOT NULL AND pending IS NOT NULL ORDER BY expires DESC LIMIT 4096",
                )?;
                let mut rows = q.query([time])?;
                while let Some(row) = rows.next()? {
                    let data: String = row.get(4)?;
                    let Ok((ip, skip_otp, name)) =
                        serde_json::from_str::<(IpAddr, bool, String)>(&data)
                    else {
                        continue;
                    };
                    let t = Ticket {
                        token: row.get(0)?,
                        scope: row.get(1)?,
                        uid: row.get(2)?,
                        stamp: row.get(3)?,
                        expires: row.get(5)?,
                        ip,
                        skip_otp,
                        name,
                    };
                    if account::valid_digest(&t.token)
                        && t.expires <= time + 90 * 86400
                        && fingerprint(db, &t).is_ok_and(|hash| hash == t.stamp)
                    {
                        out.push(t)
                    }
                }
                self.sessions
                    .retain(|_, t| fingerprint(db, t).is_ok_and(|s| s == t.stamp));
                out.extend(self.sessions.values().cloned());
                out.sort_by_key(|t| std::cmp::Reverse(t.expires));
                out.truncate(CAPACITY);
                Ok(serde_json::to_value(out)?)
            }),
        }
    }
}

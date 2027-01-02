use super::*;
use argon2::password_hash::rand_core::{OsRng, RngCore};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

fn random() -> Result<String> {
    let mut bytes = [0u8; 32];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| "unavailable entropy")?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn issue(
    db: &Connection,
    user: &Value,
    challenge: Option<IpAddr>,
    previous: Option<&Session>,
) -> Result<Value> {
    let now = now();
    let token = random()?;
    let absolute = if let Some(row) = previous {
        row.absolute
    } else {
        now + get(db, "settings", 1)?["api_token_days"]
            .as_i64()
            .unwrap_or(7)
            .clamp(1, 30)
            * 86400
    };
    let expires = absolute.min(now + if challenge.is_some() { 120 } else { 3600 });
    require(expires > now, 401)?;
    let confirmed = previous
        .map(|s| s.confirmed)
        .or_else(|| challenge.is_none().then_some(now + 300));
    let kind = if challenge.is_some() {
        "challenge"
    } else {
        "admin"
    };
    db.execute("DELETE FROM api_tokens WHERE expires<=?", [now])?;
    db.execute("INSERT INTO api_tokens(verifier,uid,fp,kind,ip,expires,absolute_expires,confirmed_until) VALUES(?,?,?,?,?,?,?,?)",
        (hash(&token),id(user)?,fingerprint(user),kind,challenge.map(|a|a.to_string()),expires,absolute,confirmed))?;
    if challenge.is_some() {
        Ok(json!({"requires_2fa":true,"challenge_token":token}))
    } else {
        Ok(json!({"token":token,"expires":iso(expires)?}))
    }
}
fn fetch(db: &Connection, verifier: &str, kind: &str, ip: Option<IpAddr>) -> Result<Session> {
    let mut query=db.prepare_cached("SELECT uid,fp,expires,coalesce(absolute_expires,expires),coalesce(confirmed_until,0) FROM api_tokens
        WHERE verifier=? AND kind=? AND ip IS ? AND expires>?")?;
    let found = query
        .query_row((verifier, kind, ip.map(|i| i.to_string()), now()), |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
            ))
        })
        .optional()?;
    let Some((uid, fp, expires, absolute, confirmed)) = found else {
        return fail(401);
    };
    if kind == "challenge" {
        require(
            db.execute(
                "DELETE FROM api_tokens WHERE verifier=? AND kind='challenge'",
                [verifier],
            )? == 1,
            401,
        )?;
    }
    let actor = get(db, "users", uid).map_err(|_| Status(401))?;
    require(
        managed::manager(db, &actor)?
            && actor["force_change"] != true
            && actor["npm_reset_required"] != true,
        401,
    )?;
    let owner = if kind == "preview" {
        require(preview_enabled() && actor["admin"] != true, 401)?;
        let (parent, stamp): (String, String) = serde_json::from_str(&fp)?;
        let owner = fetch(db, &parent, "admin", None)?;
        require(
            management::administrator(&owner.actor) && fingerprint(&actor) == stamp,
            401,
        )?;
        owner.owner
    } else {
        require(fingerprint(&actor) == fp, 401)?;
        id(&actor)?
    };
    Ok(Session {
        actor,
        owner,
        verifier: verifier.into(),
        expires,
        absolute,
        confirmed,
        preview: kind == "preview",
    })
}
pub(super) fn lookup(db: &Connection, req: &Request) -> Result<Session> {
    require(
        req.bearer.len() == 43
            && req
                .bearer
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')),
        401,
    )?;
    let verifier = hash(&req.bearer);
    match fetch(db, &verifier, "admin", None) {
        Ok(row) => Ok(row),
        Err(_) if preview_enabled() => fetch(db, &verifier, "preview", Some(req.ip)),
        Err(_) => fail(401),
    }
}

pub(super) fn login(
    db: &Connection,
    key: &Secrets,
    req: &Request,
    work: &Work,
    uid: i64,
) -> Result<Value> {
    require(!req.limited, 429)?;
    let body = req.body()?;
    let second = req.path.ends_with("/2fa");
    let actor = if req.soft {
        None
    } else if second {
        let token = body["challenge_token"].as_str().filter(|s| s.len() == 43);
        let actor = token
            .and_then(|s| fetch(db, &hash(s), "challenge", Some(req.ip)).ok())
            .filter(|r| r.owner == uid)
            .map(|r| r.actor);
        match actor {
            Some(user)
                if management::account::verify(
                    db,
                    key,
                    &user,
                    body["code"].as_str().unwrap_or(""),
                    false,
                )? =>
            {
                Some(user)
            }
            _ => None,
        }
    } else {
        require(body["scope"].is_null() || body["scope"] == "user", 422)?;
        let mut user = req
            .login_identity()
            .and_then(|n| managed::actor(db, n).ok())
            .filter(|row| id(row).ok() == Some(uid));
        let hash = user
            .as_ref()
            .and_then(|u| u["password_hash"].as_str())
            .filter(|s| crate::basic::usable(s));
        let raw = body["secret"].as_str().unwrap_or("");
        if !identity::Verifier::new()?.matches(hash, raw) {
            None
        } else {
            if hash.is_some_and(|s| s.starts_with("$2"))
                && raw.len() <= 72
                && let Some(account) = &mut user
            {
                account["password_hash"] = json!(identity::hash_imported(raw)?);
                save(db, "users", account)?;
                work.refresh.set(true);
            }
            if let Some(account) = &user {
                if account["totp_secret"]
                    .as_str()
                    .is_some_and(|s| !s.is_empty())
                {
                    return issue(db, account, Some(req.ip), None);
                }
                if account["totp_required"] == true {
                    user = None;
                }
            }
            user
        }
    };
    work.attempt.set(Some(actor.is_some()));
    if let Some(user) = actor {
        issue(db, &user, None, None)
    } else {
        // Consume failed challenges even when authentication fails.
        work.status.set(401);
        Ok(Value::Null)
    }
}

fn needs_code(actor: &Value) -> bool {
    actor["totp_required"] == true || actor["totp_secret"].as_str().is_some_and(|s| !s.is_empty())
}

fn password_matches(actor: &Value, password: &str) -> Result<bool> {
    Ok(identity::Verifier::new()?.matches(
        actor["password_hash"]
            .as_str()
            .filter(|s| crate::basic::usable(s)),
        password,
    ))
}

// Request-local proof only. Revalidate the bearer, owner and account state
// in the action transaction before using it. Never grant a confirmation
// window until the action commits.
pub(super) struct Proof {
    verifier: String,
    fingerprint: String,
}

pub(super) fn consume(
    db: &Connection,
    key: &Secrets,
    browser: &str,
    req: &Request,
    work: &Work,
) -> Result<Option<Proof>> {
    let owner = managed::actor(db, browser).map_err(|_| Status(403))?;
    let session = lookup(db, req)?;
    require(!session.preview && session.owner == id(&owner)?, 403)?;
    if session.confirmed > now() || !needs_code(&session.actor) {
        return Ok(None);
    }
    let valid = password_matches(&session.actor, req.password.as_deref().ok_or(Status(403))?)?
        && management::account::verify(db, key, &session.actor, &req.code, false)?;
    work.attempt.set(Some(valid));
    require(valid, 403)?;
    Ok(Some(Proof {
        verifier: session.verifier,
        fingerprint: fingerprint(&session.actor),
    }))
}

impl Api<'_> {
    pub(super) fn rotate(&self) -> Result<Value> {
        if self.request.get() {
            require(!self.request.soft, 403)?;
        }
        require(
            self.db().execute(
                "DELETE FROM api_tokens WHERE verifier=? AND kind='admin'",
                [&self.session.verifier],
            )? == 1,
            401,
        )?;
        if self.request.delete() {
            return Ok(json!(true));
        }
        issue(self.db(), self.actor(), None, Some(self.session))
    }

    pub(super) fn confirm(&self, explicit: bool) -> Result<()> {
        let recent = self.session.confirmed > now();
        if recent && !explicit {
            return Ok(());
        }
        let req = self.request;
        if req.soft || req.limited || self.session.preview {
            return fail(403);
        }
        let Some(password) = &req.password else {
            return fail(403);
        };
        let actor = self.actor();
        let valid = if let Some(proof) = self.work.proof.borrow().as_ref() {
            proof.verifier == self.session.verifier && proof.fingerprint == fingerprint(actor)
        } else {
            password_matches(actor, password)? && (recent || !needs_code(actor))
        };
        self.work.attempt.set(Some(valid));
        require(valid, 403)?;
        if !recent {
            self.db().execute(
                "UPDATE api_tokens SET confirmed_until=? WHERE verifier=? AND kind='admin'",
                (now() + 300, &self.session.verifier),
            )?;
        }
        Ok(())
    }

    pub(super) fn preview(&self, target: &Value) -> Result<Value> {
        self.require_admin()?;
        require(
            preview_enabled()
                && managed::manager(self.db(), target)?
                && target["admin"] != true
                && target["force_change"] != true,
            403,
        )?;
        self.confirm(true)?;
        let expires = (now() + 300).min(self.session.expires);
        let proof = serde_json::to_string(&(&self.session.verifier, fingerprint(target)))?;
        let token = random()?;
        let uid = id(target)?;
        self.db().execute(
            "INSERT INTO api_tokens(verifier,kind,uid,ip,expires,fp) VALUES(?,'preview',?,?,?,?)",
            (
                hash(&token),
                uid,
                self.request.ip.to_string(),
                expires,
                proof,
            ),
        )?;
        self.ctx
            .audit("Started read-only manager preview", &format!("users:{uid}"))?;
        Ok(
            json!({"token":token,"expires":iso(expires)?,"read_only":true,"user":self.user(target)?}),
        )
    }
}

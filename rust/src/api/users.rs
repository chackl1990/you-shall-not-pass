use super::*;
use management::account;
const ASSIGNMENTS: &[(&str, &str, &str, &str)] = &[
    ("proxy_hosts", "hosts", "proxy", "proxy_host_ids"),
    (
        "redirection_hosts",
        "hosts",
        "redirect",
        "redirection_host_ids",
    ),
    ("dead_hosts", "hosts", "dead", "dead_host_ids"),
    ("streams", "streams", "", "stream_ids"),
];
impl Api<'_> {
    pub(super) fn users(&self, tail: &[&str]) -> Result<Value> {
        let uid = match tail.first() {
            Some(&"me") => Some(id(self.actor())?),
            other => parse_id(other)?,
        };
        let own = uid == Some(id(self.actor())?);
        require(self.admin() || own, 403)?;
        let user = if let Some(n) = uid {
            found(self.db(), "users", n)?
        } else {
            Value::Null
        };
        let req = self.request;
        match tail {
            [_, "login"] => {
                require(req.post(), 405)?;
                return self.preview(&user);
            }
            [_, "auth"] => return self.password(user, own),
            [_, "permissions"] => return self.update_permissions(&user),
            [_, "2fa"] | [_, "2fa", "enable" | "backup-codes"] => {
                require(own, 403)?;
                return self.authenticator(user, tail.get(2).copied());
            }
            [] | [_] => (),
            _ => return fail(404),
        }
        if req.get() {
            if uid.is_some() {
                return self.user(&user);
            }
            let rows = req.filter(
                all(self.db(), "users")?,
                &["username", "email", "name", "nickname"],
            )?;
            return Ok(Value::Array(
                rows.iter().map(|u| self.user(u)).collect::<Result<_>>()?,
            ));
        }
        if let Some(n) = uid
            && req.delete()
        {
            require(self.admin() && !own, 403)?;
            self.confirm(false)?;
            self.remove("users", n, None)?;
            return Ok(json!(true));
        }
        require(if uid.is_some() { req.put() } else { req.post() }, 405)?;
        self.require_admin()?;
        self.confirm(false)?;
        let input = req.body()?;
        only(
            &input,
            &[
                "name",
                "email",
                "nickname",
                "roles",
                "is_disabled",
                "totp_required",
                "force_change",
                "auth",
            ],
        )?;
        require(
            input != json!({}) && (uid.is_none() || input.get("auth").is_none()),
            422,
        )?;
        let mut row = pick(&input, &["name", "email", "nickname"]);
        for v in row.as_object().unwrap().values() {
            require(
                v.as_str().is_some_and(|s| (1..=255).contains(&s.len())),
                422,
            )?;
        }
        if let Some(email) = row["email"].as_str() {
            require(
                email
                    .split_once('@')
                    .is_some_and(|(a, b)| !a.is_empty() && !b.is_empty() && !b.contains('@'))
                    && !email.chars().any(char::is_whitespace),
                422,
            )?;
        }
        if let Some(roles) = input.get("roles") {
            require(roles == &json!([]) || roles == &json!(["admin"]), 422)?;
            row["admin"] = json!(roles == &json!(["admin"]));
        }
        if uid.is_none() || input.get("is_disabled").is_some() {
            row["enabled"] = json!(!flag(&input, "is_disabled", false)?);
        }
        if let Some(n) = uid {
            row["id"] = json!(n);
        } else {
            row["username"] = json!(text(&row, "email")?);
            if row["admin"].is_null() {
                row["admin"] = json!(false);
            }
            let auth = &input["auth"];
            only(auth, &["type", "secret"])?;
            require(auth["type"] == "password", 422)?;
            row["password_hash"] = json!(identity::hash_password(text(auth, "secret")?)?);
        }
        for k in ["force_change", "totp_required"] {
            if input.get(k).is_some() {
                row[k] = json!(flag(&input, k, false)?);
            }
        }
        self.created(uid);
        self.user(&self.put("users", row)?)
    }
    pub(super) fn user(&self, row: &Value) -> Result<Value> {
        let mut result = pick(
            row,
            &[
                "id",
                "name",
                "nickname",
                "email",
                "username",
                "force_change",
                "totp_required",
            ],
        );
        result["is_disabled"] = json!(row["enabled"] != true);
        result["roles"] = if row["admin"] == true {
            json!(["admin"])
        } else {
            json!([])
        };
        if self.request.expand("permissions") {
            result["permissions"] = self.permissions(row)?;
        }
        Ok(result)
    }
    fn password(&self, mut user: Value, own: bool) -> Result<Value> {
        require(self.request.put(), 405)?;
        let input = self.request.body()?;
        only(&input, &["type", "current", "secret", "force_change"])?;
        require(input["type"] == "password", 422)?;
        self.confirm(false)?;
        let verifier = identity::Verifier::new()?;
        let old = user["password_hash"]
            .as_str()
            .filter(|s| crate::basic::usable(s));
        if own {
            require(!self.request.limited && !self.request.soft, 429)?;
            let valid = verifier.matches(old, input["current"].as_str().unwrap_or(""));
            self.work.attempt.set(Some(valid));
            require(valid, 403)?;
        }
        let secret = text(&input, "secret")?;
        require(!verifier.matches(old, secret), 422)?;
        user["password_hash"] = json!(identity::hash_password(secret)?);
        user["force_change"] = json!(flag(&input, "force_change", false)?);
        let uid = id(&user)?;
        management::revoke(self.db(), uid)?;
        save(self.db(), "users", &mut user)?;
        self.ctx
            .audit("Changed password", &format!("users:{uid}"))?;
        self.work.refresh.set(true);
        Ok(json!(true))
    }
    fn permissions(&self, user: &Value) -> Result<Value> {
        let admin = user["admin"] == true;
        let setting = if admin { "manage" } else { "hidden" };
        let mut p = json!({"visibility":if admin{"all"}else{"user"},"access_lists":setting,"certificates":setting,"meta":{}});
        for &(key, kind, ty, field) in ASSIGNMENTS {
            let ids: Vec<_> = all(self.db(), kind)?
                .into_iter()
                .filter(|r| {
                    (ty.is_empty() || r["type"] == ty)
                        && r["manager_ids"]
                            .as_array()
                            .is_some_and(|ids| ids.contains(&user["id"]))
                })
                .map(|r| r["id"].clone())
                .collect();
            p[key] = json!(if ids.is_empty() { setting } else { "manage" });
            p["meta"][field] = json!(ids);
        }
        Ok(p)
    }
    fn update_permissions(&self, user: &Value) -> Result<Value> {
        require(self.request.put(), 405)?;
        require(self.admin() && user["admin"] != true, 403)?;
        self.confirm(false)?;
        let input = self.request.body()?;
        let mut keys = vec!["access_lists", "certificates", "visibility", "meta"];
        keys.extend(ASSIGNMENTS.iter().map(|a| a.0));
        only(&input, &keys)?;
        require(
            input.get("visibility").is_none_or(|v| v == "user")
                && ["access_lists", "certificates"]
                    .iter()
                    .all(|&k| input.get(k).is_none_or(|v| v == "hidden")),
            422,
        )?;
        let meta = input.get("meta").cloned().unwrap_or(json!({}));
        only(&meta, &ASSIGNMENTS.iter().map(|a| a.3).collect::<Vec<_>>())?;
        require(ASSIGNMENTS.iter().any(|a| input.get(a.0).is_some()), 422)?;
        for &(key, kind, ty, field) in ASSIGNMENTS {
            if input.get(key).is_none() && meta.get(field).is_none() {
                continue;
            }
            let ids = meta.get(field).cloned().unwrap_or(json!([]));
            let ids = ids.as_array().ok_or("expected assignments")?;
            require(
                input[key] == if ids.is_empty() { "hidden" } else { "manage" },
                422,
            )?;
            let rows: Vec<_> = all(self.db(), kind)?
                .into_iter()
                .filter(|r| ty.is_empty() || r["type"] == ty)
                .collect();
            require(
                ids.iter().all(|n| {
                    n.as_i64().is_some_and(|v| v > 0) && rows.iter().any(|r| r["id"] == *n)
                }),
                422,
            )?;
            for mut row in rows {
                let mut managers = row["manager_ids"].as_array().cloned().unwrap_or_default();
                let assigned = ids.contains(&row["id"]);
                if managers.contains(&user["id"]) == assigned {
                    continue;
                }
                if assigned {
                    managers.push(user["id"].clone());
                } else {
                    managers.retain(|v| v != &user["id"]);
                }
                row["manager_ids"] = json!(managers);
                if ty == "proxy" && row["enabled"] != false {
                    self.work.apply.set(true);
                }
                let n = save(self.db(), kind, &mut row)?;
                self.ctx.audit("Changed managers", &format!("{kind}:{n}"))?;
            }
        }
        let uid = id(user)?;
        management::revoke(self.db(), uid)?;
        self.ctx
            .audit("Changed assignments", &format!("users:{uid}"))?;
        self.work.refresh.set(true);
        self.permissions(user)
    }
    fn authenticator(&self, mut user: Value, action: Option<&str>) -> Result<Value> {
        let uid = id(&user)?;
        let db = self.db();
        let enabled = user["totp_secret"].as_str().is_some_and(|s| !s.is_empty());
        let req = self.request;
        if action.is_none() && req.get() {
            let count: i64 = if enabled {
                db.query_row(
                    "SELECT count(*) FROM recovery_codes WHERE uid=? AND enrollment=?",
                    (uid, hash(text(&user, "totp_secret")?)),
                    |r| r.get(0),
                )?
            } else {
                0
            };
            return Ok(json!({"enabled":enabled,"backup_codes_remaining":count}));
        }
        require(req.post() || req.delete() && action.is_none(), 405)?;
        require(!req.soft, 403)?;
        self.confirm(false)?;
        require(!req.limited, 429)?;
        let verifier = hash(&serde_json::to_string(&(
            "enroll",
            &req.bearer,
            req.ip.to_string(),
        ))?);
        if action.is_none() && req.post() {
            require(!enabled, 422)?;
            let secret = identity::new_factor()?;
            let encrypted = self.ctx.key.encrypt(secret.as_bytes())?;
            db.execute(
                "DELETE FROM identities WHERE step='api_enroll' AND (verifier=? OR expires<=?)",
                (&verifier, now()),
            )?;
            db.execute("INSERT INTO identities(uid,step,verifier,scope,fingerprint,pending,expires) VALUES(?,'api_enroll',?,'admin',?,?,?)",
                (uid,verifier,fingerprint(&user),encrypted,now()+300))?;
            return Ok(
                json!({"secret":secret,"otpauth_url":identity::enrollment_uri(text(&user,"username")?,&secret,"Authenticator")}),
            );
        }
        let input = req.body()?;
        only(&input, &["code"])?;
        if action == Some("enable") {
            require(!enabled, 422)?;
            let encrypted:String=db.query_row("SELECT pending FROM identities WHERE uid=? AND step='api_enroll' AND verifier=? AND fingerprint=? AND expires>?",
                (uid,verifier,fingerprint(&user),now()),|r|r.get(0))?;
            user["totp_secret"] = json!(encrypted);
        } else {
            require(enabled, 422)?;
        }
        let accepted = account::verify(
            db,
            self.ctx.key,
            &user,
            input["code"].as_str().unwrap_or(""),
            false,
        )?;
        if !accepted {
            self.work.attempt.set(Some(false));
            return fail(403);
        }
        if req.delete() {
            require(user["totp_required"] != true, 403)?;
            db.execute("DELETE FROM recovery_codes WHERE uid=?", [uid])?;
            user["totp_secret"] = Value::Null;
        }
        management::revoke(db, uid)?;
        save(db, "users", &mut user)?;
        let label = if req.delete() {
            "disabled"
        } else {
            action.ok_or("invalid TOTP action")?
        };
        self.ctx
            .audit(&format!("Authenticator {label}"), &format!("users:{uid}"))?;
        self.work.refresh.set(true);
        if req.delete() {
            Ok(json!(true))
        } else {
            Ok(json!({"backup_codes":account::codes(db,&user)?}))
        }
    }
}

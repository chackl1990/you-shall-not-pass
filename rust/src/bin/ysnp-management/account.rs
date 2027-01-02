use super::super::ui;
use super::*;
use ysnp::management::account::valid_digest;

fn decode(s: &Value) -> Result<Key> {
    let s = s
        .as_str()
        .filter(|s| valid_digest(s))
        .ok_or("invalid verifier")?;
    let mut bytes = [0; 32];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)?;
    }
    Ok(bytes)
}
pub(super) fn recovery(next: Outcome, result: &Value) -> Result<Outcome> {
    let Outcome::Reply(text) = next else {
        return Err("missing enrollment session".into());
    };
    let mut headers = String::new();
    let mut path = "/";
    for line in text.split("\r\n") {
        if line.starts_with("Set-Cookie: ") {
            headers.push_str(line);
            headers.push_str("\r\n");
        }
        if line == "Location: /account" {
            path = "/account";
        }
    }
    let list = result["codes"]
        .as_array()
        .filter(|list| list.len() == 8)
        .ok_or("missing recovery codes")?;
    let mut items = String::new();
    for code in list {
        let code = ui::escape(code.as_str().ok_or("invalid recovery code")?);
        items.push_str(&format!("<li><code>{code}</code></li>"));
    }
    let body = format!(
        r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Access</title><link rel="stylesheet" href="/login/form.css">
<body><main class="container container-tight py-5"><section class="card card-body"><h1 class="h2">Save your recovery codes</h1>
<p>Store these codes somewhere safe. Each code can be used once. They will not be shown again.</p><ul id="recovery-codes">{items}</ul><a href="{path}" class="btn btn-primary">Continue</a></section></main></body></html>"#
    );
    Ok(Outcome::Reply(response("200 OK", &headers, &body)))
}

impl Profile {
    pub(super) fn action(&self, console: &Console, name: &str, command: Action) -> Result<Value> {
        let stamp = self
            .users
            .get(name)
            .ok_or("missing management user")?
            .stamp
            .clone();
        let reply = console.perform(name, Operation::Account { stamp, command })?;
        if reply.get("error").is_some() {
            return Err("account action unavailable".into());
        }
        Ok(reply)
    }
    pub(super) fn restore_remembered(&mut self, profile: &Value) -> Result<()> {
        let Some(max) = self.remember else {
            return Ok(());
        };
        let now = ysnp::store::managed::now();
        for row in profile["remembered"].as_array().into_iter().flatten() {
            let Some((name, user)) = self.users.iter().find(|(_, u)| row["uid"] == u.uid) else {
                continue;
            };
            if user.forced || user.enroll || row["fingerprint"] != user.stamp {
                continue;
            }
            let Some(ttl) = row["expires"]
                .as_i64()
                .and_then(|n| n.checked_sub(now))
                .filter(|n| *n > 0)
            else {
                continue;
            };
            let Some(ip) = row["ip"].as_str().and_then(|s| s.parse::<IpAddr>().ok()) else {
                continue;
            };
            let (Ok(key), Ok(csrf)) = (decode(&row["verifier"]), decode(&row["csrf"])) else {
                continue;
            };
            let expires = Instant::now() + Duration::from_secs((ttl as u64).min(max));
            self.tickets.insert(
                key,
                Ticket {
                    name: name.clone(),
                    ip,
                    issued: Instant::now(),
                    expires,
                    remember: true,
                    pending: false,
                    secret: None,
                    csrf,
                },
            );
        }
        Ok(())
    }
    pub(super) fn account(
        &mut self,
        r: &Request,
        ip: IpAddr,
        ticket: &Ticket,
        limits: &mut FormLimits,
        locks: &mut Locks,
        white: bool,
        console: &Console,
    ) -> Result<Outcome> {
        let name = ticket.name.as_str();
        let user = self.users.get(name).ok_or("unknown session")?;
        let csrf = r.cookies.get(CSRF).ok_or("missing token")?;
        let requires_code = user.factor.is_some() && !user.forced;
        if !r.post {
            let signed = ui::secure(csrf, &self.form(r, ip)?);
            let confirm = ui::confirmation(requires_code);
            let notice = if user.forced {
                r#"<p class="alert alert-warning">Change your password to continue.</p>"#
            } else {
                ""
            };
            let mut out = format!(
                r#"{notice}<section class="card card-body mb-3"><h2 class="card-title">Change password</h2>
<p>Signed in as <strong>{}</strong></p><form method="post" action="/account" data-sealed>{signed}<input type="hidden" name="action" value="change">{confirm}
<label class="form-label">New password<input class="form-control" type="password" name="new_password" minlength="10" autocomplete="new-password" data-secret disabled required></label>
<label class="form-label">Repeat password<input class="form-control" type="password" name="confirm" minlength="10" autocomplete="new-password" data-secret disabled required></label>
<button class="btn btn-primary mt-2">Change password</button></form></section>"#,
                ui::escape(name)
            );
            if !user.forced {
                if user.factor.is_none() {
                    out.push_str(&format!(r#"<section class="card card-body mb-3"><h2 class="card-title">Two-step verification</h2><form method="post" action="/account" data-sealed>{signed}<input type="hidden" name="action" value="enroll">{confirm}<button class="btn">Set up an authenticator</button></form></section>"#));
                }
                out.push_str(&format!(r#"<form method="post" action="/account">{}<button class="btn btn-outline-danger" name="action" value="signout">Sign out all sessions</button></form>"#,ui::hidden(csrf)));
            }
            return Ok(Outcome::Reply(response(
                "200 OK",
                "",
                &ui::workspace(
                    "My account",
                    &ui::hidden(csrf),
                    "/account",
                    &out,
                    user.admin,
                    name,
                ),
            )));
        }
        let action = r.form.get("action").map(String::as_str).unwrap_or("");
        if action == "signout" {
            self.action(console, name, Action::Signout)?;
            self.tickets.retain(|_, t| t.name != name);
            return Ok(redirect(LOGIN, &(cookie(COOKIE, "") + &cookie(CSRF, ""))));
        }
        if let Some(wait) = limits.wait(SCOPE, ip, Some(name), Limit::Confirmation) {
            return Ok(Outcome::Reply(response(
                "429 Too Many Requests",
                &format!("Retry-After: {wait}\r\n"),
                "",
            )));
        }
        let fields = self.unseal(r, ip)?;
        let get = |k: &str| fields.get(k).map(String::as_str).unwrap_or("");
        let password = get("admin_password");
        let code = get("admin_code");
        let enroll = action == "enroll";
        let result = if enroll {
            let user = &self.users[name];
            if user.forced || user.factor.is_some() {
                return Ok(denied());
            }
            serde_json::json!({"ok":self.confirm(name,password,code,locks,console)?})
        } else if action == "change"
            && get("new_password") == get("confirm")
            && get("confirm").chars().count() >= 10
            && get("confirm") != password
        {
            self.action(
                console,
                name,
                Action::Change {
                    current: password.into(),
                    password: get("confirm").into(),
                    code: code.into(),
                },
            )?
        } else {
            return Ok(denied());
        };
        if !if self.managed {
            console.managed_attempt(ip, result["ok"] == true, false)?
        } else {
            locks.admin_attempt(ip, result["ok"] == true, white)?
        } {
            limits.record_failure(SCOPE, ip, Some(name), Limit::Confirmation, self.delay);
            return Ok(denied());
        }
        limits.remember_success(SCOPE, ip, name);
        self.tickets.retain(|_, t| t.name != name);
        if !enroll {
            let user = self.users.get_mut(name).ok_or("missing account")?;
            user.hash = result["hash"].as_str().ok_or("missing hash")?.to_owned();
            user.stamp = result["fingerprint"]
                .as_str()
                .ok_or("missing stamp")?
                .to_owned();
            user.forced = false;
        }
        self.issue(ip, name.into(), enroll, false, Some(console))
    }
}

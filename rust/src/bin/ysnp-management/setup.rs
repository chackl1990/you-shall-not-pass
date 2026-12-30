//! First user creation is available only on a writable, verified store with
//! zero management users. A one-use console token alone never signs in here.
use super::{
    Access, CSRF, Console, Operation, Request, Stage, cookie, operations, random, response,
};
use std::{
    net::IpAddr,
    time::{SystemTime, UNIX_EPOCH},
};
use ysnp::{
    Result,
    envelopes::{Binding, Stage as FormStage},
    identity,
};

const SETUP: &str = "/_gate/setup";

fn form(csrf: &str, token: &str, failed: bool) -> String {
    use std::fmt::Write;
    let mut zones = String::new();
    for zone in operations::ZONES.lines() {
        let selected = if zone == "Europe/Vienna" {
            " selected"
        } else {
            ""
        };
        let _ = write!(zones, r#"<option{selected}>{zone}</option>"#);
    }
    let notice = if failed {
        r#"<div class="alert alert-danger" role="alert">Check the settings and the one-time token. Passwords must match and contain at least ten characters.</div>"#
    } else {
        ""
    };
    format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Access</title>
<link rel="stylesheet" href="/login/form.css"><link rel="stylesheet" href="/_gate/choices.css">
<script src="/login/auth.js" defer></script><script src="/_gate/choices.js" defer></script></head>
<body><div class="page page-center"><main class="container container-tight py-5"><div class="card card-md"><div class="card-body">
<h1 class="h2 mb-3">Initial setup</h1>{notice}
<p class="text-secondary">Use the one-time token from the server console. It expires after 10 minutes.</p>
<form method="post" action="/_gate/setup" data-sealed data-login>
<input type="hidden" name="_csrf" value="{csrf}"><input type="hidden" name="_form" value="{token}">
<label class="form-label" for="token">One-time setup token</label>
<input class="form-control mb-3" type="password" id="token" name="token" maxlength="64" required autocomplete="off" data-secret disabled>
<label class="form-label" for="username">Username</label>
<input class="form-control mb-3" id="username" name="username" maxlength="100" required autocomplete="username" autocapitalize="none">
<label class="form-label" for="password">Password</label>
<input class="form-control mb-3" type="password" id="password" name="password" required autocomplete="new-password" minlength="10" data-secret disabled>
<label class="form-label" for="confirm">Confirm password</label>
<input class="form-control mb-3" type="password" id="confirm" name="confirm" required autocomplete="new-password" minlength="10" data-secret disabled>
<label class="form-label" for="timezone">Time zone</label>
<select id="timezone" name="timezone" class="form-select mb-3">{zones}</select>
<label class="form-check mb-3"><input class="form-check-input" type="checkbox" name="totp" value="1">Set up an authenticator</label>
<button class="btn btn-primary w-100" type="submit">Create administrator</button>
<noscript>Enable JavaScript for secure sign-in.</noscript></form></div></div></main></div></body></html>"#
    )
}

impl Console {
    pub(super) fn initial_setup(
        &self,
        state: &mut Access,
        r: &Request,
        ip: IpAddr,
    ) -> Result<String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .as_secs()
            .try_into()?;
        if !state
            .admin
            .as_ref()
            .is_some_and(|profile| profile.may_setup(ip, now))
        {
            return Ok(response("403 Forbidden", "", ""));
        }
        if !r.post && r.path != SETUP {
            return Ok(response("303 See Other", "Location: /_gate/setup\r\n", ""));
        }
        let nonce = r.cookies.get(CSRF).cloned().unwrap_or_else(random);
        let binding = Binding {
            scope: "admin",
            ip,
            csrf: &nonce,
            session: None,
            operation: SETUP,
            login: None,
        };
        let forms = state.setup.as_mut().ok_or("setup unavailable")?;
        if !r.post {
            return Ok(response(
                "200 OK",
                &cookie(CSRF, &nonce),
                &form(&nonce, &forms.issue(&binding, now)?, false),
            ));
        }
        let get = |key: &str| r.form.get(key).map(String::as_str).unwrap_or_default();
        if r.path == "/login/challenge" && r.form.len() == 3 && get("operation") == SETUP {
            if !state.limits.challenge_allowed(ip) {
                return Ok(response("429 Too Many Requests", "Retry-After: 5\r\n", ""));
            }
            let challenge =
                serde_json::to_string(&forms.challenge(&binding, get("_form"), now)?)?;
            return Ok(response("200 OK", "", &challenge).replacen(
                "text/html;",
                "application/json;",
                1,
            ));
        }
        let totp = get("totp") == "1";
        if r.path != SETUP || r.form.len() != 5 + usize::from(totp) {
            return Err("bad setup form".into());
        }
        if let Some(wait) = state.limits.wait("admin", ip, None, Stage::Confirmation) {
            return Ok(response(
                "429 Too Many Requests",
                &format!("Retry-After: {wait}\r\n"),
                "",
            ));
        }
        let fields = forms.open(
            &binding,
            get("_form"),
            get("_sealed"),
            FormStage::Setup,
            now,
        )?;
        let username = get("username").trim();
        let timezone = get("timezone");
        let password = &fields["password"];
        let valid = operations::valid_name(username)
            && operations::ZONES.lines().any(|z| z == timezone)
            && password == &fields["confirm"]
            && password.chars().count() >= 10
            && state.consume(&fields["token"]);
        let accepted = self.managed_attempt(ip, valid, true)?;
        if !accepted {
            let wait = state
                .limits
                .record_failure("admin", ip, None, Stage::Confirmation, 5);
            let fresh = state
                .setup
                .as_ref()
                .ok_or("setup unavailable")?
                .issue(&binding, now)?;
            let headers = ysnp::throttle::remaining(Some(wait), true)
                .map(|left| format!("Retry-After: {left}\r\n"))
                .unwrap_or_default();
            return Ok(response(
                "403 Forbidden",
                &headers,
                &form(&nonce, &fresh, true),
            ));
        }
        let hash = identity::hash_password(password)?;
        let result = self.perform(
            "",
            Operation::Setup {
                totp,
                username: username.into(),
                password_hash: hash.clone(),
                timezone: timezone.into(),
            },
        )?;
        if result["id"].as_i64().is_none_or(|id| id <= 0) {
            return Err("could not initialize store".into());
        }
        state.setup = None;
        state.admin.as_mut().ok_or("missing profile")?.first_login(
            ip,
            username.into(),
            hash,
            totp,
            &result,
        )
    }
}

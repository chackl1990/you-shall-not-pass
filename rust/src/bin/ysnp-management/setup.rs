//! First user creation is available only on a writable, verified store with
//! zero management users. A one-use console token alone never signs in here.
use super::{Access, CSRF, Console, Operation, Request, Stage, operations, random, response};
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
            return ysnp::console::Page::Setup {
                csrf: nonce.clone(),
                form: forms.issue(&binding, now)?,
                failed: false,
                delay: None,
            }
            .message();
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
            return ysnp::console::Page::Setup {
                csrf: nonce,
                form: fresh,
                failed: true,
                delay: ysnp::throttle::remaining(Some(wait), true),
            }
            .message();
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

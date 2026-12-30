//! Signed-in editor context. Credentials never come from the plain form.
use super::{admin::Administrator, *};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::net::IpAddr;

// Distinguish a failed, authenticated action from malformed input. Never
// replay the sealed form or the attempted credential in the retry page.
#[derive(Debug)]
pub(super) struct Denied {
    retry: u64,
    throttled: bool,
    factor: bool,
    back: String,
}

impl std::fmt::Display for Denied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("management confirmation denied")
    }
}
impl std::error::Error for Denied {}
impl Denied {
    pub fn reply(&self) -> String {
        let (status, message) = if self.throttled {
            (
                "429 Too Many Requests",
                "Please wait before confirming another change.",
            )
        } else if self.factor {
            (
                "422 Unprocessable Content",
                "Incorrect management password or authenticator code.",
            )
        } else {
            (
                "422 Unprocessable Content",
                "Incorrect management password.",
            )
        };
        let wait = self.retry;
        let back = ui::escape(&self.back);
        let html = format!(
            r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Confirmation</title><link rel="stylesheet" href="/login/form.css"></head>
<body><main class="container container-tight py-5"><section class="card card-body"><h1 class="h2">Confirmation required</h1>
<p role="alert">{message} Retry in {wait} seconds.</p><a class="btn" href="{back}">Return to the console</a></section></main></body></html>"#
        );
        response(status, &format!("Retry-After: {wait}\r\n"), &html)
    }
}

pub(super) struct Editor<'a> {
    pub admin: bool,
    pub confirmed: bool,
    pub name: &'a str,
    pub csrf: &'a str,
    pub factor: bool,
    pub form: String,
    pub secondary: Option<String>,
    pub input: &'a BTreeMap<String, String>,
    pub secrets: BTreeMap<String, String>,
}
impl<'a> Editor<'a> {
    pub fn get(&self, field: &str) -> &str {
        self.input.get(field).map(String::as_str).unwrap_or("")
    }
    pub fn secret(&self, field: &str) -> &str {
        self.secrets.get(field).map(String::as_str).unwrap_or("")
    }
    pub fn id(&self) -> Result<i64> {
        record_id(self.get("id"))
    }
    pub fn signed(&self) -> String {
        ui::secure(self.csrf, &self.form)
    }
    pub fn confirm(&self) -> String {
        ui::confirmation(self.factor)
    }
    pub fn plain(&self) -> String {
        ui::hidden(self.csrf)
    }
    pub fn checkbox(&self, field: &str) -> Result<bool> {
        match self.input.get(field).map(String::as_str) {
            None | Some("0") => Ok(false),
            Some("1") => Ok(true),
            _ => Err("invalid checkbox".into()),
        }
    }
}

impl Console {
    pub(super) fn editor<'a>(
        &self,
        state: &mut Access,
        r: &'a Request,
        actor: &'a Administrator,
        ip: IpAddr,
        require: bool,
    ) -> Result<Editor<'a>> {
        let profile = state.admin.as_mut().ok_or("account required")?;
        let name = &actor.name;
        let form = profile.form(r, ip)?;
        let secondary = if !r.post && (1..i64::MAX).contains(&r.before) {
            match r.path.as_str() {
                "/hosts" | "/streams" => Some(profile.form_for(r, ip, "/security")?),
                "/user_lists" if actor.admin => Some(profile.form_for(r, ip, "/members")?),
                _ => None,
            }
        } else {
            None
        };
        let factor = profile.factor(name);
        let mut secrets = if r.post && r.form.contains_key("_sealed") {
            profile.unseal(r, ip)?
        } else {
            BTreeMap::new()
        };
        // A label or log preference can be changed without reauthentication.
        // The writer repeats that decision against the locked, current row.
        let optional = matches!(r.path.as_str(), "/hosts" | "/streams")
            && r.form.get("action").is_some_and(|s| s == "save")
            && r.form.get("id").is_some_and(|s| !s.is_empty())
            && secrets.get("admin_password").is_none_or(String::is_empty);
        let confirmed = require && !optional;
        if confirmed {
            let password = secrets
                .remove("admin_password")
                .ok_or("password required")?;
            let code = secrets.remove("admin_code").unwrap_or_default();
            let denied = |retry, throttled| {
                Box::new(Denied {
                    retry,
                    throttled,
                    factor,
                    back: if ysnp::envelopes::editor(&r.path) {
                        r.path.clone()
                    } else {
                        "/".into()
                    },
                })
            };
            if let Some(wait) = state
                .limits
                .wait("admin", ip, Some(name), Stage::Confirmation)
            {
                return Err(denied(wait, true));
            }
            let mut store = self.locks.lock().map_err(|_| "lock database")?;
            let ok = profile.confirm(name, &password, &code, &mut store, self)?;
            if !if actor.managed {
                self.managed_attempt(ip, ok, false)?
            } else {
                store.admin_attempt(ip, ok, actor.white)?
            } {
                let wait = state.limits.record_failure(
                    "admin",
                    ip,
                    Some(name),
                    Stage::Confirmation,
                    actor.delay,
                );
                return Err(denied(wait, false));
            }
            state.limits.remember_success("admin", ip, name);
        }
        Ok(Editor {
            confirmed,
            admin: actor.admin,
            name,
            csrf: r.cookies.get(CSRF).ok_or("missing nonce")?,
            factor,
            form,
            secondary,
            input: &r.form,
            secrets,
        })
    }
}
pub(super) fn download(
    attachment: &mut Vec<u8>,
    name: &str,
    content_type: &str,
    data: &str,
) -> Result<String> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
        || content_type.contains(['\r', '\n'])
    {
        return Err("invalid attachment".into());
    }
    *attachment = STANDARD.decode(data)?;
    Ok(format!(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Disposition: attachment; filename=\"{name}\"\r\n\r\n",
        attachment.len()
    ))
}

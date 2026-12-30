//! Signed-in editor context. Credentials never come from the plain form.
use super::{admin::Administrator, *};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::net::IpAddr;

pub(super) struct Editor<'a> {
    pub admin: bool,
    pub confirmed: bool,
    pub name: &'a str,
    pub csrf: &'a str,
    pub factor: bool,
    pub form: String,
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
            if state
                .limits
                .wait("admin", ip, Some(name), Stage::Confirmation)
                .is_some()
            {
                return Err("confirmation rate limit".into());
            }
            let mut store = self.locks.lock().map_err(|_| "lock database")?;
            let ok = profile.confirm(name, &password, &code, &mut store, self)?;
            if !if actor.managed {
                self.managed_attempt(ip, ok, false)?
            } else {
                store.admin_attempt(ip, ok, actor.white)?
            } {
                state.limits.record_failure(
                    "admin",
                    ip,
                    Some(name),
                    Stage::Confirmation,
                    actor.delay,
                );
                return Err("confirmation failed".into());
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

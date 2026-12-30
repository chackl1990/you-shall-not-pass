use super::*;
use argon2::password_hash::{SaltString, rand_core::OsRng};

// Source roles and permissions are review metadata. They never turn into grants.
fn by_user(records: Vec<V>) -> Result<HashMap<i64, V>> {
    let mut entries = HashMap::new();
    for row in records {
        let user = row["user_id"]
            .as_i64()
            .filter(|n| *n > 0)
            .ok_or("invalid NPM user reference")?;
        if entries.insert(user, row).is_some() {
            return Err("ambiguous NPM user settings".into());
        }
    }
    Ok(entries)
}

fn legacy_hash(value: &str) -> bool {
    value.len() == 60
        && ["$2a$", "$2b$", "$2y$"]
            .iter()
            .any(|prefix| value.starts_with(prefix))
        && value.as_bytes()[6] == b'$'
        && value.as_bytes()[4..6].iter().all(u8::is_ascii_digit)
        && value.as_bytes()[7..]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'/' | b'.'))
        && value
            .parse::<bcrypt::HashParts>()
            .is_ok_and(|hash| (4..=14).contains(&hash.get_cost()))
}

impl Plan<'_> {
    pub(super) fn management(&mut self, src: &Connection, data: &Path) -> Result<()> {
        let users = rows(src, "user", "email name roles")?;
        if users.is_empty() {
            return Ok(());
        }
        let mut permissions = by_user(rows(
            src,
            "user_permission",
            "user_id visibility proxy_hosts redirection_hosts dead_hosts streams access_lists certificates",
        )?)?;
        let mut credentials = by_user(rows(src, "auth", "user_id secret meta")?)?;
        let mut names = HashSet::new();
        let mut secrets = None;
        if let Some(target) = self.target {
            let mut query = target.prepare(
                "SELECT json_extract(payload,'$.username') FROM records WHERE kind='users'",
            )?;
            for name in query.query_map([], |r| r.get::<_, Option<String>>(0))? {
                if let Some(name) = name? {
                    names.insert(name.to_lowercase());
                }
            }
            secrets = Some(store::Secrets::new(&fs::read(data.join("master.key"))?)?);
        }
        for u in users {
            let n = id(&u)?;
            let mut username = u["email"].as_str().unwrap_or("").trim().to_owned();
            if !(1..=128).contains(&username.chars().count())
                || username
                    .chars()
                    .any(|c| c == ':' || c.is_whitespace() || c.is_control())
                || names.contains(&username.to_lowercase())
            {
                self.warnings.push(format!(
                    "NPM account #{n}: duplicate or invalid username replaced"
                ));
                username = format!("npm-user-{n}");
                let mut suffix = 0;
                while names.contains(&username) {
                    suffix += 1;
                    username = format!("npm-user-{n}-{suffix}");
                }
            }
            names.insert(username.to_lowercase());

            let auth = credentials.remove(&n).unwrap_or(V::Null);
            let source_hash = auth["secret"].as_str().unwrap_or_default();
            let reset = !legacy_hash(source_hash);
            let password_hash = if reset {
                self.warnings
                    .push(format!("NPM account #{n}: password reset required"));
                if self.target.is_some() {
                    identity::hash_password(SaltString::generate(&mut OsRng).as_str())?
                } else {
                    String::new()
                }
            } else {
                source_hash.to_owned()
            };
            let meta = match auth["meta"].as_str() {
                None | Some("") => json!({}),
                Some(text) => {
                    serde_json::from_str::<V>(text).map_err(|_| "invalid NPM account metadata")?
                }
            };
            let enabled = &meta["totp_enabled"];
            if !meta.is_object()
                || !(flag(enabled)
                    || enabled.is_null()
                    || enabled == false
                    || enabled == 0
                    || enabled == "0"
                    || enabled == "false")
            {
                return Err("invalid NPM account metadata".into());
            }
            let required = flag(enabled);
            let mut encrypted = None;
            if required {
                let key = meta["totp_secret"].as_str().filter(|s| {
                    (8..=128).contains(&s.len())
                        && s.bytes()
                            .all(|c| c.is_ascii_alphabetic() || matches!(c, b'2'..=b'7'))
                });
                match (key, &secrets) {
                    (None, _) => self
                        .warnings
                        .push(format!("NPM account #{n}: TOTP re-enrollment required")),
                    (Some(key), Some(secrets)) => {
                        encrypted = Some(secrets.encrypt(key.as_bytes())?)
                    }
                    _ => {}
                }
            }
            self.save("users",json!({
                "username":username, "email":u["email"], "name":u["name"].as_str().unwrap_or(&username),
                "enabled":false, "admin":false, "force_change":false, "password_hash":password_hash,
                "totp_required":required, "totp_secret":encrypted, "npm_reset_required":reset,
                "npm_user_id":n, "npm_roles":array(&u["roles"])?,
                "npm_permissions":permissions.remove(&n).unwrap_or(json!({})),
            }))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_ambiguous_password_and_unsafe_bcrypt_cost() -> Result<()> {
        let hash = bcrypt::hash("sample", 4)?;
        assert!(legacy_hash(&hash));
        assert!(!legacy_hash(&hash.replacen("$04$", "$31$", 1)));
        assert!(!legacy_hash(&hash.replacen("$2b$", "$2x$", 1)));
        let db = Connection::open_in_memory()?;
        db.execute_batch(
            "CREATE TABLE user(id INTEGER); INSERT INTO user VALUES(1);
            CREATE TABLE auth(id INTEGER,user_id INTEGER,type TEXT,secret TEXT,meta TEXT);
            INSERT INTO auth VALUES (1,1,'password','a','{}'),(2,1,'password','b','{}');",
        )?;
        assert!(Plan::default().management(&db, Path::new(".")).is_err());
        db.execute_batch("DELETE FROM auth WHERE id=2; UPDATE auth SET meta='bad';")?;
        assert!(Plan::default().management(&db, Path::new(".")).is_err());
        Ok(())
    }
}

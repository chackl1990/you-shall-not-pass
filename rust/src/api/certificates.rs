use super::*;
use crate::{
    certificates::{self as cert, Command, Issue},
    dns,
};
pub(super) struct Task {
    actor: String,
    native: bool,
    command: Command,
}
impl Task {
    pub(super) fn complete(
        self,
        dir: &Path,
        lease: &Lease,
        work: &Work,
        req: &Request,
    ) -> Result<Value> {
        let download = match &self.command {
            Command::Download { id, .. } => Some(*id),
            _ => None,
        };
        let delete = matches!(self.command, Command::Delete { .. });
        // The second transaction owns the on-disk changes. Recheck the
        // bearer and the account before touching any key material.
        let result = cert::execute_checked(dir, lease, &self.actor, self.command, |db| {
            let actor = auth::lookup(db, req)?.actor;
            require(
                management::administrator(&actor) && actor["username"] == self.actor,
                403,
            )
        })?;
        let row = &result["result"];
        if let Some(n) = download {
            return Ok(
                json!({"status":200,"archive":row["zip"],"name":format!("certificate-{n}.zip")}),
            );
        }
        let body = if delete {
            json!(true)
        } else {
            present(row, self.native)?
        };
        Ok(json!({"status":work.status.get(),"body":body}))
    }
}
fn present(row: &Value, native: bool) -> Result<Value> {
    if native {
        return Ok(pick(
            row,
            &["id", "name", "domains", "type", "status", "expires_at"],
        ));
    }
    let acme = row["type"] == "acme";
    let meta = if acme {
        json!({"dns_challenge":row["dns_provider"].as_str().is_some_and(|s|!s.is_empty()),"dns_provider":row["dns_provider"],
            "propagation_seconds":row["propagation"],"staging":row["staging"]})
    } else {
        json!({})
    };
    Ok(
        json!({"id":row["id"],"nice_name":row["name"],"domain_names":row["domains"],"meta":meta,
        "provider":if acme{"letsencrypt"}else{"other"},"status":row["status"],
        "expires_on":row["expires_at"].as_i64().map(iso).transpose()?}),
    )
}
fn files(input: &Value) -> Result<()> {
    only(
        input,
        &["certificate", "certificate_key", "intermediate_certificate"],
    )?;
    require(
        input != &json!({})
            && input
                .as_object()
                .unwrap()
                .values()
                .all(|v| v.as_str().is_some_and(|s| (1..=1048576).contains(&s.len()))),
        422,
    )
}
fn chain(input: &Value) -> Result<String> {
    let leaf = text(input, "certificate")?;
    Ok(
        if let Some(extra) = input["intermediate_certificate"].as_str() {
            format!("{leaf}\n{extra}")
        } else {
            leaf.into()
        },
    )
}
fn validate(input: &Value) -> Result<Value> {
    files(input)?;
    let mut result = json!({});
    if input.get("certificate").is_some() {
        result["certificate"] = pick(
            &cert::inspect(&chain(input)?, input["certificate_key"].as_str(), false)?,
            &["cn", "issuer", "dates"],
        );
    }
    if let Some(extra) = input["intermediate_certificate"].as_str() {
        result["intermediate_certificate"] = pick(
            &cert::inspect(extra, None, true)?,
            &["cn", "issuer", "dates"],
        );
    }
    if let Some(key) = input["certificate_key"].as_str() {
        cert::validate_key(key)?;
        result["certificate_key"] = json!(true);
    }
    Ok(result)
}
impl Api<'_> {
    fn issue(&self, native: bool) -> Result<Command> {
        let body = self.request.body()?;
        if native {
            flag(&body, "staging", true)?;
            require(body["domains"].is_array(), 422)?;
            let input: Issue = serde_json::from_value(body)?;
            return Ok(Command::Issue { input });
        }
        only(&body, &["provider", "nice_name", "domain_names", "meta"])?;
        let meta = body.get("meta").cloned().unwrap_or(json!({}));
        only(
            &meta,
            &[
                "dns_challenge",
                "dns_provider",
                "dns_provider_credentials",
                "propagation_seconds",
                "certificate",
                "certificate_key",
                "letsencrypt_email",
                "letsencrypt_agree",
                "staging",
                "key_type",
            ],
        )?;
        let name = if body.get("nice_name").is_some() {
            text(&body, "nice_name")?.to_owned()
        } else {
            String::new()
        };
        let domains: Vec<String> =
            serde_json::from_value(body.get("domain_names").cloned().unwrap_or(json!([])))?;
        let mut input = Issue {
            name,
            domains,
            ..Default::default()
        };
        match text(&body, "provider")? {
            "other" => {
                only(&meta, &["certificate", "certificate_key"])?;
                if meta == json!({}) {
                    return Ok(Command::Placeholder {
                        name: input.name,
                        domains: input.domains,
                    });
                }
                input.kind = "import".into();
                input.fullchain = text(&meta, "certificate")?.into();
                input.private_key = text(&meta, "certificate_key")?.into();
            }
            "letsencrypt" => {
                require(
                    meta.get("certificate").is_none()
                        && meta.get("certificate_key").is_none()
                        && meta.get("key_type").is_none_or(|v| v == "ecdsa"),
                    422,
                )?;
                input.kind = "acme".into();
                input.email = meta
                    .get("letsencrypt_email")
                    .unwrap_or(&self.actor()["email"])
                    .as_str()
                    .ok_or("missing address")?
                    .into();
                input.terms = flag(&meta, "letsencrypt_agree", false)?;
                input.staging = Some(flag(&meta, "staging", true)?);
                if flag(&meta, "dns_challenge", false)? {
                    input.dns_provider = text(&meta, "dns_provider")?.into();
                    require(
                        !input.dns_provider.is_empty()
                            && meta.get("dns_provider_credentials").is_some(),
                        422,
                    )?;
                    input.dns_credentials = meta["dns_provider_credentials"].clone();
                    input.propagation = meta
                        .get("propagation_seconds")
                        .cloned()
                        .map(serde_json::from_value)
                        .transpose()?;
                } else {
                    require(
                        meta["dns_provider"].is_null()
                            && meta["dns_provider_credentials"].is_null(),
                        422,
                    )?;
                }
            }
            _ => return fail(422),
        }
        Ok(Command::Issue { input })
    }
    pub(super) fn certificates(&self, native: bool, tail: &[&str]) -> Result<Value> {
        self.require_admin()?;
        let req = self.request;
        match tail {
            ["dns-providers"] => {
                require(req.get(), 405)?;
                let mut providers = Vec::new();
                for entry in dns::catalog::list(self.db())? {
                    let mut template = json!({});
                    for field in entry["fields"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                    {
                        template[field] = json!("");
                    }
                    providers.push(json!({"id":entry["slug"],"name":entry["name"],"credentials":serde_json::to_string_pretty(&template)?}));
                }
                return Ok(json!(providers));
            }
            ["validate"] => {
                require(req.post(), 405)?;
                return validate(&req.body()?);
            }
            ["test-http"] => {
                require(req.post(), 405)?;
                let input = req.body()?;
                only(&input, &["domains"])?;
                let names: Vec<String> = serde_json::from_value(input["domains"].clone())?;
                require(
                    (1..=20).contains(&names.len()) && names.iter().all(|s| dns::domain(s)),
                    422,
                )?;
                let mut report = json!({});
                for name in names {
                    report[&name] = json!(cert::local_probe(&name)?);
                }
                return Ok(report);
            }
            [] | [_] | [_, "renew" | "upload" | "revoke" | "download"] => (),
            _ => return fail(404),
        }
        let id = parse_id(tail.first())?;
        let row = if let Some(n) = id {
            found(self.db(), "certificates", n)?
        } else {
            Value::Null
        };
        let action = tail.get(1).copied();
        if req.get() && action.is_none() {
            if id.is_some() {
                return present(&row, native);
            }
            let rows = req.filter(all(self.db(), "certificates")?, &["name", "domains"])?;
            return Ok(Value::Array(
                rows.iter()
                    .map(|r| present(r, native))
                    .collect::<Result<_>>()?,
            ));
        }
        let command = match (id, action) {
            (Some(id), None) if req.delete() => {
                self.confirm(false)?;
                Command::Delete { id }
            }
            (Some(id), Some("download")) if req.get() => {
                require(req.query.keys().all(|k| k == "include_private_key"), 422)?;
                let private_key = req
                    .query
                    .get("include_private_key")
                    .map(|v| v.parse::<bool>())
                    .transpose()?
                    .unwrap_or(false);
                if private_key {
                    self.confirm(true)?;
                }
                Command::Download { id, private_key }
            }
            (Some(id), Some("renew")) if req.post() => Command::Renew { id },
            (Some(id), Some("revoke")) if req.post() => {
                let args = req.body()?;
                only(&args, &["confirm", "reason"])?;
                require(args["confirm"] == true, 422)?;
                self.confirm(false)?;
                let reason = args
                    .get("reason")
                    .cloned()
                    .map(serde_json::from_value)
                    .transpose()?
                    .unwrap_or(0);
                Command::Revoke { id, reason }
            }
            (Some(id), Some("upload")) if req.post() => {
                self.confirm(false)?;
                let input = req.body()?;
                files(&input)?;
                Command::Replace {
                    id,
                    fullchain: chain(&input)?,
                    private_key: input["certificate_key"].as_str().unwrap_or("").into(),
                }
            }
            (None, None) if req.post() => {
                self.created(id);
                self.issue(native)?
            }
            _ => return fail(405),
        };
        self.work.certificate.replace(Some(Task {
            actor: text(self.actor(), "username")?.into(),
            native,
            command,
        }));
        Ok(Value::Null)
    }
}

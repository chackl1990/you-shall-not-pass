//! Choose one adapter before publishing a proof. Ruby stored credentials as
//! encrypted JSON. Only shipped providers accept that old unbound format.
use super::*;
use crate::store::Secrets;
use rusqlite::Connection;

impl Provider {
    pub(super) fn endpoint(&self) -> Result<String> {
        if !self.host.is_empty() {
            return Ok(self.host.clone());
        }
        let key = match self.protocol.as_str() {
            "powerdns" => "NRG_POWERDNS_HOST".to_owned(),
            "rfc2136" => {
                return Ok(std::env::var("YSNP_DNS_RFC2136_SERVER")?
                    .parse::<std::net::IpAddr>()?
                    .to_string());
            }
            "acmedns" | "cloudxns" | "cpanel" | "directadmin" | "edgedns" | "ispconfig"
            | "plesk" => format!("YSNP_DNS_{}_HOST", self.protocol.to_ascii_uppercase()),
            _ => return Err("unsupported endpoint".into()),
        };
        let host = std::env::var(key).map_err(|_| "missing DNS panel configuration")?;
        if !domain(&host)
            || (self.protocol == "cloudxns" && host != "www.cloudxns.net")
            || (self.protocol == "edgedns" && !host.ends_with(".akamaiapis.net"))
        {
            return Err("invalid DNS panel configuration".into());
        }
        Ok(host)
    }
}

struct Route {
    provider: Provider,
    zone: String,
    credentials: Fields,
}
pub struct Account(Vec<Route>);

impl Account {
    fn parse(db: &Connection, name: &str, creds: &Value, legacy: bool) -> Result<Self> {
        let mut routes = Vec::new();
        let mut add = |provider: &str, zone: &str, creds: &Value| -> Result<()> {
            if provider == "dnsmulti" || (legacy && !catalog::built_in(provider)?) {
                return Err("invalid DNS route".into());
            }
            let p = catalog::find(db, provider)?;
            let zone = zone.to_ascii_lowercase();
            let check = if zone.is_empty() && provider == "cloudflare" {
                "example.org"
            } else {
                &zone
            };
            let mut fields = Fields::new();
            for key in &p.fields {
                let mut value = creds[key].as_str().unwrap_or("").trim();
                if provider == "cloudflare" && key == "zone_id" && value.is_empty() {
                    value = "auto";
                }
                if provider == "arvan"
                    && key == "api_key"
                    && value
                        .get(..7)
                        .is_some_and(|s| s.eq_ignore_ascii_case("apikey "))
                {
                    value = value[7..].trim_start();
                }
                fields.insert(key.clone(), value.to_owned());
            }
            p.variables(&fields, check, &format!("_acme-challenge.{check}"), "probe")?;
            p.endpoint()?;
            routes.push(Route {
                provider: p,
                zone,
                credentials: fields,
            });
            Ok(())
        };
        if name == "dnsmulti" {
            let configs: Value =
                serde_json::from_str(creds["routes_json"].as_str().ok_or("invalid DNS routing")?)?;
            let configs = configs
                .as_object()
                .filter(|o| (1..=90).contains(&o.len()))
                .ok_or("invalid DNS routing")?;
            for (zone, entry) in configs {
                if !domain(zone) {
                    return Err("invalid route zone".into());
                }
                add(
                    entry["provider"].as_str().ok_or("invalid DNS provider")?,
                    zone,
                    &entry["credentials"],
                )?;
            }
            routes.sort_by_key(|r| std::cmp::Reverse(r.zone.len()));
        } else {
            add(name, creds["zone"].as_str().unwrap_or(""), creds)?;
        }
        Ok(Self(routes))
    }
    fn bindings(&self) -> Result<Vec<Value>> {
        self.0
            .iter()
            .map(|r| {
                Ok(json!([
                    r.zone,
                    r.provider.slug,
                    r.provider.fingerprint()?,
                    r.provider.endpoint()?
                ]))
            })
            .collect()
    }
    pub fn configure(
        db: &Connection,
        key: &Secrets,
        row: &mut Value,
        credentials: &Value,
    ) -> Result<()> {
        let provider = row["dns_provider"].as_str().ok_or("missing provider")?;
        let set = Self::parse(db, provider, credentials, false)?;
        let payload =
            json!({"provider":provider,"bindings":set.bindings()?,"credentials":credentials});
        row["credentials_encrypted"] = json!(key.encrypt(&serde_json::to_vec(&payload)?)?);
        row["dns_dependencies"] = json!(
            set.0
                .iter()
                .map(|r| r.provider.slug.as_str())
                .collect::<BTreeSet<_>>()
        );
        Ok(())
    }
    pub fn load(db: &Connection, key: &Secrets, row: &Value) -> Result<Self> {
        let provider = row["dns_provider"].as_str().ok_or("missing provider")?;
        let mut bytes = key.decrypt(
            row["credentials_encrypted"]
                .as_str()
                .ok_or("missing DNS credentials")?,
        )?;
        let info: Value = serde_json::from_slice(&bytes)?;
        bytes.fill(0);
        if info.get("bindings").is_none() {
            return Self::parse(db, provider, &info, true);
        }
        let set = Self::parse(db, provider, &info["credentials"], false)?;
        if info["provider"] != provider || info["bindings"] != json!(set.bindings()?) {
            return Err("DNS provider changed; re-enter credentials".into());
        }
        Ok(set)
    }
    fn route(&self, name: &str) -> Result<&Route> {
        self.0
            .iter()
            .find(|r| r.zone.is_empty() || name.ends_with(&format!(".{}", r.zone)))
            .ok_or_else(|| "no matching DNS zone".into())
    }
    pub(crate) fn transport(&self, name: &str) -> Result<http::Https> {
        let p = &self.route(name)?.provider;
        let panel = if p.host.is_empty()
            && matches!(
                p.protocol.as_str(),
                "powerdns" | "acmedns" | "cpanel" | "directadmin" | "ispconfig" | "plesk"
            )
            && catalog::built_in(&p.slug)?
        {
            Some(p.endpoint()?)
        } else {
            None
        };
        Ok(http::Https::pinned(panel))
    }
    pub fn with_txt<T>(
        &self,
        transport: &mut impl Transport,
        name: &str,
        value: &str,
        challenge: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let route = self.route(name)?;
        let zone = if route.zone.is_empty() {
            name.strip_prefix("_acme-challenge.")
                .ok_or("invalid challenge")?
        } else {
            &route.zone
        };
        route
            .provider
            .with_txt(transport, &route.credentials, zone, name, value, challenge)
    }
}

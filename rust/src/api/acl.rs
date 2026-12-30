//! NPM access lists are links to native user and IP lists. Preserve the
//! original rule order and reject edits when a linked policy has drifted.
use super::*;
use std::collections::{BTreeSet, HashMap};

impl Api<'_> {
    fn members(&self, acl: &Value) -> Result<Vec<Value>> {
        let Some(n) = acl["list_id"].as_i64() else {
            return Ok(vec![]);
        };
        Ok(all(self.db(), "members")?
            .into_iter()
            .filter(|m| m["list_id"] == n)
            .collect())
    }
    fn check_acl(&self, row: &Value) -> Result<()> {
        if let Some(n) = row["list_id"].as_i64() {
            let list = get(self.db(), "user_lists", n)?;
            require(list["type"] == "local" && list["enabled"] == true, 422)?;
        }
        for (k, v) in row["networks"]
            .as_object()
            .ok_or("network linkage required")?
        {
            let net = get(self.db(), "lists", v.as_i64().ok_or("network id required")?)?;
            require(
                net["enabled"] == true
                    && net["type"] == "network"
                    && net["entries"] == row["entries"][k],
                422,
            )?;
        }
        Ok(())
    }
    pub(super) fn acl_policy(&self, n: i64) -> Result<Value> {
        let row = get(self.db(), "api_acls", n)?;
        self.check_acl(&row)?;
        require(
            row["clients"].as_array().is_some_and(|a| !a.is_empty())
                || !self.members(&row)?.is_empty(),
            422,
        )?;
        Ok(management::acl_policy(&row))
    }
    pub(super) fn acl_id(&self, row: &Value) -> i64 {
        let Some(n) = row["api_acl_id"].as_i64() else {
            return 0;
        };
        let Ok(acl) = get(self.db(), "api_acls", n) else {
            return 0;
        };
        let policy = management::acl_policy(&acl);
        let same = policy.as_object().is_some_and(|p| {
            p.iter().all(|(k, v)| {
                row.get(k) == Some(v)
                    || row.get(k).is_none()
                        && matches!(k.as_str(), "bypass_ids" | "otp_bypass_ids")
                        && v == &json!([])
            })
        });
        if same { n } else { 0 }
    }
    fn linked(&self, acl: &Value) -> Result<Vec<Value>> {
        let n = id(acl)?;
        let mut linked = Vec::new();
        for host in all(self.db(), "hosts")? {
            let mut used = false;
            for policy in std::iter::once(&host).chain(
                host["locations"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|r| &r["access"]),
            ) {
                if policy["api_acl_id"] == n {
                    require(self.acl_id(policy) == n, 422)?;
                    used = true;
                }
            }
            if used {
                linked.push(host);
            }
        }
        Ok(linked)
    }
    fn acl_view(&self, acl: &Value) -> Result<Value> {
        self.check_acl(acl)?;
        let mut result = pick(acl, &["id", "name", "pass_auth", "satisfy_any", "clients"]);
        result["items"] = Value::Array(
            self.members(acl)?
                .iter()
                .map(|m| pick(m, &["username"]))
                .collect(),
        );
        let hosts = self.linked(acl)?;
        result["proxy_host_count"] = json!(hosts.len());
        if self.request.expand("proxy_hosts") {
            result["proxy_hosts"] = Value::Array(
                hosts
                    .iter()
                    .map(|h| self.present(h, Some("proxy")))
                    .collect::<Result<_>>()?,
            );
        }
        Ok(result)
    }
    fn edit_members(&self, row: &mut Value, items: &Value) -> Result<()> {
        let items = items
            .as_array()
            .filter(|a| a.len() <= 100)
            .ok_or("invalid members")?;
        if items.is_empty() && row["list_id"].is_null() {
            return Ok(());
        }
        let mut list = json!({"name":row["name"],"type":"local","enabled":true});
        if let Some(n) = row["list_id"].as_i64() {
            list["id"] = json!(n);
        }
        row["list_id"] = self.put("user_lists", list)?["id"].clone();
        let mut existing = HashMap::new();
        for member in self.members(row)? {
            existing.insert(text(&member, "username")?.to_owned(), id(&member)?);
        }
        let mut seen = BTreeSet::new();
        for item in items {
            only(item, &["username", "password"])?;
            let name = text(item, "username")?;
            require(seen.insert(name.to_lowercase()), 422)?;
            let old = existing.remove(name);
            let password = if item.get("password").is_some() {
                text(item, "password")?
            } else {
                ""
            };
            if old.is_some() && password.is_empty() {
                continue;
            }
            let mut attrs = json!({"username":name,"list_id":row["list_id"],"password_hash":identity::hash_password(password)?});
            if let Some(n) = old {
                attrs["id"] = json!(n);
            } else {
                attrs["enabled"] = json!(true);
            }
            self.put("members", attrs)?;
        }
        for n in existing.values() {
            self.remove("members", *n, None)?;
        }
        Ok(())
    }
    pub(super) fn acls(&self, n: Option<i64>) -> Result<Value> {
        self.require_admin()?;
        let req = self.request;
        if !req.get() {
            self.confirm(false)?;
        }
        let mut row = if let Some(n) = n {
            found(self.db(), "api_acls", n)?
        } else {
            json!({"pass_auth":false,"satisfy_any":false,"networks":{},"clients":[]})
        };
        if req.get() {
            if n.is_some() {
                return self.acl_view(&row);
            }
            let rows = req.filter(all(self.db(), "api_acls")?, &["name"])?;
            return Ok(Value::Array(
                rows.iter()
                    .map(|r| self.acl_view(r))
                    .collect::<Result<_>>()?,
            ));
        }
        self.check_acl(&row)?;
        let before = if n.is_some() {
            self.linked(&row)?
        } else {
            vec![]
        };
        if let Some(n) = n
            && req.delete()
        {
            require(before.is_empty(), 422)?;
            for member in self.members(&row)? {
                self.remove("members", id(&member)?, None)?;
            }
            if let Some(list) = row["list_id"].as_i64() {
                self.remove("user_lists", list, Some(n))?;
            }
            for net in row["networks"]
                .as_object()
                .ok_or("network linkage required")?
                .values()
            {
                self.remove("lists", net.as_i64().ok_or("invalid list")?, Some(n))?;
            }
            managed::delete(self.db(), "api_acls", n)?;
            self.ctx
                .audit("Removed access list", &format!("api_acls:{n}"))?;
            return Ok(json!(true));
        }
        require(if n.is_some() { req.put() } else { req.post() }, 405)?;
        let input = req.body()?;
        only(
            &input,
            &["name", "pass_auth", "satisfy_any", "items", "clients"],
        )?;
        merge(
            &mut row,
            pick(&input, &["name", "pass_auth", "satisfy_any", "clients"]),
        )?;
        require(!text(&row, "name")?.trim().is_empty(), 422)?;
        for k in ["pass_auth", "satisfy_any"] {
            flag(&row, k, false)?;
        }
        if let Some(items) = input.get("items") {
            self.edit_members(&mut row, items)?;
            row["has_items"] = json!(items != &json!([]));
        }
        if let Some(clients) = input.get("clients") {
            let rules = clients
                .as_array()
                .filter(|a| a.len() <= 1000)
                .ok_or("invalid clients")?;
            for rule in rules {
                only(rule, &["directive", "address"])?;
                text(rule, "address")?;
            }
            row["entries"] = crate::npm::rules(&rules.iter().collect::<Vec<_>>())?;
            for action in ["allow", "deny"] {
                let net = row["networks"][action].as_i64();
                if net.is_none() && row["entries"][action] == json!([]) {
                    continue;
                }
                let mut fields = json!({"name":format!("{} · {action}",text(&row,"name")?),"type":"network","enabled":true,"entries":row["entries"][action]});
                if let Some(net) = net {
                    fields["id"] = json!(net);
                }
                row["networks"][action] = self.put("lists", fields)?["id"].clone();
            }
        }
        require(
            row["clients"].as_array().is_some_and(|a| !a.is_empty())
                || !self.members(&row)?.is_empty(),
            422,
        )?;
        let saved = save(self.db(), "api_acls", &mut row)?;
        if !before.is_empty() {
            let policy = self.acl_policy(saved)?;
            for host in before {
                let mut attrs = json!({"id":host["id"]});
                if host["api_acl_id"] == saved {
                    merge(&mut attrs, policy.clone())?;
                }
                if let Some(items) = host["locations"].as_array() {
                    let mut locations = items.clone();
                    for loc in &mut locations {
                        if loc["access"]["api_acl_id"] == saved {
                            loc["access"] = policy.clone();
                        }
                    }
                    attrs["locations"] = json!(locations);
                }
                if attrs
                    .as_object()
                    .is_some_and(|a| a.iter().all(|(k, v)| host[k] == *v))
                {
                    continue;
                }
                require(host["migration_blocked"] != true, 422)?;
                self.put("hosts", attrs)?;
                self.ctx
                    .audit("Updated access policy", &format!("hosts:{}", id(&host)?))?;
            }
        }
        self.ctx.audit(
            if n.is_some() {
                "Changed access list"
            } else {
                "Created access list"
            },
            &format!("api_acls:{saved}"),
        )?;
        self.created(n);
        self.acl_view(&row)
    }
}

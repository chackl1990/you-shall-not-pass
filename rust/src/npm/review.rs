//! Explicit post-import operations. A plan is associated with a source
//! database. Selecting a replacement certificate never enables a service.
use super::*;
use crate::{
    live_certs,
    store::managed::{self, Lease, admin, all, audit, get, save},
};
use serde::{Deserialize, Serialize};
#[derive(Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Change {
    Default {
        report: i64,
    },
    Assign {
        report: i64,
        plan: i64,
        certificate: i64,
    },
}
fn source(report: &V) -> Result<&str> {
    let s = report["snapshot"]
        .as_str()
        .ok_or("missing source")?
        .split('.')
        .next()
        .unwrap_or("");
    if s.len() != 64 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("unknown source".into());
    }
    Ok(s)
}
pub fn options(db: &Connection, actor: &str, report: &V) -> Result<V> {
    admin(db, actor)?;
    let source = source(report)?;
    let mut plans = vec![];
    for plan in all(db, "certificate_plans")?
        .iter()
        .filter(|row| row["source"] == source)
    {
        let names = plan["domains"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(V::as_str)
            .filter(|s| s.len() <= 253)
            .take(100)
            .collect::<Vec<_>>();
        plans.push(json!({"id":id(plan)?,"name":plan["name"],"domains":names,"dns_provider":plan["dns_provider"],"provider":plan["provider"]}));
    }
    let mut choices = vec![];
    for row in all(db, "certificates")?
        .iter()
        .filter(|c| c["status"] == "ready" && c["staging"] != true)
    {
        choices.push(json!({"id":id(row)?,"name":row["name"]}));
    }
    Ok(json!({"plans":plans,"certificates":choices}))
}
pub fn change(data: &Path, lease: &Lease, actor: &str, action: Change) -> Result<V> {
    lease.publish(data, |db, _| {
        admin(db, actor)?;
        let report_id = match action {
            Change::Default { report } | Change::Assign { report, .. } => report,
        };
        let report = get(db, "imports", report_id)?;
        match action {
            Change::Default { .. } => {
                let selected = report["default_site"]
                    .as_str()
                    .filter(|s| matches!(*s, "404" | "444" | "welcome"))
                    .ok_or("unsupported default site")?;
                let mut settings = get(db, "settings", 1)?;
                settings["default_site"] = json!(selected);
                save(db, "settings", &mut settings)?;
                audit(db, actor, "Applied NPM default site", "admin")?;
                Ok((json!({"report":report_id}), true))
            }
            Change::Assign {
                plan, certificate, ..
            } => {
                let selected = get(db, "certificate_plans", plan)?;
                let origin = source(&report)?;
                let cert = get(db, "certificates", certificate)?;
                if selected["source"] != origin
                    || cert["status"] != "ready"
                    || cert["staging"] == true
                {
                    return Err(
                        "select an issued production certificate and its source plan".into(),
                    );
                }
                let mut count = 0;
                for kind in ["hosts", "streams"] {
                    for mut service in all(db, kind)? {
                        if service["certificate_plan_id"] != plan
                            || service["npm_snapshot"] != origin
                            || service["enabled"] != false
                            || !service["certificate_id"].is_null()
                        {
                            continue;
                        }
                        let names: Vec<String> = if kind == "hosts" {
                            let domains: Vec<String> =
                                serde_json::from_value(service["domains"].clone())?;
                            domains
                                .into_iter()
                                .map(|name| name.split('/').next().unwrap_or_default().into())
                                .collect()
                        } else if let Some(name) =
                            service["auth_domain"].as_str().filter(|s| !s.is_empty())
                        {
                            vec![name.into()]
                        } else {
                            serde_json::from_value(selected["domains"].clone())?
                        };
                        if names.is_empty() || live_certs::pair(data, &cert, &names).is_err() {
                            continue;
                        }
                        service["certificate_id"] = json!(certificate);
                        service["migration_blocked"] = json!(
                            service["npm_review_reasons"]
                                .as_array()
                                .is_some_and(|a| !a.is_empty())
                        );
                        let key = save(db, kind, &mut service)?;
                        managed::audit(
                            db,
                            actor,
                            "Assigned import certificate",
                            &format!("{kind}:{key}"),
                        )?;
                        count += 1;
                    }
                }
                if count == 0 {
                    return Err("no unassigned disabled services match".into());
                }
                Ok((json!({"report":report_id,"assigned":count}), false))
            }
        }
    })
}

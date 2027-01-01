//! Manual, administrator-only diagnostics. Never forward request headers,
//! cookies, supplied proofs or response bodies to the operator.
use crate::{
    Result, certificates, management,
    store::managed::{self, Lease},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::Path;
mod http01;
pub(crate) mod tls;
mod upstream;
pub use upstream::Input;

#[derive(Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    FilterTest {
        input: Value,
    },
    List {
        entries: String,
    },
    Preferred {
        domains: Vec<String>,
    },
    Upstream {
        input: Input,
    },
    Country {
        source: String,
        url: String,
    },
    Http01 {
        domain: String,
        external: bool,
        consent: bool,
    },
    CertificateStatus,
    Config {
        reload: bool,
    },
}

fn check_entries(raw: &str) -> Value {
    let mut seen = std::collections::HashSet::new();
    for entry in raw
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|e| !e.is_empty())
    {
        if seen.insert(entry) && !management::address_entry(entry) {
            return json!({"invalid":seen.len()-1});
        }
    }
    json!({"valid":true})
}
fn config() -> Result<Value> {
    use std::{fs::OpenOptions, io::Read, os::unix::fs::OpenOptionsExt};
    let mut combined = String::new();
    for file in ["process.conf", "routes.conf", "http01.conf", "streams.conf"] {
        let full = Path::new("/opt/angie/run/config").join(file);
        let limit = (6 * 1024 * 1024usize).saturating_sub(combined.len());
        let input = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(full)?;
        if !input.metadata()?.is_file() || input.metadata()?.len() > limit as u64 {
            return Err("invalid configuration".into());
        }
        combined.push_str(&format!("# {file}\n"));
        input.take(limit as u64).read_to_string(&mut combined)?;
        combined.push('\n');
    }
    Ok(json!({"config":combined}))
}

pub fn run(data: &Path, lease: &Lease, actor: &str, command: Command) -> Result<Value> {
    use Command::*;
    if let Config { reload: true } = command {
        lease.publish(data, |db, _| {
            managed::admin(db, actor)?;
            managed::audit(db, actor, "Test and reload Angie", "admin")?;
            Ok(((), true))
        })?;
        return Ok(json!({"ok":true}));
    }
    if let Http01 {
        domain,
        external,
        consent,
    } = command
    {
        http01::validate(&domain, external, consent)?;
        lease.write(data, |db, _| {
            managed::admin(db, actor)?;
            managed::audit(
                db,
                actor,
                if external {
                    "Requested external HTTP-01 test"
                } else {
                    "Requested local HTTP-01 test"
                },
                "admin",
            )
        })?;
        return Ok(http01::run(&domain, external));
    }
    // Complete the database transaction before DNS/TLS or an HTTP exchange.
    lease
        .read(data, |db, _| {
            managed::admin(db, actor)?;
            match &command {
                FilterTest {input} => Ok(Some(crate::filters::test(db,input).unwrap_or_else(|_|json!({"result":"Invalid test. Check the rules, order and normalized path."})))),
                CertificateStatus => {
                    let mut out = json!({});
                    for row in managed::all(db, "certificates")? {
                        let id = row["id"].as_i64().ok_or("no certificate ID")?.to_string();
                        if let Some(detail) = certificates::failure_detail(&row) {
                            out["diagnostics"][&id] = detail;
                        }
                        out[id] = if row["deferred"] == true {
                            json!("Queued")
                        } else {
                            row["status"].clone()
                        };
                    }
                    Ok(Some(out))
                }
                Preferred { domains } => Ok(Some(
                    json!({"id":certificates::preferred(data,db,domains)?}),
                )),
                _ => Ok(None),
            }
        })?
        .map(Ok)
        .unwrap_or_else(|| match command {
            Upstream { input } => Ok(upstream::check(input)),
            Country { source, url } => Ok(crate::feeds::test_country(&source, &url)),
            List { entries } => Ok(check_entries(&entries)),
            Config { .. } => config(),
            _ => Err("invalid operation".into()),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn address_preview_indexes_unique_entries() {
        let valid = "2001:db8::/32, 192.0.2.1-192.0.2.9 office.example.org";
        assert_eq!(check_entries(valid), json!({"valid":true}));
        assert_eq!(
            check_entries(&format!("{valid} office.example.org 192.0.2.9/99")),
            json!({"invalid":3})
        );
    }
}

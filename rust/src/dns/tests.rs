//! Same mock transport boundary as app/test/{dns_adapters,native_dns}_test.
use super::*;
use rusqlite::Connection;
use std::collections::VecDeque;
#[derive(Default)]
struct Mock {
    calls: Vec<Call>,
    replies: VecDeque<(u16, Value)>,
}
impl Transport for Mock {
    fn send(&mut self, call: Call) -> Result<Reply> {
        assert!(call.url.starts_with("https://"));
        self.calls.push(call);
        let (status, value) = self.replies.pop_front().ok_or("unexpected request")?;
        Ok(Reply {
            status,
            headers: Default::default(),
            body: if value.is_null() {
                Vec::new()
            } else {
                serde_json::to_vec(&value)?
            },
        })
    }
}
fn db() -> Result<Connection> {
    let db = Connection::open_in_memory()?;
    db.execute_batch(
        "CREATE TABLE records (id INTEGER PRIMARY KEY,kind TEXT,payload TEXT,updated INTEGER);",
    )?;
    Ok(db)
}
#[test]
fn catalog_matches_native_and_rejects_embedded_secrets() -> Result<()> {
    let db = db()?;
    let list = catalog::list(&db)?;
    assert_eq!(list.len(), 90);
    for row in list {
        let name = row["slug"].as_str().unwrap();
        catalog::find(&db, name).unwrap_or_else(|e| panic!("{name} {e}"));
    }
    let p = catalog::find(&db, "digitalocean")?;
    let mut definition = serde_json::to_value(p)?;
    definition["slug"] = json!("custom");
    Provider::parse(&definition.to_string())?;
    definition["headers"]["Authorization"] = json!("Bearer secret");
    assert!(Provider::parse(&definition.to_string()).is_err());
    Ok(())
}
const NAME: &str = "_acme-challenge.www.example.test";
const TXT: &str = "abc123-A_456";
fn adapter(name: &str, replies: Vec<(u16, Value)>, fail: bool) -> Result<Mock> {
    let p = catalog::find(&db()?, name)?;
    let fields = p
        .fields
        .iter()
        .map(|k| {
            (
                k.clone(),
                match k.as_str() {
                    "auth_type" => "sub-auth-id",
                    "exclusive" => "yes",
                    _ => "42",
                }
                .into(),
            )
        })
        .collect();
    let mut mock = Mock {
        calls: Vec::new(),
        replies: replies.into(),
    };
    assert!(
        p.with_txt(&mut mock, &fields, "outside.test", NAME, TXT, || Ok(()))
            .is_err()
    );
    assert!(mock.calls.is_empty());
    let result = p.with_txt(&mut mock, &fields, "example.test", NAME, TXT, || Ok(()));
    if fail {
        assert!(result.is_err());
    } else {
        result?;
    }
    assert!(mock.replies.is_empty(), "{name}");
    Ok(mock)
}
#[test]
fn single_record_adapters_use_the_receipt() -> Result<()> {
    for (name, row) in [
        ("vultr", json!({"record":{"id":80}})),
        ("digitalocean", json!({"domain_record":{"id":80}})),
        ("porkbun", json!({"status":"SUCCESS","id":80})),
        ("cloudflare", json!({"result":{"id":80},"success":true})),
        ("linode", json!({"id":80})),
        ("dnsimple", json!({"data":{"id":"80"}})),
        ("arvan", json!({"data":{"id":80}})),
        ("timeweb", json!({"dns_record":{"id":80}})),
        ("dnsmadeeasy", json!({"id":80})),
        ("bunny", json!({"Id":80})),
        ("godaddy", json!({"recordId":80})),
    ] {
        let mock = adapter(name, vec![(200, row.clone()), (200, row)], false)?;
        assert_eq!(mock.calls.len(), 2);
        assert!(mock.calls[1].url.ends_with("/80"));
        assert!(std::str::from_utf8(&mock.calls[0].body)?.contains(TXT));
    }
    for bad in ["", "../other", "0"] {
        adapter("dnsmadeeasy", vec![(200, json!({"id":bad}))], true)?;
    }
    Ok(())
}
#[test]
fn exact_cleanup_and_failure_paths() -> Result<()> {
    let result = json!({"status":"Success"});
    let row = json!({"type":"TXT","host":"_acme-challenge.www","record":TXT});
    let mock = adapter(
        "cloudns",
        vec![
            (200, result.clone()),
            (200, json!({"42":row})),
            (200, result.clone()),
        ],
        false,
    )?;
    assert!(std::str::from_utf8(&mock.calls[2].body)?.contains("record-id=42"));
    adapter(
        "cloudns",
        vec![(200, result), (200, json!({"42":row,"43":row}))],
        true,
    )?;
    let action = json!({"action":{"id":1,"status":"success"}});
    let mock = adapter("hetzner", vec![(200, action.clone()), (200, action)], false)?;
    assert!(mock.calls[1].url.ends_with("/remove_records"));
    let mock = adapter(
        "ovh",
        vec![
            (200, json!({"id":42})),
            (500, Value::Null),
            (200, Value::Null),
            (200, Value::Null),
        ],
        true,
    )?;
    assert!(mock.calls[2].url.ends_with("/record/42"));
    let record = json!({"type":"TXT","name":"_acme-challenge.www","content":TXT,"id":18});
    adapter(
        "websupport",
        vec![
            (200, Value::Null),
            (200, json!({"totalRecords":2,"data":[record]})),
        ],
        true,
    )?;
    adapter(
        "ionos",
        vec![(
            200,
            json!({"name":"example.test","records":[{"type":"CNAME"}]}),
        )],
        true,
    )?;
    adapter("digitalocean", vec![(302, Value::Null)], true)?;
    Ok(())
}

// Reference transports from the two adapter suites. Only synthetic replies,
// placeholder fields and expected methods/paths are checked in. Generate a
// disposable key in memory for the three account-signing adapters.
#[derive(Deserialize)]
struct Example {
    slug: String,
    credentials: Value,
    txt: String,
    #[serde(default)]
    invalid: bool,
    calls: Vec<(String, String)>,
    replies: VecDeque<(u16, String, Fields)>,
}
struct Replay {
    replies: VecDeque<(u16, String, Fields)>,
    requests: Vec<Call>,
}
impl Transport for Replay {
    fn send(&mut self, call: Call) -> Result<Reply> {
        self.requests.push(call);
        let (status, body, h) = self.replies.pop_front().ok_or("unexpected request")?;
        let mut headers = ureq::http::HeaderMap::new();
        for (k, v) in h {
            headers.insert(
                ureq::http::HeaderName::from_bytes(k.as_bytes())?,
                v.parse()?,
            );
        }
        Ok(Reply {
            status,
            body: body.into_bytes(),
            headers,
        })
    }
}
fn replay_case(db: &Connection, mut case: Example, rsa: &str) -> Result<()> {
    let provider = catalog::find(db, &case.slug)?;
    if provider.fields.iter().any(|k| k == "private_key_base64") {
        case.credentials["private_key_base64"] = json!(rsa);
    }
    let key = crate::store::Secrets::new(&[8; 32])?;
    let zone = case.credentials["zone"].as_str().unwrap_or("example.test");
    let name = format!("_acme-challenge.www.{zone}");
    let row = json!({"dns_provider":case.slug,
        "credentials_encrypted":key.encrypt(&serde_json::to_vec(&case.credentials)?)?});
    let account = Account::load(db, &key, &row)?;
    let mut transport = Replay {
        replies: case.replies,
        requests: Vec::new(),
    };
    if account
        .with_txt(
            &mut transport,
            "_acme-challenge.outside.test",
            &case.txt,
            || Ok(()),
        )
        .is_ok()
        || !transport.requests.is_empty()
    {
        return Err("unrelated owner permitted".into());
    }
    let result = account.with_txt(&mut transport, &name, &case.txt, || Ok(()));
    if case.invalid {
        if result.is_ok() {
            return Err("unexpected acceptance".into());
        }
    } else {
        result?;
        if !transport.requests.iter().any(|r| {
            r.url.contains(&case.txt) || String::from_utf8_lossy(&r.body).contains(&case.txt)
        }) {
            return Err("missing proof".into());
        }
    }
    if !transport.replies.is_empty() || transport.requests.len() != case.calls.len() {
        return Err(format!(
            "expected {} requests, received {}",
            case.calls.len(),
            transport.requests.len()
        )
        .into());
    }
    for (i, (r, (method, path))) in transport.requests.iter().zip(case.calls).enumerate() {
        let uri = r.url.parse::<ureq::http::Uri>()?;
        if uri.scheme_str() != Some("https") || r.method != method || uri.path() != path {
            return Err(format!(
                "request {} expected {} {} got {} {}",
                i + 1,
                method,
                path,
                r.method,
                uri.path()
            )
            .into());
        }
    }
    Ok(())
}
#[test]
fn reference_txt_transports() -> Result<()> {
    use std::process::Command;
    // Run in a child so test endpoint selection never races other tests.
    if std::env::var("YSNP_DNS_FIXTURES").as_deref() != Ok("1") {
        let mut cmd = Command::new(std::env::current_exe()?);
        cmd.env("YSNP_DNS_FIXTURES", "1");
        cmd.env("NRG_POWERDNS_HOST", "dns.example.test");
        for (k, v) in [
            ("ACMEDNS", "panel.example.test"),
            ("CLOUDXNS", "www.cloudxns.net"),
            ("CPANEL", "panel.example.test"),
            ("DIRECTADMIN", "panel.example.test"),
            ("EDGEDNS", "demo.akamaiapis.net"),
            ("ISPCONFIG", "panel.example.test"),
            ("PLESK", "panel.example.test"),
        ] {
            cmd.env(format!("YSNP_DNS_{k}_HOST"), v);
        }
        let status = cmd
            .args([
                "--exact",
                "dns::tests::reference_txt_transports",
                "--nocapture",
            ])
            .status()?;
        assert!(status.success());
        return Ok(());
    }
    let result = Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .output()?;
    assert!(result.status.success());
    let key = STANDARD.encode(result.stdout);
    let db = db()?;
    let mut failures = Vec::new();
    let mut providers = BTreeSet::new();
    for line in include_str!("reference.jsonl").lines() {
        let case: Example = serde_json::from_str(line)?;
        let name = case.slug.clone();
        providers.insert(name.clone());
        if let Err(e) = replay_case(&db, case, &key) {
            failures.push(format!("{name}: {e}"))
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert_eq!(providers.len(), 80);
    Ok(())
}

#[test]
fn custom_provider_reports_step_and_field_without_response_or_credentials() -> Result<()> {
    let provider = Provider::parse(&json!({
        "slug":"demotest","label":"Test DNS","host":"api.example.org",
        "fields":["api_token"],"headers":{"Authorization":"Bearer {credential.api_token}"},
        "create":[{"method":"POST","path":"/records","json":{"name":"{name}","value":"{value}"},"capture":{"id":"/id"}}],
        "verify":[{"method":"GET","path":"/records/{result.id}","expect":{"/name":"{name}"}}],
        "delete":[{"method":"DELETE","path":"/records/{result.id}"}]
    }).to_string())?;
    let fields = Fields::from([("api_token".into(), "hidden-credential".into())]);
    let created = (201, json!({"id":"private-id"}));
    let verified = (200, json!({"name":NAME}));
    let private = json!({"details":"private-payload"});
    for (calls, needle) in [
        (
            vec![(403, private.clone())],
            "create[0] · POST · HTTP 403 · check token permissions",
        ),
        (
            vec![(200, private.clone())],
            "create[0] · POST · HTTP 200 · capture failed",
        ),
        (
            vec![created.clone(), (200, private.clone()), (204, Value::Null)],
            "verify[0] · GET · HTTP 200 · expect failed",
        ),
        (
            vec![created, verified, (429, private)],
            "delete[0] · DELETE · HTTP 429 · provider rate limit",
        ),
    ] {
        let mut mock = Mock {
            calls: Vec::new(),
            replies: calls.into(),
        };
        let err = provider
            .with_txt(&mut mock, &fields, "example.test", NAME, TXT, || Ok(()))
            .unwrap_err();
        let message = err.to_string();
        assert!(
            err.is::<StepFailure>() && message.contains(needle),
            "{message}"
        );
        assert_eq!(
            message.contains("TXT cleanup was not confirmed"),
            needle.starts_with("delete")
        );
        assert!(mock.replies.is_empty());
        for omitted in [
            "private-id",
            "private-payload",
            "hidden-credential",
            "api.example.org",
            NAME,
            TXT,
        ] {
            assert!(!message.contains(omitted));
        }
    }
    Ok(())
}

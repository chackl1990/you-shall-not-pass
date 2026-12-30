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

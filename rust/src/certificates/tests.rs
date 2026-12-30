use super::*;
use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf};
struct Fixture(PathBuf, Lease);
impl Fixture {
    fn new() -> Result<Self> {
        let dir = std::env::temp_dir().join(format!("ysnp-cert-{}", random_hex::<12>()?));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let lease = Lease::acquire(&dir)?;
        let fixture = Self(dir, lease);
        fixture.1.initialize(&fixture.0)?;
        initialize(&fixture.0, &fixture.1)?;
        fixture.1.write(&fixture.0, |db, _| {
            for (name, admin) in [("admin", true), ("manager", false)] {
                save(
                    db,
                    "users",
                    &mut json!({"username":name,"enabled":true,"admin":admin}),
                )?;
            }
            Ok(())
        })?;
        Ok(fixture)
    }
    fn run(&self, cmd: Command) -> Result<Value> {
        Ok(execute(&self.0, &self.1, "admin", cmd)?["result"].clone())
    }
    fn generate(&self, kind: &str, name: &str) -> Result<Value> {
        self.run(Command::Issue {
            input: Issue {
                kind: kind.into(),
                domains: vec![name.into()],
                ..Issue::default()
            },
        })
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn management_is_stable_and_the_ca_stays_private() -> Result<()> {
    let f = Fixture::new()?;
    let before = files::pair(&f.0, "management")?;
    initialize(&f.0, &f.1)?;
    assert_eq!(files::pair(&f.0, "management")?.fullchain, before.fullchain);
    assert_ne!(files::pair(&f.0, "fallback")?.fullchain, before.fullchain);
    assert!(execute(&f.0, &f.1, "manager", Command::Authority).is_err());
    let root = f.run(Command::Authority)?;
    assert!(
        root["pem"]
            .as_str()
            .unwrap()
            .starts_with("-----BEGIN CERTIFICATE-----")
    );
    assert!(!root.to_string().contains("PRIVATE KEY"));
    assert!(!fs::read_to_string(files::path(&f.0).join("ca.json"))?.contains("PRIVATE KEY"));
    let first = f.generate("self_signed", "www.example.org")?;
    let wildcard = f.generate("internal", "*.example.org")?;
    assert_eq!(wildcard["status"], "ready");
    f.1.read(&f.0, |db, _| {
        assert_eq!(
            preferred(&f.0, db, &["www.example.org/path".into()])?,
            wildcard["id"].as_i64()
        );
        assert_eq!(preferred(&f.0, db, &["a.www.example.org".into()])?, None);
        Ok(())
    })?;
    let id = first["id"].as_i64().unwrap();
    for private_key in [false, true] {
        let archive = f.run(Command::Download { id, private_key })?;
        let mut zip = zip::ZipArchive::new(Cursor::new(
            STANDARD.decode(archive["zip"].as_str().unwrap())?,
        ))?;
        assert!(zip.by_name("cert.pem").is_ok());
        assert!(zip.by_name("fullchain.pem").is_ok());
        assert_eq!(zip.by_name("privkey.pem").is_ok(), private_key);
    }
    f.run(Command::Delete { id })?;
    assert!(
        f.run(Command::Download {
            id,
            private_key: false
        })
        .is_err()
    );
    Ok(())
}

#[test]
fn imported_pairs_require_matching_keys_and_rollback_on_failure() -> Result<()> {
    let f = Fixture::new()?;
    let issue = f.generate("self_signed", "news.example.org")?;
    let original = files::pair(&f.0, &live_certs::folder(&issue)?)?;
    assert!(
        inspect(
            &original.fullchain,
            Some(&files::pair(&f.0, "management")?.private_key),
            false
        )
        .is_err()
    );
    assert!(inspect(&format!("{}\0", original.fullchain), None, false).is_err());
    let placeholder = f.run(Command::Placeholder {
        name: "Equipment".into(),
        domains: vec![],
    })?;
    let id = placeholder["id"].as_i64().unwrap();
    let label = live_certs::folder(&placeholder)?;
    let replace = |key: String| Command::Replace {
        id,
        fullchain: original.fullchain.clone(),
        private_key: key,
    };
    assert!(f.run(replace(String::new())).is_err());
    let result = f.run(replace(original.private_key.clone()))?;
    assert_eq!(result["domains"], json!(["news.example.org"]));
    assert_eq!(f.run(replace(String::new()))?, result);
    assert!(
        f.run(replace(files::pair(&f.0, "fallback")?.private_key))
            .is_err()
    );
    {
        let mut changes = Changes::default();
        changes.publish(&f.0, &label, &files::pair(&f.0, "management")?)?;
    }
    assert_eq!(files::pair(&f.0, &label)?.fullchain, original.fullchain);
    f.1.write(&f.0, |db, _| {
        save(
            db,
            "hosts",
            &mut json!({"domains":["other.example.org"],"certificate_id":id}),
        )?;
        Ok(())
    })?;
    assert!(f.run(replace(String::new())).is_err());
    assert!(f.run(Command::Delete { id }).is_err());
    Ok(())
}

#[test]
fn deferred_acme_order_requires_email_and_dns_for_wildcards() -> Result<()> {
    let f = Fixture::new()?;
    let order = |name: &str, email: &str| Command::Issue {
        input: Issue {
            kind: "acme".into(),
            domains: vec![name.into()],
            email: email.into(),
            terms: true,
            ..Issue::default()
        },
    };
    for bad in [
        "@example.org",
        "a@localhost",
        "a@.com",
        "a@@example.org",
        "a@bad host.com",
    ] {
        assert!(f.run(order("example.org", bad)).is_err());
    }
    assert!(f.run(order("*.example.org", "admin@example.org")).is_err());
    let item = f.run(order("EXAMPLE.ORG.", "admin+home@sub.example.org"))?;
    assert_eq!(item["domains"], json!(["example.org"]));
    assert_eq!(item["deferred"], true);
    assert!(item.get("email").is_none());
    initialize(&f.0, &f.1)?;
    f.1.read(&f.0, |db, _| {
        assert_eq!(
            get(db, KIND, item["id"].as_i64().unwrap())?["deferred"],
            true
        );
        Ok(())
    })
}

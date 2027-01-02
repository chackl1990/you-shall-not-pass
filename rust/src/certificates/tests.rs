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
fn unsupported_certificate_layout_is_never_moved_or_replaced() -> Result<()> {
    let f = Fixture::new()?;
    let old = files::path(&f.0).join("management");
    let live = files::live(&f.0, "management");
    fs::rename(&live, &old)?;
    let before = fs::read(old.join("fullchain.pem"))?;
    assert!(initialize(&f.0, &f.1).is_err());
    assert!(!live.exists());
    assert_eq!(fs::read(old.join("fullchain.pem"))?, before);
    Ok(())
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

#[test]
fn show_only_current_redacted_acme_errors_in_management() {
    let mut row = json!({"status":"error","type":"acme","error":"untrusted-provider-payload","next_attempt":1234});
    let earlier = failure_detail(&row).unwrap();
    assert!(!earlier.to_string().contains("untrusted-provider-payload"));
    row["diagnostic_version"] = json!(1);
    row["error"] = json!("DNS-01 TXT operation failed (create[0] · HTTP 403).");
    let report = failure_detail(&row).unwrap();
    assert_eq!(report["message"], row["error"]);
    assert_eq!(report["retry"], 1234);
    assert!(summary(&row).get("diagnostic").is_none());
    assert!(summary(&row).get("error").is_none());
    row["status"] = json!("revoke_failed");
    assert!(failure_detail(&row).unwrap()["retry"].is_null());
    row["deferred"] = json!(true);
    assert!(failure_detail(&row).is_none());
    row["deferred"] = json!(false);
    clear_failure(&mut row);
    assert!(row.get("diagnostic_version").is_none());
    row["status"] = json!("ready");
    assert!(failure_detail(&row).is_none());
}

#[test]
fn encrypted_account_on_an_existing_mount_keeps_its_mode_and_identity() -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    let f = Fixture::new()?;
    let key = Secrets::new(&[17; 32])?;
    let label = format!("account-{}.json", "a".repeat(64));
    let path = files::path(&f.0).join(&label);
    let account = json!({"kid":"https://acme.example.org/account/1","key":"demo"});
    files::save_secret(&f.0, &label, &key, &account)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
    let inode = path.metadata()?.ino();
    assert_eq!(files::secret(&f.0, &label, &key)?, Some(account));
    assert_eq!(path.metadata()?.ino(), inode);
    assert_eq!(path.metadata()?.mode() & 0o777, 0o755);
    assert!(files::secret(&f.0, &label, &Secrets::new(&[0; 32])?).is_err());

    let other = files::path(&f.0).join("other.json");
    fs::copy(&path, &other)?;
    assert!(files::secret(&f.0, "other.json", &key).is_err());
    let alias = files::path(&f.0).join(format!("account-{}.json", "b".repeat(64)));
    symlink(&path, &alias)?;
    assert!(files::secret(&f.0, alias.file_name().unwrap().to_str().unwrap(), &key).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o775))?;
    assert!(files::secret(&f.0, &label, &key).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    fs::hard_link(&path, files::path(&f.0).join("duplicate"))?;
    assert!(files::secret(&f.0, &label, &key).is_err());
    Ok(())
}

#[test]
fn acme_log_keeps_the_latest_hundred_in_chronological_order() -> Result<()> {
    let f = Fixture::new()?;
    f.1.write(&f.0, |db, _| {
        for i in 0..103 {
            save(
                db,
                "certificate_events",
                &mut json!({"at":123,"certificate_id":7,"message":format!("entry {i}")}),
            )?;
        }
        let view = listing(db, true)?;
        let events = view["events"].as_array().unwrap();
        assert_eq!(events.len(), 100);
        for (i, event) in events.iter().enumerate() {
            assert_eq!(event["message"], format!("entry {}", i + 3));
        }
        Ok(())
    })
}

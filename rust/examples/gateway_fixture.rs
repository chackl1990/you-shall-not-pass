//! Generate a disposable, offline dataset for the private loopback probes.
//! Usage: gateway_fixture NEW_DIRECTORY [--admin]
//! Never deploy these public demonstration credentials or expose this fixture.
use argon2::password_hash::rand_core::{OsRng, RngCore};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use rusqlite::{Connection, OpenFlags, params};
use serde_json::{Value, json};
use std::{
    ffi::OsString,
    fs::{DirBuilder, File, Permissions},
    io::Write,
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};
use ysnp::{Result, store::Secrets};

const DEMO_PASSWORD: &str = "LocalGateway_12345";
// Public RFC test vector used by the local OTP probe. Each fixture protects
// its copy with a fresh master key and nonce.
const DEMO_FACTOR: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

fn random() -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| "random source unavailable")?;
    Ok(bytes)
}

fn private_dir(dir: &Path) -> Result<()> {
    // mkdir is exclusive, including for a dangling symlink. No recursive
    // creation or reuse of a data directory, even if it appears empty.
    DirBuilder::new().mode(0o700).create(dir)?;
    Ok(())
}

fn write_new(path: &Path, contents: &[u8]) -> Result<()> {
    let mut file = File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    file.set_permissions(Permissions::from_mode(0o600))?;
    file.write_all(contents)?;
    Ok(())
}

fn pem(label: &str, data: &[u8]) -> Vec<u8> {
    let mut bytes = format!("-----BEGIN {label}-----\n").into_bytes();
    for line in STANDARD.encode(data).as_bytes().chunks(64) {
        bytes.extend_from_slice(line);
        bytes.push(b'\n');
    }
    bytes.extend_from_slice(format!("-----END {label}-----\n").as_bytes());
    bytes
}

fn certificate(dir: &Path) -> Result<()> {
    let identity = rcgen::generate_simple_self_signed(vec!["tls.test".to_owned()])?;
    let mut live = dir.to_owned();
    for child in ["certificates", "live", "tls.test--12"] {
        live.push(child);
        private_dir(&live)?;
    }
    write_new(
        &live.join("fullchain.pem"),
        &pem("CERTIFICATE", identity.cert.der().as_ref()),
    )?;
    write_new(
        &live.join("privkey.pem"),
        &pem("PRIVATE KEY", &identity.signing_key.serialize_der()),
    )
}

fn create(dir: &Path, admin: bool) -> Result<()> {
    private_dir(dir)?;
    let dir = dir.canonicalize()?;
    let master = random()?;
    let secrets = Secrets::new(&master)?;
    write_new(&dir.join("master.key"), &master)?;
    certificate(&dir)?;
    let file = dir.join("gate.sqlite");
    write_new(&file, &[])?;
    let mut db = Connection::open_with_flags(
        file,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA trusted_schema=OFF;")?;
    let tx = db.transaction()?;
    tx.execute_batch(
        "CREATE TABLE records(id INTEGER PRIMARY KEY, kind TEXT NOT NULL, payload TEXT NOT NULL, updated INTEGER NOT NULL);
         CREATE TABLE metrics_auth(id INTEGER PRIMARY KEY, encrypted_key TEXT NOT NULL);
         CREATE TABLE used_codes(key TEXT PRIMARY KEY, at INTEGER NOT NULL);",
    )?;
    let metrics_key = URL_SAFE_NO_PAD.encode(random()?);
    write_new(&dir.join("metrics-probe.token"), metrics_key.as_bytes())?;
    tx.execute(
        "INSERT INTO metrics_auth VALUES(1,?)",
        [secrets.encrypt(metrics_key.as_bytes())?],
    )?;
    let insert = |kind: &str, row: Value| -> Result<()> {
        tx.execute(
            "INSERT INTO records(id,kind,payload,updated) VALUES(?,?,?,1)",
            params![
                row["id"].as_i64().ok_or("missing fixture ID")?,
                kind,
                row.to_string()
            ],
        )?;
        Ok(())
    };
    insert(
        "settings",
        json!({"id":1,"check":secrets.encrypt(b"gate")?,"monitoring_enabled":true,"metrics_allow_ids":[2]}),
    )?;
    insert(
        "lists",
        json!({"id":2,"type":"ip","name":"loopback","entries":["127.0.0.1"]}),
    )?;
    if admin {
        insert(
            "users",
            json!({"id":201,"username":"alice","enabled":true,"admin":true,
            "password_hash":bcrypt::hash("SyntheticAdministrator_12345",6)?,
            "totp_required":true,"totp_secret":secrets.encrypt(DEMO_FACTOR.as_bytes())?}),
        )?;
    }
    for list in [3, 15] {
        insert(
            "user_lists",
            json!({"id":list,"type":"local","enabled":true}),
        )?;
        let mut member = json!({
            "id":list + 1,"list_id":list,"username":"demo","enabled":true,
            "password_hash":bcrypt::hash(DEMO_PASSWORD,6)?
        });
        if list == 15 {
            member["totp_required"] = json!(true);
            member["totp_secret"] = json!(secrets.encrypt(DEMO_FACTOR.as_bytes())?);
        }
        insert("members", member)?;
    }
    for (id, name, port, mut row) in [
        (
            5,
            "proxy",
            20003,
            json!({"acme_passthrough":true,"acme_port":19082}),
        ),
        (6, "deny", 20003, json!({"default_rule":"deny"})),
        (
            7,
            "basic",
            20003,
            json!({"login":"basic","user_list_ids":[3]}),
        ),
        (10, "ws", 20004, json!({"websockets":true})),
        (11, "gui", 20005, json!({"login":"gui","user_list_ids":[3]})),
        (
            13,
            "tls",
            20003,
            json!({"hsts":true,"hsts_subdomains":true,"certificate_id":12,"force_ssl":true,"http3":false,"http2":false}),
        ),
        (14, "unsupported", 20003, json!({"login":"totp"})),
        (
            18,
            "code",
            20005,
            json!({"login":"totp","totp_keys":[{"name":"Local demo", "secret":secrets.encrypt(b"JBSWY3DPEHPK3PXP")?}]}),
        ),
        (
            17,
            "otp",
            20005,
            json!({"login":"gui_totp","user_list_ids":[15]}),
        ),
    ] {
        row["id"] = json!(id);
        row["domains"] = json!([format!("{name}.test")]);
        // Include an invalid active host only for the exclusion probe.
        // The admin dataset also exercises strict Docker host validation.
        row["enabled"] = json!(!admin || id != 14);
        row["type"] = json!("proxy");
        row["target"] = json!("127.0.0.1");
        row["scheme"] = json!("http");
        row["port"] = json!(port);
        insert("hosts", row)?;
    }
    // A second Angie in the disposable VM acts as both the TLS client
    // and the reporting backend. The test image trusts the synthetic leaf.
    for (number, version) in [(1, "1.1"), (2, "2"), (3, "3")] {
        insert(
            "hosts",
            json!({
                "id":18+number,"type":"proxy","enabled":true,
                "domains":[format!("h{number}.test")], "force_ssl":true,
                "target":"127.0.0.1","port":20143,"scheme":"https",
                "upstream_http_version":version,"upstream_tls_name":"tls.test",
                "upstream_verify":true
            }),
        )?;
    }
    for i in [1, 2] {
        insert(
            "streams",
            json!({
                "id":7 + i,"enabled":true,"login":"none","allow_ids":[2],"default_rule":"deny",
                "tcp":i == 1,"udp":i == 2,"target":"127.0.0.1","port":20000 + i,"incoming_port":20010 + i
            }),
        )?;
    }
    insert(
        "certificates",
        json!({
            "id":12,"domains":["tls.test"],"name":"tls.test","status":"ready","type":"import"
        }),
    )?;
    tx.commit()?;
    // Checkpoint and remove WAL sidecars before use on a read-only mount.
    db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    db.close().map_err(|(_, e)| e)?;
    Ok(())
}

fn destination(mut args: impl Iterator<Item = OsString>) -> Result<(PathBuf, bool)> {
    let Some(path) = args.next() else {
        return Err("Usage: gateway_fixture NEW_DIRECTORY [--admin]".into());
    };
    let admin = match args.next() {
        None => false,
        Some(a) if a == "--admin" => true,
        _ => return Err("invalid fixture option".into()),
    };
    if args.next().is_some() || path.is_empty() || path.as_bytes().starts_with(b"-") {
        return Err("Usage: gateway_fixture NEW_DIRECTORY [--admin]".into());
    }
    Ok((path.into(), admin))
}

fn main() -> Result<()> {
    let (dir, admin) = destination(std::env::args_os().skip(1))?;
    create(&dir, admin)?;
    println!("Created a private test snapshot with public demo credentials. Never expose it.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::MetadataExt};
    struct Temp(PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn isolated_admin_fixture_requires_the_real_second_factor() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("ysnp-demo-admin-{}", std::process::id()));
        create(&dir, true)?;
        let _cleanup = Temp(dir.clone());
        let profile = ysnp::store::console_profile(&dir)?;
        assert_eq!(profile["users"][0]["ysnp_totp_plain"], DEMO_FACTOR);
        assert!(
            profile["users"][0]["password_hash"]
                .as_str()
                .is_some_and(ysnp::basic::usable)
        );
        assert_eq!(profile["users"].as_array().unwrap().len(), 1);
        Ok(())
    }

    #[test]
    fn private_snapshot_roundtrip() -> Result<()> {
        let root =
            std::env::temp_dir().join(format!("ysnp-demo-{}", URL_SAFE_NO_PAD.encode(random()?)));
        private_dir(&root)?;
        let temp = Temp(root);
        let dir = temp.0.join("data");
        create(&dir, false)?;
        assert_eq!(dir.metadata()?.mode() & 0o777, 0o700);
        for path in [
            "master.key",
            "metrics-probe.token",
            "gate.sqlite",
            "certificates/live/tls.test--12/privkey.pem",
        ] {
            assert_eq!(dir.join(path).metadata()?.mode() & 0o777, 0o600);
        }
        assert!(!dir.join("gate.sqlite-wal").exists() && !dir.join("gate.sqlite-shm").exists());
        assert_eq!(ysnp::store::inspect(&dir)?, 21);
        let data = ysnp::store::gateway(&dir)?;
        assert_eq!(
            (data.hosts.len(), data.streams.len(), data.members.len()),
            (12, 2, 2)
        );
        for (number, version) in [(1, "1.1"), (2, "2"), (3, "3")] {
            let row = data
                .hosts
                .iter()
                .find(|row| row["id"] == 18 + number)
                .unwrap();
            let text = ysnp::routes::render(row, &data.settings, &data.lists, &data.locks)?;
            assert!(text.contains(&format!("proxy_http_version {version};")));
            assert!(text.contains("proxy_ssl_verify on;"));
            assert!(text.contains("proxy_ssl_name tls.test;"));
        }
        assert!(data.members[1]["ysnp_totp_plain"] == DEMO_FACTOR);
        assert!(bcrypt::verify(
            DEMO_PASSWORD,
            data.members[0]["password_hash"].as_str().unwrap()
        )?);
        let cert = &data.certificates[0];
        ysnp::live_certs::pair(&dir, cert, &["tls.test".into()])?;
        assert!(ysnp::live_certs::pair(&dir, cert, &["other.test".into()]).is_err());
        assert!(create(&dir, false).is_err());
        assert!(create(&temp.0, false).is_err());
        assert_eq!(ysnp::store::inspect(&dir)?, 21);
        Ok(())
    }

    #[test]
    fn only_a_single_output_directory_is_accepted() {
        for args in [vec![], vec![""], vec!["--help"], vec!["data", "extra"]] {
            assert!(destination(args.into_iter().map(OsString::from)).is_err());
        }
        assert!(destination([OsString::from("new")].into_iter()).is_ok());
    }
}

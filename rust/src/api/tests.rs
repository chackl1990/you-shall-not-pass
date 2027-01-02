//! User-facing round trips with an isolated
//! installation instead of an external server, DNS service or ACME account.
use super::*;
use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf};

struct Site {
    dir: PathBuf,
    lease: Lease,
    token: String,
    browser: &'static str,
}
impl Drop for Site {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}
impl Site {
    fn new() -> Result<Self> {
        let dir = std::env::temp_dir().join(format!("ysnp-api-{}", managed::random_hex::<12>()?));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let lease = Lease::acquire(&dir)?;
        let mut site = Self {
            dir,
            lease,
            token: String::new(),
            browser: "alice",
        };
        site.lease.initialize(&site.dir)?;
        site.lease.write(&site.dir, |db, _| {
            save(
                db,
                "users",
                &mut json!({"username":"alice","name":"Alice","admin":true,"enabled":true,
                "password_hash":identity::hash_password("demo-test-password")?}),
            )?;
            Ok(())
        })?;
        site.token = site.login("alice", "demo-test-password");
        Ok(site)
    }
    fn login(&self, name: &str, password: &str) -> String {
        self.call(
            "POST",
            "tokens",
            json!({"identity":name,"secret":password}),
            200,
        )["token"]
            .as_str()
            .unwrap()
            .into()
    }
    fn request(&self, method: &str, url: &str, body: Value) -> Request {
        let (path, query) = url.split_once('?').unwrap_or((url, ""));
        Request {
            method: method.into(),
            path: format!("/api/{path}"),
            ip: "192.0.2.1".parse().unwrap(),
            query: form_urlencoded::parse(query.as_bytes())
                .into_owned()
                .collect(),
            payload: Some(body),
            bearer: self.token.clone(),
            password: None,
            code: String::new(),
            soft: false,
            limited: false,
        }
    }
    fn send(&self, request: Request, status: u16) -> Value {
        let path = request.path.clone();
        let reply = execute(&self.dir, &self.lease, self.browser, request);
        assert_eq!(reply["status"], status, "status for {path}");
        reply
    }
    fn call(&self, method: &str, url: &str, body: Value, status: u16) -> Value {
        self.send(self.request(method, url, body), status)["body"].clone()
    }
    fn get(&self, url: &str) -> Value {
        self.call("GET", url, Value::Null, 200)
    }
    fn create(&self, url: &str, v: Value) -> Value {
        self.call("POST", url, v, 201)
    }
    fn put(&self, url: &str, v: Value) -> Value {
        self.call("PUT", url, v, 200)
    }
    fn delete(&self, url: &str) {
        self.call("DELETE", url, Value::Null, 200);
    }
}

#[test]
fn unsupported_schema_is_not_upgraded_on_startup() -> Result<()> {
    let site = Site::new()?;
    site.lease.write(&site.dir, |db, _| {
        db.execute_batch("ALTER TABLE leases DROP COLUMN generation")?;
        Ok(())
    })?;
    assert_eq!(
        site.lease.initialize(&site.dir).unwrap_err().to_string(),
        "unsupported installation schema"
    );
    site.lease.read(&site.dir, |db, _| {
        assert!(db.prepare("SELECT generation FROM leases").is_err());
        Ok(())
    })
}

#[test]
fn http_hosts_switch_to_https_with_a_complete_policy() -> Result<()> {
    let site = Site::new()?;
    site.lease.write(&site.dir, |db, key| {
        let user = managed::actor(db, "alice")?;
        let ctx = Context {
            db,
            key,
            dir: &site.dir,
            user: &user,
        };
        let host = json!({"type":"proxy","domains":["device.test"],"target":"192.0.2.20",
            "scheme":"http","port":81,"acme_passthrough":true,"acme_port":80,
            "websockets":true,"enabled":true,"force_ssl":true});
        let mut original = ctx.put("hosts", host, false, true)?;
        assert_eq!(original["upstream_verify"], true);
        let id = id(&original)?;
        let change = json!({"id":id,"scheme":"https","port":5001,"upstream_tls_name":""});
        for stored in [None, Some(false), Some(true)] {
            original.as_object_mut().unwrap().remove("upstream_verify");
            if let Some(value) = stored {
                original["upstream_verify"] = json!(value);
            }
            for (verify, risk) in [
                (None, false),
                (Some(true), false),
                (Some(false), true),
                (Some(false), false),
                (None, true),
                (Some(true), true),
            ] {
                save(db, "hosts", &mut original)?;
                let mut input = change.clone();
                if let Some(value) = verify {
                    input["upstream_verify"] = json!(value);
                }
                input["upstream_insecure"] = json!(risk);
                let result = ctx.put("hosts", input, false, true);
                if risk != (verify == Some(false)) {
                    assert_eq!(
                        result.unwrap_err().to_string(),
                        "explicit upstream TLS policy required"
                    );
                    assert_eq!(get(db, "hosts", id)?, original);
                    continue;
                }
                let saved = result?;
                assert_eq!(saved["upstream_verify"], !risk);
                let data = crate::store::gateway_from(db, key)?;
                let config = crate::routes::live::render(&data, true)?.config;
                assert!(config.contains("proxy_pass https://192.0.2.20:5001;"));
                assert!(config.contains("proxy_pass http://192.0.2.20:80;"));
                assert_eq!(config.contains("proxy_ssl_verify on;"), !risk);
                assert_eq!(config.contains("proxy_ssl_verify off;"), risk);
            }
        }
        Ok(())
    })
}

#[test]
fn legacy_proxy_tls_is_secure_when_restoring_an_encrypted_host_revision() -> Result<()> {
    let site = Site::new()?;
    let (id, revision, snapshot) = site.lease.write(&site.dir, |db, key| {
        let mut current = json!({
            "domains":["app.test"], "type":"proxy", "scheme":"https", "enabled":false,
            "target":"192.0.2.1", "port":443, "upstream_http_version":"3",
            "upstream_verify":false, "upstream_insecure":true, "upstream_tls_name":"later.test"
        });
        let id = save(db, "hosts", &mut current)?;
        let legacy = json!({
            "id":id, "domains":["app.test"], "type":"proxy", "scheme":"https",
            "target":"192.0.2.1", "port":443, "enabled":false, "websockets":true
        });
        let snapshot = save(
            db,
            "revisions",
            &mut json!({
                "scope":format!("hosts:{id}"),"at":now(),
                "snapshot":key.encrypt(legacy.to_string().as_bytes())?
            }),
        )?;
        Ok((id, management::digest(&current), snapshot))
    })?;
    management::execute(
        &site.dir,
        &site.lease,
        "alice",
        "hosts",
        management::Change::Restore {
            id,
            revision,
            snapshot,
        },
    )?;
    site.lease.read(&site.dir, |db, _| {
        let restored = get(db, "hosts", id)?;
        assert_eq!(restored["upstream_http_version"], "1.1");
        assert_eq!(restored["websockets"], true);
        assert_eq!(restored["upstream_verify"], true);
        assert!(restored.get("upstream_insecure").is_none());
        assert_eq!(restored["upstream_tls_name"], "");
        Ok(())
    })
}

#[test]
fn failed_action_consumes_confirmation_without_granting_a_window() -> Result<()> {
    use hmac::{Hmac, Mac};
    let site = Site::new()?;
    site.lease.write(&site.dir, |db, key| {
        let mut user = managed::actor(db, site.browser)?;
        user["totp_secret"] = json!(key.encrypt(b"JBSWY3DPEHPK3PXP")?);
        save(db, "users", &mut user)?;
        db.execute(
            "UPDATE api_tokens SET confirmed_until=0,fp=?",
            [fingerprint(&user)],
        )?;
        Ok(())
    })?;
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(b"Hello!\xde\xad\xbe\xef")?;
    mac.update(&(now() / 30).to_be_bytes());
    let bytes = mac.finalize().into_bytes();
    let i = usize::from(bytes[19] & 15);
    let code = (u32::from_be_bytes(bytes[i..i + 4].try_into()?) & 0x7fffffff) % 1000000;
    for (value, status) in [("invalid", 422), ("404", 403)] {
        let mut req = site.request("PUT", "settings/default-site", json!({"value":value}));
        req.password = Some("demo-test-password".into());
        req.code = format!("{code:06}");
        assert_eq!(site.send(req, status)["attempt"], status == 422);
    }
    assert_eq!(site.get("settings")[0]["value"], "444");
    Ok(())
}

#[test]
fn management_bearer_only_and_recent_confirmation() -> Result<()> {
    let mut site = Site::new()?;
    for path in [
        "schema",
        "settings",
        "logs/sources",
        "version/check",
        "nginx/access-lists",
        "nginx/certificates/dns-providers",
    ] {
        let mut unauth = site.request("GET", path, Value::Null);
        unauth.bearer.clear();
        site.send(unauth, 401);
    }
    let rotated = site.get("tokens");
    site.call("GET", "schema", Value::Null, 401);
    site.token = text(&rotated, "token")?.into();
    assert_eq!(site.get("")["status"], "OK");
    assert!(site.get("schema")["paths"]["/nginx/access-lists"].is_object());
    assert_eq!(site.get("settings")[0]["value"], "444");
    assert_eq!(
        site.put("settings/default-site", json!({"value":"404"}))["value"],
        "404"
    );
    site.call("PUT", "settings/default-site", json!({"value":"500"}), 422);
    let host=site.create("v1/hosts",json!({"type":"proxy","domains":["demo.test"],"scheme":"http","port":80,"target":"old.test"}));
    let path = format!("v1/hosts/{}", id(&host)?);
    site.lease.write(&site.dir, |db, _| {
        db.execute("UPDATE api_tokens SET confirmed_until=0", [])?;
        Ok(())
    })?;
    site.put(&path, json!({"name":"Demo"}));
    site.call("PUT", &path, json!({"target":"new.test"}), 403);
    site.call("POST", &format!("{path}/enable"), json!({}), 403);
    site.call("DELETE", &path, Value::Null, 403);
    assert_eq!(site.get(&path)["target"], "old.test");
    let mut confirmed = site.request("PUT", &path, json!({"target":"new.test"}));
    confirmed.password = Some("demo-test-password".into());
    site.send(confirmed, 200);
    site.delete(&path);
    site.delete("tokens");
    site.call("GET", "users/me", Value::Null, 401);
    Ok(())
}

#[test]
fn nginx_aliases_native_versions_availability_and_streams() -> Result<()> {
    let site = Site::new()?;
    let loc =
        json!({"forward_host":"foo","forward_port":443,"forward_scheme":"https","path":"/foo"});
    let h=site.create("nginx/proxy-hosts",json!({"domain_names":["example.test"],"forward_scheme":"http","forward_host":"backend","forward_port":80,"locations":[loc]}));
    assert_eq!(h["locations"][0], loc);
    assert_eq!(site.get("reports/hosts")["proxy"], 1);
    let path = format!("v1/hosts/{}", id(&h)?);
    assert_eq!(site.get(&path)["upstream_http_version"], "1.1");
    assert_eq!(site.get(&path)["http3"], false);
    assert_eq!(site.put(&path, json!({"force_ssl":true}))["http2"], true);
    for value in [
        json!({"advanced":"invalid"}),
        json!({"http3":"false"}),
        json!({"enabled":"false"}),
        json!({"upstream_http_version":"3"}),
    ] {
        site.call("PUT", &path, value, 422);
    }
    site.put(&path, json!({"scheme":"https","upstream_http_version":"3"}));
    assert_eq!(
        site.put(&path, json!({"force_ssl":false}))["upstream_http_version"],
        "1.1"
    );
    site.put(&path,json!({"maintenance_enabled":true,"maintenance_action":"html","maintenance_html":"<p>Closed</p>",
        "offline_action":"target","offline_target":"backup.test","offline_port":443,"error_page_mode":"html","error_html":"<p>Failed</p>"}));
    for v in [
        json!({"maintenance_html":""}),
        json!({"offline_target":"backend","offline_port":80}),
        json!({"offline_port":65536}),
        json!({"error_html":""}),
    ] {
        site.call("PUT", &path, v, 422);
    }
    site.delete(&path);
    let stream = site.create(
        "v1/streams",
        json!({"name":"FTP","incoming_port":8821,"tcp":true,"target":"example.net","port":21}),
    );
    assert_eq!(stream["connection_mode"], "restricted");
    assert_eq!(stream["enabled"], false);
    let stream_id = id(&stream)?;
    site.lease.write(&site.dir, |db, _| {
        let mut old = managed::get(db, "streams", stream_id)?;
        old.as_object_mut().unwrap().remove("connection_mode");
        save(db, "streams", &mut old)?;
        Ok(())
    })?;
    let edit = management::view(&site.dir, "alice", "streams", Some(stream_id), None, true)?;
    assert_eq!(edit["record"]["connection_mode"], "unrestricted");
    assert_eq!(
        site.put(
            &format!("v1/streams/{stream_id}"),
            json!({"connection_mode":"restricted"})
        )["connection_mode"],
        "restricted"
    );
    assert_eq!(
        site.get(&format!("nginx/streams/{}", id(&stream)?))["forwarding_host"],
        "example.net"
    );
    Ok(())
}

#[test]
fn list_policy_first_match_members_and_location_updates() -> Result<()> {
    let site = Site::new()?;
    let path = "nginx/access-lists";
    let acl=site.create(path,json!({"name":"Visitors","items":[{"username":"service","password":"service-secret-password"}],"satisfy_any":true,
        "clients":[{"directive":"deny","address":"192.0.2.20"},{"directive":"allow","address":"192.0.2.0/24"}]}));
    assert!(!acl.to_string().contains("password"));
    assert_eq!(site.get(path), json!([acl]));
    let url = format!("{path}/{}", id(&acl)?);
    let loc = json!({"forward_host":"backend","forward_port":8080,"forward_scheme":"http","path":"/staff/","access_list_id":acl["id"]});
    let h=site.create("nginx/proxy-hosts",json!({"domain_names":["private.test"],"forward_host":"app","forward_port":80,"locations":[loc],"access_list_id":acl["id"]}));
    let host = format!("nginx/proxy-hosts/{}", id(&h)?);
    assert_eq!(h["locations"][0], loc);
    assert_eq!(h["access_list_id"], acl["id"]);
    site.call("DELETE", &url, Value::Null, 422);
    site.call("PUT", &host, json!({"locations":[]}), 422);
    site.put(
        &url,
        json!({"satisfy_any":false,"items":[{"username":"service"}]}),
    );
    site.call("PUT", &url, json!({"items":[],"clients":[]}), 422);
    assert_eq!(
        site.get(&format!("{url}?expand=proxy_hosts"))["proxy_host_count"],
        1
    );
    site.lease.read(&site.dir, |db, _| {
        let row = get(db, "hosts", id(&h)?)?;
        assert_eq!(row["logic"], "and");
        assert_eq!(row["locations"][0]["access"]["logic"], "and");
        let account = &all(db, "members")?[0];
        assert!(
            identity::Verifier::new()?
                .matches(account["password_hash"].as_str(), "service-secret-password")
        );
        Ok(())
    })?;
    site.delete(&host);
    site.delete(&url);
    assert!(site.get("v1/lists").as_array().unwrap().is_empty());
    Ok(())
}

#[test]
fn manager_only_sees_assigned_resources_and_visible_fields() -> Result<()> {
    let mut site = Site::new()?;
    let member=site.create("users",json!({"email":"member@example.org","roles":[],"nickname":"member","auth":{"type":"password","secret":"new-member-password"}}));
    assert!(!member.to_string().contains("password"));
    let user = format!("users/{}", id(&member)?);
    site.put(&user, json!({"nickname":"edited"}));
    let host = |name: &str| {
        site.create(
            "v1/hosts",
            json!({"type":"proxy","domains":[name],"target":"backend","port":80}),
        )
    };
    let visible = host("example.test");
    let private = host("hidden.test");
    assert_eq!(visible["proxy_request_buffering"], false);
    assert_eq!(visible["proxy_buffering"], false);
    let native = format!("v1/hosts/{}", id(&visible)?);
    let compat = format!("nginx/proxy-hosts/{}", id(&visible)?);
    let location = json!({"path":"/private","target":"internal.test","port":8080,"scheme":"http"});
    let ca = rcgen::generate_simple_self_signed(vec!["internal.test".into()])?
        .cert
        .pem();
    site.put(
        &native,
        json!({"locations":[location],"acme_passthrough":true,"acme_port":8081,"proxy_request_buffering":true,
            "upstream_ca_pem":ca,"upstream_tls_name":"internal.test"}),
    );
    let permissions = format!("{user}/permissions");
    site.put(
        &permissions,
        json!({"proxy_hosts":"manage","meta":{"proxy_host_ids":[visible["id"]]}}),
    );
    let full = site.get(&native);
    assert_eq!(full["proxy_request_buffering"], true);
    assert_eq!(full["proxy_buffering"], false);
    assert_eq!(full["locations"][0], location);
    assert_eq!(full["upstream_ca_pem"], ca);
    assert_eq!(full["upstream_tls_name"], "internal.test");
    assert_eq!(full["manager_ids"], json!([member["id"]]));
    assert_eq!(full["acme_port"], 8081);
    assert_eq!(
        site.get(&compat)["locations"][0]["forward_host"],
        "internal.test"
    );
    let stream = site.create("v1/streams",
        json!({"name":"Assigned TCP","incoming_port":8821,"tcp":true,"target":"example.net","port":21,
            "stream_tls":false,"auth_certificate_id":"auto","manager_ids":[member["id"]]}));
    // Auto selection without a sign-in domain resolves to an explicit null.
    assert_eq!(stream.get("auth_certificate_id"), Some(&Value::Null));
    assert_eq!(stream["stream_tls"], false);
    let admin = site.token.clone();
    site.browser = "member@example.org";
    site.call("GET", "users/me", Value::Null, 403);
    site.token = site.login("member@example.org", "new-member-password");
    site.browser = "alice";
    site.call("GET", "users/me", Value::Null, 403);
    site.browser = "member@example.org";
    assert_eq!(
        site.get("logs/sources")["hosts"]["proxy"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(site.get("v1/hosts").as_array().unwrap().len(), 1);
    for row in [
        site.get("v1/hosts")[0].clone(),
        site.get(&native),
        site.get("nginx/proxy-hosts")[0].clone(),
        site.get(&compat),
        site.put(&native, json!({"name":"Assigned"})),
    ] {
        assert_eq!(row["id"], visible["id"]);
        assert!(
            row["domains"] == json!(["example.test"])
                || row["domain_names"] == json!(["example.test"])
        );
        for key in [
            "manager_ids",
            "locations",
            "upstream_ca_pem",
            "acme_port",
            "acme_passthrough",
            "upstream_verify",
        ] {
            assert!(row.get(key).is_none(), "manager received {key}");
        }
        assert!(!row.to_string().contains("internal.test"));
    }
    for path in ["v1/streams", "nginx/streams"] {
        let row = &site.get(path)[0];
        assert_eq!(row["id"], stream["id"]);
        assert_eq!(row["incoming_port"], 8821);
        for key in ["manager_ids", "stream_tls", "auth_certificate_id"] {
            assert!(row.get(key).is_none());
        }
    }
    for path in [
        "settings",
        "schema",
        "nginx/access-lists",
        "v1/users",
        "v1/lists",
        "audit-log",
        "nginx/certificates",
        "logs/tail?type=system",
    ] {
        site.call("GET", path, Value::Null, 403);
    }
    site.call(
        "GET",
        &format!("v1/hosts/{}", id(&private)?),
        Value::Null,
        404,
    );
    site.call("PUT", "users/me", json!({"roles":["admin"]}), 403);
    for reserved in [
        json!({"manager_ids":[]}),
        json!({"proxy_request_buffering":false}),
        json!({"acme_passthrough":false}),
        json!({"acme_port":8080}),
    ] {
        site.call("PUT", &format!("v1/hosts/{}", id(&visible)?), reserved, 403);
    }
    // Passthrough sends certificate proofs to this address. A manager may
    // change its port or folder, but never point it at another machine.
    for (path, key) in [(&native, "target"), (&compat, "forward_host")] {
        site.call("PUT", path, json!({key:"192.0.2.66"}), 422);
        assert_eq!(site.get(path)[key], "backend");
    }
    site.put(&native, json!({"target":"backend/app","port":81}));
    site.token = admin.clone();
    site.browser = "alice";
    site.put(&native, json!({"acme_passthrough":false}));
    site.browser = "member@example.org";
    site.token = site.login("member@example.org", "new-member-password");
    site.put(&native, json!({"target":"192.0.2.66"}));
    site.call(
        "PUT",
        "users/me/auth",
        json!({"type":"password","secret":"replacement-password"}),
        403,
    );
    site.put(
        "users/me/auth",
        json!({"type":"password","current":"new-member-password","secret":"replacement-password"}),
    );
    site.call("GET", "users/me", Value::Null, 401);
    site.browser = "alice";
    site.token = admin;
    site.put(
        &permissions,
        json!({"proxy_hosts":"hidden", "streams":"hidden"}),
    );
    site.delete(&user);
    Ok(())
}

#[test]
fn certificate_validation_placeholder_and_explicit_private_export() -> Result<()> {
    let site = Site::new()?;
    crate::certificates::initialize(&site.dir, &site.lease)?;
    let path = "nginx/certificates";
    let pair = rcgen::generate_simple_self_signed(vec!["test.example".into()])?;
    let files =
        json!({"certificate":pair.cert.pem(),"certificate_key":pair.signing_key.serialize_pem()});
    assert_eq!(
        site.call("POST", &format!("{path}/validate"), files.clone(), 200)["certificate_key"],
        true
    );
    let other = site.create(path, json!({"provider":"other","nice_name":"Example"}));
    let url = format!("{path}/{}", id(&other)?);
    let result = site.call("POST", &format!("{url}/upload"), files, 200);
    assert_eq!(result["domain_names"], json!(["test.example"]));
    assert!(!result.to_string().contains("PRIVATE KEY"));
    site.call(
        "GET",
        &format!("{url}/download?include_private_key=true"),
        Value::Null,
        403,
    );
    let download = site.send(
        site.request("GET", &format!("{url}/download"), Value::Null),
        200,
    );
    assert!(download["archive"].is_string());
    site.delete(&url);
    Ok(())
}

#[test]
fn maintenance_retains_a_valid_certificate_during_renewal_and_checks_scope() -> Result<()> {
    let site = Site::new()?;
    crate::certificates::initialize(&site.dir, &site.lease)?;
    let cert = site.create(
        "nginx/certificates",
        json!({"provider":"other","nice_name":"Example"}),
    );
    let cert_id = id(&cert)?;
    let pair = rcgen::generate_simple_self_signed(vec!["app.test".into()])?;
    site.call(
        "POST",
        &format!("nginx/certificates/{cert_id}/upload"),
        json!({"certificate":pair.cert.pem(),"certificate_key":pair.signing_key.serialize_pem()}),
        200,
    );
    let (n, original) = site.lease.write(&site.dir, |db, _| {
        let mut current = get(db, "certificates", cert_id)?;
        current["status"] = json!("error");
        current["type"] = json!("acme");
        save(db, "certificates", &mut current)?;
        let manager = save(
            db,
            "users",
            &mut json!({"username":"manager","admin":false,"enabled":true}),
        )?;
        save(
            db,
            "users",
            &mut json!({"username":"other","admin":false,"enabled":true}),
        )?;
        let mut host = json!({"name":"Example","domains":["app.test"], "type":"proxy",
            "scheme":"http","port":8080,"target":"backend.test","enabled":true,"login":"none",
            "manager_ids":[manager],"certificate_id":cert_id,"npm_certificate_id":12,
            "maintenance_action":"neutral","maintenance_html":"Kept for later"});
        let id = save(db, "hosts", &mut host)?;
        Ok((id, management::digest(&get(db, "hosts", id)?)))
    })?;
    let switch = |name: &str, version: &str, enabled| {
        management::execute(
            &site.dir,
            &site.lease,
            name,
            "hosts",
            management::Change::Maintenance {
                id: n,
                revision: version.into(),
                enabled,
            },
        )
    };
    assert!(switch("other", &original, true).is_err());
    switch("manager", &original, true)?;
    assert!(switch("alice", &original, false).is_err());
    let read = || site.lease.read(&site.dir, |db, _| get(db, "hosts", n));
    let host = read()?;
    assert_eq!(host["enabled"], true);
    assert_eq!(host["maintenance_enabled"], true);
    assert_eq!(host["certificate_id"], cert_id);
    assert_eq!(host["maintenance_html"], "Kept for later");
    switch("alice", &management::digest(&host), false)?;
    assert_eq!(read()?["maintenance_enabled"], false);
    // Retaining a selection never allows a name mismatch or a revoked key.
    for (status, domain) in [("pending", "other.test"), ("revoked", "app.test")] {
        let revision = site.lease.write(&site.dir, |db, _| {
            let mut cert = get(db, "certificates", cert_id)?;
            cert["status"] = json!(status);
            save(db, "certificates", &mut cert)?;
            let mut row = get(db, "hosts", n)?;
            row["domains"] = json!([domain]);
            save(db, "hosts", &mut row)?;
            Ok(management::digest(&row))
        })?;
        assert!(switch("alice", &revision, true).is_err());
        assert_eq!(read()?["maintenance_enabled"], false);
    }
    Ok(())
}

#[test]
fn monitoring_saves_all_sections_with_one_revision_and_rolls_back_together() -> Result<()> {
    use crate::management::metrics::{Change, apply};
    let site = Site::new()?;
    let list_id = site.lease.write(&site.dir, |db, _| {
        save(db, "lists", &mut json!({"type":"network","name":"Scrapers","enabled":true,"entries":["192.0.2.0/24"]}))
    })?;
    let view = || apply(&site.dir, &site.lease, "alice", Change::View);
    let initial = view()?;
    let change = |allow| Change::Save {
        revision: initial["revision"].as_str().unwrap().into(),
        enabled: false,
        unassigned: false,
        rejected: false,
        allow,
        required: false,
    };
    let run = |cmd| apply(&site.dir, &site.lease, "alice", cmd);
    assert!(run(change(vec![list_id, i64::MAX])).is_err());
    assert_eq!(view()?["revision"], initial["revision"]);
    assert!(run(change(vec![list_id, list_id])).is_err());
    assert_eq!(view()?["revision"], initial["revision"]);
    run(change(vec![list_id]))?;
    let changed = view()?;
    assert_eq!(changed["allow"], json!([list_id]));
    for key in ["enabled", "unassigned", "rejected", "required"] {
        assert_eq!(changed[key], false);
    }
    assert!(changed.get("key").is_none());
    assert!(run(change(vec![])).is_err());
    assert_eq!(view()?["revision"], changed["revision"]);
    run(Change::Save {
        revision: changed["revision"].as_str().unwrap().into(),
        enabled: true,
        unassigned: true,
        rejected: true,
        allow: vec![],
        required: true,
    })?;
    let restored = view()?;
    assert_eq!(restored["revision"], initial["revision"]);
    assert!(initial["key"].is_string() && restored["key"] == initial["key"]);
    Ok(())
}

#[test]
fn filter_sets_are_admin_owned_and_host_and_location_references_are_checked() -> Result<()> {
    let site = Site::new()?;
    site.lease.write(&site.dir,|db,key|{
        let admin=managed::actor(db,"alice")?;
        let mut manager=json!({"username":"mark","enabled":true,"admin":false});
        let uid=save(db,"users",&mut manager)?;
        let ctx=management::Context{db,key,dir:&site.dir,user:&admin};
        let limited=management::Context{user:&manager,..ctx};
        let attrs=json!({"name":"Test","filter_default":"allow","filter_rules":[{"action":"deny","case_sensitive":false,"pattern":"*.php"}]});
        assert!(limited.put("filters",attrs.clone(),false,true).is_err());
        let filter=ctx.put("filters",attrs,false,true)?;
        let fid=management::id(&filter)?;
        assert!(limited.put("filters",json!({"id":fid,"name":"Other"}),false,true).is_err());
        let mut host=json!({"domains":["app.test"], "type":"proxy","scheme":"http","enabled":false,
                        "target":"192.0.2.1","port":8080,"manager_ids":[uid]});
        let id=save(db,"hosts",&mut host)?;
        let assign=json!({"id":id,"filter_ids":[fid],"filter_code":404});
        limited.put("hosts",assign,false,true)?;
        assert!(ctx.remove("filters",fid,None).is_err());
        assert!(limited.put("hosts",json!({"id":id,"filter_ids":[uid]}),false,true).is_err());
        assert!(limited.put("hosts",json!({"id":id,"filter_code":200}),false,true).is_err());
        let loc=json!({"id":id,"filter_ids":[],"locations":[{"path":"/custom/","filter_ids":[fid]}]});
        assert!(limited.put("hosts",loc.clone(),false,true).is_err());
        ctx.put("hosts",loc,false,true)?;
        assert!(ctx.remove("filters",fid,None).is_err());
        ctx.put("hosts",json!({"id":id,"locations":[]}),false,true)?;
        ctx.remove("filters",fid,None)?;
        Ok(())
    })
}

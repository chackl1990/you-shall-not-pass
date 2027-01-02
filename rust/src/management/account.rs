//! Persistent recovery codes, replay watermarks, management credentials and
//! remembered sessions. Credentials for application lists never enter here.
use super::*;
use std::net::IpAddr;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "op", rename_all = "snake_case")]
pub enum Action {
    Verify {
        code: String,
        recovery: bool,
    },
    Enroll {
        secret: String,
        code: String,
    },
    Change {
        current: String,
        password: String,
        code: String,
    },
    Signout,
    Remember {
        token: String,
        ip: IpAddr,
        csrf: String,
    },
    Logout {
        token: String,
    },
}

pub fn hash(raw: &str) -> String {
    format!("{:x}", Sha256::digest(raw.as_bytes()))
}
pub fn fingerprint(user: &Value) -> String {
    digest(&json!([
        "admin",
        null,
        [
            user["username"],
            user["password_hash"],
            user["totp_secret"],
            user["totp_required"],
            user["force_change"],
            user["admin"]
        ]
    ]))
}

pub fn codes(db: &Connection, user: &Value) -> Result<Vec<String>> {
    let uid = id(user)?;
    let secret = user["totp_secret"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or("enroll first")?;
    let enrollment = hash(secret);
    db.execute("DELETE FROM recovery_codes WHERE uid=?", [uid])?;
    let mut codes = Vec::new();
    for _ in 0..8 {
        let plain = managed::random_hex::<16>()?;
        db.execute(
            "INSERT INTO recovery_codes(verifier,uid,enrollment) VALUES(?,?,?)",
            (hash(&plain), uid, &enrollment),
        )?;
        codes.push(format!(
            "{}-{}-{}-{}",
            &plain[..8],
            &plain[8..16],
            &plain[16..24],
            &plain[24..]
        ));
    }
    Ok(codes)
}

pub fn verify(
    db: &Connection,
    key: &Secrets,
    user: &Value,
    code: &str,
    recovery: bool,
) -> Result<bool> {
    let Some(cipher) = user["totp_secret"].as_str().filter(|s| !s.is_empty()) else {
        return Ok(false);
    };
    if code.len() == 6 {
        let secret = String::from_utf8(key.decrypt(cipher)?)?;
        return identity::accept_code(db, &secret, code, now());
    }
    let raw = code.replace('-', "").to_ascii_lowercase();
    if !recovery || raw.len() != 32 || !raw.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Ok(false);
    }
    Ok(db.execute(
        "DELETE FROM recovery_codes WHERE uid=? AND enrollment=? AND verifier=?",
        (id(user)?, hash(cipher), hash(&raw)),
    )? == 1)
}
pub fn enroll(
    db: &Connection,
    key: &Secrets,
    kind: &str,
    user: &mut Value,
    secret: &str,
    code: &str,
) -> Result<Option<Vec<String>>> {
    if !matches!(kind, "users" | "members")
        || user["totp_secret"].as_str().is_some_and(|s| !s.is_empty())
        || secret.len() != 32
        || !secret
            .bytes()
            .all(|b| b.is_ascii_uppercase() || matches!(b, b'2'..=b'7'))
        || !identity::accept_code(db, secret, code, now())?
    {
        return Ok(None);
    }
    revoke(db, id(user)?)?;
    user["totp_secret"] = json!(key.encrypt(secret.as_bytes())?);
    save(db, kind, user)?;
    Ok(Some(codes(db, user)?))
}

pub fn valid_digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
}

pub fn action(dir: &Path, lease: &Lease, name: &str, stamp: &str, action: Action) -> Result<Value> {
    lease.write(dir,|db,key|{
        let mut user=managed::enabled_user(db,name)?;
        let uid=id(&user)?;
        if fingerprint(&user)!=stamp{return Err("account changed".into());}
        let mut reply=json!({"ok":true});
        match action{
            Action::Verify{code,recovery}=>{
                reply["ok"]=json!(verify(db,key,&user,&code,recovery)?);
            }
            Action::Enroll{secret,code}=>{
                let Some(codes)=enroll(db,key,"users",&mut user,&secret,&code)? else{return Ok(json!({"ok":false}));};
                reply["codes"]=json!(codes);
                reply["fingerprint"]=json!(fingerprint(&user));
                audit(db,name,"Enrolled authenticator",&format!("users:{uid}"))?;
            }
            Action::Signout=>{revoke(db,uid)?;}
            Action::Change{current,password,code}=>{
                if current==password || !identity::Verifier::new()?.matches(user["password_hash"].as_str(),&current)||
                    user["force_change"]!=true && user["totp_secret"].as_str().is_some_and(|s|!s.is_empty())&&!verify(db,key,&user,&code,false)?{
                    return Ok(json!({"ok":false}));
                }
                let hash=identity::hash_password(&password)?;
                revoke(db,uid)?;
                user["password_hash"]=json!(hash);
                user["force_change"]=json!(false);
                save(db,"users",&mut user)?;
                reply["hash"]=json!(hash);
                reply["fingerprint"]=json!(fingerprint(&user));
                audit(db,name,"Changed password",&format!("users:{uid}"))?;
            }
            Action::Remember{token,ip,csrf}=>{
                let settings=get(db,"settings",1)?;
                if settings["admin_remember"]!=true || user["force_change"]==true ||
                    !valid_digest(&token) || !valid_digest(&csrf){return Err("remember disabled".into());}
                let until=now()+settings["remember_days"].as_i64().unwrap_or(30).clamp(1,90)*86400;
                let pending=key.encrypt(json!({"ip":ip,"csrf":csrf}).to_string().as_bytes())?;
                db.execute("DELETE FROM identities WHERE expires<=unixepoch()",[])?;
                db.execute("INSERT INTO identities(verifier,scope,uid,fingerprint,step,pending,boot,expires) VALUES(?,'admin',?,?,'active',?,NULL,?)",
                    (token,uid,stamp,pending,until))?;
            }
            Action::Logout{token}=>{
                db.execute("DELETE FROM identities WHERE scope='admin' AND uid=? AND verifier=?",(uid,token))?;
            }
        }
        Ok(reply)
    })
}
pub fn remembered(db: &Connection, key: &Secrets) -> Result<Value> {
    // Match the session limits of the console. One account with many sessions
    // must not displace the remembered sessions of everyone else.
    let mut q=db.prepare("SELECT verifier,uid,fingerprint,pending,expires FROM (SELECT *,row_number() OVER (PARTITION BY uid ORDER BY expires DESC) AS place FROM identities WHERE scope='admin' AND boot IS NULL AND expires>unixepoch() AND step='active' AND pending IS NOT NULL) WHERE place<=16 ORDER BY expires LIMIT 4096")?;
    let mut cursor = q.query([])?;
    let mut tickets = Vec::new();
    while let Some(row) = cursor.next()? {
        let Ok(raw) = key.decrypt(&row.get::<_, String>(3)?) else {
            continue;
        };
        let Ok(mut item) = serde_json::from_slice::<Value>(&raw) else {
            continue;
        };
        if !item.is_object() {
            continue;
        }
        item["verifier"] = json!(row.get::<_, String>(0)?);
        item["uid"] = json!(row.get::<_, i64>(1)?);
        item["fingerprint"] = json!(row.get::<_, String>(2)?);
        item["expires"] = json!(row.get::<_, i64>(4)?);
        tickets.push(item);
    }
    Ok(Value::Array(tickets))
}

#[test]
fn remembered_sessions_are_bounded_per_account() -> Result<()> {
    let db = Connection::open_in_memory()?;
    db.execute_batch(
        "CREATE TABLE identities(verifier TEXT PRIMARY KEY,scope TEXT,uid INTEGER,
         fingerprint TEXT,step TEXT,pending TEXT,boot TEXT,expires INTEGER);",
    )?;
    let key = Secrets::new(&[2; 32])?;
    let pending = key.encrypt(b"{}")?;
    let add = |uid: i64, id: i64| {
        db.execute(
            "INSERT INTO identities VALUES(?,'admin',?,'test','active',?,NULL,unixepoch()+?)",
            (format!("{uid}-{id}"), uid, &pending, 1000 * uid + id),
        )
    };
    add(1, 1)?;
    for id in 0..600 {
        add(2, id)?;
    }
    let rows = remembered(&db, &key)?;
    let ids: Vec<_> = rows
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["verifier"].as_str().unwrap().to_owned())
        .collect();
    // Oldest first, so the console can keep replacing the oldest session.
    assert_eq!(ids.len(), 17);
    assert_eq!(ids[0], "1-1");
    assert_eq!((ids[1].as_str(), ids[16].as_str()), ("2-584", "2-599"));
    Ok(())
}

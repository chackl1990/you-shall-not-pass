//! ACME v2 for the same two Let's Encrypt directories as the Ruby client.
//! Keep the account distinct from the leaf key. Never print an upstream
//! response, request, token, or provider error.
use super::*;
use crate::dns::{Call, Fields, Reply, Transport, http::Https};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as URL;
use ring::{
    rand::SystemRandom,
    signature::{self, EcdsaKeyPair, KeyPair as _},
};
use std::{
    io::Read,
    os::unix::net::UnixStream,
    time::{Duration as Wait, Instant},
};
use ureq::http::Uri;

const PROD: &str = "acme-v02.api.letsencrypt.org";
const STAGE: &str = "acme-staging-v02.api.letsencrypt.org";
const CONTROL: &str = "/run/ysnp/certificates.sock";
const TIMEOUT: Wait = Wait::from_secs(180);
fn field<'a>(row: &'a Value, key: &str) -> Result<&'a str> {
    row.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing ACME field".into())
}

pub(super) fn reserve(request: Value, answer: &[u8]) -> Result<UnixStream> {
    let mut socket = UnixStream::connect(CONTROL)?;
    socket.set_read_timeout(Some(Wait::from_secs(5)))?;
    socket.set_write_timeout(Some(Wait::from_secs(2)))?;
    writeln!(socket, "{request}")?;
    let mut expected = vec![0; answer.len()];
    socket.read_exact(&mut expected)?;
    if expected != answer {
        return Err("certificate reservation failed".into());
    }
    Ok(socket)
}
pub(super) fn probe(name: &str) -> Result<()> {
    reserve(json!({"op":"probe","domain":name}), b"passed\n")?;
    Ok(())
}

pub(super) fn work() -> Result<UnixStream> {
    reserve(json!({"op":"work"}), b"ok\n")
}
pub fn reserve_restart() -> Result<UnixStream> {
    reserve(json!({"op":"reserve_restart"}), b"ok\n")
}

struct Client<'a, T: Transport> {
    http: &'a mut T,
    host: &'static str,
    endpoints: Value,
    nonce: Option<String>,
    key: EcdsaKeyPair,
    jwk: Value,
    kid: Option<String>,
}
fn endpoint(host: &str, url: &str) -> Result<()> {
    let uri = url.parse::<Uri>().map_err(|_| "invalid ACME endpoint")?;
    if uri.scheme_str() != Some("https")
        || uri.authority().map(|s| s.as_str()) != Some(host)
        || uri.path().contains("//")
        || url.len() > 2048
        || url.contains(['\\', '#'])
    {
        return Err("untrusted ACME endpoint".into());
    }
    Ok(())
}
fn header(reply: &Reply, key: &str) -> Result<String> {
    reply
        .headers
        .get(key)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty() && s.len() <= 2048)
        .map(String::from)
        .ok_or_else(|| "missing ACME header".into())
}
fn accepted(reply: &Reply) -> Result<()> {
    if !(200..300).contains(&reply.status) {
        return Err("ACME operation failed".into());
    }
    Ok(())
}
fn read(reply: &Reply) -> Result<Value> {
    accepted(reply)?;
    serde_json::from_slice(&reply.body).map_err(|_| "invalid ACME response".into())
}
fn encoded(v: &Value) -> Result<String> {
    Ok(URL.encode(serde_json::to_vec(v)?))
}
impl<'a, T: Transport> Client<'a, T> {
    fn open(http: &'a mut T, dir: &Path, key: &Secrets, row: &Value) -> Result<Self> {
        let host = if row["staging"] == true { STAGE } else { PROD };
        let email = field(row, "email")?;
        let url = format!("https://{host}/directory");
        let label = format!("account-{:x}.json", Sha256::digest(format!("{url}{email}")));
        let revoking = row["status"] == "revoking";
        let mut account = match files::secret(dir, &label, key)? {
            Some(saved) => saved,
            None if revoking => return Err("ACME account unavailable".into()),
            None => {
                let account = json!({"key":KeyPair::generate()?.serialize_pem()});
                files::save_secret(dir, &label, key, &account)?;
                account
            }
        };
        let pair = pem::parse(field(&account, "key")?)?;
        let signer = EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            pair.contents(),
            &SystemRandom::new(),
        )
        .map_err(|_| "invalid account key")?;
        let pk = signer.public_key().as_ref();
        if pk.len() != 65 || pk[0] != 4 {
            return Err("invalid account public key".into());
        }
        let jwk =
            json!({"crv":"P-256","kty":"EC","x":URL.encode(&pk[1..33]),"y":URL.encode(&pk[33..])});
        let kid = account["kid"].as_str().map(String::from);
        if let Some(kid) = &kid {
            endpoint(host, kid)?;
        } else if revoking {
            return Err("ACME account unavailable".into());
        }
        let response = http.send(Call {
            url,
            method: "GET".into(),
            headers: Fields::new(),
            body: vec![],
        })?;
        let mut client = Self {
            http,
            host,
            endpoints: read(&response)?,
            nonce: None,
            key: signer,
            jwk,
            kid,
        };
        if client.kid.is_none() {
            if row["terms"] != true {
                return Err("terms not accepted".into());
            }
            let url = field(&client.endpoints, "newAccount")?.to_owned();
            let reply = client.post(
                &url,
                Some(json!({"termsOfServiceAgreed":true,"contact":[format!("mailto:{email}")]})),
            )?;
            accepted(&reply)?;
            let location = header(&reply, "location")?;
            endpoint(host, &location)?;
            account["kid"] = json!(location);
            files::save_secret(dir, &label, key, &account)?;
            client.kid = Some(location);
        }
        Ok(client)
    }

    fn fresh_nonce(&mut self) -> Result<String> {
        if let Some(v) = self.nonce.take() {
            return Ok(v);
        }
        let url = field(&self.endpoints, "newNonce")?;
        endpoint(self.host, url)?;
        let reply = self.http.send(Call {
            url: url.into(),
            method: "HEAD".into(),
            headers: Fields::new(),
            body: vec![],
        })?;
        accepted(&reply)?;
        header(&reply, "replay-nonce")
    }
    fn post(&mut self, url: &str, body: Option<Value>) -> Result<Reply> {
        endpoint(self.host, url)?;
        let payload = body.as_ref().map(encoded).transpose()?.unwrap_or_default();
        for _ in 0..3 {
            let mut protected = json!({"alg":"ES256","url":url,"nonce":self.fresh_nonce()?});
            if let Some(kid) = &self.kid {
                protected["kid"] = json!(kid);
            } else {
                protected["jwk"] = self.jwk.clone();
            }
            let protected = encoded(&protected)?;
            let signature = self
                .key
                .sign(
                    &SystemRandom::new(),
                    format!("{protected}.{payload}").as_bytes(),
                )
                .map_err(|_| "ACME signing failed")?;
            let msg = json!({"protected":protected,"payload":payload,"signature":URL.encode(signature.as_ref())});
            let headers = Fields::from([
                ("content-type".into(), "application/jose+json".into()),
                (
                    "accept".into(),
                    "application/json, application/pem-certificate-chain".into(),
                ),
            ]);
            let response = self.http.send(Call {
                url: url.into(),
                method: "POST".into(),
                headers,
                body: serde_json::to_vec(&msg)?,
            })?;
            self.nonce = header(&response, "replay-nonce").ok();
            if response.status == 400
                && serde_json::from_slice::<Value>(&response.body)
                    .is_ok_and(|r| r["type"] == "urn:ietf:params:acme:error:badNonce")
            {
                continue;
            }
            return Ok(response);
        }
        Err("ACME nonce retry limit".into())
    }
    fn poll(&mut self, url: &str, mut state: Value, expected: &str) -> Result<Value> {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            if state["status"] == expected {
                return Ok(state);
            }
            if !matches!(
                state["status"].as_str(),
                Some("pending" | "processing" | "ready")
            ) || Instant::now() >= deadline
            {
                return Err("ACME validation failed or expired".into());
            }
            std::thread::sleep(Wait::from_secs(2));
            state = read(&self.post(url, None)?)?;
        }
    }
    fn validate(&mut self, url: &str) -> Result<()> {
        let r = read(&self.post(url, Some(json!({})))?)?;
        self.poll(url, r, "valid")?;
        Ok(())
    }
    fn authorize(
        &mut self,
        auth: Value,
        names: &[String],
        dns: Option<&dns::Account>,
        wait: &mut impl FnMut() -> Result<()>,
    ) -> Result<()> {
        let name = field(&auth["identifier"], "value")?;
        if auth["identifier"]["type"] != "dns"
            || !dns::domain(name)
            || !names
                .iter()
                .any(|d| d.strip_prefix("*.").unwrap_or(d) == name)
        {
            return Err("unexpected authorization name".into());
        }
        if auth["status"] == "valid" {
            return Ok(());
        }
        if auth["status"] != "pending" {
            return Err("authorization unavailable".into());
        }
        let kind = if dns.is_some() { "dns-01" } else { "http-01" };
        let item = auth["challenges"]
            .as_array()
            .and_then(|v| v.iter().find(|r| r["type"] == kind))
            .ok_or("challenge unavailable")?;
        let token = field(item, "token")?;
        if token.len() > 256
            || !token
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        {
            return Err("invalid challenge".into());
        }
        let url = field(item, "url")?;
        endpoint(self.host, url)?;
        // The serialized JWK's keys are in RFC 7638 lexicographic order.
        let thumbprint = URL.encode(Sha256::digest(serde_json::to_vec(&self.jwk)?));
        let proof = format!("{token}.{thumbprint}");
        if let Some(account) = dns {
            let txt = URL.encode(Sha256::digest(proof.as_bytes()));
            account.with_txt(
                &mut Https::default(),
                &format!("_acme-challenge.{name}"),
                &txt,
                || {
                    wait()?;
                    self.validate(url)
                },
            )
        } else {
            let _reservation = reserve(
                json!({"op":"register","domain":name,"token":token,"proof":proof}),
                b"ok\n",
            )?;
            self.validate(url)
        }
    }

    fn issue(
        &mut self,
        names: Vec<String>,
        dns: Option<&dns::Account>,
        mut wait: impl FnMut() -> Result<()>,
    ) -> Result<Material> {
        let url = field(&self.endpoints, "newOrder")?.to_owned();
        let identifiers = names
            .iter()
            .map(|s| json!({"type":"dns","value":s}))
            .collect::<Vec<_>>();
        let response = self.post(&url, Some(json!({"identifiers":identifiers})))?;
        let order = read(&response)?;
        let location = header(&response, "location")?;
        endpoint(self.host, &location)?;
        let authorizations = order["authorizations"]
            .as_array()
            .filter(|v| !v.is_empty() && v.len() <= names.len())
            .ok_or("invalid authorization count")?;
        for url in authorizations {
            let auth = read(&self.post(url.as_str().ok_or("authorization URL")?, None)?)?;
            self.authorize(auth, &names, dns, &mut wait)?;
        }
        let ready = self.poll(&location, order, "ready")?;
        let key = KeyPair::generate()?;
        let csr = CertificateParams::new(names)?.serialize_request(&key)?;
        let finalized = read(&self.post(
            field(&ready, "finalize")?,
            Some(json!({"csr":URL.encode(csr.der())})),
        )?)?;
        let valid = self.poll(&location, finalized, "valid")?;
        let cert = self.post(field(&valid, "certificate")?, None)?;
        accepted(&cert)?;
        if cert.body.len() > MAX_CHAIN {
            return Err("certificate too large".into());
        }
        Ok(Material {
            fullchain: String::from_utf8(cert.body)?,
            private_key: key.serialize_pem(),
        })
    }
}
pub(super) fn order(
    dir: &Path,
    key: &Secrets,
    row: &Value,
    dns: Option<&dns::Account>,
    wait: impl FnMut() -> Result<()>,
) -> Result<Material> {
    Client::open(&mut Https::default(), dir, key, row)?.issue(domains(row)?, dns, wait)
}
pub(super) fn revoke(dir: &Path, key: &Secrets, row: &Value) -> Result<()> {
    let pair = files::pair(dir, &live_certs::folder(row)?)?;
    let leaf = pem::parse(pair.fullchain)?;
    if row["sha256"] != format!("{:x}", Sha256::digest(leaf.contents())) {
        return Err("certificate changed".into());
    }
    let mut http = Https::default();
    let mut client = Client::open(&mut http, dir, key, row)?;
    let url = field(&client.endpoints, "revokeCert")?.to_owned();
    let reply = client.post(
        &url,
        Some(json!({"certificate":URL.encode(leaf.contents()),"reason":row["revocation_reason"]})),
    )?;
    if reply.status == 400
        && serde_json::from_slice::<Value>(&reply.body)
            .is_ok_and(|v| v["type"] == "urn:ietf:params:acme:error:alreadyRevoked")
    {
        return Ok(());
    }
    accepted(&reply)
}

pub fn activity() -> Result<u8> {
    let mut socket = UnixStream::connect(CONTROL)?;
    socket.set_read_timeout(Some(Wait::from_secs(2)))?;
    socket.set_write_timeout(Some(Wait::from_secs(2)))?;
    socket.write_all(b"{\"op\":\"status\"}\n")?;
    let mut code = [0];
    socket.read_exact(&mut code)?;
    Ok(code[0])
}

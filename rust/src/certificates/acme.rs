//! ACME v2 for the production and staging directories of Let’s Encrypt.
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
    algorithm: &'static str,
    jwk: Value,
    kid: Option<String>,
}
// Existing accounts use prime256v1. Some installations saved rcgen's default
// P-384 key before the first registration attempt. Reuse either identity
// without replacing an encrypted account file or losing its existing kid.
fn account_signer(pem: &str) -> Result<(EcdsaKeyPair, &'static str, Value)> {
    let pair = pem::parse(pem).map_err(|_| "invalid account key PEM")?;
    for (alg, curve, size, signing) in [
        (
            "ES256",
            "P-256",
            32,
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        ),
        (
            "ES384",
            "P-384",
            48,
            &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
        ),
    ] {
        if let Ok(key) = EcdsaKeyPair::from_pkcs8(signing, pair.contents(), &SystemRandom::new()) {
            let pk = key.public_key().as_ref();
            if pk.len() != 1 + 2 * size || pk[0] != 4 {
                return Err("invalid account public key".into());
            }
            let jwk = json!({"crv":curve,"kty":"EC","x":URL.encode(&pk[1..=size]),"y":URL.encode(&pk[size+1..])});
            return Ok((key, alg, jwk));
        }
    }
    Err("invalid account key".into())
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
// Only labels from this module and numeric HTTP statuses can reach the
// event log. In particular a problem document's detail, URL, subproblems and
// arbitrary type strings may contain challenge values or account information.
#[derive(Debug)]
struct Failure {
    stage: &'static str,
    reason: String,
}
impl std::fmt::Display for Failure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "{} failed", self.stage)?;
        if !self.reason.is_empty() {
            write!(out, " ({})", self.reason)?;
        }
        Ok(())
    }
}
impl std::error::Error for Failure {}
type Error = Box<dyn std::error::Error>;

fn problem(value: &Value) -> &'static str {
    match value["type"]
        .as_str()
        .and_then(|s| s.strip_prefix("urn:ietf:params:acme:error:"))
    {
        Some("badCSR") => "invalid certificate request",
        Some("badNonce") => "invalid nonce",
        Some("accountDoesNotExist") => "account not found",
        Some("badPublicKey") => "invalid account public key",
        Some("invalidContact" | "unsupportedContact") => "invalid account contact",
        Some("caa") => "CAA restriction",
        Some("dns") => "DNS validation error",
        Some("connection") => "challenge endpoint unreachable",
        Some("malformed") => "malformed request",
        Some("orderNotReady") => "order not ready",
        Some("rateLimited") => "rate limited by issuer",
        Some("rejectedIdentifier" | "unsupportedIdentifier") => "domain rejected",
        Some("serverInternal") => "issuer unavailable",
        Some("tls") => "challenge TLS error",
        Some("unauthorized") => "authorization rejected",
        _ => "request rejected",
    }
}

pub(super) fn stage(name: &'static str) -> impl FnOnce(Error) -> Error {
    move |error| {
        if error.is::<Failure>() {
            return error;
        }
        let reason = if let Some(step) = error.downcast_ref::<dns::StepFailure>() {
            step.to_string()
        } else if let Some(http) = error.downcast_ref::<dns::http::Failure>() {
            http.to_string()
        } else if error.is::<serde_json::Error>() {
            "invalid JSON structure".to_owned()
        } else if error.is::<base64::DecodeError>() || error.is::<std::str::Utf8Error>() {
            "invalid encoding in the saved file".to_owned()
        } else if let Some(io) = error.downcast_ref::<std::io::Error>() {
            match io.kind() {
                std::io::ErrorKind::PermissionDenied => "permission denied",
                std::io::ErrorKind::NotFound => "file or service unavailable",
                std::io::ErrorKind::ReadOnlyFilesystem => "read-only filesystem",
                std::io::ErrorKind::StorageFull => "no free space on the filesystem",
                _ => "I/O error",
            }
            .to_owned()
        } else {
            match error.to_string().as_str() {
                "DNS cleanup failed; review the TXT record" => return error,
                "invalid certificate file" => "expected a nonempty regular file with one link, at most 128 KiB and no group or other write access",
                "unexpected certificate link" => "symbolic links are not allowed for account files",
                "certificate file changed" => "account file changed while being read",
                "authentication failed" => "cannot authenticate the saved account with the current master key. Check that the files belong to the same backup",
                "invalid encrypted value" => "the saved account file is incomplete",
                "ACME account unavailable" => "the saved issuing account or account ID is missing",
                "invalid account key PEM" => "the saved account key is not a valid PEM file",
                "invalid account key" | "invalid account public key" => "the account needs a valid P-256 or P-384 key",
                "ACME signing failed" => "the account key could not sign the request",
                "missing ACME header" => "required header missing",
                "missing ACME field" => "required field missing",
                "invalid ACME response" => "invalid issuer response",
                "untrusted ACME endpoint" => "unexpected issuer endpoint",
                "terms not accepted" => "terms not accepted",
                "no matching Cloudflare zone" => "check Zone Read permission and zone",
                "no matching DNS zone" | "challenge outside zone" | "invalid route zone" => {
                    "check the zone suffix and the configured DNS routes"
                }
                "invalid DNS panel configuration" | "unsupported endpoint" => {
                    "check the operator-supplied DNS endpoint"
                }
                "invalid DNS credential"
                | "missing DNS credentials"
                | "missing DNS credential"
                | "unexpected credential fields" => {
                    "check the required credentials in the selected provider definition"
                }
                "DNS provider changed; re-enter credentials" => {
                    "the provider definition changed. Re-enter its credentials"
                }
                "unknown provider" | "invalid custom DNS provider" | "invalid DNS route" => {
                    "check the provider slug and JSON definition"
                }
                "challenge unavailable" => "issuer did not offer the selected challenge type",
                "invalid challenge" => "issuer returned an invalid challenge",
                "authorization unavailable" => "authorization no longer pending",
                "unexpected authorization name" => "issuer returned a domain outside this order",
                "ACME nonce retry limit" => "nonce retry limit reached",
                _ => "",
            }
            .to_owned()
        };
        Box::new(Failure {
            stage: name,
            reason,
        })
    }
}

pub(super) fn revocation_message(error: &(dyn std::error::Error + 'static)) -> String {
    if let Some(failure) = error.downcast_ref::<Failure>() {
        return format!("{failure}. Verify the issuing account and retry.");
    }
    "Revocation could not be confirmed. Verify the issuing account and retry.".into()
}
pub(super) fn failure_message(error: &(dyn std::error::Error + 'static)) -> String {
    if let Some(failure) = error.downcast_ref::<Failure>() {
        return format!("{failure}. Retry scheduled.");
    }
    if error.to_string().starts_with("DNS cleanup failed") {
        return "DNS cleanup failed. Check the DNS zone.".into();
    }
    "Certificate operation failed. Retry scheduled.".into()
}
fn accepted(reply: &Reply, name: &'static str) -> Result<()> {
    if !(200..300).contains(&reply.status) {
        let doc = serde_json::from_slice::<Value>(&reply.body).unwrap_or_default();
        return Err(Box::new(Failure {
            stage: name,
            reason: format!("HTTP {} · {}", reply.status, problem(&doc)),
        }));
    }
    Ok(())
}
fn read(reply: &Reply, name: &'static str) -> Result<Value> {
    accepted(reply, name)?;
    serde_json::from_slice(&reply.body).map_err(|_| stage(name)("invalid ACME response".into()))
}
fn encoded(v: &Value) -> Result<String> {
    Ok(URL.encode(serde_json::to_vec(v)?))
}
impl<'a, T: Transport> Client<'a, T> {
    fn open(http: &'a mut T, dir: &Path, key: &Secrets, row: &Value) -> Result<Self> {
        let host = if row["staging"] == true { STAGE } else { PROD };
        let email = field(row, "email").map_err(stage("ACME account email lookup"))?;
        let url = format!("https://{host}/directory");
        let label = format!("account-{:x}.json", Sha256::digest(format!("{url}{email}")));
        let revoking = row["status"] == "revoking";
        let mut account =
            match files::secret(dir, &label, key).map_err(stage("ACME account file read"))? {
                Some(saved) => saved,
                None if revoking => return Err("ACME account unavailable".into()),
                None => {
                    let generated = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
                        .map_err(|e| stage("ACME account key generation")(e.into()))?;
                    let account = json!({"key":generated.serialize_pem()});
                    files::save_secret(dir, &label, key, &account)
                        .map_err(stage("ACME account file creation"))?;
                    account
                }
            };
        let (signer, algorithm, jwk) = field(&account, "key")
            .and_then(account_signer)
            .map_err(stage("ACME account key loading"))?;
        let kid = account["kid"].as_str().map(String::from);
        if let Some(kid) = &kid {
            endpoint(host, kid).map_err(stage("ACME account ID validation"))?;
        } else if revoking {
            return Err("ACME account unavailable".into());
        }
        let response = http
            .send(Call {
                url,
                method: "GET".into(),
                headers: Fields::new(),
                body: vec![],
            })
            .map_err(stage("ACME directory lookup"))?;
        let mut client = Self {
            http,
            host,
            endpoints: read(&response, "ACME directory lookup")?,
            nonce: None,
            key: signer,
            algorithm,
            jwk,
            kid,
        };
        if client.kid.is_none() {
            if row["terms"] != true {
                return Err("terms not accepted".into());
            }
            let url = field(&client.endpoints, "newAccount")?.to_owned();
            let reply = client
                .post(
                    &url,
                    Some(
                        json!({"termsOfServiceAgreed":true,"contact":[format!("mailto:{email}")]}),
                    ),
                )
                .map_err(stage("ACME account registration"))?;
            accepted(&reply, "ACME account registration")?;
            let location =
                header(&reply, "location").map_err(stage("ACME account registration"))?;
            endpoint(host, &location).map_err(stage("ACME account registration"))?;
            account["kid"] = json!(location);
            files::save_secret(dir, &label, key, &account)
                .map_err(stage("ACME account ID storage"))?;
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
        accepted(&reply, "ACME nonce request")?;
        header(&reply, "replay-nonce")
    }
    fn post(&mut self, url: &str, body: Option<Value>) -> Result<Reply> {
        endpoint(self.host, url)?;
        let payload = body.as_ref().map(encoded).transpose()?.unwrap_or_default();
        for _ in 0..3 {
            let mut protected = json!({"alg":self.algorithm,"url":url,"nonce":self.fresh_nonce().map_err(stage("ACME nonce request"))?});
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
                return Err(Box::new(Failure {
                    stage: "ACME validation",
                    reason: if Instant::now() >= deadline {
                        "timed out"
                    } else {
                        problem(&state["error"])
                    }
                    .into(),
                }));
            }
            std::thread::sleep(Wait::from_secs(2));
            state = read(
                &self.post(url, None).map_err(stage("ACME status check"))?,
                "ACME status check",
            )?;
        }
    }
    fn validate(&mut self, url: &str, dns: bool) -> Result<()> {
        let r = read(
            &self
                .post(url, Some(json!({})))
                .map_err(stage("ACME challenge submission"))?,
            "ACME challenge submission",
        )?;
        self.poll(url, r, "valid").map_err(|error| {
            let Some(details) = error
                .downcast_ref::<Failure>()
                .filter(|v| v.stage == "ACME validation")
            else {
                return error;
            };
            let (stage, hint) = if dns {
                (
                    "DNS-01 validation",
                    "check authoritative TXT visibility and the DNS timeout",
                )
            } else {
                (
                    "HTTP-01 validation",
                    "check public A and AAAA records and TCP port 80",
                )
            };
            Box::new(Failure {
                stage,
                reason: format!("{} · {hint}", details.reason),
            }) as Error
        })?;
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
            let record = format!("_acme-challenge.{name}");
            account
                .with_txt(
                    &mut account
                        .transport(&record)
                        .map_err(stage("DNS-01 provider selection"))?,
                    &record,
                    &txt,
                    || {
                        wait()?;
                        self.validate(url, true).map_err(stage("DNS-01 validation"))
                    },
                )
                .map_err(stage("DNS-01 TXT operation"))
        } else {
            let _reservation = reserve(
                json!({"op":"register","domain":name,"token":token,"proof":proof}),
                b"ok\n",
            )
            .map_err(stage("HTTP-01 challenge registration"))?;
            self.validate(url, false)
                .map_err(stage("HTTP-01 validation"))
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
        let order = read(&response, "ACME order creation")?;
        let location = header(&response, "location")?;
        endpoint(self.host, &location)?;
        let authorizations = order["authorizations"]
            .as_array()
            .filter(|v| !v.is_empty() && v.len() <= names.len())
            .ok_or("invalid authorization count")?;
        for url in authorizations {
            let auth = read(
                &self
                    .post(url.as_str().ok_or("authorization URL")?, None)
                    .map_err(stage("ACME authorization lookup"))?,
                "ACME authorization lookup",
            )?;
            self.authorize(auth, &names, dns, &mut wait)
                .map_err(stage("ACME authorization"))?;
        }
        let ready = self.poll(&location, order, "ready")?;
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        // rcgen's default CN is a placeholder for self-signed certificates.
        // An ACME CSR must contain only identifiers from this order.
        let mut params = CertificateParams::new(names)?;
        params.distinguished_name = DistinguishedName::new();
        let csr = params.serialize_request(&key)?;
        let finalized = read(
            &self
                .post(
                    field(&ready, "finalize")?,
                    Some(json!({"csr":URL.encode(csr.der())})),
                )
                .map_err(stage("ACME order finalization"))?,
            "ACME order finalization",
        )?;
        let valid = self.poll(&location, finalized, "valid")?;
        let cert = self
            .post(field(&valid, "certificate")?, None)
            .map_err(stage("ACME certificate download"))?;
        accepted(&cert, "ACME certificate download")?;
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
    Client::open(&mut Https::default(), dir, key, row)
        .map_err(stage("ACME account setup"))?
        .issue(domains(row)?, dns, wait)
        .map_err(stage("ACME order creation"))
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
    accepted(&reply, "ACME revocation")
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

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, UnparsedPublicKey};

    #[test]
    fn acme_reuses_ruby_and_existing_rust_account_keys() -> Result<()> {
        for (curve, algorithm, size, signer, verify) in [
            (
                "P-256",
                "ES256",
                32,
                &rcgen::PKCS_ECDSA_P256_SHA256,
                &ECDSA_P256_SHA256_FIXED,
            ),
            (
                "P-384",
                "ES384",
                48,
                &rcgen::PKCS_ECDSA_P384_SHA384,
                &ECDSA_P384_SHA384_FIXED,
            ),
        ] {
            let pem = KeyPair::generate_for(signer)?.serialize_pem();
            let (key, alg, jwk) = account_signer(&pem)?;
            assert_eq!(alg, algorithm);
            assert_eq!(jwk["crv"], curve);
            let mut pk = vec![4];
            for coordinate in ["x", "y"] {
                let value = URL.decode(field(&jwk, coordinate)?)?;
                assert_eq!(value.len(), size);
                pk.extend(value);
            }
            let signature = key
                .sign(&SystemRandom::new(), b"offline ACME test")
                .unwrap();
            UnparsedPublicKey::new(verify, pk)
                .verify(b"offline ACME test", signature.as_ref())
                .unwrap();
        }
        assert!(account_signer("invalid").is_err());
        Ok(())
    }

    #[test]
    fn order_errors_identify_the_step_without_exposing_provider_details() {
        for (kind, expected) in [
            ("rateLimited", "rate limited by issuer"),
            ("sensitive-example", "request rejected"),
        ] {
            let reply = Reply {
                status: 429, headers: Default::default(),
                body: json!({"type":format!("urn:ietf:params:acme:error:{kind}"),"detail":"sensitive-example"}).to_string().into_bytes()
            };
            let error = accepted(&reply, "ACME order creation").unwrap_err();
            let message = failure_message(error.as_ref());
            assert!(
                message.contains(expected)
                    && message.contains("HTTP 429")
                    && !message.contains("sensitive-example")
            );
        }
    }
}

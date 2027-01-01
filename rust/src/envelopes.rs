//! Management-side credential envelope for app/public/auth.js. The caller
//! validates TLS, same-origin POSTs, CSRF, challenge budgets and the actual
//! session step. The isolated renderer never sees the signing or private keys.
use crate::Result;
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::{
    aead, agreement, hkdf, hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde::{
    Deserialize, Serialize,
    de::{self, MapAccess, Visitor},
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fmt::{self, Write},
    net::IpAddr,
};
use subtle::ConstantTimeEq;

const FORM_TTL: i64 = 600;
const CHALLENGE_TTL: i64 = 90;
const MAX_PENDING: usize = 4096;
const PENDING_PER_SESSION: usize = 16;
const PENDING_PER_NETWORK: usize = 64;
// Credential requests have the smaller login HTTP limit, including _sealed.
const MAX_BODY: usize = 32_768;
const REJECTED: &str = "secure form rejected";
// RFC 8410 SubjectPublicKeyInfo for id-X25519 with absent parameters and
// exactly 32 public-key bytes. No other AlgorithmIdentifier is accepted.
const SPKI: &[u8; 12] = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x6e\x03\x21\x00";

#[derive(Clone, Copy)]
pub struct Binding<'a> {
    pub scope: &'a str,
    pub ip: IpAddr,
    pub csrf: &'a str,
    pub session: Option<&'a str>,
    pub operation: &'a str,
    pub login: Option<&'a str>,
}

#[derive(Clone, Copy)]
pub enum Stage {
    Setup,
    Password,
    Otp,
    Verify,
    Change,
    ChangeWithCode,
    Administration,
}

pub fn editor(path: &str) -> bool {
    matches!(
        path,
        "/certificates"
            | "/dns-providers"
            | "/users"
            | "/user-lists"
            | "/user_lists"
            | "/filters"
            | "/lists"
            | "/config"
            | "/monitoring"
            | "/logs"
            | "/members"
            | "/access-lists"
            | "/hosts"
            | "/streams"
            | "/account"
            | "/settings"
            | "/security"
            | "/backups"
            | "/angie"
            | "/migration"
            | "/updates"
            | "/locks"
    )
}

fn hex(text: &str, n: usize) -> bool {
    text.len() == n && text.bytes().all(|c| matches!(c,b'0'..=b'9'|b'a'..=b'f'))
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(text, "{b:02x}").unwrap();
    }
    text
}

impl Binding<'_> {
    fn valid(&self) -> bool {
        if !hex(self.csrf, 64)
            || self.session.is_some_and(|s| {
                s.len() != 43
                    || !s
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            })
        {
            return false;
        }
        if self.scope == "admin" {
            if editor(self.operation) {
                return self.session.is_some() && self.login.is_none();
            }
            return self.login.is_none_or(|s| s.len() <= 32)
                && matches!(
                    self.operation,
                    "/login"
                        | "/_gate/setup"
                        | "/_gate/account"
                        | "/_gate/verify"
                        | "/_gate/change"
                );
        }
        let Some((kind, id)) = self.scope.split_once(':') else {
            return false;
        };
        if !matches!(kind, "hosts" | "streams")
            || id.starts_with('0')
            || id.len() > 19
            || !id.bytes().all(|c| c.is_ascii_digit())
            || id.parse::<i64>().is_err()
        {
            return false;
        }
        match self.login {
            Some("basic") => kind == "hosts" && self.operation == "/_gate/change",
            Some("totp") => self.operation == "/_gate/login",
            Some("gui" | "gui_totp") => matches!(
                self.operation,
                "/_gate/login" | "/_gate/verify" | "/_gate/change"
            ),
            _ => false,
        }
    }

    fn accepts(&self, stage: Stage) -> bool {
        match (self.operation, stage) {
            (op, Stage::Administration) => {
                self.scope == "admin" && editor(op) && self.session.is_some()
            }
            ("/_gate/setup", Stage::Setup)
            | ("/login" | "/_gate/account", Stage::Password)
            | ("/_gate/change", Stage::Change | Stage::ChangeWithCode)
            | ("/_gate/verify", Stage::Otp | Stage::Verify) => true,
            ("/_gate/login", Stage::Otp) => self.login == Some("totp"),
            ("/_gate/login", Stage::Password) => matches!(self.login, Some("gui" | "gui_totp")),
            _ => false,
        }
    }

    // Same tuple and null handling as AuthRoutes.form_binding.
    fn encoded(&self, form: Option<&str>) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&(
            self.scope,
            self.ip.to_canonical().to_string(),
            self.csrf,
            self.session,
            self.operation,
            self.login,
            form,
        ))?)
    }
}

#[derive(Serialize)]
pub struct Challenge {
    pub id: String,
    pub public_key: String,
}

type DigestKey = [u8; 32];
struct Pending {
    session: DigestKey,
    network: IpAddr,
    id: String,
    expires: i64,
    private: agreement::EphemeralPrivateKey,
}

/// Keep one instance inside the management service's authentication lock.
/// A process restart invalidates all forms. Ephemeral keys live only in RAM.
pub struct Forms {
    signer: hmac::Key,
    pending: HashMap<DigestKey, Pending>,
    expiry: BTreeSet<(i64, DigestKey)>,
    sessions: HashMap<DigestKey, usize>,
    networks: HashMap<IpAddr, usize>,
}

impl Forms {
    pub fn new() -> Result<Self> {
        Ok(Self {
            signer: hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new())
                .map_err(|_| REJECTED)?,
            pending: HashMap::new(),
            expiry: BTreeSet::new(),
            sessions: HashMap::new(),
            networks: HashMap::new(),
        })
    }

    fn tag(&self, binding: &Binding<'_>, prefix: &str) -> Result<String> {
        let mut mac = hmac::Context::with_key(&self.signer);
        mac.update(prefix.as_bytes());
        mac.update(&binding.encoded(None)?);
        Ok(encode_hex(mac.sign().as_ref()))
    }

    pub fn issue(&self, binding: &Binding<'_>, now: i64) -> Result<String> {
        if !binding.valid() || u32::try_from(now).is_err() {
            return Err(REJECTED.into());
        }
        let mut nonce = [0u8; 16];
        SystemRandom::new().fill(&mut nonce).map_err(|_| REJECTED)?;
        let prefix = format!("{now:08x}{}", encode_hex(&nonce));
        Ok(format!("{prefix}{}", self.tag(binding, &prefix)?))
    }

    fn checked(&self, binding: &Binding<'_>, form: &str, now: i64) -> Result<DigestKey> {
        if !binding.valid() || !hex(form, 104) || u32::try_from(now).is_err() {
            return Err(REJECTED.into());
        }
        let issued = i64::from_str_radix(&form[..8], 16).map_err(|_| REJECTED)?;
        if !(0..FORM_TTL).contains(&(now - issued))
            || !bool::from(
                self.tag(binding, &form[..40])?
                    .as_bytes()
                    .ct_eq(&form.as_bytes()[40..]),
            )
        {
            return Err(REJECTED.into());
        }
        Ok(Sha256::digest(binding.encoded(Some(form))?).into())
    }

    fn take(&mut self, context: DigestKey) -> Option<Pending> {
        fn release<K: Eq + std::hash::Hash>(counts: &mut HashMap<K, usize>, key: &K) {
            if let Some(count) = counts.get_mut(key) {
                *count -= 1;
                if *count == 0 {
                    counts.remove(key);
                }
            }
        }
        let entry = self.pending.remove(&context)?;
        self.expiry.remove(&(entry.expires, context));
        release(&mut self.sessions, &entry.session);
        release(&mut self.networks, &entry.network);
        Some(entry)
    }

    fn expire(&mut self, now: i64) {
        while let Some(&(expires, binding)) = self.expiry.first() {
            if expires > now {
                break;
            }
            self.take(binding);
        }
    }

    pub fn challenge(&mut self, binding: &Binding<'_>, form: &str, now: i64) -> Result<Challenge> {
        let context = self.checked(binding, form, now)?;
        self.expire(now);
        // Before sign-in the CSRF cookie identifies a browser. Rotating
        // cookies cannot bypass the independent network limit.
        let session: DigestKey = Sha256::digest(binding.session.unwrap_or(binding.csrf)).into();
        let network = crate::throttle::network(binding.ip);
        if !self.pending.contains_key(&context)
            && (self.pending.len() >= MAX_PENDING
                || self.sessions.get(&session).copied().unwrap_or_default() >= PENDING_PER_SESSION
                || self.networks.get(&network).copied().unwrap_or_default() >= PENDING_PER_NETWORK)
        {
            return Err(REJECTED.into());
        }
        let rng = SystemRandom::new();
        let private = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng)
            .map_err(|_| REJECTED)?;
        let public = private.compute_public_key().map_err(|_| REJECTED)?;
        let public_key = STANDARD.encode([SPKI.as_slice(), public.as_ref()].concat());
        let mut id = [0; 32];
        rng.fill(&mut id).map_err(|_| REJECTED)?;
        let id = encode_hex(&id);
        let expires = now + CHALLENGE_TTL;
        // Replace only after key generation succeeds, even at capacity.
        self.take(context);
        self.pending.insert(
            context,
            Pending {
                session,
                network,
                id: id.clone(),
                expires,
                private,
            },
        );
        *self.sessions.entry(session).or_default() += 1;
        *self.networks.entry(network).or_default() += 1;
        self.expiry.insert((expires, context));
        Ok(Challenge { id, public_key })
    }

    pub fn open(
        &mut self,
        binding: &Binding<'_>,
        form: &str,
        payload: &str,
        stage: Stage,
        now: i64,
    ) -> Result<BTreeMap<String, String>> {
        let context = self.checked(binding, form, now)?;
        self.expire(now);
        let envelope = if matches!(stage, Stage::Administration) {
            Envelope::parse_bounded(payload, 256 * 1024)
        } else {
            Envelope::parse(payload)
        }
        .ok_or(REJECTED)?;
        if !binding.accepts(stage)
            || !self.pending.get(&context).is_some_and(|entry| {
                entry.id == envelope.id && entry.expires - CHALLENGE_TTL <= now
            })
        {
            return Err(REJECTED.into());
        }
        // Consume before key agreement, authentication and parsing. A wrong
        // context never burns another tab's pending challenge.
        let entry = self.take(context).ok_or(REJECTED)?;
        let fields = envelope.decrypt(entry.private).ok_or(REJECTED)?;
        if !fields.valid(stage) {
            return Err(REJECTED.into());
        }
        Ok(fields.0)
    }
}

struct Envelope<'a> {
    id: &'a str,
    public: [u8; 32],
    iv: [u8; 12],
    data: Vec<u8>,
}
impl<'a> Envelope<'a> {
    fn parse(raw: &'a str) -> Option<Self> {
        Self::parse_bounded(raw, MAX_BODY)
    }
    fn parse_bounded(raw: &'a str, limit: usize) -> Option<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire<'a> {
            id: &'a str,
            key: &'a str,
            iv: &'a str,
            data: &'a str,
        }
        if raw.len() > limit || !raw.trim_start().starts_with('{') {
            return None;
        }
        let wire: Wire = serde_json::from_str(raw).ok()?;
        if !hex(wire.id, 64) || wire.key.len() != 60 || wire.iv.len() != 16 {
            return None;
        }
        let spki = STANDARD.decode(wire.key).ok()?;
        let public = spki.strip_prefix(SPKI)?.try_into().ok()?;
        let iv = STANDARD.decode(wire.iv).ok()?.try_into().ok()?;
        let data = STANDARD.decode(wire.data).ok()?;
        if data.len() < 17 {
            return None;
        }
        Some(Self {
            id: wire.id,
            public,
            iv,
            data,
        })
    }
    fn decrypt(mut self, private: agreement::EphemeralPrivateKey) -> Option<Fields> {
        let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, self.public);
        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, self.id.as_bytes());
        let key = agreement::agree_ephemeral(private, &peer, |shared| {
            salt.extract(shared)
                .expand(&[b"secure form submission"], &aead::AES_256_GCM)
                .map(aead::UnboundKey::from)
        })
        .ok()?
        .ok()?;
        let key = aead::LessSafeKey::new(key);
        let plaintext = key
            .open_in_place(
                aead::Nonce::assume_unique_for_key(self.iv),
                aead::Aad::from(self.id.as_bytes()),
                &mut self.data,
            )
            .ok()?;
        serde_json::from_slice(plaintext).ok()
    }
}

// BTreeMap's default deserializer silently replaces duplicate fields. This
// visitor accepts only an object containing unique, flat string fields.
struct Fields(BTreeMap<String, String>);
impl<'de> Deserialize<'de> for Fields {
    fn deserialize<D: serde::Deserializer<'de>>(input: D) -> std::result::Result<Self, D::Error> {
        struct Flat;
        impl<'de> Visitor<'de> for Flat {
            type Value = Fields;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("credential fields")
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Fields, A::Error> {
                let mut fields = BTreeMap::new();
                while let Some((name, value)) = map.next_entry::<String, String>()? {
                    if fields.len() >= 16
                        || !(1..=32).contains(&name.len())
                        || !name.bytes().all(|c| c == b'_' || c.is_ascii_lowercase())
                        || value.len() > 65536
                        || value.contains('\0')
                        || fields.insert(name, value).is_some()
                    {
                        return Err(de::Error::custom(REJECTED));
                    }
                }
                Ok(Fields(fields))
            }
        }
        input.deserialize_map(Flat)
    }
}

impl Fields {
    fn valid(&self, stage: Stage) -> bool {
        if !matches!(stage, Stage::Administration)
            && self
                .0
                .values()
                .any(|v| !(1..=512).contains(&v.len()) || v.contains(['\n', '\r']))
        {
            return false;
        }
        let expected: &[&str] = match stage {
            Stage::Administration => {
                return self.0.iter().all(|(name, v)| {
                    matches!(
                        name.as_str(),
                        "private_key"
                            | "dns_credentials"
                            | "intent"
                            | "admin_password"
                            | "admin_code"
                            | "password"
                            | "new_password"
                            | "confirm"
                            | "code"
                            | "secret"
                            | "token"
                            | "url"
                            | "headers"
                            | "webhook_secret"
                            | "key"
                            | "backup_id"
                            | "backup_password"
                    ) && (matches!(name.as_str(), "private_key" | "dns_credentials" | "headers")
                        || (v.len() <= 1024 && !v.contains(['\n', '\r'])))
                });
            }
            Stage::Setup => &["token", "password", "confirm"],
            Stage::Password => &["password"],
            Stage::Otp | Stage::Verify => &["code"],
            Stage::Change => &["password", "new_password", "confirm"],
            Stage::ChangeWithCode => &["password", "new_password", "confirm", "code"],
        };
        if self.0.len() != expected.len() || !expected.iter().all(|&k| self.0.contains_key(k)) {
            return false;
        }
        let Some(code) = self.0.get("code") else {
            return true;
        };
        if code.len() == 6 && code.bytes().all(|c| c.is_ascii_digit()) {
            return true;
        }
        matches!(stage, Stage::Verify)
            && ((code.len() == 32 && code.bytes().all(|b| b.is_ascii_hexdigit()))
                || (code.len() == 35
                    && code.split('-').all(|part| {
                        part.len() == 8 && part.bytes().all(|b| b.is_ascii_hexdigit())
                    })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::{
        Aes256Gcm, KeyInit,
        aead::{Aead, Payload},
    };
    use serde_json::{Value, json};

    const NOW: i64 = 1_700_000_000;
    const LOGIN: &str = r#"{"password":"Pünktchen & Anton!"}"#;
    fn binding() -> Binding<'static> {
        Binding {
            scope: "hosts:7",
            ip: [192, 0, 2, 1].into(),
            csrf: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            session: None,
            operation: "/_gate/login",
            login: Some("gui"),
        }
    }

    // Mirror app/public/auth.js from serialized server output. Use ring for
    // agreement + HKDF, and a separate AES-GCM library for the client.
    fn submit(challenge: &Challenge, plaintext: &str) -> String {
        let response = serde_json::to_value(challenge).unwrap();
        let id = response["id"].as_str().unwrap();
        let public = response["public_key"].as_str().unwrap();
        assert_eq!(response.as_object().unwrap().len(), 2);
        assert!(hex(id, 64));
        assert_eq!(public.len(), 60);
        let raw = STANDARD
            .decode(public.strip_prefix("MCowBQYDK2VuAyEA").unwrap())
            .unwrap();
        let server = agreement::UnparsedPublicKey::new(&agreement::X25519, raw);
        let rng = SystemRandom::new();
        let pair = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng).unwrap();
        let key = format!(
            "MCowBQYDK2VuAyEA{}",
            STANDARD.encode(pair.compute_public_key().unwrap().as_ref())
        );
        let mut secret = [0; 32];
        agreement::agree_ephemeral(pair, &server, |bits| {
            hkdf::Salt::new(hkdf::HKDF_SHA256, id.as_bytes())
                .extract(bits)
                .expand(&[b"secure form submission"], hkdf::HKDF_SHA256)
                .unwrap()
                .fill(&mut secret)
                .unwrap();
        })
        .unwrap();
        let aes = Aes256Gcm::new_from_slice(&secret).unwrap();
        let mut iv = [0; 12];
        rng.fill(&mut iv).unwrap();
        let data = aes
            .encrypt(
                (&iv).into(),
                Payload {
                    msg: plaintext.as_bytes(),
                    aad: id.as_bytes(),
                },
            )
            .unwrap();
        json!({"id":id,"key":key,"iv":STANDARD.encode(iv),"data":STANDARD.encode(data)}).to_string()
    }

    #[test]
    fn pending_slots_are_shared_fairly_and_returned_on_use_or_expiry() -> Result<()> {
        let mut forms = Forms::new()?;
        let signed_in = Binding {
            session: Some("abcdefghijklmnopqrstuvwxyz0123456789xxxxxxx"),
            ..binding()
        };
        let request = |forms: &mut Forms, b: &Binding<'_>| {
            let form = forms.issue(b, NOW)?;
            forms.challenge(b, &form, NOW).map(|_| form)
        };
        let form = request(&mut forms, &signed_in)?;
        for _ in 1..PENDING_PER_SESSION {
            request(&mut forms, &signed_in)?;
        }
        let other_cookie = Binding {
            csrf: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            ..signed_in
        };
        assert!(request(&mut forms, &other_cookie).is_err());
        let replacement = forms.challenge(&signed_in, &form, NOW)?;
        assert_eq!(forms.pending.len(), PENDING_PER_SESSION);
        forms.open(
            &signed_in,
            &form,
            &submit(&replacement, LOGIN),
            Stage::Password,
            NOW,
        )?;
        request(&mut forms, &other_cookie)?;
        for i in PENDING_PER_SESSION..PENDING_PER_NETWORK {
            let csrf = format!("{i:064x}");
            request(
                &mut forms,
                &Binding {
                    csrf: &csrf,
                    ..binding()
                },
            )?;
        }
        let mapped = Binding {
            ip: "::ffff:192.0.2.1".parse()?,
            ..binding()
        };
        assert!(request(&mut forms, &mapped).is_err());
        request(
            &mut forms,
            &Binding {
                ip: "192.0.2.2".parse()?,
                ..binding()
            },
        )?;
        forms.expire(NOW + CHALLENGE_TTL);
        assert!(forms.sessions.is_empty() && forms.networks.is_empty());
        assert!(forms.expiry.is_empty() && forms.pending.is_empty());
        request(&mut forms, &mapped)?;
        Ok(())
    }

    #[test]
    fn compatible_binding_hmac_expiry_and_restart() -> Result<()> {
        let mut forms = Forms::new()?;
        forms.signer = hmac::Key::new(hmac::HMAC_SHA256, &[77; 32]);
        let b = binding();
        // Ruby tuple with nil session and form, zero nonce and a test signer.
        let fixed = "6553f100000000000000000000000000000000006b859358764a71aa48018965865afc440351531837484d64e501744bcc6053c9";
        assert!(forms.checked(&b, fixed, NOW).is_ok());
        assert!(forms.checked(&b, fixed, NOW - 1).is_err());
        assert!(Forms::new()?.checked(&b, fixed, NOW).is_err());
        assert!(forms.issue(&b, -1).is_err());
        assert!(forms.issue(&b, 1_i64 << 32).is_err());
        let form = forms.issue(&b, NOW)?;
        let payload = submit(&forms.challenge(&b, &form, NOW + 599)?, LOGIN);
        assert!(
            forms
                .open(&b, &form, &payload, Stage::Password, NOW + 600)
                .is_err()
        );
        assert!(forms.challenge(&b, &form, NOW + 600).is_err());
        assert_eq!(forms.pending.len(), 1);
        Ok(())
    }

    #[test]
    fn every_binding_field_and_independent_tabs_are_checked() -> Result<()> {
        let b = binding();
        let mut forms = Forms::new()?;
        let a = forms.issue(&b, NOW)?;
        let other = forms.issue(&b, NOW)?;
        assert_ne!(a, other);
        assert!(hex(&a, 104));
        let payload = submit(&forms.challenge(&b, &a, NOW)?, LOGIN);
        let second = submit(&forms.challenge(&b, &other, NOW)?, LOGIN);
        let csrf = "b".repeat(64);
        let session = "s".repeat(43);
        for changed in [
            Binding {
                scope: "streams:7",
                ..b
            },
            Binding {
                ip: [192, 0, 2, 2].into(),
                ..b
            },
            Binding { csrf: &csrf, ..b },
            Binding {
                session: Some(&session),
                ..b
            },
            Binding {
                operation: "/_gate/change",
                ..b
            },
            Binding {
                login: Some("gui_totp"),
                ..b
            },
        ] {
            assert!(forms.challenge(&changed, &a, NOW).is_err());
            assert!(
                forms
                    .open(&changed, &a, &payload, Stage::Password, NOW)
                    .is_err()
            );
        }
        assert!(
            forms
                .open(&b, &other, &payload, Stage::Password, NOW)
                .is_err()
        );
        assert!(forms.open(&b, &a, &payload, Stage::Otp, NOW).is_err());
        assert_eq!(
            forms.open(&b, &a, &payload, Stage::Password, NOW)?["password"],
            "Pünktchen & Anton!"
        );
        assert!(forms.open(&b, &a, &payload, Stage::Password, NOW).is_err());
        forms.open(&b, &other, &second, Stage::Password, NOW)?;
        assert!(forms.expiry.is_empty() && forms.pending.is_empty());
        Ok(())
    }

    #[test]
    fn replacement_expiry_and_consumption_on_failed_authentication() -> Result<()> {
        let b = binding();
        let mut forms = Forms::new()?;
        let form = forms.issue(&b, NOW)?;
        let first = submit(&forms.challenge(&b, &form, NOW)?, LOGIN);
        let second = submit(&forms.challenge(&b, &form, NOW + 1)?, LOGIN);
        assert_eq!(forms.pending.len(), 1);
        assert_eq!(forms.expiry.len(), 1);
        assert!(
            forms
                .open(&b, &form, &first, Stage::Password, NOW + 1)
                .is_err()
        );
        forms.open(&b, &form, &second, Stage::Password, NOW + 90)?;
        let expired = submit(&forms.challenge(&b, &form, NOW + 100)?, LOGIN);
        assert!(
            forms
                .open(&b, &form, &expired, Stage::Password, NOW + 190)
                .is_err()
        );
        assert!(forms.pending.is_empty());
        let valid = submit(&forms.challenge(&b, &form, NOW + 191)?, LOGIN);
        let mut tampered: Value = serde_json::from_str(&valid)?;
        let mut data = STANDARD.decode(tampered["data"].as_str().unwrap())?;
        *data.last_mut().unwrap() ^= 1;
        tampered["data"] = json!(STANDARD.encode(data));
        assert!(
            forms
                .open(&b, &form, &tampered.to_string(), Stage::Password, NOW + 191)
                .is_err()
        );
        assert!(
            forms
                .open(&b, &form, &valid, Stage::Password, NOW + 191)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn strict_x25519_spki_and_unique_envelope_fields() -> Result<()> {
        let b = binding();
        let mut forms = Forms::new()?;
        let form = forms.issue(&b, NOW)?;
        let payload = submit(&forms.challenge(&b, &form, NOW)?, LOGIN);
        let wire: Value = serde_json::from_str(&payload)?;
        for (field, invalid) in [
            (
                "key",
                json!(wire["key"].as_str().unwrap().replace("K2Vu", "K2Vw")),
            ),
            ("key", json!(STANDARD.encode([1; 32]))),
            ("iv", json!(STANDARD.encode([1; 11]))),
            ("data", json!(STANDARD.encode([1; 16]))),
            ("id", json!("A".repeat(64))),
            ("data", json!("!")),
            ("note", json!("extra")),
        ] {
            let mut bad = wire.clone();
            bad[field] = invalid;
            assert!(Envelope::parse(&bad.to_string()).is_none());
        }
        let duplicate = format!(
            r#"{{"id":"{}",{}"#,
            wire["id"].as_str().unwrap(),
            &payload[1..]
        );
        assert!(Envelope::parse(&duplicate).is_none());
        assert!(Envelope::parse(&format!("{}{payload}", " ".repeat(MAX_BODY))).is_none());
        let mut invalid_peer = wire;
        invalid_peer["key"] = json!(format!("MCowBQYDK2VuAyEA{}", STANDARD.encode([0; 32])));
        assert!(
            forms
                .open(&b, &form, &invalid_peer.to_string(), Stage::Password, NOW)
                .is_err()
        );
        assert!(forms.pending.is_empty());
        Ok(())
    }

    #[test]
    fn only_exact_credential_fields_for_each_stage() -> Result<()> {
        let mut forms = Forms::new()?;
        let b = binding();
        let form = forms.issue(&b, NOW)?;
        for data in [
            r#"{"password":"one","password":"two"}"#,
            r#"{"password":"x","extra":"y"}"#,
            r#"{"password":0}"#,
            r#"{"password":{}}"#,
            r#"{"password":["test"]}"#,
            r#"{"password":"\u0000"}"#,
            r#"{"password":"a\rb"}"#,
            r#"{"password":""}"#,
            r#"{"code":"123456"}"#,
            "{}",
            "[]",
            &json!({"password":"x".repeat(513)}).to_string(),
        ] {
            let payload = submit(&forms.challenge(&b, &form, NOW)?, data);
            assert!(
                forms
                    .open(&b, &form, &payload, Stage::Password, NOW)
                    .is_err()
            );
        }
        let otp = Binding {
            login: Some("totp"),
            ..b
        };
        let token = forms.issue(&otp, NOW)?;
        let payload = submit(&forms.challenge(&otp, &token, NOW)?, r#"{"code":"012345"}"#);
        forms.open(&otp, &token, &payload, Stage::Otp, NOW)?;
        let recovery = r#"{"code":"abcdef00-abcdef00-abcdef00-abcdef00"}"#;
        let code: Fields = serde_json::from_str(recovery)?;
        assert!(code.valid(Stage::Verify) && !code.valid(Stage::Otp));
        for (stage, fields) in [
            (
                Stage::Change,
                json!({"password":"one","new_password":"two","confirm":"two"}),
            ),
            (
                Stage::ChangeWithCode,
                json!({"password":"one","new_password":"two","confirm":"two","code":"012345"}),
            ),
            (
                Stage::Setup,
                json!({"token":"abc","password":"one","confirm":"one"}),
            ),
        ] {
            assert!(serde_json::from_value::<Fields>(fields)?.valid(stage));
        }
        Ok(())
    }
}

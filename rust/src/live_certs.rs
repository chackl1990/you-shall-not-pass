//! Read a single published Ruby TLS identity from a read-only data snapshot.
//! Do not walk archives, follow old numbered links, or use management keys.
use crate::Result;
use rustls::{
    client::verify_server_name,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
    server::ParsedCertificate,
    sign::CertifiedKey,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    ffi::{CString, OsStr},
    fs::File,
    io::{self, Read},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Component, Path},
};
use x509_parser::prelude::{ASN1Time, GeneralName, parse_x509_certificate};

const INVALID: &str = "Invalid or unavailable live certificate";
const CHAIN_LIMIT: u64 = 512 * 1024;
const KEY_LIMIT: u64 = 64 * 1024;

// Mirror Certificates.pair_directory exactly. Neither user input nor the
// database supplies a path. Zero and nil identify other services in Ruby.
pub(crate) fn folder(row: &Value) -> Result<String> {
    let id = row["id"].as_i64().filter(|n| *n > 0).ok_or(INVALID)?;
    let display = match &row["name"] {
        Value::Null => "",
        Value::String(name) => name,
        _ => return Err(INVALID.into()),
    };
    let source = if display.is_empty() {
        row["domains"][0].as_str().unwrap_or("")
    } else {
        display
    };
    let mut slug = String::new();
    let mut separator = false;
    for byte in source.bytes() {
        if slug.len() >= 120 {
            break;
        }
        let invalid = !byte.is_ascii_alphanumeric() && !b"*._-".contains(&byte);
        if byte == b'*' {
            slug.push_str("wildcard");
        } else if invalid {
            if !separator && !slug.is_empty() {
                slug.push('-');
            }
        } else if !slug.is_empty() || !b".-".contains(&byte) {
            slug.push(byte as char);
        }
        separator = invalid;
    }
    slug.truncate(120);
    if slug.is_empty() {
        slug.push_str("certificate");
    }
    Ok(format!("{slug}--{id}"))
}

// Pin every component, especially the pair directory exchanged atomically
// during Ruby renewals. O_NOFOLLOW on the last component alone is insufficient.
fn child(parent: &File, name: &OsStr, directory: bool) -> Result<File> {
    let path = Path::new(name);
    if path.file_name() != Some(name) {
        return Err(INVALID.into());
    }
    let component = CString::new(name.as_bytes())?;
    let flags = libc::O_CLOEXEC
        | libc::O_NOFOLLOW
        | if directory {
            libc::O_PATH | libc::O_DIRECTORY
        } else {
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY
        };
    // SAFETY: parent and the NUL-terminated, single component live through
    // openat. No mode is required because the flags cannot create files.
    let fd = unsafe { libc::openat(parent.as_raw_fd(), component.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: openat returned a new descriptor owned only by this File.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn directory(dir: &Path, slug: &str) -> Result<(File, u64)> {
    let fd = unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_CLOEXEC | libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let mut current = unsafe { File::from_raw_fd(fd) };
    let mut parts = dir.components();
    if parts.next() != Some(Component::RootDir) || dir == Path::new("/") {
        return Err(INVALID.into());
    }
    for component in parts {
        let Component::Normal(name) = component else {
            return Err(INVALID.into());
        };
        current = child(&current, name, true)?;
    }
    let dev = current.metadata()?.dev();
    for name in ["certificates", "live", slug] {
        current = child(&current, OsStr::new(name), true)?;
        let meta = current.metadata()?;
        if !meta.is_dir() || meta.dev() != dev || meta.mode() & 0o022 != 0 {
            return Err(INVALID.into());
        }
    }
    Ok((current, dev))
}

fn read_file(parent: &File, dev: u64, name: &str, limit: u64, mask: u32) -> Result<Vec<u8>> {
    let file = child(parent, OsStr::new(name), false)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.dev() != dev
        || meta.nlink() != 1
        || meta.mode() & mask != 0
        || !(1..=limit).contains(&meta.len())
    {
        return Err(INVALID.into());
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    (&file).take(limit + 1).read_to_end(&mut bytes)?;
    let after = file.metadata()?;
    if bytes.len() as u64 != meta.len()
        || after.nlink() != 1
        || (meta.ctime(), meta.ctime_nsec()) != (after.ctime(), after.ctime_nsec())
    {
        return Err(INVALID.into());
    }
    Ok(bytes)
}

// PEM iterators deliberately skip unrelated blocks. Reject those before
// returning the original PEM bytes, especially secrets mixed into a chain.
pub(crate) fn blocks(data: &[u8], key: bool) -> Result<usize> {
    let mut end = None;
    let mut count = 0;
    for line in std::str::from_utf8(data)?
        .lines()
        .filter(|s| !s.trim_ascii().is_empty())
    {
        if let Some(expected) = end {
            if line == expected {
                end = None;
            } else if !line
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
            {
                return Err(INVALID.into());
            }
        } else {
            count += 1;
            end = Some(match line {
                "-----BEGIN CERTIFICATE-----" if !key && count <= 20 => "-----END CERTIFICATE-----",
                "-----BEGIN PRIVATE KEY-----" if key && count == 1 => "-----END PRIVATE KEY-----",
                "-----BEGIN RSA PRIVATE KEY-----" if key && count == 1 => {
                    "-----END RSA PRIVATE KEY-----"
                }
                "-----BEGIN EC PRIVATE KEY-----" if key && count == 1 => {
                    "-----END EC PRIVATE KEY-----"
                }
                _ => return Err(INVALID.into()),
            });
        }
    }
    if end.is_some() || count == 0 {
        return Err(INVALID.into());
    }
    Ok(count)
}

pub(crate) fn verify(chain: &[u8], key: &[u8], row: &Value, names: &[String]) -> Result<()> {
    let expected = blocks(chain, false)?;
    blocks(key, true)?;
    let ders = CertificateDer::pem_slice_iter(chain).collect::<std::result::Result<Vec<_>, _>>()?;
    if ders.len() != expected {
        return Err(INVALID.into());
    }
    let secret = PrivateKeyDer::from_pem_slice(key)?;
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&secret)?;
    let pair = CertifiedKey::new(ders, signing_key);
    pair.keys_match()?;
    let leaf = pair.end_entity_cert()?;
    if !row["sha256"].is_null() && row["sha256"] != format!("{:x}", Sha256::digest(leaf.as_ref())) {
        return Err(INVALID.into());
    }
    // Private CAs and partial chains are supported. Verify supplied links
    // without requiring a root from the operating system trust store.
    let now = ASN1Time::now();
    let mut certs = Vec::with_capacity(pair.cert.len());
    for (i, der) in pair.cert.iter().enumerate() {
        let (rest, cert) = parse_x509_certificate(der.as_ref()).map_err(|_| INVALID)?;
        if !rest.is_empty()
            || pair.cert[..i].contains(der)
            || now < cert.validity().not_before
            || now >= cert.validity().not_after
            || cert.basic_constraints()?.is_some_and(|ext| ext.value.ca) != (i != 0)
            || cert
                .extended_key_usage()?
                .is_some_and(|ext| !ext.value.any && !ext.value.server_auth)
            || cert.key_usage()?.is_some_and(|ext| {
                if i == 0 {
                    !ext.value.digital_signature()
                } else {
                    !ext.value.key_cert_sign()
                }
            })
        {
            return Err(INVALID.into());
        }
        certs.push(cert);
    }
    for link in certs.windows(2) {
        if link[0].issuer() != link[1].subject() {
            return Err(INVALID.into());
        }
        link[0].verify_signature(Some(link[1].public_key()))?;
    }
    let anchor = certs.last().ok_or(INVALID)?;
    if anchor.issuer() == anchor.subject() {
        anchor.verify_signature(None)?;
    }
    let parsed = ParsedCertificate::try_from(leaf)?;
    let san = certs[0].subject_alternative_name()?.ok_or(INVALID)?;
    for name in names {
        if let Some(suffix) = name.strip_prefix("*.") {
            if !matches!(ServerName::try_from(suffix)?, ServerName::DnsName(_))
                || !san.value.general_names.iter().any(|entry| {
                    matches!(entry, GeneralName::DNSName(dns) if name.eq_ignore_ascii_case(dns))
                }) {
                return Err(INVALID.into());
            }
        } else {
            verify_server_name(&parsed, &ServerName::try_from(name.as_str())?)?;
        }
    }
    Ok(())
}

/// Load only the requested published identity. Never expose parser errors,
/// PEM fragments, record data, or sensitive paths in the diagnostic.
pub fn pair(dir: &Path, certificate: &Value, names: &[String]) -> Result<(Vec<u8>, Vec<u8>)> {
    let load = || -> Result<_> {
        if !(1..=1024).contains(&names.len())
            || !matches!(
                certificate["status"].as_str(),
                Some("ready" | "pending" | "error")
            )
        {
            return Err(INVALID.into());
        }
        let (parent, dev) = directory(dir, &folder(certificate)?)?;
        let chain = read_file(&parent, dev, "fullchain.pem", CHAIN_LIMIT, 0o022)?;
        let key = read_file(&parent, dev, "privkey.pem", KEY_LIMIT, 0o077)?;
        verify(&chain, &key, certificate, names)?;
        Ok((chain, key))
    };
    load().map_err(|_| INVALID.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, date_time_ymd,
    };
    use serde_json::json;
    use std::{
        fs,
        os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink},
        path::PathBuf,
    };

    pub(super) fn pem(label: &str, data: &[u8]) -> Vec<u8> {
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            STANDARD.encode(data)
        )
        .into_bytes()
    }

    struct Fixture {
        root: PathBuf,
        dir: PathBuf,
        row: Value,
        names: Vec<String>,
        chain: Vec<u8>,
        key: Vec<u8>,
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
    impl Fixture {
        fn new() -> Result<Self> {
            let generated = rcgen::generate_simple_self_signed(vec![
                "example.org".into(),
                "*.lab.example.org".into(),
                "192.0.2.1".into(),
            ])?;
            let fingerprint = format!("{:x}", Sha256::digest(generated.cert.der().as_ref()));
            let root = std::env::temp_dir().join(format!("ysnp-live-{fingerprint}"));
            fs::create_dir(&root)?;
            let dir = root.join("certificates/live/wildcard.lab-Office--23");
            fs::create_dir_all(&dir)?;
            let key = pem("PRIVATE KEY", &generated.signing_key.serialize_der());
            let chain = pem("CERTIFICATE", generated.cert.der().as_ref());
            let keypath = dir.join("privkey.pem");
            File::options()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&keypath)?;
            fs::write(keypath, &key)?;
            fs::write(dir.join("fullchain.pem"), &chain)?;
            Ok(Self {
                root,
                dir,
                chain,
                key,
                row: json!({"id":23,"name":"../*.lab / Office","status":"ready","sha256":fingerprint}),
                names: vec![
                    "example.org".into(),
                    "shop.lab.example.org".into(),
                    "*.LAB.example.org".into(),
                    "192.0.2.1".into(),
                ],
            })
        }

        fn read(&self) -> Result<(Vec<u8>, Vec<u8>)> {
            pair(&self.root, &self.row, &self.names)
        }
    }

    #[test]
    fn ruby_folder_never_resolves_reserved_identities() -> Result<()> {
        for id in [
            json!(-1),
            json!(0),
            Value::Null,
            json!("3"),
            json!("../management"),
        ] {
            assert!(folder(&json!({"id":id})).is_err());
        }
        assert_eq!(
            folder(&json!({"id":1,"name":"","domains":["*.test.net"]}))?,
            "wildcard.test.net--1"
        );
        assert_eq!(
            folder(&json!({"id":3,"name":"-.... ///"}))?,
            "certificate--3"
        );
        assert_eq!(
            folder(&json!({"id":4,"name":"../Ü__ab///A--B"}))?,
            "__ab-A--B--4"
        );
        assert_eq!(
            folder(&json!({"id":5,"name":"*".repeat(16)}))?,
            format!("{}--5", "wildcard".repeat(15))
        );
        Ok(())
    }

    #[test]
    fn only_a_matching_active_pair_is_returned() -> Result<()> {
        let mut f = Fixture::new()?;
        let (chain, key) = f.read()?;
        assert!(chain == f.chain && key == f.key);
        for bad in [
            "elsewhere.org",
            "*.example.org",
            "lab.example.org",
            "x.y.lab.example.org",
            "192.0.2.2",
        ] {
            f.names.push(bad.into());
            assert!(f.read().is_err());
            f.names.pop();
        }
        assert!(pair(&f.root, &f.row, &[]).is_err());
        for status in [
            "awaiting_upload",
            "revoking",
            "revoked",
            "revoke_failed",
            "unknown",
        ] {
            f.row["status"] = json!(status);
            assert!(f.read().is_err());
        }
        f.row["status"] = json!("ready");
        f.row["sha256"] = json!("0".repeat(64));
        assert!(f.read().is_err());
        f.row["sha256"] = Value::Null;
        f.read()?;
        fs::write(
            f.dir.join("privkey.pem"),
            pem("PRIVATE KEY", &KeyPair::generate()?.serialize_der()),
        )?;
        assert!(f.read().is_err());
        fs::write(f.dir.join("privkey.pem"), b"secret: malformed key")?;
        assert_eq!(f.read().unwrap_err().to_string(), INVALID);
        Ok(())
    }

    #[test]
    fn links_unsafe_modes_and_oversized_files_are_rejected() -> Result<()> {
        let f = Fixture::new()?;
        for path in [
            f.root.join("certificates"),
            f.dir.parent().unwrap().to_owned(),
            f.dir.clone(),
            f.dir.join("privkey.pem"),
            f.dir.join("fullchain.pem"),
        ] {
            let moved = f.root.join("moved");
            fs::rename(&path, &moved)?;
            symlink(&moved, &path)?;
            assert!(f.read().is_err());
            fs::remove_file(&path)?;
            fs::rename(&moved, &path)?;
        }
        symlink(&f.root, f.root.join("link"))?;
        assert!(pair(&f.root.join("link"), &f.row, &f.names).is_err());
        assert!(pair(&f.root.join("certificates/.."), &f.row, &f.names).is_err());
        let path = f.dir.join("privkey.pem");
        fs::hard_link(&path, f.root.join("alias"))?;
        assert!(f.read().is_err());
        fs::remove_file(f.root.join("alias"))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        assert!(f.read().is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        f.read()?;
        fs::write(&path, [&f.key[..], &f.key[..]].concat())?;
        assert!(f.read().is_err());
        fs::write(&path, vec![b' '; (KEY_LIMIT + 1) as usize])?;
        assert!(f.read().is_err());
        fs::write(&path, &f.key)?;
        let chain = f.dir.join("fullchain.pem");
        fs::write(&chain, [&f.chain[..], &f.key[..]].concat())?;
        assert!(f.read().is_err());
        fs::write(&chain, vec![b' '; (CHAIN_LIMIT + 1) as usize])?;
        assert!(f.read().is_err());
        Ok(())
    }

    #[test]
    fn private_ca_signatures_dates_and_chain_order() -> Result<()> {
        let mut ca_params = CertificateParams::new(vec![])?;
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Private CA");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate()?;
        let ca = pem(
            "CERTIFICATE",
            ca_params.self_signed(&ca_key)?.der().as_ref(),
        );
        let unrelated = pem(
            "CERTIFICATE",
            ca_params.self_signed(&KeyPair::generate()?)?.der().as_ref(),
        );
        let issuer = Issuer::new(ca_params, ca_key);
        let signing_key = KeyPair::generate()?;
        let key = pem("PRIVATE KEY", &signing_key.serialize_der());
        let names = vec!["private.example.org".to_owned()];
        let mut params = CertificateParams::new(names.clone())?;
        let leaf = pem(
            "CERTIFICATE",
            params.signed_by(&signing_key, &issuer)?.der().as_ref(),
        );
        let check = |parts: &[&[u8]]| verify(&parts.concat(), &key, &json!({}), &names);
        check(&[&leaf, &ca])?;
        check(&[&leaf])?;
        assert!(check(&[&ca, &leaf]).is_err());
        assert!(check(&[&leaf, &ca, &ca]).is_err());
        assert!(check(&[&leaf, &unrelated]).is_err());
        params.not_after = date_time_ymd(2000, 1, 1);
        let expired = pem(
            "CERTIFICATE",
            params.signed_by(&signing_key, &issuer)?.der().as_ref(),
        );
        assert!(check(&[&expired, &ca]).is_err());
        Ok(())
    }
}

/// The same PEM field can hold issuing CAs and server certificates. Never
/// interpret a persisted value as a path or accept keys in a public bundle.
pub(crate) fn server_usage(cert: &x509_parser::prelude::X509Certificate<'_>) -> bool {
    cert.extended_key_usage()
        .is_ok_and(|usage| usage.is_none_or(|ext| ext.value.any || ext.value.server_auth))
        && cert.key_usage().is_ok_and(|usage| {
            usage.is_none_or(|ext| ext.value.digital_signature() || ext.value.key_encipherment())
        })
}

pub fn ca_bundle(data: &[u8]) -> Result<String> {
    if data.len() > 65536 {
        return Err(INVALID.into());
    }
    let expected = blocks(data, false)?;
    if expected > 16 {
        return Err(INVALID.into());
    }
    let mut count = 0;
    for der in CertificateDer::pem_slice_iter(data) {
        let der = der.map_err(|_| INVALID)?;
        let (rest, cert) = parse_x509_certificate(der.as_ref()).map_err(|_| INVALID)?;
        let ca = cert
            .basic_constraints()
            .map_err(|_| INVALID)?
            .is_some_and(|ext| ext.value.ca);
        if !rest.is_empty()
            || (!ca && (!server_usage(&cert) || ParsedCertificate::try_from(&der).is_err()))
        {
            return Err(INVALID.into());
        }
        count += 1;
    }
    if expected != count {
        return Err(INVALID.into());
    }
    Ok(format!("ca-{:x}.pem", Sha256::digest(data)))
}

#[test]
fn trust_bundles_accept_server_certificates_but_never_keys_or_paths() -> Result<()> {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
    let mut params = CertificateParams::new(vec!["ca.test".into()])?;
    let key = KeyPair::generate()?;
    let leaf = String::from_utf8(tests::pem(
        "CERTIFICATE",
        params.clone().self_signed(&key)?.der(),
    ))?;
    let mut client = params.clone();
    client
        .extended_key_usages
        .push(rcgen::ExtendedKeyUsagePurpose::ClientAuth);
    let client = String::from_utf8(tests::pem("CERTIFICATE", client.self_signed(&key)?.der()))?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = String::from_utf8(tests::pem("CERTIFICATE", params.self_signed(&key)?.der()))?;
    assert!(ca_bundle(ca.repeat(2).as_bytes())?.starts_with("ca-"));
    ca_bundle(leaf.as_bytes())?;
    ca_bundle(format!("{leaf}{ca}").as_bytes())?;
    for invalid in [
        ca.repeat(17),
        client,
        ca.clone() + &String::from_utf8(tests::pem("PRIVATE KEY", &key.serialize_der()))?,
        "/run/config/ca-example.pem".into(),
        "X".repeat(65537),
    ] {
        assert!(ca_bundle(invalid.as_bytes()).is_err());
    }
    Ok(())
}

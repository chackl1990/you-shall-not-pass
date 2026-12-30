//! Scoped verifier for an administrator's fixed HTTP diagnostic. Always
//! verify possession of the key. A failed identity check prevents HTTP unless
//! the administrator explicitly chose the one-off exception for this probe.
use super::*;
use ::time::format_description::well_known::Rfc3339;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        verify_server_name,
    },
    pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
    server::ParsedCertificate,
};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use x509_parser::prelude::*;
type Der = CertificateDer<'static>;

#[derive(Debug)]
pub(crate) struct Trust {
    verifier: Option<Arc<WebPkiServerVerifier>>,
    devices: Vec<Der>,
    intermediates: Vec<Der>,
    local: Vec<Der>,
    label: &'static str,
    allow_invalid: bool,
}
#[derive(Debug)]
struct Capture {
    trust: Arc<Trust>,
    report: Option<Arc<Mutex<Value>>>,
}
pub(super) type Report = Arc<Mutex<Value>>;
impl Trust {
    pub fn new(pem: &str, allow_invalid: bool) -> Result<Arc<Self>> {
        let mut roots = RootCertStore::empty();
        let private = !pem.trim().is_empty();
        let raw = if private {
            crate::live_certs::ca_bundle(pem.as_bytes())?;
            pem.as_bytes().to_vec()
        } else {
            std::fs::read("/etc/ssl/certs/ca-certificates.crt").unwrap_or_default()
        };
        if raw.len() > 4 * 1024 * 1024 {
            return Err("invalid trust bundle".into());
        }
        let local = Der::pem_slice_iter(&raw).collect::<std::result::Result<Vec<_>, _>>()?;
        let mut devices = Vec::new();
        let mut intermediates = Vec::new();
        if private {
            for der in &local {
                let (_, cert) = parse_x509_certificate(der).map_err(|_| "invalid trust anchor")?;
                // Never promote an end-entity certificate to an issuing CA.
                // An issued leaf is displayable but needs its trusted issuer.
                let direct = self_signed(&cert);
                if cert.is_ca() {
                    // Angie requires a chain to a trusted root. Supplying an
                    // intermediate alone must not make the diagnostic pass.
                    if direct {
                        roots.add(der.clone())?;
                    } else {
                        intermediates.push(der.clone());
                    }
                }
                if direct && crate::live_certs::server_usage(&cert) {
                    devices.push(der.clone());
                }
            }
        } else {
            roots.add_parsable_certificates(local.iter().cloned());
            if roots.is_empty() {
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            }
        }
        let verifier = if roots.is_empty() {
            None
        } else {
            Some(WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider()).build()?)
        };
        Ok(Arc::new(Self {
            verifier,
            devices,
            intermediates,
            local,
            label: if private {
                "Private trust bundle"
            } else {
                "System trust"
            },
            allow_invalid,
        }))
    }
    pub fn config(
        self: &Arc<Self>,
        protocol: &[u8],
        report: Option<Report>,
    ) -> Result<ClientConfig> {
        let mut config = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Capture {
                trust: self.clone(),
                report,
            }))
            .with_no_client_auth();
        config.alpn_protocols = vec![protocol.to_vec()];
        config.resumption = rustls::client::Resumption::disabled();
        Ok(config)
    }
}
use crate::tls_provider as provider;
impl ServerCertVerifier for Capture {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        sent: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, Error> {
        let result = if self.trust.devices.iter().any(|device| device == leaf) {
            // The configured, self-signed device must match byte for byte.
            // TLS handshake signatures are still checked by the provider.
            verify_device(leaf, name, now)
        } else if let Some(verifier) = &self.trust.verifier {
            let mut chain = sent.to_vec();
            for ca in &self.trust.intermediates {
                if !chain.contains(ca) {
                    chain.push(ca.clone());
                }
            }
            verifier.verify_server_cert(leaf, &chain, name, ocsp, now)
        } else {
            Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
        };
        if let Some(report) = &self.report
            && let Ok(mut view) = report.lock()
        {
            let mut issues = vec![];
            if let Err(e) = &result {
                let reason = match e {
                    Error::InvalidCertificate(
                        CertificateError::Expired | CertificateError::ExpiredContext { .. },
                    ) => "upstream_certificate_expired",
                    Error::InvalidCertificate(
                        CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. },
                    ) => "upstream_certificate_not_yet_valid",
                    Error::InvalidCertificate(
                        CertificateError::NotValidForName
                        | CertificateError::NotValidForNameContext { .. },
                    ) => "upstream_certificate_name_mismatch",
                    _ => "upstream_certificate_untrusted",
                };
                issues.push(reason);
                if reason != "upstream_certificate_name_mismatch"
                    && ParsedCertificate::try_from(leaf)
                        .is_ok_and(|parsed| verify_server_name(&parsed, name).is_err())
                {
                    issues.push("upstream_certificate_name_mismatch")
                }
                if !self.trust.allow_invalid {
                    view["reason"] = json!(reason)
                }
            }
            view["issues"] = json!(issues);
            if let Ok(chain) = describe(leaf, sent, &self.trust.local, self.trust.label) {
                view["certificate"] = chain[0].clone();
                view["chain"] = chain;
            }
        }
        if self.trust.allow_invalid {
            Ok(ServerCertVerified::assertion())
        } else {
            result
        }
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
fn self_signed(cert: &X509Certificate<'_>) -> bool {
    cert.subject() == cert.issuer() && cert.verify_signature(None).is_ok()
}
fn verify_device(
    leaf: &CertificateDer<'_>,
    name: &ServerName<'_>,
    now: UnixTime,
) -> std::result::Result<ServerCertVerified, Error> {
    let (_, cert) = parse_x509_certificate(leaf)
        .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
    let at = now.as_secs() as i64;
    if at < cert.validity().not_before.timestamp() {
        return Err(Error::InvalidCertificate(CertificateError::NotValidYet));
    }
    if at >= cert.validity().not_after.timestamp() {
        return Err(Error::InvalidCertificate(CertificateError::Expired));
    }
    verify_server_name(&ParsedCertificate::try_from(leaf)?, name)?;
    Ok(ServerCertVerified::assertion())
}
fn issuer(c: &X509Certificate<'_>, parent: &X509Certificate<'_>) -> bool {
    c.issuer() == parent.subject()
        && parent.is_ca()
        && c.verify_signature(Some(parent.public_key())).is_ok()
}
fn describe(
    leaf: &CertificateDer<'_>,
    sent: &[CertificateDer<'_>],
    local: &[Der],
    source: &str,
) -> Result<Value> {
    let mut peers = vec![leaf.as_ref()];
    for der in sent.iter().take(16) {
        if !peers.contains(&der.as_ref()) {
            peers.push(der.as_ref());
        }
    }
    let mut ordered = vec![leaf.as_ref()];
    for _ in 0..15 {
        let (_, child) =
            parse_x509_certificate(ordered.last().unwrap()).map_err(|_| "invalid certificate")?;
        if self_signed(&child) {
            break;
        }
        let candidate = peers
            .iter()
            .copied()
            .chain(local.iter().map(|der| der.as_ref()))
            .find(|der| {
                !ordered.contains(der)
                    && parse_x509_certificate(der).is_ok_and(|(_, parent)| issuer(&child, &parent))
            });
        if let Some(der) = candidate {
            ordered.push(der)
        } else {
            break;
        }
    }
    let linked = ordered.len();
    for &der in &peers {
        if !ordered.contains(&der) {
            ordered.push(der);
        }
    }
    let mut budget = 65536usize;
    let mut rows = vec![];
    for (i, &der) in ordered.iter().enumerate() {
        let (_, cert) = parse_x509_certificate(der).map_err(|_| "invalid certificate")?;
        let role = if i == 0 {
            "Server certificate"
        } else if i >= linked || !cert.is_ca() {
            "Additional certificate"
        } else if self_signed(&cert) {
            "Root CA"
        } else {
            "Intermediate CA"
        };
        let names = cert
            .subject_alternative_name()?
            .map(|san| {
                san.value
                    .general_names
                    .iter()
                    .map(|name| name.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        let clean = |s: String, len: usize| {
            s.chars()
                .filter(|c| !c.is_control())
                .take(len)
                .collect::<String>()
        };
        let mut row = json!({"role":role,"source":if peers.contains(&der){"Server"}else{source},
            "subject":clean(cert.subject().to_string(),256),"issuer":clean(cert.issuer().to_string(),256),
            "names":clean(names,512),"from":cert.validity().not_before.to_datetime().format(&Rfc3339)?,
            "until":cert.validity().not_after.to_datetime().format(&Rfc3339)?,"fingerprint":format!("{:x}",Sha256::digest(der))});
        if i == 0 {
            row["self_signed"] = json!(self_signed(&cert));
            row["is_ca"] = json!(cert.is_ca());
        }
        if i < linked
            && (cert.is_ca() || (i == 0 && crate::live_certs::server_usage(&cert)))
            && cert.validity().is_valid()
        {
            let encoded = ::pem::encode(&::pem::Pem::new("CERTIFICATE", der));
            if let Some(left) = budget.checked_sub(encoded.len()) {
                budget = left;
                row["pem"] = json!(encoded)
            }
        }
        rows.push(row);
    }
    Ok(Value::Array(rows))
}

#[test]
fn first_certificate_can_be_selected_without_trusting_an_issued_leaf_as_a_ca() -> Result<()> {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    let params = CertificateParams::new(vec!["device.test".into()])?;
    let key = KeyPair::generate()?;
    let device = params.self_signed(&key)?;
    let probe = |pem: &str| -> Result<Capture> {
        Ok(Capture {
            trust: Trust::new(pem, false)?,
            report: None,
        })
    };
    let check = |capture: &Capture, leaf: &CertificateDer<'_>, name: &'static str| {
        capture.verify_server_cert(
            leaf,
            &[],
            &ServerName::try_from(name).unwrap(),
            &[],
            UnixTime::now(),
        )
    };
    let first = &describe(device.der(), &[], &[], "Private trust bundle")?[0];
    assert_eq!(first["self_signed"], true);
    let known = probe(first["pem"].as_str().unwrap())?;
    check(&known, device.der(), "device.test")?;
    assert!(check(&known, device.der(), "other.test").is_err());
    let other = params.self_signed(&KeyPair::generate()?)?;
    assert!(check(&known, other.der(), "device.test").is_err());
    let mut ca_params = CertificateParams::new(vec![])?;
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Test CA");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let signer = KeyPair::generate()?;
    let ca = ca_params.self_signed(&signer)?;
    let root = Issuer::new(ca_params, signer);
    let issued = params.signed_by(&key, &root)?;
    let chain = describe(issued.der(), &[ca.der().clone()], &[], "System trust")?;
    assert_eq!(chain[0]["self_signed"], false);
    let saved = chain[0]["pem"].as_str().unwrap();
    assert!(check(&probe(saved)?, issued.der(), "device.test").is_err());
    let bundle = format!("{saved}{}", chain[1]["pem"].as_str().unwrap());
    check(&probe(&bundle)?, issued.der(), "device.test")?;

    // A selected intermediate can complete a chain but cannot substitute
    // for the trusted self-signed root required by Angie.
    let mut intermediate = CertificateParams::new(vec![])?;
    intermediate
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Issuing CA");
    intermediate.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    let signing_key = KeyPair::generate()?;
    let issuer = intermediate.signed_by(&signing_key, &root)?;
    let server = params.signed_by(&key, &Issuer::new(intermediate, signing_key))?;
    let partial = format!("{}{}", server.pem(), issuer.pem());
    assert!(check(&probe(&partial)?, server.der(), "device.test").is_err());
    let complete = format!("{partial}{}", ca.pem());
    check(&probe(&complete)?, server.der(), "device.test")?;
    Ok(())
}

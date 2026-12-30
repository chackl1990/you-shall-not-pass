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
pub(super) struct Trust {
    verifier: Arc<WebPkiServerVerifier>,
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
        let (added, skipped) = roots.add_parsable_certificates(local.iter().cloned());
        if private && (skipped != 0 || added == 0) {
            return Err("invalid trust anchor".into());
        }
        if !private && added == 0 {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        let verifier =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider()).build()?;
        Ok(Arc::new(Self {
            verifier,
            local,
            label: if private {
                "Private CA bundle"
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
#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}
impl ServerCertVerifier for Capture {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        sent: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, Error> {
        let result = self
            .trust
            .verifier
            .verify_server_cert(leaf, sent, name, ocsp, now);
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
        self.trust
            .verifier
            .verify_tls12_signature(message, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, Error> {
        self.trust
            .verifier
            .verify_tls13_signature(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.trust.verifier.supported_verify_schemes()
    }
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
        if child.issuer() == child.subject() && child.verify_signature(None).is_ok() {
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
        } else if cert.subject() == cert.issuer() && cert.verify_signature(None).is_ok() {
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
        if i > 0 && i < linked && cert.is_ca() && cert.validity().is_valid() {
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

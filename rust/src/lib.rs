pub mod access;
pub mod activation;
pub mod api;
pub mod backups;
pub mod basic;
pub mod certificates;
pub mod diagnostics;
pub mod dns;
pub mod engine;
pub mod envelopes;
pub mod feeds;
pub mod identity;
pub mod live_certs;
pub mod logbook;
pub mod management;
pub mod routes;
pub mod store;
pub mod throttle;
pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
pub mod isolation;
pub mod npm;

/// A published release tag, never a path or a branch.
pub fn valid_tag(tag: &str) -> bool {
    (1..=128).contains(&tag.len())
        && tag.as_bytes()[0].is_ascii_alphanumeric()
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
        && !tag.contains("..")
        && !tag.ends_with('.')
        && !tag.ends_with(".lock")
}

// Both ends of the private, length-prefixed management channel use the same caps.
pub const OPERATION_LIMIT: usize = 2 * 1024 * 1024;
pub const REPLY_LIMIT: usize = 8 * 1024 * 1024;

/// Use the same rustls provider for the console, HTTPS adapters and upstream
/// diagnostics on both musl targets. Keep the provider used by the existing
/// images until all supported builds include the alternative backend.
#[allow(
    deprecated,
    reason = "ring is the common TLS backend for the supported static builds"
)]
pub fn tls_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    use rustls::crypto::CryptoProvider;
    if CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
    CryptoProvider::get_default()
        .expect("installed TLS provider")
        .clone()
}

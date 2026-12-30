pub mod access;
pub mod engine;
pub mod identity;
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

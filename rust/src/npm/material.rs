//! NPM's certificate paths can include relative Let's Encrypt symlinks.
//! Resolve beneath the operator's read-only mount, never through an outside
//! path. Bind the exact bytes used for each validation to the preview.
use super::*;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;

pub fn token(value: &str) -> bool {
    let hex = |s: &str| s.len() == 64 && s.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f'));
    value.split_once('.').is_some_and(|(a, b)| hex(a) && hex(b))
}
fn file(root: &Path, rel: &str, limit: u64, hash: &mut Sha256) -> Result<Option<String>> {
    let p = match root.join(rel).canonicalize() {
        Ok(p) if p.starts_with(root) && p.is_file() => p,
        Err(e)
            if !matches!(
                e.raw_os_error(),
                Some(libc::ENOENT | libc::EACCES | libc::ELOOP | libc::ENOTDIR)
            ) =>
        {
            return Err(e.into());
        }
        _ => {
            hash.update(b"-:");
            return Ok(None);
        }
    };
    let f = fs::File::options()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(p)?;
    let st = f.metadata()?;
    if !st.is_file() || st.len() > 16 * 1024 * 1024 {
        return Err("invalid NPM certificate source".into());
    }
    let mut bytes = Vec::new();
    f.take(st.len() + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != st.len() {
        return Err("certificate file changed".into());
    }
    hash.update(format!("{:x}:", Sha256::digest(&bytes)).as_bytes());
    if st.len() > limit {
        bytes.fill(0);
        return Ok(None);
    }
    Ok(String::from_utf8(bytes).ok())
}
pub(super) fn pair(root: &Path, row: &V, hash: &mut Sha256) -> Result<Option<(String, String)>> {
    let id = id(row)?;
    hash.update(format!("{id}:").as_bytes());
    let prefix = if row["provider"] == "letsencrypt" {
        "letsencrypt/live"
    } else {
        "data/custom_ssl"
    };
    let path = format!("{prefix}/npm-{id}");
    let chain = file(root, &format!("{path}/fullchain.pem"), 1048576, hash)?;
    let key = file(root, &format!("{path}/privkey.pem"), 131072, hash)?;
    Ok(chain.zip(key))
}
pub(super) fn bundle(root: &Path, certs: &[V]) -> Result<String> {
    let mut hash = Sha256::new();
    for row in certs {
        let _ = pair(root, row, &mut hash)?;
    }
    Ok(format!("{:x}", hash.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preview_is_bound_to_certificate_file_set() -> Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "ysnp-npm-pems-{}",
            store::managed::random_hex::<12>()?
        ));
        let files = dir.join("letsencrypt/live/npm-6");
        fs::create_dir_all(&files)?;
        let rows = [json!({"id":6,"provider":"letsencrypt"})];
        let first = bundle(&dir, &rows)?;
        fs::write(files.join("fullchain.pem"), "not an actual certificate")?;
        let second = bundle(&dir, &rows)?;
        fs::write(files.join("privkey.pem"), "changed")?;
        let third = bundle(&dir, &rows)?;
        assert_ne!(first, second);
        assert_ne!(second, third);
        assert!(token(&format!("{first}.{third}")));
        assert!(!token(&first));
        fs::remove_dir_all(dir)?;
        Ok(())
    }
}

//! Optional, bounded DNS projection for Angie. Empty files prove membership.
//! Angie may stat a fixed path inside its jail but cannot read or write files.
//! Only the resolver writes here. Missing proofs always use the gateway.
use super::{resolver, table};
use crate::{Result, access::address, management::account};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    fs,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::Path,
};

pub(crate) const DIRECTORY: &str = "/opt/angie/run/acl";

// $msec is Unix seconds followed by fractional seconds. Coarse blocks keep
// long TTLs inexpensive. In the final partial ten seconds Rust checks the
// exact expiry. No timer or live resolver is needed to expire a proof.
pub(crate) const DNS_CLOCK: &str = r#"
map $msec $ysnp_fine {
    volatile;
    default invalid;
    ~^(?<ysnp_tens>[0-9]+)[0-9][.] $ysnp_tens;
}
map $msec $ysnp_coarse {
    volatile;
    default invalid;
    ~^(?<ysnp_thousands>[0-9]+)[0-9][0-9][0-9][.] $ysnp_thousands;
}
"#;

pub(crate) fn native_dns_id(settings: &Value, key: &str) -> Result<String> {
    Ok(resolver::Policy::read(settings, false)?.version(key))
}

fn markers(entries: &[String], now: i64, expires: i64) -> Result<BTreeSet<String>> {
    let mut desired = BTreeSet::new();
    if now < 0 || expires <= now || entries.len() > 64 {
        return Ok(desired);
    }
    for entry in entries {
        desired.insert(format!("ip-{}", address(entry)?));
    }
    // Never round up or create unbounded files for a remote TTL.
    let end = expires.min(now.saturating_add(100_000));
    for n in now / 1000..end / 1000 {
        desired.insert(format!("coarse-{n}"));
    }
    for n in (now / 10).max(end / 1000 * 100)..end / 10 {
        desired.insert(format!("fine-{n}"));
    }
    Ok(desired)
}

fn reconcile(
    path: &Path,
    mut wanted: BTreeSet<String>,
    publish: impl FnOnce() -> Result<()>,
) -> Result<()> {
    // Revoke old addresses and shortened leases before the authoritative
    // table changes. A short write or a full tmpfs can only lose fast hits.
    match fs::read_dir(path) {
        Ok(files) => {
            for file in files {
                let item = file?;
                if !item.file_type()?.is_file() {
                    return Err("invalid DNS projection".into());
                }
                if !wanted.remove(item.file_name().to_str().ok_or("invalid DNS marker")?) {
                    fs::remove_file(item.path())?;
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    publish()?;
    if wanted.is_empty() {
        return Ok(());
    }
    if !path.exists() {
        let mut builder = fs::DirBuilder::new();
        if builder.mode(0o710).create(path).is_err() {
            return Ok(());
        }
        // Worker umask is 077. Allow only traversal by the Angie group.
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o2710))?;
    }
    for file in wanted {
        if fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o000)
            .open(path.join(file))
            .is_err()
        {
            break;
        }
    }
    Ok(())
}

pub(super) fn publish(
    key: &str,
    policy: Option<&resolver::Policy>,
    entries: &[String],
    expires: i64,
) -> Result<()> {
    let write = || table::publish(key, entries, expires);
    let Some(policy) = policy.filter(|p| !p.proxy && key.starts_with("dns:")) else {
        return write();
    };
    let root = Path::new(DIRECTORY);
    if !root.try_exists()? {
        return write();
    }
    let wanted = markers(entries, crate::store::managed::now(), expires).unwrap_or_default();
    reconcile(&root.join(policy.version(key)), wanted, write)
}

pub(super) fn cleanup(ids: &BTreeSet<String>) -> Result<()> {
    let dir = Path::new(DIRECTORY);
    if dir.try_exists()? {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let id = name.to_str().ok_or("invalid DNS directory")?;
            if !account::valid_digest(id) || !entry.file_type()?.is_dir() {
                return Err("invalid DNS directory".into());
            }
            if !ids.contains(id) {
                reconcile(&entry.path(), BTreeSet::new(), || Ok(()))?;
                fs::remove_dir(entry.path())?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn unchanged_answers_only_extend_the_lease_and_removals_revoke_first() -> Result<()> {
        let path = std::env::temp_dir().join(crate::store::managed::random_hex::<16>()?);
        let entries = ["2001:db8::1".to_string(), "192.0.2.1".to_string()];
        reconcile(&path, markers(&entries, 1010, 1320)?, || Ok(()))?;
        let file = path.join("ip-192.0.2.1");
        let before = file.metadata()?.ino();
        let reversed = [entries[1].clone(), entries[0].clone()];
        reconcile(&path, markers(&reversed, 1070, 1380)?, || Ok(()))?;
        assert_eq!(before, file.metadata()?.ino());
        assert!(!path.join("fine-106").exists());
        assert!(path.join("fine-137").is_file());
        assert!(!path.join("fine-138").exists());
        let next = ["192.0.2.7".to_string()];
        let change = || -> Result<()> {
            assert!(!file.exists());
            assert!(!path.join("ip-192.0.2.7").exists());
            Err("publication failed".into())
        };
        assert!(reconcile(&path, markers(&next, 1080, 1210)?, change).is_err());
        assert!(!path.join("ip-192.0.2.7").exists());
        reconcile(&path, markers(&next, 1080, 1210)?, || Ok(()))?;
        assert!(path.join("ip-192.0.2.7").is_file());
        assert!(!path.join("fine-121").exists());
        reconcile(&path, markers(&next, 1210, 1210)?, || Ok(()))?;
        fs::remove_dir(path)?;
        Ok(())
    }

    #[test]
    fn dns_markers_never_cover_expired_slots_or_another_resolver_policy() -> Result<()> {
        let ips = ["192.0.2.4".to_string()];
        let start = 1_900_000_123;
        for ttl in [
            0,
            1,
            7,
            60,
            359,
            875,
            877,
            933,
            2000,
            86400,
            u32::MAX as i64,
        ] {
            let end = start + ttl;
            let proofs = markers(&ips, start, end)?;
            assert!(proofs.len() <= 202);
            for t in [start, start + 60, end - 1, end, end + 1, end + 900] {
                let fresh = proofs.contains(&format!("coarse-{}", t / 1000))
                    || proofs.contains(&format!("fine-{}", t / 10));
                assert!(!fresh || t < end);
                if t >= start && t + 10 <= end && t < start + 1000 {
                    assert!(fresh);
                }
            }
        }
        let key = "dns:office.test";
        let initial = native_dns_id(&json!({}), key)?;
        for settings in [json!({"dns_grace":12}), json!({"dns_servers":["local"]})] {
            assert_ne!(initial, native_dns_id(&settings, key)?);
        }
        assert_ne!(initial, native_dns_id(&json!({}), "dns:other.test")?);
        assert!(markers(&["not a peer".into()], start, start + 300).is_err());
        Ok(())
    }
}

// Offline verification gate for an immutable, complete runtime before rollout.
use ed25519_dalek::{Signature, VerifyingKey, pkcs8::DecodePublicKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs, path::Path};
use ysnp::Result;
const KEY: &str = include_str!("../../../dockerbuild/update-signing.pub");
const REPO: &str = "chackl1990/you-shall-not-pass";
const FILES: &[&str] = &[
    "ysnp-management",
    "ysnp-supervisor",
    "ysnp-migrate",
    "ysnp-update",
    "ysnp-relay",
    "ysnp-portal",
    "ysnp-certificates",
];
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    repository: String,
    commit: String,
    architecture: String,
    files: BTreeMap<String, String>,
}
fn verify(path: &Path, commit: &str, key: &VerifyingKey) -> Result<()> {
    let bytes = fs::read(path.join("manifest.json"))?;
    if bytes.len() > 65536 {
        return Err("manifest too large".into());
    }
    let sig = Signature::from_slice(&fs::read(path.join("manifest.sig"))?)?;
    key.verify_strict(&bytes, &sig)?;
    let manifest: Manifest = serde_json::from_slice(&bytes)?;
    if manifest.repository != REPO
        || manifest.commit != commit
        || commit.len() != 40
        || !commit.bytes().all(|b| b.is_ascii_hexdigit())
        || manifest.architecture != std::env::consts::ARCH
        || manifest.files.len() != FILES.len()
    {
        return Err("unexpected release target".into());
    }
    for name in FILES {
        let file = path.join(name);
        if !file.symlink_metadata()?.is_file() {
            return Err("regular binary required".into());
        }
        let mut sha = Sha256::new();
        std::io::copy(&mut fs::File::open(file)?, &mut sha)?;
        if manifest.files.get(*name) != Some(&format!("{:x}", sha.finalize())) {
            return Err("release file mismatch".into());
        }
    }
    Ok(())
}
fn main() -> Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    match args.as_slice() {
        [op, rev] if op == "verify" => verify(
            Path::new("/release"),
            rev,
            &VerifyingKey::from_public_key_pem(KEY)?,
        ),
        _ => Err("Usage: ysnp-update verify COMMIT".into()),
    }
}
#[test]
fn signed_release() -> Result<()> {
    use ed25519_dalek::{Signer, SigningKey};
    let root = std::env::temp_dir().join(format!("ysnp-update-{}", std::process::id()));
    fs::create_dir(&root)?;
    let key = SigningKey::from_bytes(&[17; 32]);
    let mut files = BTreeMap::new();
    for name in FILES {
        fs::write(root.join(name), name)?;
        files.insert(*name, format!("{:x}", Sha256::digest(name.as_bytes())));
    }
    let sha = "a".repeat(40);
    let bytes = serde_json::to_vec(
        &serde_json::json!({"repository":REPO,"commit":sha,"architecture":std::env::consts::ARCH,"files":files}),
    )?;
    fs::write(root.join("manifest.json"), &bytes)?;
    fs::write(root.join("manifest.sig"), key.sign(&bytes).to_bytes())?;
    verify(&root, &sha, &key.verifying_key())?;
    assert!(verify(&root, &sha, &VerifyingKey::from_public_key_pem(KEY)?).is_err());
    assert!(verify(&root, &"b".repeat(40), &key.verifying_key()).is_err());
    fs::write(root.join(FILES[0]), b"changed")?;
    assert!(verify(&root, &sha, &key.verifying_key()).is_err());
    fs::remove_dir_all(root)?;
    Ok(())
}

// The management worker cannot open the update volume. This private pair
// accepts only release operations and never a path, executable or URL.
use super::github;
use std::{
    io::{Read, Write},
    os::unix::net::UnixStream,
    path::Path,
    process::{Command, Stdio},
};
use ysnp::Result;

fn allowed(args: &[String]) -> bool {
    match args {
        [op] => matches!(op.as_str(), "status" | "check" | "stage"),
        [op, src] => op == "channel" && matches!(src.as_str(), "release" | "prerelease"),
        [op, src, tag] => op == "channel" && src == "custom" && github::valid_tag(tag),
        _ => false,
    }
}
pub(super) fn serve(mut channel: UnixStream, _dir: &Path) -> Result<()> {
    loop {
        let mut size = [0; 4];
        channel.read_exact(&mut size)?;
        let n = u32::from_be_bytes(size) as usize;
        if !(1..=512).contains(&n) {
            return Err("invalid control message".into());
        }
        let mut msg = vec![0; n];
        channel.read_exact(&mut msg)?;
        let args: Vec<String> = serde_json::from_slice(&msg)?;
        if !allowed(&args) {
            let error = b"Invalid update operation.";
            channel.write_all(&(error.len() as u32).to_be_bytes())?;
            channel.write_all(error)?;
            continue;
        }
        // Keep the trust anchor in the immutable image.
        let out = Command::new("/usr/local/bin/ysnp-update")
            .env_clear()
            .args(&args)
            .stdin(Stdio::null())
            .output()?;
        let text = if out.status.success() && out.stdout.len() <= 2048 {
            String::from_utf8(out.stdout)?
        } else {
            eprintln!(
                "Update command failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            "Update failed. Check the container log. No unverified package was activated.".into()
        };
        channel.write_all(&(text.len() as u32).to_be_bytes())?;
        channel.write_all(text.as_bytes())?;
    }
}

#[test]
fn narrow_admin_protocol() {
    for arg in ["launch", "angie", "manifest", "rollback", "/bin/sh"] {
        assert!(!allowed(&[arg.into()]));
    }
    assert!(!allowed(&["channel".into(), "custom".into(), "../".into()]));
    assert!(allowed(&["channel".into(), "custom".into(), "v1.0".into()]));
}

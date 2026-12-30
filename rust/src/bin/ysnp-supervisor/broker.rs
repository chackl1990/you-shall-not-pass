// The management worker cannot open the update volume. This private pair
// accepts only release operations or a read-only inventory. No path, URL
// or executable name is accepted over the socket.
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
        [op] => matches!(
            op.as_str(),
            "status" | "check" | "stage" | "inventory" | "compatibility"
        ),
        [op, src] => op == "channel" && matches!(src.as_str(), "release" | "prerelease"),
        [op, src, tag] => op == "channel" && src == "custom" && github::valid_tag(tag),
        _ => false,
    }
}
pub(super) fn serve(mut channel: UnixStream, _dir: &Path) -> Result<()> {
    // A snapshot is tied to one preview run. Do not re-scan a large archive
    // on every page view or keep a privileged SQLite connection alive.
    let mut inventory_cache: Option<String> = None;
    let mut report_cache: Option<String> = None;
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
        let report = args[0] == "compatibility";
        let snapshot = if report {
            &mut report_cache
        } else {
            &mut inventory_cache
        };
        let inventory = report || args[0] == "inventory";
        if inventory && let Some(data) = snapshot.as_ref() {
            channel.write_all(&(data.len() as u32).to_be_bytes())?;
            channel.write_all(data.as_bytes())?;
            continue;
        }
        let (program, limit) = if inventory {
            (
                "/usr/local/bin/ysnp-management",
                if report { 192 * 1024 } else { 96 * 1024 },
            )
        } else {
            ("/usr/local/bin/ysnp-supervisor", 2048)
        };
        let mut command = Command::new(program);
        if !inventory {
            command.arg("update");
        }
        let out = command
            .env_clear()
            .args(&args)
            .stdin(Stdio::null())
            .output()?;
        let text = if out.status.success() && out.stdout.len() <= limit {
            String::from_utf8(out.stdout)?
        } else if inventory {
            // Never forward database diagnostics or secrets to logs or the UI.
            "Unavailable".to_owned()
        } else {
            eprintln!(
                "Update command failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            "Update failed. Check the container log. No unverified package was activated.".into()
        };
        channel.write_all(&(text.len() as u32).to_be_bytes())?;
        channel.write_all(text.as_bytes())?;
        if inventory && out.status.success() && text.len() <= limit {
            *snapshot = Some(text);
        }
    }
}

#[test]
fn narrow_admin_protocol() {
    assert!(allowed(&["compatibility".into()]));
    assert!(!allowed(&["compatibility".into(), "1".into()]));
    assert!(allowed(&["inventory".into()]));
    assert!(!allowed(&["inventory".into(), "/data".into()]));
    for arg in ["launch", "angie", "manifest", "rollback", "/bin/sh"] {
        assert!(!allowed(&[arg.into()]));
    }
    assert!(!allowed(&["channel".into(), "custom".into(), "../".into()]));
    assert!(allowed(&["channel".into(), "custom".into(), "v1.0".into()]));
}

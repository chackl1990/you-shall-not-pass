// The management worker cannot open the update volume. This private pair
// accepts fixed commands and framed requests to the store helper. No path
// or executable name is accepted over the socket.
use super::github;
use std::{
    io::{Read, Write},
    os::unix::net::UnixStream,
    path::Path,
    process::{Command, Stdio},
};
use ysnp::Result;

fn failure_message(args: &[String]) -> &'static str {
    if args == ["restart", "app"] {
        "Application restart failed. Check the container log. If the gateway is incompatible with the running configuration, back up all data and use Restart Docker to activate the staged update."
    } else {
        "Update failed. Check the container log. No unverified package was activated."
    }
}

#[test]
fn only_application_restart_failure_suggests_checking_for_configuration_changes() {
    assert!(failure_message(&["restart".into(), "app".into()]).contains("Restart Docker"));
    for args in [vec!["stage".into()], vec!["restart".into(), "angie".into()]] {
        assert!(!failure_message(&args).contains("Restart Docker"));
    }
}

fn allowed(args: &[String]) -> bool {
    match args {
        [op] => matches!(
            op.as_str(),
            "status" | "details" | "display" | "check" | "stage" | "inventory" | "compatibility"
        ),
        [op, src] => match op.as_str() {
            "interval" => src.parse::<u16>().is_ok_and(|n| (1..=168).contains(&n)),
            "channel" => matches!(src.as_str(), "release" | "prerelease"),
            "restart" => matches!(src.as_str(), "app" | "angie" | "docker"),
            "stage" => super::releases::commit_id(src),
            "angie" => super::apk::number(src).is_ok(),
            _ => false,
        },
        [op, hours, source, tail @ ..] if op == "configure" => {
            hours.parse::<u16>().is_ok_and(|n| (1..=168).contains(&n))
                && match source.as_str() {
                    "release" | "prerelease" => tail.is_empty(),
                    "custom" => matches!(tail,[tag] if github::valid_tag(tag)),
                    _ => false,
                }
        }
        [op, src, tag] => op == "channel" && src == "custom" && github::valid_tag(tag),
        _ => false,
    }
}
// Only the selected management binary parses records. Never put form data,
// credential hashes, domain names or SQL in a child argument or diagnostic.
fn operation(
    dir: &Path,
    lease: Option<&ysnp::store::managed::Lease>,
    msg: &[u8],
    endpoints: &ysnp::dns::Fields,
) -> Result<Vec<u8>> {
    use std::os::unix::process::CommandExt;
    let fd = lease.map_or(-1, |l| l.fd());
    let mut helper;
    let payload = if let Some(body) = msg.strip_prefix(b"B") {
        if lease.is_none() || body.len() > ysnp::backups::REQUEST_LIMIT {
            return Err("invalid backup request".into());
        }
        helper = Command::new("/usr/local/bin/ysnp-supervisor");
        helper.env_clear().arg("backup-operation");
        body
    } else {
        helper = Command::new(dir.join("ysnp-management"));
        super::runtime::restrict_service(&mut helper);
        helper.env_clear().envs(endpoints).arg("operation");
        msg
    };
    helper
        .arg(fd.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    unsafe {
        helper.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0
                || (fd >= 3 && libc::fcntl(fd, libc::F_SETFD, 0) < 0)
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = helper.spawn()?;
    let sent = child
        .stdin
        .take()
        .ok_or("management pipe unavailable")?
        .write_all(payload);
    let mut body = Vec::new();
    let received = child
        .stdout
        .take()
        .ok_or("management pipe unavailable")?
        .take(ysnp::REPLY_LIMIT as u64 + 1)
        .read_to_end(&mut body);
    let status = child.wait()?;
    sent?;
    received?;
    if !status.success() || body.is_empty() || body.len() > ysnp::REPLY_LIMIT {
        return Err("data operation failed".into());
    }
    Ok(body)
}
// The only long-lived read operation is an authenticated overview poll.
// Preserve the original wire format: older management binaries can always
// use the one-shot operation above. This is a dispatch hint only. The reader
// independently decodes the complete request and only accepts Live.
const DASHBOARD_IDLE: std::time::Duration = std::time::Duration::from_secs(30);

fn overview(msg: &[u8]) -> bool {
    msg.len() <= 1024
        && msg.starts_with(br#"{"actor":""#)
        && msg.ends_with(br#"","operation":{"action":"live"}}"#)
}

struct Viewer {
    child: std::process::Child,
    socket: UnixStream,
    last_used: std::time::Instant,
}
impl Viewer {
    fn open(dir: &Path) -> Result<Self> {
        let (socket, input) = UnixStream::pair()?;
        let limit = Some(std::time::Duration::from_secs(5));
        socket.set_read_timeout(limit)?;
        socket.set_write_timeout(limit)?;
        let child = super::runtime::root_command(dir, "ysnp-management", "overview")
            .stdin(Stdio::from(std::os::fd::OwnedFd::from(input)))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let mut reader = Self {
            child,
            socket,
            last_used: std::time::Instant::now(),
        };
        let mut ready = [0];
        reader.socket.read_exact(&mut ready)?;
        if ready != [b'V'] {
            return Err("overview reader did not start".into());
        }
        Ok(reader)
    }

    fn fetch(&mut self, body: &[u8]) -> Result<Vec<u8>> {
        ysnp::console::send(&mut self.socket, body)?;
        let mut reply = ysnp::console::frame(&mut self.socket, ysnp::REPLY_LIMIT)?;
        if reply.is_empty() {
            return Err("empty overview".into());
        }
        self.last_used = std::time::Instant::now();
        Ok(std::mem::take(&mut *reply))
    }

    // Wait for the next command or release the reader. Never interrupt a
    // partially received frame or wake the broker periodically when idle.
    fn keep(&self, channel: &UnixStream) -> Result<bool> {
        use std::os::fd::AsRawFd;
        let mut fd = libc::pollfd {
            fd: channel.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        loop {
            let time = DASHBOARD_IDLE.saturating_sub(self.last_used.elapsed());
            if time.is_zero() {
                return Ok(false);
            }
            let n = unsafe { libc::poll(&mut fd, 1, time.as_millis() as i32 + 1) };
            if n >= 0 {
                return Ok(n > 0);
            }
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::Interrupted {
                return Err(err.into());
            }
        }
    }
}

impl Drop for Viewer {
    fn drop(&mut self) {
        // A truncated or timed out reply must never cross session boundaries.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub(super) fn serve(
    mut channel: UnixStream,
    dir: &Path,
    lease: Option<&ysnp::store::managed::Lease>,
    endpoints: &ysnp::dns::Fields,
) -> Result<()> {
    // A snapshot is tied to one preview run. Do not re-scan a large archive
    // on every page view or keep a privileged SQLite connection alive.
    let mut inventory_cache: Option<String> = None;
    let mut report_cache: Option<String> = None;
    let mut viewer: Option<Viewer> = None;
    loop {
        if let Some(reader) = &viewer
            && !reader.keep(&channel)?
        {
            viewer = None;
        }
        let mut size = [0; 4];
        channel.read_exact(&mut size)?;
        let n = u32::from_be_bytes(size) as usize;
        if !(1..=ysnp::OPERATION_LIMIT).contains(&n) {
            return Err("invalid control message".into());
        }
        let mut msg = vec![0; n];
        channel.read_exact(&mut msg)?;
        if matches!(msg.first(), Some(b'{' | b'B')) {
            let live = lease.is_some() && overview(&msg);
            if live && viewer.is_none() {
                // Older application slots may only implement "operation".
                viewer = Viewer::open(dir).ok();
            }
            let reply = if live && let Some(reader) = &mut viewer {
                let result = reader.fetch(&msg);
                if result.is_err() {
                    viewer = None;
                }
                result
            } else {
                operation(dir, lease, &msg, endpoints)
            };
            let body = reply.unwrap_or_else(|_| br#"{"error":"unavailable"}"#.to_vec());
            msg.fill(0);
            inventory_cache = None;
            report_cache = None;
            channel.write_all(&(body.len() as u32).to_be_bytes())?;
            channel.write_all(&body)?;
            continue;
        }
        if n > 512 {
            return Err("invalid control message".into());
        }
        let args: Vec<String> = serde_json::from_slice(&msg)?;
        if !allowed(&args) {
            let error = b"Invalid update operation.";
            channel.write_all(&(error.len() as u32).to_be_bytes())?;
            channel.write_all(error)?;
            continue;
        }
        if args[0] == "display" {
            // Return the same small public projection used by the sampler,
            // without a subprocess or filesystem access by the web worker.
            let value = ysnp::activation::version();
            let body = serde_json::to_vec(&serde_json::json!({
                "current":value["current"],"angie":value["angie"],
                "restart":value["restart_required"]==true,
                "migration":Path::new("/migration").is_dir(),
                "supervisor_abi":ysnp::isolation::enforced_abi(),
                "public_required":Path::new(ysnp::public::PRIVATE).exists(),
                "public_started":Path::new(ysnp::public::SOCKET).exists()
            }))?;
            channel.write_all(&(body.len() as u32).to_be_bytes())?;
            channel.write_all(&body)?;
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
            (
                "/usr/local/bin/ysnp-supervisor",
                if args[0] == "details" { 16384 } else { 2048 },
            )
        };
        let mut command = Command::new(program);
        if inventory {
            super::runtime::restrict_service(&mut command);
        } else {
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
            let message = failure_message(&args);
            eprintln!("{message}");
            message.into()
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
    assert!(allowed(&["interval".into(), "6".into()]));
    for invalid in ["0", "169", "-1", "main"] {
        assert!(!allowed(&["interval".into(), invalid.into()]));
    }
    assert!(allowed(&["compatibility".into()]));
    assert!(!allowed(&["compatibility".into(), "1".into()]));
    assert!(allowed(&["inventory".into()]));
    assert!(!allowed(&["inventory".into(), "/data".into()]));
    for arg in ["launch", "angie", "manifest", "rollback", "/bin/sh"] {
        assert!(!allowed(&[arg.into()]));
    }
    assert!(!allowed(&["channel".into(), "custom".into(), "../".into()]));
    assert!(allowed(&["channel".into(), "custom".into(), "v1.0".into()]));
    assert!(!allowed(&["channel".into(), "main".into()]));
    assert!(!allowed(&["configure".into(), "6".into(), "main".into()]));
}

#[test]
fn overview_dispatch_does_not_match_writes_or_backup_commands() {
    assert!(overview(
        br#"{"actor":"reader","operation":{"action":"live"}}"#
    ));
    assert!(!overview(
        br#"{"actor":"reader","operation":{"action":"change"}}"#
    ));
    assert!(!overview(
        br#"B{"actor":"reader","operation":{"action":"live"}}"#
    ));
    assert!(!overview(
        br#"{"actor":"reader","operation":{"action":"live","path":"/"}}"#
    ));
}

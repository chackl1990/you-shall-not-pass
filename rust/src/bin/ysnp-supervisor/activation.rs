//! PID 1 accepts proposed configurations only over its private root socket.
//! No request can specify a filename, an executable, or Angie arguments.
//! The existing workers keep their open inodes until a validated commit.
use super::*;
use std::{
    io::{Read, Write},
    os::{
        fd::OwnedFd,
        unix::{fs::DirBuilderExt, net::UnixListener},
    },
    path::PathBuf,
};
use ysnp::store::{managed::Lease, recovery};
#[path = "renderer.rs"]
mod renderer;
const CONFIG: &str = "/opt/angie/run/config";
const PREVIOUS: &str = "/opt/angie/run/config/.previous";

pub(super) struct Runtime<'a> {
    pub dir: &'a Path,
    pub routing: &'a str,
    pub scrape: bool,
    pub telemetry: telemetry::Link,
    pub grants: std::cell::RefCell<Option<UnixStream>>,
    pub(super) public: renderer::Renderer,
    pub restart_at: std::cell::Cell<Option<Instant>>,
    pub app_restart: std::cell::Cell<bool>,
    pub reserved: std::cell::RefCell<Option<(UnixStream, File, Option<File>)>>,
    pub engine: std::cell::RefCell<crate::apk::Engine>,
    pub socket: Option<UnixListener>,
}

fn inherit<'a>(command: &'a mut Command, file: &File) -> &'a mut Command {
    let fd = file.as_raw_fd();
    command.arg(fd.to_string());
    unsafe {
        command.pre_exec(move || check(libc::fcntl(fd, libc::F_SETFD, 0)));
    }
    command
}

impl Runtime<'_> {
    pub fn render(&self, mask: &libc::sigset_t, cold: Option<&Lease>) -> Result<File> {
        let Some(lock) = cold else {
            return self.render_for(self.dir, mask);
        };
        // Never remove a running generation or an update's stashed files.
        if Path::new(PREVIOUS).try_exists()? || !Saved::files()?.is_empty() {
            return self.render_for(self.dir, mask);
        }
        let probe = |selection: &recovery::Selection| {
            // A failed renderer may already have written keys and snippets.
            // Start each probe with an empty, verified private tmpfs.
            for path in Saved::files()? {
                fs::remove_file(path)?;
            }
            let attempt = self
                .prepare_for(self.dir, mask, None, Some(selection))
                .and_then(|view| {
                    let mut check = self.guard(self.dir, &self.engine.borrow(), "check");
                    preflight(
                        check.stderr(Stdio::null()),
                        mask,
                        "Angie configuration rejected",
                    )?;
                    Ok(view)
                });
            match attempt {
                Ok(view) => Ok(Some(view)),
                Err(error) if error.is::<Rejected>() => Ok(None),
                Err(error) => Err(error),
            }
        };
        if let Some(view) = probe(&recovery::Selection::default())? {
            return Ok(view);
        }
        eprintln!("Initial route check failed. Checking individual services.");
        let (view, notices) = lock.write(Path::new("/data"), |db, key| {
            recovery::recover(db, key, probe)
        })?;
        for notice in notices {
            eprintln!("{notice}");
        }
        Ok(view)
    }

    fn render_for(&self, dir: &Path, mask: &libc::sigset_t) -> Result<File> {
        let routes = self.prepare_for(dir, mask, None, None)?;
        self.check_for(dir, &self.engine.borrow(), mask)?;
        Ok(routes)
    }

    fn prepare_for(
        &self,
        dir: &Path,
        mask: &libc::sigset_t,
        proposal: Option<&UnixStream>,
        probe: Option<&recovery::Selection>,
    ) -> Result<File> {
        let raw = unsafe {
            libc::memfd_create(
                c"ysnp-routes".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            )
        };
        check(raw)?;
        let raw = unsafe { File::from_raw_fd(raw) };
        let fd = unsafe { libc::fcntl(raw.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 10) };
        check(fd)?;
        let file = unsafe { File::from_raw_fd(fd) };
        drop(raw);
        let mode = if proposal.is_some() {
            "stage-routes"
        } else {
            "prepare-routes"
        };
        let mut command = root_command(dir, "ysnp-management", mode);
        if let Some(client) = proposal {
            command.stdin(Stdio::from(OwnedFd::from(client.try_clone()?)));
        }
        if let Some(selection) = probe {
            command
                .env(recovery::PROBE, serde_json::to_string(selection)?)
                .stderr(Stdio::null());
        }
        if std::env::var("NRG_IPV6").as_deref() == Ok("0") {
            command.env("NRG_IPV6", "0");
        }
        if self.routing == "live" {
            command.env(
                "YSNP_HTTPS_PUBLIC_PORT",
                ysnp::routes::published_port(443).to_string(),
            );
        }
        inherit(command.arg(self.routing), &file);
        preflight(&mut command, mask, "route preparation failed")?;
        if !(1..=ysnp::activation::MAX_SNAPSHOT).contains(&file.metadata()?.len()) {
            return Err("invalid snapshot size".into());
        }
        check(unsafe {
            libc::fcntl(
                fd,
                libc::F_ADD_SEALS,
                libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL,
            )
        })?;
        Ok(file)
    }

    fn guard(&self, dir: &Path, engine: &crate::apk::Engine, mode: &str) -> Command {
        let mut command = root_command(dir, "ysnp-supervisor", mode);
        if self.routing == "live" {
            command.env("YSNP_LIVE", "1");
        }
        engine.configure(&mut command);
        command
    }
    pub fn check_for(
        &self,
        dir: &Path,
        engine: &crate::apk::Engine,
        mask: &libc::sigset_t,
    ) -> Result<()> {
        preflight(
            &mut self.guard(dir, engine, "check"),
            mask,
            "Angie configuration rejected",
        )
    }
    // A successful -t only verifies the candidate. A trial engine must also
    // bind its sockets and answer on the private status listener.
    fn start_guard(&self, engine: &crate::apk::Engine) -> Result<i32> {
        let mut guard = self.guard(self.dir, engine, "run").spawn()?;
        let pid = guard.id() as i32;
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if guard.try_wait()?.is_some() {
                stop_group(pid);
                return Err("Angie stopped during startup".into());
            }
            if responsive() {
                return Ok(pid);
            }
            if Instant::now() >= deadline {
                stop_group(pid);
                let _ = guard.wait();
                return Err("Angie startup timed out".into());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    fn start_gateway(&self, children: &mut Children, file: File) -> Result<()> {
        let mut gateway = root_command(self.dir, "ysnp-management", "gateway");
        inherit(gateway.arg(self.routing).arg(self.dir), &file);
        let control = if self.routing == "live" {
            gateway
                .env("YSNP_PORTAL_WORKERS", ysnp::public_workers()?.to_string())
                .env(
                    "YSNP_HTTPS_PUBLIC_PORT",
                    ysnp::routes::published_port(443).to_string(),
                );
            let (control, worker) = UnixStream::pair()?;
            gateway.stdin(Stdio::from(OwnedFd::from(worker)));
            Some(control)
        } else {
            None
        };
        children.gateway = gateway.spawn()?.id() as i32;
        drop(gateway);
        drop(file);
        if let Some(mut control) = control {
            control.set_read_timeout(Some(Duration::from_secs(30)))?;
            control.set_write_timeout(Some(Duration::from_secs(2)))?;
            let mut ack = [0; 3];
            control
                .read_exact(&mut ack)
                .map_err(|_| "gateway stopped before readiness")?;
            if !matches!(ack, [b'G', 0..=1, 0..=1]) {
                return Err("gateway did not start".into());
            }
            control.set_read_timeout(Some(Duration::from_secs(8)))?;
            if ack[1] == 1 {
                self.start_public(children, &mut control)?;
            }
            if ack[2] == 1 {
                ysnp::logbook::notice(ysnp::logbook::Notice::Relay);
            }
            self.grants.replace(Some(control));
        }
        Ok(())
    }
    fn refresh_gateway(&self, mut file: &File) -> Result<bool> {
        use std::io::Seek;
        let mut slot = self.grants.borrow_mut();
        let Some(channel) = slot.as_mut() else {
            return Ok(false);
        };
        file.rewind()?;
        let size = file.metadata()?.len();
        if !(1..=ysnp::activation::MAX_SNAPSHOT).contains(&size) {
            return Err("invalid gateway snapshot".into());
        }
        channel.write_all(&[0; 8])?;
        channel.write_all(&size.to_be_bytes())?;
        if io::copy(&mut file, channel)? != size {
            return Err("short gateway snapshot".into());
        }
        let mut ack = [0];
        channel.read_exact(&mut ack)?;
        Ok(ack == [b'K'])
    }
    pub fn start(&self, children: &mut Children, file: File) -> Result<()> {
        if children.gateway == 0 {
            self.start_gateway(children, file)?;
        }
        if children.guard == 0 {
            children.guard = self.start_guard(&self.engine.borrow())?;
        }
        if children.monitoring != 0 {
            return Ok(());
        }
        let mut monitor = root_command(self.dir, "ysnp-management", "monitoring");
        if self.routing == "live" {
            self.telemetry.connect(&mut monitor)?;
        } else if std::env::var_os("YSNP_METRICS_TOKEN_FILE").is_some() {
            monitor.env("YSNP_METRICS_TOKEN_FILE", "configured");
        }
        if self.scrape {
            monitor.arg("--scrape");
        }
        children.monitoring = monitor.spawn()?.id() as i32;
        Ok(())
    }

    pub fn event(
        &self,
        mask: &libc::sigset_t,
        deadline: Option<Instant>,
        children: &mut Children,
    ) -> Result<i32> {
        let Some(listener) = self.socket.as_ref().filter(|_| deadline.is_none()) else {
            return wait_signal(mask, deadline);
        };
        let fd = unsafe { libc::signalfd(-1, mask, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK) };
        check(fd)?;
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut items =
            [fd.as_raw_fd(), listener.as_raw_fd(), self.telemetry.fd()].map(|fd| libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            });
        loop {
            if let Some(at) = self.restart_at.get()
                && Instant::now() >= at
            {
                return Ok(if self.app_restart.get() {
                    RESTART_APP
                } else {
                    libc::SIGTERM
                });
            }
            if self.restart_at.get().is_none() {
                self.recover_public(children)?;
                if let Some(worker) = &mut children.source_worker
                    && let Some(pid) = worker.restart(Instant::now())
                {
                    children.sources = pid;
                }
            }
            let wait = self
                .restart_at
                .get()
                .or_else(|| {
                    let source = children
                        .source_worker
                        .as_ref()
                        .and_then(|worker| worker.retry);
                    self.public.deadline().into_iter().chain(source).min()
                })
                .map_or(-1, |at| {
                    at.saturating_duration_since(Instant::now())
                        .as_millis()
                        .clamp(1, i32::MAX as u128) as i32
                });
            let rc = unsafe { libc::poll(items.as_mut_ptr(), items.len() as _, wait) };
            if rc == 0 {
                continue;
            }
            if rc < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            check(rc)?;
            if items[2].revents != 0 {
                self.telemetry.handle(children);
                if items[0].revents == 0 && items[1].revents == 0 {
                    return Ok(libc::SIGCHLD);
                }
            }
            if items[..2].iter().any(|e| e.revents & !libc::POLLIN != 0) {
                return Err("runtime event unavailable".into());
            }
            if items[0].revents != 0 {
                return wait_signal(mask, None);
            }
            if items[1].revents != 0 {
                let (stream, _) = listener.accept()?;
                if trusted(&stream)? {
                    self.activate(children, mask, stream)?;
                }
                // Drain child events again after every activation.
                return Ok(libc::SIGCHLD);
            }
        }
    }

    fn activate(
        &self,
        children: &mut Children,
        mask: &libc::sigset_t,
        mut client: UnixStream,
    ) -> Result<()> {
        client.set_read_timeout(Some(Duration::from_secs(8)))?;
        client.set_write_timeout(Some(Duration::from_secs(2)))?;
        let mut first = [0u8];
        if unsafe {
            libc::recv(
                client.as_raw_fd(),
                first.as_mut_ptr().cast(),
                1,
                libc::MSG_PEEK,
            )
        } != 1
        {
            return Ok(());
        }
        if self.restart_at.get().is_some() {
            let _ = client.write_all(b"X");
            return Ok(());
        }
        if first == [b'P'] {
            client.read_exact(&mut first)?;
            send(children.management, libc::SIGUSR1);
            let _ = client.write_all(b"K");
            return Ok(());
        }
        if first == [b'G'] {
            let mut request = [0; 9];
            if client.read_exact(&mut request).is_err()
                || request[1..] == [0u8; 8]
                || request[1] & 0x80 != 0
            {
                return Ok(());
            }
            if let Some(control) = self.grants.borrow_mut().as_mut() {
                control.write_all(&request[1..])?;
                let mut ack = [0];
                control.read_exact(&mut ack)?;
                if ack != [b'K'] {
                    return Err("gateway refused revocation".into());
                }
            }
            let _ = client.write_all(b"K");
            return Ok(());
        }
        if matches!(first[0], b'R' | b'D' | b'U' | b'N') {
            client.read_exact(&mut first)?;
            // Reject a service restart if any certificate operation has an
            // active reservation. Keep both locks until shutdown or handoff.
            let request = (|| -> Result<(UnixStream, File, Option<File>)> {
                let lock = maintenance::exclusive()?;
                if ysnp::backups::pending(Path::new("/data"))? != (first[0] == b'R') {
                    return Err("conflicting restart".into());
                }
                // Stopping a backup would leave its plain copy behind. During
                // a restore request the calling helper owns this lock itself.
                // An Angie restart does not stop the backup helpers.
                let backup = matches!(first[0], b'U' | b'D')
                    .then(|| ysnp::backups::reserve(Path::new("/data")))
                    .transpose()?;
                let reservation = ysnp::certificates::reserve_restart()?;
                if first == [b'U'] {
                    let dir = maintenance::application()?;
                    console_profile(&dir, mask)?;
                    self.render_for(&dir, mask)?;
                    maintenance::trial_application()?;
                } else if first == [b'D'] {
                    maintenance::application()?;
                }
                Ok((reservation, lock, backup))
            })();
            let Ok(reserved) = request else {
                let _ = client.write_all(b"X");
                return Ok(());
            };
            if first == [b'N'] {
                let candidate = maintenance::engine(self.engine.borrow().unused());
                let candidate = candidate.and_then(|candidate| {
                    if let Err(e) = self.check_for(self.dir, &candidate, mask) {
                        candidate.remove();
                        return Err(e);
                    }
                    Ok(candidate)
                });
                let Ok(next) = candidate else {
                    maintenance::engine_rejected()?;
                    let _ = client.write_all(b"X");
                    return Ok(());
                };
                retire_guard(children)?;
                match self.start_guard(&next) {
                    Ok(pid) => children.guard = pid,
                    Err(_) => {
                        next.remove();
                        maintenance::engine_rejected()?;
                        children.guard = self.start_guard(&self.engine.borrow())?;
                        let _ = client.write_all(b"X");
                        return Ok(());
                    }
                }
                maintenance::engine_accepted(&next.version)?;
                self.engine.replace(next).remove();
                ysnp::logbook::notice(ysnp::logbook::Notice::Engine);
                let _ = client.write_all(b"K");
                return Ok(());
            }
            self.app_restart.set(first == [b'U']);
            self.reserved.replace(Some(reserved));
            self.restart_at
                .set(Some(Instant::now() + Duration::from_secs(2)));
            let _ = client.write_all(b"K");
            return Ok(());
        }
        if first != [b'{'] {
            return Ok(());
        }
        let mut saved = Saved::stash()?;
        let proposal = self
            .prepare_for(self.dir, mask, Some(&client), None)
            .and_then(|routes| {
                // Compare all files, including certificates, before starting a
                // second Angie. Only byte-identical input can keep the validated
                // running engine and its original files. Boot and updates always
                // go through render_for, with an unconditional preflight.
                let unchanged = saved.unchanged()?;
                if !unchanged {
                    self.check_for(self.dir, &self.engine.borrow(), mask)?;
                }
                Ok((routes, unchanged))
            });
        let (routes, unchanged) = match proposal {
            Ok(verified) => verified,
            Err(_) => {
                saved.restore()?;
                let _ = client.write_all(b"X");
                eprintln!("Rejected configuration. Previous routes retained.");
                return Ok(());
            }
        };
        let mut code = [0];
        client.write_all(b"V")?;
        // A lost connection after validation is ambiguous. Fail closed and
        // rebuild from the committed SQLite state on container restart.
        client.read_exact(&mut code)?;
        match code {
            [b'X'] => saved.restore()?,
            [b'A'] => {
                // The transaction shuts down its write half after the commit.
                // Older clients send no scope, which requires the full refresh.
                let mut scope = [0; 1];
                let services_only = client.read(&mut scope)? == 1 && scope == [b'S'];
                // The old Landlock rules pin individual files. A signal-only
                // reload would leave those rules attached to stale inodes.
                // Retain the exact old inodes when only the application
                // access policy changed, preserving current HTTP connections.
                if unchanged {
                    saved.restore()?;
                } else {
                    retire_guard(children)?;
                    saved.discard()?;
                }
                if !services_only {
                    retire(&mut children.monitoring)?;
                }
                if !self.refresh_gateway(&routes).unwrap_or(false) {
                    retire(&mut children.gateway)?;
                    self.grants.replace(None);
                    self.public.retire(children)?;
                }
                self.start(children, routes)?;
                if !services_only {
                    send(children.management, libc::SIGUSR1);
                }
            }
            _ => return Err("invalid configuration acknowledgement".into()),
        }
        let _ = client.write_all(b"K");
        Ok(())
    }
}

fn trusted(client: &UnixStream) -> Result<bool> {
    let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of_val(&peer) as libc::socklen_t;
    check(unsafe {
        libc::getsockopt(
            client.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut peer as *mut libc::ucred).cast(),
            &mut len,
        )
    })?;
    Ok(peer.uid == 0 && peer.pid > 1 && len as usize == std::mem::size_of_val(&peer))
}

fn responsive() -> bool {
    use std::net::{SocketAddr, TcpStream};
    let read = || -> Result<()> {
        let timeout = Duration::from_millis(300);
        let mut connection =
            TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], 19081)), timeout)?;
        connection.set_write_timeout(Some(timeout))?;
        connection.set_read_timeout(Some(timeout))?;
        connection
            .write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")?;
        let mut body = Vec::new();
        connection.take(4096).read_to_end(&mut body)?;
        if !body.starts_with(b"HTTP/1.1 200 ") || !body.ends_with(b"\r\n\r\nready\n") {
            return Err("status unavailable".into());
        }
        Ok(())
    };
    read().is_ok()
}
fn retire_guard(children: &mut Children) -> Result<()> {
    // At most one previous generation may finish requests. Its workers
    // have a shutdown timeout, and the supervisor reaps its guard as usual.
    if children.draining > 0 {
        retire(&mut children.draining)?;
    }
    let pid = &mut children.guard;
    if *pid <= 0 {
        return Err("missing Angie guard".into());
    }
    send(*pid, libc::SIGQUIT);
    // Allow normal connections to drain. Long-lived connections cannot hold
    // a configuration or security-policy change indefinitely.
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        let rc = unsafe { libc::waitpid(-*pid, std::ptr::null_mut(), libc::WNOHANG) };
        if rc > 0 {
            continue;
        }
        if rc < 0 {
            match io::Error::last_os_error().raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::ECHILD) => {
                    *pid = 0;
                    return Ok(());
                }
                _ => return Err("unable to stop Angie".into()),
            }
        }
        // The request saving these settings runs through this very guard.
        // Wait for the old listeners to close, not for the saving response,
        // which needs the replacement to be ready before it can return.
        if std::net::TcpStream::connect_timeout(
            &([127, 0, 0, 1], 19081).into(),
            Duration::from_millis(50),
        )
        .is_err_and(|e| e.kind() == io::ErrorKind::ConnectionRefused)
        {
            children.draining = std::mem::take(pid);
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    retire(pid)
}
fn retire(pid: &mut i32) -> Result<()> {
    if *pid <= 0 {
        return Err("missing service".into());
    }
    stop_group(*pid);
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let rc = unsafe { libc::waitpid(-*pid, std::ptr::null_mut(), libc::WNOHANG) };
        if rc > 0 {
            continue;
        }
        if rc < 0 {
            match io::Error::last_os_error().raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::ECHILD) => break,
                _ => return Err("could not retire service".into()),
            }
        }
        if Instant::now() >= deadline {
            return Err("service shutdown timed out".into());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    *pid = 0;
    Ok(())
}

struct Saved(Vec<PathBuf>);
impl Saved {
    fn files() -> Result<Vec<PathBuf>> {
        let dev = ysnp::isolation::gateway_dir(CONFIG, 0)?;
        let mut paths = Vec::new();
        for entry in fs::read_dir(CONFIG)? {
            let path = entry?.path();
            if path == Path::new(PREVIOUS)
                || path == Path::new(CONFIG).join("public.sock")
                || path == Path::new(CONFIG).join("events.sock")
            {
                continue;
            }
            let meta = path.symlink_metadata()?;
            if !meta.is_file()
                || meta.uid() != 0
                || meta.gid() != 101
                || meta.dev() != dev
                || meta.nlink() != 1
            {
                return Err("unexpected configuration input".into());
            }
            paths.push(path);
        }
        Ok(paths)
    }
    fn stash() -> Result<Self> {
        let paths = Self::files()?;
        fs::DirBuilder::new().mode(0o700).create(PREVIOUS)?;
        for p in &paths {
            fs::rename(p, Path::new(PREVIOUS).join(p.file_name().unwrap()))?;
        }
        Ok(Self(paths))
    }
    fn unchanged(&self) -> Result<bool> {
        if self.0.len() != Self::files()?.len() {
            return Ok(false);
        }
        for path in &self.0 {
            if !path.try_exists()? {
                return Ok(false);
            }
            let old = Path::new(PREVIOUS).join(path.file_name().ok_or("unnamed asset")?);
            if path.metadata()?.len() != old.metadata()?.len() || fs::read(path)? != fs::read(old)?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }
    fn restore(&mut self) -> Result<()> {
        for p in Self::files()? {
            fs::remove_file(p)?;
        }
        for p in self.0.drain(..) {
            fs::rename(Path::new(PREVIOUS).join(p.file_name().unwrap()), p)?;
        }
        fs::remove_dir(PREVIOUS)?;
        Ok(())
    }
    fn discard(&mut self) -> Result<()> {
        for p in self.0.drain(..) {
            fs::remove_file(Path::new(PREVIOUS).join(p.file_name().unwrap()))?;
        }
        fs::remove_dir(PREVIOUS)?;
        Ok(())
    }
}

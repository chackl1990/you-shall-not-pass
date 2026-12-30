//! Public uses a separate process group so losing a sign-in page cannot
//! interrupt existing streams, the policy engine, Angie or management.
use super::{Children, Runtime, retire};
use std::{
    cell::{Cell, RefCell},
    io::{Read, Write},
    os::unix::{
        fs::{FileTypeExt, MetadataExt},
        net::UnixStream,
    },
    time::{Duration, Instant},
};
use ysnp::{Result, public};

#[derive(Default)]
pub(in super::super) struct Renderer {
    socket: RefCell<Option<public::Socket>>,
    pending: Cell<Option<Instant>>,
    last: Cell<Option<Instant>>,
    delay: Cell<Duration>,
}

impl Renderer {
    fn schedule(&self, now: Instant) {
        let when = self
            .last
            .get()
            .map_or(now, |last| now.max(last + self.delay.get()));
        self.pending.set(Some(when));
    }

    fn attempting(&self, now: Instant) {
        let delay = match self.last.replace(Some(now)) {
            Some(last) if now.duration_since(last) < Duration::from_secs(120) => {
                (self.delay.get() * 2).min(Duration::from_secs(60))
            }
            _ => Duration::from_secs(5),
        };
        self.delay.set(delay);
        self.pending.set(None);
    }

    pub(in super::super) fn lost(&self) {
        self.socket.take();
        self.schedule(Instant::now());
        eprintln!("Public stopped. Waiting to replace the isolated renderer.");
    }

    pub(super) fn deadline(&self) -> Option<Instant> {
        self.pending.get()
    }

    pub(super) fn retire(&self, children: &mut Children) -> Result<()> {
        self.pending.set(None);
        if children.public > 0 {
            retire(&mut children.public)?;
        }
        self.socket.take();
        match std::fs::symlink_metadata(public::PRIVATE) {
            Ok(st) if st.file_type().is_socket() && st.uid() == 0 && st.nlink() == 1 => {
                std::fs::remove_file(public::PRIVATE)?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            _ => return Err("invalid private decision listener".into()),
        }
        Ok(())
    }
}

impl Runtime<'_> {
    pub(super) fn start_public(
        &self,
        children: &mut Children,
        control: &mut UnixStream,
    ) -> Result<()> {
        if children.public != 0 || self.public.socket.borrow().is_some() {
            return Err("public renderer already running".into());
        }
        let socket = public::Socket::bind()?;
        // Connections originate here, in the trusted parent. The gateway
        // checks the kernel peer credentials on every newly accepted link.
        let mut channels = Vec::new();
        for _ in 0..ysnp::public_workers()? {
            channels.push(UnixStream::connect(public::PRIVATE)?);
        }
        let spawned = public::spawn(self.dir, &socket.listener, &channels, true);
        drop(channels);
        if let Ok(child) = &spawned {
            children.public = child.id() as i32;
        }
        // Drain this batch even after a failed exec. A new process must
        // never inherit a previous response or an old challenge.
        let mut ready = [0];
        let result = (|| -> Result<()> {
            control.set_read_timeout(Some(Duration::from_secs(30)))?;
            control.write_all(&public::ATTACH.to_be_bytes())?;
            control.read_exact(&mut ready)?;
            control.set_read_timeout(Some(Duration::from_secs(8)))?;
            Ok(())
        })();
        if result.is_err() || !matches!(ready[0], b'P' | b'X') {
            // An indeterminate reply cannot be carried into a later
            // operation on the same socket. Invalidate this generation.
            let _ = control.shutdown(std::net::Shutdown::Both);
            return Err("gateway readiness channel lost".into());
        }
        if ready != [b'P'] || spawned.is_err() {
            if children.public > 0 {
                retire(&mut children.public)?;
            }
            return Err("public renderer did not confirm isolation".into());
        }
        self.public.socket.replace(Some(socket));
        ysnp::logbook::notice(ysnp::logbook::Notice::Public);
        Ok(())
    }

    pub(super) fn recover_public(&self, children: &mut Children) -> Result<()> {
        let now = Instant::now();
        if self.public.deadline().is_none_or(|t| t > now) {
            return Ok(());
        }
        self.public.attempting(now);
        let mut grant = self.grants.borrow_mut();
        let control = grant.as_mut().ok_or("gateway unavailable")?;
        if self.start_public(children, control).is_err() {
            if children.public > 0 {
                retire(&mut children.public)?;
            }
            self.public.schedule(now);
            eprintln!("Public restart failed. Further attempts are rate limited.");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lost_public_restarts_immediately_then_backs_off() {
        let restart = Renderer::default();
        let now = Instant::now();
        restart.schedule(now);
        assert_eq!(restart.deadline(), Some(now));
        let mut t = now;
        for delay in [5, 10, 20, 40, 60, 60] {
            restart.attempting(t);
            assert!(restart.deadline().is_none());
            restart.schedule(t + Duration::from_secs(1));
            t += Duration::from_secs(delay);
            assert_eq!(restart.deadline(), Some(t));
        }
        let after = t + Duration::from_secs(120);
        restart.attempting(after);
        restart.schedule(after);
        assert_eq!(restart.deadline(), Some(after + Duration::from_secs(5)));
    }
}

//! Private console authority. Public asks for a decision before it forwards
//! the request body. Recheck the ticket and policy on the actual operation.
use super::*;
use ysnp::console::{Identity, Proof, State, frame, json, send};
use zeroize::Zeroizing;

pub(super) fn identity(profile: &mut Value, generation: u64) -> Result<Arc<Identity>> {
    let (certificate, key) = if profile["managed"] == true {
        let mut info = profile["tls"].take();
        let (Value::String(cert), Value::String(key)) =
            (info["certificate"].take(), info["key"].take())
        else {
            return Err("missing management TLS identity".into());
        };
        (cert, key)
    } else {
        let identity = rcgen::generate_simple_self_signed(vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
        ])?;
        (identity.cert.pem(), identity.signing_key.serialize_pem())
    };
    let id = Identity {
        generation,
        certificate,
        key,
    };
    let (_, cert) = id.configuration()?;
    std::fs::write("/run/ysnp-management/local.der", &cert)?;
    eprintln!("Local TLS certificate SHA-256 {:x}", Sha256::digest(&cert));
    Ok(Arc::new(id))
}

type Cache = Mutex<Arc<Identity>>;
impl Console {
    // All workers see a new identity and new authorization rules together.
    fn current(&self, cache: &Cache) -> Result<Arc<Identity>> {
        let mut tls = cache.lock().map_err(|_| "identity unavailable")?;
        if PROFILE_DIRTY.swap(false, Ordering::AcqRel) {
            let result = (|| -> Result<()> {
                let mut state = self.access.lock().map_err(|_| "sessions unavailable")?;
                let mut value = self.perform("", Operation::Profile)?;
                if value["managed"] != true {
                    return Err("profile unavailable".into());
                }
                let fresh = identity(
                    &mut value,
                    tls.generation.checked_add(1).ok_or("identity epoch")?,
                )?;
                let mut locks = self.locks.lock().map_err(|_| "lock database unavailable")?;
                if let Some(admin) = &mut state.admin {
                    admin.reload(value, &mut locks)?;
                } else {
                    state.admin = admin::Profile::load(value, &mut locks)?;
                }
                *tls = fresh;
                Ok(())
            })();
            if let Err(e) = result {
                PROFILE_DIRTY.store(true, Ordering::Release);
                return Err(e);
            }
        }
        Ok(tls.clone())
    }
    fn check(&self, proof: &Proof, managed: bool, via_host: bool) -> Result<State> {
        if !managed {
            return Ok(State::Preview);
        }
        if via_host && (proof.forwarded.is_some() || proof.real.is_some()) {
            return Ok(State::Blocked);
        }
        let state = self.access.lock().map_err(|_| "sessions unavailable")?;
        let profile = state
            .admin
            .as_ref()
            .filter(|p| p.managed)
            .ok_or("missing management policy")?;
        profile.admission(proof, state.setup.is_some())
    }
    fn forwarded(
        &self,
        mut req: Request,
        proof: &Proof,
        state: State,
        via_host: bool,
        attachment: &mut Vec<u8>,
    ) -> Result<String> {
        if via_host {
            if req.visitor != Some(proof.peer) {
                return Err("unverified client".into());
            }
            req.forwarded = None;
            req.real_ip = None;
        }
        if req.hostname != proof.hostname
            || req.forwarded != proof.forwarded
            || req.real_ip != proof.real
            || req
                .cookies
                .get(COOKIE)
                .map(String::as_str)
                .unwrap_or_default()
                != proof.ticket
            || req
                .cookies
                .get(CSRF)
                .map(String::as_str)
                .unwrap_or_default()
                != proof.csrf
        {
            return Err("changed request identity".into());
        }
        if let Some(deny) = console::admission(state, &req.path, !req.post, via_host) {
            return Ok(deny);
        }
        if matches!(state, State::Setup | State::Guest) {
            // A login challenge uses its own nonce. Stale or pending login
            // responses can never write the authenticated session cookie.
            req.cookies.remove(COOKIE);
            req.cookies.remove(CSRF);
            if let Some(value) = req.cookies.remove(console::LOGIN_CSRF) {
                req.cookies.insert(CSRF.into(), value);
            }
        }
        self.respond(req, proof.peer, attachment)
    }
}

/// One private stream per Public worker. Channels are inherited at exec and
/// have no filesystem name. Dropping either process closes the pair.
pub(super) fn serve(
    mut link: UnixStream,
    console: Arc<Console>,
    cache: Arc<Cache>,
    managed: bool,
    via_host: bool,
) -> Result<()> {
    let mut admission = None;
    loop {
        let mut tag = [0u8];
        link.read_exact(&mut tag)?;
        match tag[0] {
            b'T' if !via_host => {
                admission = None;
                let mut current = [0; 8];
                link.read_exact(&mut current)?;
                let id = console.current(&cache)?;
                if u64::from_be_bytes(current) == id.generation {
                    send(&mut link, &[])?;
                } else {
                    json(&mut link, id.as_ref())?;
                }
            }
            b'P' => {
                let proof: Proof = serde_json::from_slice(&frame(&mut link, 4 * console::HEAD)?)?;
                let state = console
                    .current(&cache)
                    .and_then(|_| console.check(&proof, managed, via_host))
                    .unwrap_or(State::Blocked);
                admission = Some((proof, state));
                json(&mut link, &state)?;
            }
            b'R' => {
                let (proof, state) = admission.take().ok_or("missing Public admission")?;
                let raw = frame(&mut link, console::HEAD + ysnp::OPERATION_LIMIT)?;
                let mut attachment = Zeroizing::new(Vec::new());
                let mut login = false;
                let reply = request_for(&mut raw.as_slice(), managed)
                    .and_then(|req| {
                        login = sign_in(&req);
                        console.forwarded(req, &proof, state, via_host, &mut attachment)
                    })
                    .unwrap_or_else(|_| {
                        attachment.fill(0);
                        attachment.clear();
                        response("403 Forbidden", "", "")
                    });
                let delayed = login
                    && (reply.starts_with("HTTP/1.1 403 ")
                        || reply.starts_with("HTTP/1.1 401 ")
                        || reply
                            .strip_prefix('\x01')
                            .and_then(|s| serde_json::from_str::<console::Page>(s).ok())
                            .is_some_and(|p| p.failed()));
                let reply = Zeroizing::new(reply);
                link.write_all(if delayed { b"D" } else { b"S" })?;
                send(&mut link, reply.as_bytes())?;
                send(&mut link, &attachment)?;
            }
            _ => return Err("invalid Public frame".into()),
        }
    }
}

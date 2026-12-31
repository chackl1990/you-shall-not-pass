//! Public handles setup and credentials over inherited pairs. Management
//! receives authorized requests directly from Angie over a separate listener.
#[path = "ingress/grants.rs"]
mod grants;
use super::*;
pub(super) use grants::Grants;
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
    grants: Option<Arc<Grants>>,
) -> Result<()> {
    let mut admission = None;
    loop {
        let mut tag = [0u8];
        link.read_exact(&mut tag)?;
        match tag[0] {
            b'T' if grants.is_none() => {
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
                let (via_host, proof): (bool, Proof) =
                    serde_json::from_slice(&frame(&mut link, 4 * console::HEAD)?)?;
                let state = console
                    .current(&cache)
                    .and_then(|_| console.check(&proof, managed, via_host))
                    .unwrap_or(State::Blocked);
                admission = Some((proof, state, via_host));
                json(&mut link, &state)?;
            }
            b'K' if grants.is_some() => {
                let (_, state, _) = admission.take().ok_or("missing session check")?;
                let grant = serde_json::from_slice(&frame(&mut link, 512)?)?;
                let ok = grants.as_ref().is_some_and(|keys| keys.issue(grant, state));
                link.write_all(if ok { b"K" } else { b"X" })?;
            }
            b'R' => {
                let (proof, state, via_host) =
                    admission.take().ok_or("missing Public admission")?;
                let limit = if grants.is_some() {
                    32768
                } else {
                    ysnp::OPERATION_LIMIT
                };
                let raw = frame(&mut link, console::HEAD + limit)?;
                let mut attachment = Zeroizing::new(Vec::new());
                let mut login = false;
                let reply = request_for(&mut raw.as_slice(), managed)
                    .and_then(|req| {
                        if grants.is_some()
                            && (req.visitor != Some(proof.peer)
                                || req.api.is_some()
                                || !console::public_form(state, &req.path, !req.post))
                        {
                            return Err("not an authentication form".into());
                        }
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

// No large request or response crosses Public. Recompute the binding
// from the actual request. Consume the key before reading the rest of the
// body and recheck the session afterwards in case it expired or was revoked.
fn operation(
    stream: &mut UnixStream,
    console: &Console,
    cache: &Cache,
    grants: &Grants,
    attachment: &mut Vec<u8>,
    login: &mut bool,
) -> Result<String> {
    let head = console::Head::read(stream, None)?.ok_or("missing request")?;
    if head.probe.is_some() {
        return Err("unexpected session check".into());
    }
    let key = head.key.as_ref().ok_or("missing grant")?;
    let grant = console::Grant::bind(key, &head.proof, head.via_host, &head.method, &head.path)?;
    let granted = grants.consume(grant)?;
    if console::denial(granted, &head.path, head.read, head.via_host).is_some()
        || console::public_form(granted, &head.path, head.read)
    {
        return Err("invalid scope".into());
    }
    let req = request_for(&mut head.bytes[..head.used].chain(stream), true)?;
    *login = sign_in(&req);
    console.current(cache)?;
    let state = console.check(&head.proof, true, head.via_host)?;
    if granted != state || req.visitor != Some(head.proof.peer) {
        return Err("admission changed".into());
    }
    let reply = console.forwarded(req, &head.proof, state, head.via_host, attachment)?;
    if reply.starts_with('\x01') {
        return Err("sign-in required".into());
    }
    Ok(reply)
}

pub(super) fn listen(
    listener: UnixListener,
    console: Arc<Console>,
    cache: Arc<Cache>,
    grants: Arc<Grants>,
) -> Result<()> {
    let listener = Arc::new(listener);
    // Authenticated API token requests go directly to Management. Use the
    // same private Angie timer as the preview, without passing a request body.
    let (notify, relay) = UnixStream::pair()?;
    super::delay::start(relay)?;
    let failures = Arc::new(ysnp::throttle::FailureReplies::start(notify)?);
    for _ in 0..console::DIRECT {
        let (listener, console, cache, grants, failures) = (
            listener.clone(),
            console.clone(),
            cache.clone(),
            grants.clone(),
            failures.clone(),
        );
        std::thread::Builder::new()
            .name("console-angie".into())
            .spawn(move || {
                for incoming in listener.incoming() {
                    let Ok(mut stream) = incoming else { continue };
                    if !console::angie_peer(&stream)
                        || stream
                            .set_read_timeout(Some(Duration::from_secs(30)))
                            .is_err()
                        || stream
                            .set_write_timeout(Some(Duration::from_secs(30)))
                            .is_err()
                    {
                        continue;
                    }
                    let mut attachment = Zeroizing::new(Vec::new());
                    let mut login = false;
                    let reply = operation(
                        &mut stream,
                        &console,
                        &cache,
                        &grants,
                        &mut attachment,
                        &mut login,
                    )
                    .unwrap_or_else(|_| {
                        attachment.fill(0);
                        attachment.clear();
                        response("403 Forbidden", "", "")
                    });
                    let delayed = login
                        && (reply.starts_with("HTTP/1.1 403 ")
                            || reply.starts_with("HTTP/1.1 401 "));
                    let reply = Zeroizing::new(reply);
                    let mut write = move || {
                        if stream.write_all(reply.as_bytes()).is_ok() {
                            let _ = stream.write_all(&attachment);
                        }
                    };
                    if delayed {
                        failures.defer(write);
                    } else {
                        write();
                    }
                }
            })?;
    }
    Ok(())
}

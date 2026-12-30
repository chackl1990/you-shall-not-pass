use super::*;
use tokio::net::TcpListener;

const REGISTER: &str =
    r#"{"op":"register","domain":"ExAmple.org","token":"test-Proof_123","proof":"answer.value"}"#;
const GET: &str = "GET /.well-known/acme-challenge/test-Proof_123 HTTP/1.1\r\nHost: example.org\r\nX-Gate-Scope: acme\r\nX-Gate-Passthrough: 1\r\nConnection: close\r\n\r\n";

async fn command(state: &Shared, command: &str, port: u16, expected: &str) -> UnixStream {
    let (mut client, server) = UnixStream::pair().unwrap();
    tokio::spawn(control(server, state.clone(), port));
    client
        .write_all(format!("{command}\n").as_bytes())
        .await
        .unwrap();
    let mut response = vec![0; expected.len() + 1];
    client.read_exact(&mut response).await.unwrap();
    assert_eq!(response, format!("{expected}\n").as_bytes());
    client
}

async fn get(state: &Shared, request: &str, expected: u16) -> String {
    let (mut client, server) = UnixStream::pair().unwrap();
    tokio::spawn(http::deliver(server, state.clone()));
    client.write_all(request.as_bytes()).await.unwrap();
    client.shutdown().await.unwrap();
    let mut raw = String::new();
    client.read_to_string(&mut raw).await.unwrap();
    assert!(raw.starts_with(&format!("HTTP/1.1 {expected} ")));
    assert!(raw.contains("Cache-Control: no-store"));
    assert!(!raw.contains("Server:"));
    raw
}

#[tokio::test]
async fn proof_lease_and_passthrough() {
    let state: Shared = Default::default();
    let mut proof = command(&state, REGISTER, 80, "ok").await;
    command(&state, REGISTER, 80, "busy").await;
    command(&state, r#"{"op":"reserve_restart"}"#, 80, "busy").await;
    assert!(
        get(&state, GET, 200)
            .await
            .ends_with("\r\n\r\nanswer.value")
    );
    let head = get(&state, &GET.replace("GET", "HEAD"), 200).await;
    assert!(head.contains("Content-Length: 12") && head.ends_with("\r\n\r\n"));
    get(&state, &GET.replace("example.org", "example.net"), 461).await;
    get(&state, &GET.replace("Proof", "proof"), 461).await;
    assert!(
        state
            .lock()
            .unwrap()
            .lookup("example.org", "test-Proof_123", Instant::now() + TTL)
            .is_none()
    );
    proof.shutdown().await.unwrap();
    assert!(proof.read_u8().await.is_err());
    get(&state, GET, 461).await;
    get(
        &state,
        &GET.replace("Passthrough: 1", "Passthrough: 0"),
        403,
    )
    .await;
}

#[tokio::test]
async fn strict_route_never_forwards_malformed_requests() {
    let state: Shared = Default::default();
    for req in [
        GET.replace("GET", "POST"),
        GET.replace("123", "123?query"),
        GET.replace("123", "123/extra"),
        GET.replace("123", "%31"),
        GET.replace("123", &"a".repeat(257)),
        GET.replace("acme\r", "admin\r"),
        GET.replace("Host:", "Host: fake.org\r\nHost:"),
        GET.replace("example.org", "example.org:443"),
        GET.replace("close", "close\r\nContent-Length: 1"),
        GET.replace("close", "close\r\nX-Gate-Passthrough: 1"),
        GET.replace("close", "close\r\nTransfer-Encoding: chunked"),
        format!("{GET}{GET}"),
        format!("{REGISTER}\n"),
    ] {
        get(&state, &req, 404).await;
    }
    for req in [
        REGISTER.replace("ExAmple.org", "*.example.org"),
        REGISTER.replace("ExAmple.org", "127.0.0.1"),
        REGISTER.replace("123", "123/"),
        REGISTER.replace("answer.value", "foo\\nbar"),
        REGISTER.replace("register", "delete"),
        REGISTER.replace("register\",", "register\",\"unknown\":1,"),
    ] {
        command(&state, &req, 80, "invalid").await;
    }
    assert!(state.lock().unwrap().proofs.is_empty());
}

#[tokio::test]
async fn exclusive_restart_blocks_new_work_until_disconnect() {
    let state: Shared = Default::default();
    let mut reservation = command(&state, r#"{"op":"reserve_restart"}"#, 80, "ok").await;
    for req in [
        REGISTER,
        r#"{"op":"probe","domain":"example.org"}"#,
        r#"{"op":"work"}"#,
        r#"{"op":"reserve_restart"}"#,
    ] {
        command(&state, req, 80, "busy").await;
    }
    reservation.shutdown().await.unwrap();
    assert!(reservation.read_u8().await.is_err());
    let _work = command(&state, r#"{"op":"work"}"#, 80, "ok").await;
    command(&state, r#"{"op":"reserve_restart"}"#, 80, "busy").await;
}

#[tokio::test]
async fn probe_needs_matching_random_proof_and_releases_on_failure() {
    let state: Shared = Default::default();
    for (matched, result) in [(true, "passed"), (false, "failed")] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let registry = state.clone();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = BufReader::new(socket);
            let mut line = String::new();
            socket.read_line(&mut line).await.unwrap();
            let token = line
                .strip_prefix("GET /.well-known/acme-challenge/")
                .unwrap()
                .strip_suffix(" HTTP/1.1\r\n")
                .unwrap();
            let proof = registry
                .lock()
                .unwrap()
                .lookup("example.org", token, Instant::now())
                .unwrap();
            assert_eq!(token.len(), 64);
            assert_eq!(proof.len(), 64);
            assert_ne!(token, proof);
            let reply = if matched { proof } else { "wrong".into() };
            socket
                .get_mut()
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{reply}",
                        reply.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        });
        command(
            &state,
            r#"{"op":"probe","domain":"example.org"}"#,
            port,
            result,
        )
        .await;
        server.await.unwrap();
        let state = state.lock().unwrap();
        assert_eq!(state.workers, 0);
        assert!(state.proofs.is_empty() && !state.probing);
    }
}

#[tokio::test]
async fn control_requires_matching_peer_uid() -> Result<()> {
    let (client, server) = UnixStream::pair()?;
    let uid = unsafe { libc::geteuid() };
    assert!(trusted_peer(&server, uid));
    assert!(!trusted_peer(&server, uid ^ 1));
    assert!(trusted_peer(&client, uid));
    Ok(())
}

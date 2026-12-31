use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::json;

fn scgi(method: &str, path: &str, body: &str, extra: &[(&str, &str)]) -> Vec<u8> {
    let mut fields = format!(
        "CONTENT_LENGTH\0{}\0SCGI\0{}\0GATE_SCOPE\0hosts:12\0GATE_CHECK\0{}\0GATE_IP\0{}\0SCHEME\0https\0METHOD\0{method}\0PATH_INFO\0{path}\0HOST\0app.test:443\0CONTENT_TYPE\0application/x-www-form-urlencoded\0",
        body.len(),
        1,
        0,
        "192.0.2.1"
    );
    for (key, value) in extra {
        fields.push_str(&format!("{key}\0{value}\0"));
    }
    format!("{}:{fields},{body}", fields.len()).into_bytes()
}
fn parse(bytes: &[u8]) -> Option<Request> {
    match request::parse(&mut &bytes[..])? {
        Incoming::Form(request, _) => Some(request),
        Incoming::Reply(_) => None,
    }
}

#[test]
fn login_over_private_channel() -> Result<()> {
    let (mut client, worker) = UnixStream::pair()?;
    let (mut policy, mut channel) = UnixStream::pair()?;
    client.write_all(&scgi(
        "GET",
        "/_access/login",
        "",
        &[("COOKIE", "unrelated=never-forward")],
    ))?;
    let task = std::thread::spawn(move || serve(worker, &mut channel, &Pending::default()).is_ok());
    let mut size = [0; 4];
    policy.read_exact(&mut size)?;
    let mut raw = vec![0; u32::from_be_bytes(size) as usize];
    policy.read_exact(&mut raw)?;
    let msg: V = serde_json::from_slice(&raw)?;
    let csrf = msg["csrf"].as_str().unwrap();
    assert_eq!(csrf.len(), 64);
    assert_eq!(
        msg,
        json!({"op":"login","scope":"hosts:12","peer":"192.0.2.1","submit":"0","csrf":csrf})
    );
    let answer=json!([200,{},{"page":"auth","stage":"login","flags":"e","values":{"title":"Sign in","error":"<unsafe>","form":"a".repeat(104)}}]).to_string();
    policy.write_all(&(answer.len() as u32).to_be_bytes())?;
    policy.write_all(answer.as_bytes())?;
    let mut text = String::new();
    client.read_to_string(&mut text)?;
    assert!(task.join().unwrap());
    assert!(text.contains(&format!(
        "__Host-nrg_access={csrf}; path=/; secure; httponly; samesite=strict"
    )));
    assert!(text.contains(r#"action="/_access/login""#));
    assert!(text.contains(r#"src="/_access/auth.js""#));
    assert!(text.contains("data-secret disabled"));
    assert!(text.contains("&lt;unsafe&gt;") && !text.contains("<unsafe>"));
    Ok(())
}

#[test]
fn csrf_form_and_operation_boundaries() {
    let csrf = "b".repeat(64);
    let cookie = format!("__Host-csrf={csrf}");
    let form = "c".repeat(104);
    let challenge = format!("operation=%2F_gate%2Flogin&_form={form}");
    let headers = [
        ("COOKIE", cookie.as_str()),
        ("CSRF", &csrf),
        ("ORIGIN", "https://app.test"),
    ];
    let request = |body: &str, headers: &[(&str, &str)]| {
        parse(&scgi("POST", "/_gate/challenge", body, headers))
    };
    let good = request(&challenge, &headers).unwrap();
    assert_eq!(good.data["operation"], "/_gate/login");
    for extra in [
        "&operation=x",
        "&username=alice",
        "&_csrf=wrong",
        "&x=%",
        "&password=test",
        "&scope=hosts:3",
        "&check=1",
    ] {
        assert!(request(&format!("{challenge}{extra}"), &headers).is_none());
    }
    for op in [
        "/login",
        "/_gate/setup",
        "/_access/change",
        "/_gate/stream",
        "/_gate/login%00",
    ] {
        assert!(request(&format!("operation={op}&_form={form}"), &headers).is_none());
    }
    assert!(request(&challenge, &headers[..1]).is_none());
    for bad in [
        ("ORIGIN", "https://other.test"),
        ("HAS_QUERY", "?"),
        ("GATE_SCOPE", "hosts:1"),
        ("GATE_CHECK", "1"),
        ("CSRF", "another"),
    ] {
        assert!(request(&challenge, &[headers[0], headers[1], bad]).is_none());
    }
    let sealed=json!({"id":"e".repeat(64),"key":STANDARD.encode([1;44]),"iv":STANDARD.encode([2;12]),"data":STANDARD.encode([3;17])}).to_string();
    let login = |raw: &str| {
        parse(&scgi(
            "POST",
            "/_gate/login",
            &format!("username=alice&_form={form}&_sealed={raw}"),
            &headers,
        ))
    };
    assert!(login(&sealed).is_some());
    assert!(login(&sealed.replacen('{', "{\"id\":\"duplicate\",", 1)).is_none());
    assert!(login(&sealed.replace("data", "secret")).is_none());
}

#[test]
fn wrong_channel_unknown_operations_and_injection_denied() {
    for raw in [b"0:,".as_slice(), b"100000:", b"32769:", b"8:SCGI\x001\0,"] {
        assert!(parse(raw).is_none());
    }
    for path in [
        "/metrics",
        "/login",
        "/_gate/check",
        "/_gate/stream",
        "/_gate/stream.js",
        "/_gate/logout",
        "/_gate/setup",
        "/_gate/../login",
    ] {
        assert!(parse(&scgi("GET", path, "", &[])).is_none());
    }
    let req = parse(&scgi("HEAD", "/_gate/auth.js", "", &[("GATE_BLOCKS", "1")])).unwrap();
    assert_eq!(req.data["op"], "asset");
    let denied = response(&req, &json!([403,{"x-gate-block":"global_block"},null])).unwrap();
    assert!(denied.starts_with("Status: 460\r\n"));
    let ok = response(&req, &json!([200, {}, null])).unwrap();
    assert!(ok.ends_with("\r\n\r\n") && ok.contains("content-type: text/javascript"));
    for headers in [
        json!({"location":"//other.test"}),
        json!({"x-accel-redirect":"/"}),
        json!({"location":"/\r\nUnexpected: 1"}),
    ] {
        assert!(response(&req, &json!([303, headers, null])).is_none());
    }
}

#[test]
fn failed_channel_stops_worker() -> Result<()> {
    let (mut client, worker) = UnixStream::pair()?;
    let (policy, mut channel) = UnixStream::pair()?;
    drop(policy);
    client.write_all(&scgi("GET", "/_gate/login", "", &[]))?;
    assert!(serve(worker, &mut channel, &Pending::default()).is_err());
    let mut text = String::new();
    client.read_to_string(&mut text)?;
    assert!(text.starts_with("Status: 503\r\n") && text.ends_with("\r\n\r\n"));
    Ok(())
}

#[test]
fn delayed_login_reply_with_public_filter() -> Result<()> {
    // The filter applies to every thread. Install it only in a disposable
    // test process, with no delay between starting the queue and filtering.
    const CHILD: &str = "YSNP_TEST_PUBLIC_REPLY";
    const RECEIVED: i32 = 42;
    if std::env::var_os(CHILD).is_none() {
        let status = std::process::Command::new(std::env::current_exe()?)
            .env(CHILD, "1")
            .args(["--exact", "tests::delayed_login_reply_with_public_filter"])
            .status()?;
        assert_eq!(status.code(), Some(RECEIVED));
        return Ok(());
    }

    let (mut client, mut worker) = UnixStream::pair()?;
    client.set_read_timeout(Some(Duration::from_secs(12)))?;
    // SAFETY: this only drops privileges in the test child.
    assert_eq!(
        unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) },
        0
    );
    let (mut timer, link) = UnixStream::pair()?;
    timer.set_read_timeout(Some(Duration::from_secs(2)))?;
    let replies = ysnp::throttle::FailureReplies::start(link)?;
    sandbox()?;

    replies.defer(move || {
        let _ = worker.write_all(b"X");
    });
    let mut byte = [0];
    let delivered = timer.read_exact(&mut byte).is_ok()
        && timer.write_all(&byte).is_ok()
        && client.read_exact(&mut byte).is_ok()
        && byte == *b"X";
    // SAFETY: terminate only this filtered child. Its test harness cannot
    // perform normal teardown under the public worker's syscall policy.
    unsafe { libc::_exit(if delivered { RECEIVED } else { 1 }) }
}

#[test]
fn failed_portal_submission_returns_to_angie_before_reply_lookup() -> Result<()> {
    let pending = Pending::default();
    let id = "a".repeat(32);
    let csrf = "b".repeat(64);
    let form = "c".repeat(104);
    let sealed = json!({"id":"e".repeat(64),"key":STANDARD.encode([1;44]),"iv":STANDARD.encode([2;12]),"data":STANDARD.encode([3;17])});
    let (mut policy, mut link) = UnixStream::pair()?;
    let request = scgi(
        "POST",
        "/_gate/login",
        &format!("username=alice&_form={form}&_sealed={sealed}"),
        &[
            ("GATE_REQUEST_ID", &id),
            ("COOKIE", &format!("__Host-csrf={csrf}")),
            ("CSRF", &csrf),
        ],
    );
    let answer = json!([200,{"retry-after":"3"},{"page":"auth","stage":"login","flags":"ed",
        "values":{"title":"Sign in","error":"Access denied","form":form,"delay":"3"}}]);
    ysnp::console::json(&mut policy, &answer)?;
    let (mut client, worker) = UnixStream::pair()?;
    client.write_all(&request)?;
    serve(worker, &mut link, &pending)?;
    let mut first = String::new();
    client.read_to_string(&mut first)?;
    assert!(first.starts_with("Status: 470\r\n") && first.ends_with("\r\n\r\n"));
    assert!(!first.contains("Access denied"));
    drop(policy);

    // The second request contains no credentials and needs no gateway channel.
    for expected in [200, 503] {
        let fields = format!("CONTENT_LENGTH\0{}\0SCGI\0{}\0GATE_REPLY\0{id}\0", 81, 1);
        let (mut client, worker) = UnixStream::pair()?;
        write!(client, "{}:{fields},", fields.len())?;
        serve(worker, &mut link, &pending)?;
        let mut reply = String::new();
        client.read_to_string(&mut reply)?;
        assert!(reply.starts_with(&format!("Status: {expected}\r\n")));
        if expected == 200 {
            assert!(reply.contains("Access denied") && reply.contains("retry-after: 3"));
            assert!(reply.contains(&form) && !reply.contains("_sealed="));
        }
    }
    Ok(())
}

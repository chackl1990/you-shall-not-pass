use super::*;
use std::net::{Shutdown, TcpListener, TcpStream, UdpSocket};
use std::thread;

const GENERATION: &str = "0123456789abcdef0123456789abcdef";
fn config(front: u16, port: u16) -> Value {
    json!({"id":11,"incoming_port":front,"port":port,"target":"127.0.0.1",
           "tcp":true,"udp":true,"stream_tls":false,"connection_limit":112,"client_connection_limit":32})
}
struct Harness {
    control: Control,
    wake: UnixStream,
    upstream: TcpListener,
    port: u16,
    front: u16,
    worker: thread::JoinHandle<bool>,
}
impl Harness {
    fn start() -> Self {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = upstream.local_addr().unwrap().port();
        let front = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let (management, child) = UnixStream::pair().unwrap();
        let (wake, reader) = UnixStream::pair().unwrap();
        let worker = thread::spawn(move || {
            let ctrl = Control::new(reader.into(), child).unwrap();
            Relay::new(ctrl, vec![IpAddr::from([127, 0, 0, 1])])
                .run()
                .is_ok()
        });
        let mut h = Self {
            control: Control::new(wake.try_clone().unwrap().into(), management).unwrap(),
            wake,
            upstream,
            port,
            front,
            worker,
        };
        assert_eq!(h.next(), json!(["config", null]));
        h.control
            .send(json!([[1, 0], 60, false, [config(front, port)]]))
            .unwrap();
        assert_eq!(h.next(), json!(["applied", [1, 0]]));
        h
    }
    fn next(&mut self) -> Value {
        loop {
            let mut line = String::new();
            assert!(self.control.channel.read_line(&mut line).unwrap() > 0);
            let msg: Value = serde_json::from_str(&line).unwrap();
            if msg[0] != "stats" {
                return msg;
            }
        }
    }
    fn tcp(&self) -> TcpStream {
        let c = TcpStream::connect(("127.0.0.1", self.front)).unwrap();
        c.set_read_timeout(Some(TIMEOUT)).unwrap();
        c
    }
    fn accept(&self) -> TcpStream {
        let mut fds = [watch(self.upstream.as_raw_fd(), libc::POLLIN)];
        poll(&mut fds, 2000).unwrap();
        assert_ne!(fds[0].revents, 0);
        let c = self.upstream.accept().unwrap().0;
        c.set_read_timeout(Some(TIMEOUT)).unwrap();
        c
    }
    fn grant(&mut self, proto: &str) -> i64 {
        assert_eq!(
            self.next(),
            json!(["allow", [1, 0], 11, "127.0.0.1", proto])
        );
        self.control.send(json!([[1, 0], GENERATION])).unwrap();
        let msg = self.next();
        assert_eq!(msg[0], "open");
        assert_eq!(msg[4], GENERATION);
        assert_eq!(msg[5], proto);
        msg[1].as_i64().unwrap()
    }
    fn stop(mut self) {
        self.wake.write_all(b".").unwrap();
        assert_eq!(self.next()[0], "config");
        self.control.send(Value::Null).unwrap();
        assert!(self.worker.join().unwrap());
    }
}

#[test]
fn tcp_half_close_and_large_buffers_udp_boundaries_and_shared_revocation() {
    let mut h = Harness::start();
    let mut c = h.tcp();
    let fd1 = h.grant("tcp");
    let mut server = h.accept();
    let payload = vec![42u8; 96000];
    c.write_all(&payload).unwrap();
    c.shutdown(Shutdown::Write).unwrap();
    let mut out = vec![];
    server.read_to_end(&mut out).unwrap();
    assert_eq!(payload, out);
    server.write_all(b"after half-close").unwrap();
    let mut response = [0; 16];
    c.read_exact(&mut response).unwrap();
    assert_eq!(&response, b"after half-close");
    let datagrams = UdpSocket::bind(("127.0.0.1", h.port)).unwrap();
    datagrams.set_read_timeout(Some(TIMEOUT)).unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    sender.connect(("127.0.0.1", h.front)).unwrap();
    sender.set_read_timeout(Some(TIMEOUT)).unwrap();
    let mut packet = vec![0u8; 65535];
    sender.send(b"first").unwrap();
    let fd2 = h.grant("udp");
    let (n, peer) = datagrams.recv_from(&mut packet).unwrap();
    assert_eq!(&packet[..n], b"first");
    for data in [vec![255u8; 45000], vec![], vec![1, 2]] {
        sender.send(&data).unwrap();
        let (n, received_from) = datagrams.recv_from(&mut packet).unwrap();
        assert_eq!(received_from, peer);
        assert_eq!(data, &packet[..n]);
        datagrams.send_to(&data, peer).unwrap();
        let n = sender.recv(&mut packet).unwrap();
        assert_eq!(data, &packet[..n]);
    }
    h.wake.write_all(b".").unwrap();
    assert_eq!(h.next(), json!(["config", [1, 0]]));
    h.control.send(json!([[1, 1]])).unwrap();
    // TCP and UDP share the same IP permission recheck, never an admission.
    assert_eq!(h.next(), json!(["allow", [1, 1], 11, "127.0.0.1", null]));
    h.control
        .send(json!([[1, 1], "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]))
        .unwrap();
    let mut closed = HashSet::new();
    for _ in 0..2 {
        let m = h.next();
        assert_eq!(m[0], "close");
        closed.insert(m[1].as_i64().unwrap());
    }
    assert_eq!(closed, HashSet::from([fd1, fd2]));
    assert_eq!(c.read(&mut response).unwrap(), 0);
    h.stop();
}

#[test]
fn invalid_or_stale_grant_does_not_connect() {
    for stale in [false, true] {
        let mut h = Harness::start();
        let mut c = h.tcp();
        assert_eq!(h.next(), json!(["allow", [1, 0], 11, "127.0.0.1", "tcp"]));
        if stale {
            h.wake.write_all(b".").unwrap();
        }
        let grant = if stale { json!(true) } else { json!("unknown") };
        h.control.send(json!([[1, 0], grant])).unwrap();
        assert_eq!(c.read(&mut [0u8; 1]).unwrap(), 0);
        h.upstream.set_nonblocking(true).unwrap();
        assert_eq!(
            h.upstream.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        if stale {
            assert_eq!(h.next()[0], "config");
            h.control.send(json!([[1, 1]])).unwrap();
            // Synchronize this reload by waiting for a request using its revision.
            let mut c2 = h.tcp();
            assert_eq!(h.next(), json!(["allow", [1, 1], 11, "127.0.0.1", "tcp"]));
            h.control.send(json!([[1, 1], false])).unwrap();
            assert_eq!(c2.read(&mut [0u8; 1]).unwrap(), 0);
        }
        h.stop();
    }
}

#[test]
fn paused_listener_closes_before_acknowledgement() {
    let mut h = Harness::start();
    let mut c = h.tcp();
    let fd = h.grant("tcp");
    let mut server = h.accept();
    h.wake.write_all(b".").unwrap();
    assert_eq!(h.next()[0], "config");
    h.control.send(json!([[2, 0], 60, false, []])).unwrap();
    assert_eq!(h.next(), json!(["close", fd]));
    assert_eq!(h.next(), json!(["applied", [2, 0]]));
    assert_eq!(c.read(&mut [0; 1]).unwrap(), 0);
    assert_eq!(server.read(&mut [0; 1]).unwrap(), 0);
    assert!(TcpStream::connect(("127.0.0.1", h.front)).is_err());
    h.stop();
}
#[test]
fn lost_management_channel_closes_both_ends() {
    let mut h = Harness::start();
    let mut c = h.tcp();
    h.grant("tcp");
    let mut s = h.accept();
    drop(h.control);
    assert!(!h.worker.join().unwrap());
    assert_eq!(c.read(&mut [0; 1]).unwrap(), 0);
    assert_eq!(s.read(&mut [0; 1]).unwrap(), 0);
}

#[test]
fn quotas_group_ipv6_and_mapped_ipv4_and_reserve_spare_slots() {
    let mut route: Route = serde_json::from_value(config(1, 2)).unwrap();
    let mut q = Quotas {
        service: HashMap::from([(11, 0), (12, 0)]),
        reserved: 8,
        ..Default::default()
    };
    route.client_connection_limit = 1;
    let v6 = "2001:db8::1".parse().unwrap();
    q.add(11, v6);
    assert!(!q.available(&route, "2001:db8::2".parse().unwrap(), 1));
    let ip = "127.0.0.1".parse().unwrap();
    assert!(q.available(&route, ip, 379));
    assert!(!q.available(&route, ip, 380));
    q.add(11, ip);
    assert!(!q.available(&route, "::ffff:127.0.0.1".parse().unwrap(), 2));
    q.remove(11, v6);
    q.remove(11, ip);
    assert!(q.client.is_empty() && q.networks.is_empty());
    for _ in 0..FLOWS_PER_NETWORK {
        q.add(12, ip);
    }
    assert!(!q.available(&route, ip, FLOWS_PER_NETWORK));
    assert!(q.available(&route, v6, FLOWS_PER_NETWORK));
    for _ in 0..FLOWS_PER_NETWORK {
        q.remove(12, ip);
    }
    assert!(q.available(&route, ip, 0));
    assert_eq!(q.reserved, 8);
    route.stream_tls = true;
    route.tls_socket = Some("/opt/angie/run/ysnp/tls-0123456789abcdef01234567.sock".into());
    assert!(route.validate().is_ok());
    route.tls_socket = Some("/run/management.sock".into());
    assert!(route.validate().is_err());
}

#[test]
fn periodic_recheck_denies_without_wake_and_emits_status() {
    let mut h = Harness::start();
    h.wake.write_all(b".").unwrap();
    assert_eq!(h.next()[0], "config");
    h.control
        .send(json!([[2, 0], 0.5, true, [config(h.front, h.port)]]))
        .unwrap();
    assert_eq!(h.next(), json!(["applied", [2, 0]]));
    let mut c = h.tcp();
    assert_eq!(h.next(), json!(["allow", [2, 0], 11, "127.0.0.1", "tcp"]));
    h.control.send(json!([[2, 0], true])).unwrap();
    assert_eq!(h.next(), json!(["access", 11, "127.0.0.1", "TCP", 200]));
    let mut s = h.accept();
    c.write_all(b"hello").unwrap();
    let mut data = [0; 5];
    s.read_exact(&mut data).unwrap();
    assert_eq!(&data, b"hello");
    assert_eq!(h.next(), json!(["allow", [2, 0], 11, "127.0.0.1", null]));
    h.control.send(json!([[2, 0], false])).unwrap();
    assert_eq!(h.next(), json!(["access", 11, "127.0.0.1", "TCP", 403]));
    assert_eq!(c.read(&mut data).unwrap(), 0);
    h.stop();
}

#[test]
fn an_overdue_review_closes_flows_and_keeps_listeners_available() {
    let mut h = Harness::start();
    let mut client = h.tcp();
    let fd = h.grant("tcp");
    let _peer = h.accept();
    h.wake.write_all(b".").unwrap();
    assert_eq!(h.next()[0], "config");
    h.control
        .send(json!([[2, 0], 0.1, false, [config(h.front, h.port)]]))
        .unwrap();
    assert_eq!(h.next(), json!(["applied", [2, 0]]));
    assert_eq!(h.next(), json!(["allow", [2, 0], 11, "127.0.0.1", null]));
    std::thread::sleep(Duration::from_millis(150));
    h.control.send(json!([[2, 0], GENERATION])).unwrap();
    assert_eq!(h.next(), json!(["close", fd]));
    assert_eq!(client.read(&mut [0]).unwrap(), 0);
    let _fresh = h.tcp();
    assert_eq!(h.next(), json!(["allow", [2, 0], 11, "127.0.0.1", "tcp"]));
    h.control.send(json!([[2, 0], true])).unwrap();
    let _fresh_peer = h.accept();
    h.stop();
}

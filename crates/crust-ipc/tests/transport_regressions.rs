//! Regression tests for transport-level defects found in the crust-ipc audit.
//! Real sockets only (`UnixStream::pair`, UDS listeners, TLS over TCP loopback).

use std::io::{ErrorKind, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use tempfile::TempDir;

use crust_ipc::{
    DEFAULT_TLS_HANDSHAKE_TIMEOUT, DEFAULT_UDS_HANDSHAKE_TIMEOUT, FLAG_JSON, FLAG_NONE, Frame,
    FrameConn, Handshake, IpcError, TOPIC_EVENT, accept_tls, accept_tls_with_timeout, accept_uds,
    accept_uds_with_timeout, bind_uds_listener, connect_tls, connect_tls_with_timeout, connect_uds,
    connect_uds_with_timeout, tls_client_config_from_ca_pem, tls_server_config_from_pem,
};

/// Upper bound for anything that should complete "immediately" even on a loaded host.
const GENEROUS: Duration = Duration::from_secs(30);

fn is_timeout(err: &IpcError) -> bool {
    matches!(err, IpcError::Io(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut))
}

fn sample_frame() -> Frame {
    Frame {
        topic_id: TOPIC_EVENT,
        flags: FLAG_JSON,
        payload: (0..64u8).collect(),
    }
}

fn wire_bytes(frame: &Frame) -> Vec<u8> {
    let mut wire = Vec::new();
    frame.write_to(&mut wire).unwrap();
    wire
}

/// Poll `recv` like a subscriber loop: retry on timeout, signalling `timed_out` on the first one.
fn poll_until_frame(
    mut recv: impl FnMut() -> Result<Option<Frame>, IpcError>,
    timed_out: &mpsc::Sender<()>,
) -> (Result<Option<Frame>, IpcError>, usize) {
    let mut timeouts = 0;
    loop {
        match recv() {
            Err(e) if is_timeout(&e) => {
                timeouts += 1;
                let _ = timed_out.send(());
            }
            other => return (other, timeouts),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// I2: a read timeout in the middle of a frame must not discard already-consumed bytes.
// ---------------------------------------------------------------------------------------------

fn mid_frame_timeout_roundtrip(split: usize, use_try_recv: bool) {
    let (a, b) = UnixStream::pair().unwrap();
    b.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let mut rx = FrameConn::new(b);
    let frame = sample_frame();
    let wire = wire_bytes(&frame);
    let (first, second) = (wire[..split].to_vec(), wire[split..].to_vec());

    let (timed_out_tx, timed_out_rx) = mpsc::channel();
    let writer = thread::spawn(move || {
        let mut a = a;
        a.write_all(&first).unwrap();
        // Only finish the frame once the reader has actually timed out mid-frame.
        timed_out_rx
            .recv_timeout(GENEROUS)
            .expect("reader never timed out");
        a.write_all(&second).unwrap();
    });

    let (got, timeouts) = poll_until_frame(
        || {
            if use_try_recv {
                rx.try_recv_frame()
            } else {
                rx.recv_frame().map(Some)
            }
        },
        &timed_out_tx,
    );
    writer.join().unwrap();
    assert!(timeouts >= 1, "reader must observe a timeout mid-frame");
    assert_eq!(got.expect("frame must decode after resume"), Some(frame));
}

#[test]
fn try_recv_frame_resumes_after_timeout_inside_payload() {
    mid_frame_timeout_roundtrip(7 + 10, true);
}

#[test]
fn try_recv_frame_resumes_after_timeout_inside_header() {
    mid_frame_timeout_roundtrip(2, true);
}

#[test]
fn recv_frame_resumes_after_timeout_inside_payload() {
    mid_frame_timeout_roundtrip(7 + 10, false);
}

#[test]
fn recv_frame_resumes_after_timeout_inside_header() {
    mid_frame_timeout_roundtrip(5, false);
}

#[test]
fn recv_frame_resumes_after_timeout_between_header_and_payload() {
    mid_frame_timeout_roundtrip(7, false);
}

struct TlsPair {
    server_cfg: std::sync::Arc<rustls::ServerConfig>,
    client_cfg: std::sync::Arc<rustls::ClientConfig>,
    listener: TcpListener,
    addr: String,
}

fn tls_pair() -> TlsPair {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    TlsPair {
        server_cfg: tls_server_config_from_pem(cert_pem.as_bytes(), key_pem.as_bytes()).unwrap(),
        client_cfg: tls_client_config_from_ca_pem(cert_pem.as_bytes()).unwrap(),
        listener,
        addr,
    }
}

#[test]
fn tls_try_recv_frame_resumes_after_timeout_inside_payload() {
    let t = tls_pair();
    let frame = sample_frame();
    let wire = wire_bytes(&frame);
    let (first, second) = (wire[..7 + 10].to_vec(), wire[7 + 10..].to_vec());
    let (timed_out_tx, timed_out_rx) = mpsc::channel();

    let server = thread::spawn(move || {
        let (tcp, _) = t.listener.accept().unwrap();
        let (mut conn, _) = accept_tls(tcp, t.server_cfg, &Handshake::new("srv")).unwrap();
        conn.get_mut().write_all(&first).unwrap();
        conn.get_mut().flush().unwrap();
        timed_out_rx
            .recv_timeout(GENEROUS)
            .expect("client never timed out");
        conn.get_mut().write_all(&second).unwrap();
        conn.get_mut().flush().unwrap();
        // Keep the connection open until the client has read the frame.
        let _ = timed_out_rx.recv_timeout(GENEROUS);
        conn
    });
    let (mut conn, _) = connect_tls_with_timeout(
        &t.addr,
        "localhost",
        t.client_cfg,
        &Handshake::new("cli"),
        // Also bounds the TLS handshake, which is slow on a busy machine.
        Duration::from_secs(1),
    )
    .unwrap();
    let (got, timeouts) = poll_until_frame(|| conn.try_recv_frame(), &timed_out_tx);
    drop(timed_out_tx);
    let _ = server.join();
    assert!(timeouts >= 1, "client must observe a timeout mid-frame");
    assert_eq!(got.expect("frame must decode after resume"), Some(frame));
}

// ---------------------------------------------------------------------------------------------
// I7: over TLS a peer that drops without close_notify at a frame boundary is a clean EOF.
// ---------------------------------------------------------------------------------------------

#[test]
fn tls_peer_dropping_at_frame_boundary_is_clean_eof() {
    let t = tls_pair();
    let server = thread::spawn(move || {
        let (tcp, _) = t.listener.accept().unwrap();
        let (mut conn, _) = accept_tls(tcp, t.server_cfg, &Handshake::new("srv")).unwrap();
        conn.send_frame(&Frame {
            topic_id: TOPIC_EVENT,
            flags: FLAG_NONE,
            payload: b"bye".to_vec(),
        })
        .unwrap();
        // Dropped without close_notify.
    });
    let (mut conn, _) = connect_tls_with_timeout(
        &t.addr,
        "localhost",
        t.client_cfg,
        &Handshake::new("cli"),
        GENEROUS,
    )
    .unwrap();
    assert!(conn.try_recv_frame().unwrap().is_some());
    server.join().unwrap();
    let res = conn.try_recv_frame();
    assert!(matches!(res, Ok(None)), "expected Ok(None), got {res:?}");
}

#[test]
fn tls_peer_dropping_mid_frame_is_still_an_error() {
    let t = tls_pair();
    let server = thread::spawn(move || {
        let (tcp, _) = t.listener.accept().unwrap();
        let (mut conn, _) = accept_tls(tcp, t.server_cfg, &Handshake::new("srv")).unwrap();
        // Two bytes of a length prefix, then drop.
        conn.get_mut().write_all(&[0, 0]).unwrap();
        conn.get_mut().flush().unwrap();
    });
    let (mut conn, _) = connect_tls_with_timeout(
        &t.addr,
        "localhost",
        t.client_cfg,
        &Handshake::new("cli"),
        GENEROUS,
    )
    .unwrap();
    server.join().unwrap();
    let res = conn.try_recv_frame();
    assert!(
        matches!(&res, Err(IpcError::Io(e)) if e.kind() == ErrorKind::UnexpectedEof),
        "truncated frame must stay an UnexpectedEof error, got {res:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// I4: bind_uds_listener must not unlink a live socket or a non-socket file.
// ---------------------------------------------------------------------------------------------

#[test]
fn bind_refuses_to_steal_a_live_listener_socket() {
    let dir = TempDir::new().unwrap();
    let sock = dir.path().join("live.sock");
    let live = bind_uds_listener(&sock).unwrap();
    let err = bind_uds_listener(&sock).expect_err("second bind on a live socket must fail");
    assert!(
        matches!(&err, IpcError::Io(e) if e.kind() == ErrorKind::AddrInUse),
        "expected AddrInUse, got {err:?}"
    );
    // The original listener is still the one reachable at the path.
    let _client = UnixStream::connect(&sock).expect("live listener must stay reachable");
    assert!(live.accept().is_ok());
}

#[test]
fn bind_refuses_to_delete_a_regular_file() {
    let dir = TempDir::new().unwrap();
    let file = dir.path().join("precious.db");
    std::fs::write(&file, b"data").unwrap();
    let err = bind_uds_listener(&file).expect_err("regular file must not be replaced");
    assert!(
        matches!(&err, IpcError::Io(e) if matches!(e.kind(), ErrorKind::AlreadyExists | ErrorKind::InvalidInput)),
        "unexpected error {err:?}"
    );
    assert_eq!(std::fs::read(&file).unwrap(), b"data");
}

#[test]
fn bind_refuses_to_replace_a_symlink() {
    let dir = TempDir::new().unwrap();
    let target = dir.path().join("target.txt");
    std::fs::write(&target, b"data").unwrap();
    let link = dir.path().join("link.sock");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    bind_uds_listener(&link).expect_err("symlink must not be replaced");
    assert_eq!(std::fs::read(&target).unwrap(), b"data");
    assert!(
        std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

/// A SIGKILLed process leaves its socket file behind with nobody listening; dropping a std
/// `UnixListener` (which never unlinks) leaves exactly the same filesystem state.
#[test]
fn bind_reclaims_a_stale_socket_left_by_a_killed_process() {
    let dir = TempDir::new().unwrap();
    let sock = dir.path().join("stale.sock");
    drop(std::os::unix::net::UnixListener::bind(&sock).unwrap());
    assert!(sock.exists(), "dead listener must leave its socket file");

    let listener = bind_uds_listener(&sock).expect("stale socket must be reclaimed");
    let _client = UnixStream::connect(&sock).unwrap();
    assert!(listener.accept().is_ok());
}

// ---------------------------------------------------------------------------------------------
// I6: connect timeouts must also bound connect(2) when the listener's accept queue is full.
// ---------------------------------------------------------------------------------------------

/// Pending connections that fill a never-accepting listener's backlog; fds closed on drop.
struct FullBacklog(Vec<libc::c_int>);

impl Drop for FullBacklog {
    fn drop(&mut self) {
        for fd in &self.0 {
            // SAFETY: each fd was returned by `socket(2)` below and is closed exactly once.
            unsafe { libc::close(*fd) };
        }
    }
}

fn fill_accept_queue(sock: &std::path::Path) -> FullBacklog {
    use std::os::unix::ffi::OsStrExt;
    // SAFETY: sockaddr_un is a plain C struct for which all-zero bytes are a valid value.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as _;
    for (i, b) in sock.as_os_str().as_bytes().iter().enumerate() {
        addr.sun_path[i] = *b as _;
    }
    let mut guard = FullBacklog(Vec::new());
    loop {
        // SAFETY: plain syscalls on a fresh fd and a zero-initialised, NUL-terminated sockaddr_un.
        let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_NONBLOCK, 0) };
        assert!(fd >= 0);
        // SAFETY: `fd` is the socket just created and `addr` outlives the call.
        let rc = unsafe {
            libc::connect(
                fd,
                (&raw const addr).cast(),
                std::mem::size_of::<libc::sockaddr_un>() as _,
            )
        };
        if rc != 0 {
            // SAFETY: `fd` is owned here and not used after closing.
            unsafe { libc::close(fd) };
            return guard; // EAGAIN: queue full
        }
        guard.0.push(fd);
        assert!(guard.0.len() < 100_000, "accept queue never filled");
    }
}

#[test]
fn connect_uds_with_timeout_is_bounded_when_accept_queue_is_full() {
    let dir = TempDir::new().unwrap();
    let sock = dir.path().join("hung.sock");
    let _listener = bind_uds_listener(&sock).unwrap(); // never accepts
    let _backlog = fill_accept_queue(&sock);

    let (tx, rx) = mpsc::channel();
    let path = sock.clone();
    thread::spawn(move || {
        let start = Instant::now();
        let res =
            connect_uds_with_timeout(&path, &Handshake::new("probe"), Duration::from_millis(300));
        let _ = tx.send((res.map(|_| ()), start.elapsed()));
    });
    let (res, took) = rx
        .recv_timeout(Duration::from_secs(20))
        .expect("connect_uds_with_timeout(300ms) blocked on a full accept queue");
    assert!(
        matches!(&res, Err(IpcError::Io(e)) if e.kind() == ErrorKind::TimedOut),
        "expected TimedOut, got {res:?}"
    );
    assert!(took < Duration::from_secs(10), "took {took:?}");
}

#[test]
fn bind_reports_addr_in_use_for_live_listener_with_full_accept_queue() {
    let dir = TempDir::new().unwrap();
    let sock = dir.path().join("hung.sock");
    let _listener = bind_uds_listener(&sock).unwrap();
    let _backlog = fill_accept_queue(&sock);

    let (tx, rx) = mpsc::channel();
    let path = sock.clone();
    thread::spawn(move || {
        let _ = tx.send(bind_uds_listener(&path).map(|_| ()));
    });
    let res = rx
        .recv_timeout(Duration::from_secs(20))
        .expect("bind_uds_listener blocked probing a listener with a full accept queue");
    assert!(
        matches!(&res, Err(IpcError::Io(e)) if e.kind() == ErrorKind::AddrInUse),
        "expected AddrInUse, got {res:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// I3: handshake timeouts bound the WHOLE handshake, not each individual read.
// ---------------------------------------------------------------------------------------------

/// Wire bytes of a valid handshake whose client name is `name_len` bytes long.
fn handshake_wire(name_len: usize) -> Vec<u8> {
    let mut wire = Vec::new();
    Handshake::new("x".repeat(name_len))
        .write_to(&mut wire)
        .unwrap();
    wire
}

/// Write `bytes` one at a time with `gap` between them, stopping when the peer goes away or
/// `stop` is set (a closed peer is not always noticed promptly on loopback).
fn trickle(mut stream: impl Write, bytes: &[u8], gap: Duration, stop: &AtomicBool) {
    for b in bytes {
        if stop.load(Ordering::Relaxed)
            || stream.write_all(&[*b]).is_err()
            || stream.flush().is_err()
        {
            return;
        }
        thread::sleep(gap);
    }
}

const TRICKLE_GAP: Duration = Duration::from_millis(150);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(300);
/// Trickling the whole handshake takes >= 6 s, a deadline-bounded one must finish far sooner.
const HANDSHAKE_BOUND: Duration = Duration::from_secs(3);

fn accept_one(listener: &std::os::unix::net::UnixListener) -> UnixStream {
    loop {
        match listener.accept() {
            Ok((s, _)) => return s,
            Err(e) if e.kind() == ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(5)),
            Err(e) => panic!("accept failed: {e}"),
        }
    }
}

#[test]
fn accept_uds_with_timeout_bounds_whole_handshake_against_trickling_peer() {
    let dir = TempDir::new().unwrap();
    let sock = dir.path().join("s.sock");
    let listener = bind_uds_listener(&sock).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let client = thread::spawn({
        let (sock, stop) = (sock.clone(), Arc::clone(&stop));
        move || {
            trickle(
                UnixStream::connect(sock).unwrap(),
                &handshake_wire(30),
                TRICKLE_GAP,
                &stop,
            )
        }
    });
    let stream = accept_one(&listener);
    let start = Instant::now();
    let res = accept_uds_with_timeout(stream, &Handshake::new("srv"), HANDSHAKE_TIMEOUT);
    let took = start.elapsed();
    stop.store(true, Ordering::Relaxed);
    client.join().unwrap();
    assert!(res.is_err(), "trickled handshake must time out");
    assert!(
        took < HANDSHAKE_BOUND,
        "accept held for {took:?} by a trickling peer"
    );
}

#[test]
fn connect_uds_with_timeout_bounds_whole_handshake_against_trickling_server() {
    let dir = TempDir::new().unwrap();
    let sock = dir.path().join("s.sock");
    let listener = bind_uds_listener(&sock).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let server = thread::spawn({
        let stop = Arc::clone(&stop);
        move || {
            trickle(
                accept_one(&listener),
                &handshake_wire(30),
                TRICKLE_GAP,
                &stop,
            )
        }
    });
    let start = Instant::now();
    let res = connect_uds_with_timeout(&sock, &Handshake::new("cli"), HANDSHAKE_TIMEOUT);
    let took = start.elapsed();
    stop.store(true, Ordering::Relaxed);
    server.join().unwrap();
    assert!(res.is_err(), "trickled handshake must time out");
    assert!(
        took < HANDSHAKE_BOUND,
        "connect held for {took:?} by a trickling server"
    );
}

#[test]
fn accept_tls_with_timeout_bounds_whole_handshake_against_trickling_peer() {
    let t = tls_pair();
    let stop = Arc::new(AtomicBool::new(false));
    let client = thread::spawn({
        let (addr, stop) = (t.addr.clone(), Arc::clone(&stop));
        move || {
            let tcp = std::net::TcpStream::connect(addr).unwrap();
            // A TLS record header announcing a 255-byte handshake message, then a slow drip.
            let mut bytes = vec![0x16, 0x03, 0x01, 0x00, 0xff];
            bytes.extend_from_slice(&[0u8; 60]);
            trickle(tcp, &bytes, TRICKLE_GAP, &stop);
        }
    });
    let (tcp, _) = t.listener.accept().unwrap();
    let start = Instant::now();
    let res = accept_tls_with_timeout(tcp, t.server_cfg, &Handshake::new("srv"), HANDSHAKE_TIMEOUT);
    let took = start.elapsed();
    stop.store(true, Ordering::Relaxed);
    client.join().unwrap();
    assert!(res.is_err(), "trickled TLS handshake must time out");
    assert!(
        took < HANDSHAKE_BOUND,
        "accept_tls held for {took:?} by a trickling peer"
    );
}

#[test]
fn connect_tls_with_timeout_bounds_whole_handshake_against_trickling_server() {
    let t = tls_pair();
    // Real TLS server behind a proxy that drips server->client bytes one at a time.
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = proxy.local_addr().unwrap().to_string();
    let server = thread::spawn(move || {
        let (tcp, _) = t.listener.accept().unwrap();
        let _ = accept_tls(tcp, t.server_cfg, &Handshake::new("srv"));
    });
    let upstream = t.addr.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let proxy_thread = thread::spawn({
        let stop = Arc::clone(&stop);
        move || {
            let (client_side, _) = proxy.accept().unwrap();
            let server_side = std::net::TcpStream::connect(upstream).unwrap();
            let (mut c2s_in, mut c2s_out) = (
                client_side.try_clone().unwrap(),
                server_side.try_clone().unwrap(),
            );
            thread::spawn(move || {
                let _ = std::io::copy(&mut c2s_in, &mut c2s_out);
            });
            let mut s2c_in = server_side;
            let mut buf = [0u8; 1];
            while std::io::Read::read(&mut s2c_in, &mut buf).is_ok_and(|n| n == 1) {
                let mut out = &client_side;
                if stop.load(Ordering::Relaxed) || out.write_all(&buf).is_err() {
                    break;
                }
                thread::sleep(TRICKLE_GAP);
            }
        }
    });
    let start = Instant::now();
    let res = connect_tls_with_timeout(
        &proxy_addr,
        "localhost",
        t.client_cfg,
        &Handshake::new("cli"),
        HANDSHAKE_TIMEOUT,
    );
    let took = start.elapsed();
    assert!(res.is_err(), "trickled TLS handshake must time out");
    assert!(
        took < HANDSHAKE_BOUND,
        "connect_tls held for {took:?} by a trickling server"
    );
    drop(res);
    stop.store(true, Ordering::Relaxed);
    let _ = proxy_thread.join();
    let _ = server.join();
}

// ---------------------------------------------------------------------------------------------
// I5: handshake-only timeouts must not leak into steady-state I/O; explicit caller timeouts do.
// ---------------------------------------------------------------------------------------------

fn serve_handshake_then(
    listener: std::os::unix::net::UnixListener,
    then: impl FnOnce(FrameConn<UnixStream>) + Send + 'static,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let stream = accept_one(&listener);
        let (conn, _) =
            accept_uds_with_timeout(stream, &Handshake::new("srv"), Duration::from_secs(30))
                .unwrap();
        conn.get_ref().set_read_timeout(None).unwrap();
        conn.get_ref().set_write_timeout(None).unwrap();
        then(conn);
    })
}

#[test]
fn connect_uds_leaves_no_timeout_on_the_stream_after_handshake() {
    let dir = TempDir::new().unwrap();
    let sock = dir.path().join("s.sock");
    let server = serve_handshake_then(bind_uds_listener(&sock).unwrap(), |conn| {
        drop(conn);
    });
    let (conn, _) = connect_uds(&sock, &Handshake::new("sub")).unwrap();
    assert_eq!(conn.get_ref().read_timeout().unwrap(), None);
    assert_eq!(conn.get_ref().write_timeout().unwrap(), None);
    server.join().unwrap();
}

/// A long-lived subscriber idles for longer than the 2 s default handshake timeout.
#[test]
fn connect_uds_subscriber_survives_idle_longer_than_handshake_timeout() {
    let dir = TempDir::new().unwrap();
    let sock = dir.path().join("s.sock");
    let server = serve_handshake_then(bind_uds_listener(&sock).unwrap(), |mut conn| {
        thread::sleep(DEFAULT_UDS_HANDSHAKE_TIMEOUT + Duration::from_millis(700));
        conn.send_frame(&Frame {
            topic_id: TOPIC_EVENT,
            flags: FLAG_NONE,
            payload: b"late".to_vec(),
        })
        .unwrap();
    });
    let (mut conn, _) = connect_uds(&sock, &Handshake::new("sub")).unwrap();
    let frame = conn
        .recv_frame()
        .expect("idle subscriber must still receive");
    assert_eq!(frame.payload, b"late");
    server.join().unwrap();
}

/// `send_control_request_with_timeout` relies on this: the explicit timeout also bounds the
/// response read, so a silent server cannot block the caller forever.
#[test]
fn connect_uds_with_timeout_keeps_timeout_as_steady_state_read_bound() {
    let dir = TempDir::new().unwrap();
    let sock = dir.path().join("s.sock");
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let server = serve_handshake_then(bind_uds_listener(&sock).unwrap(), move |conn| {
        let _ = release_rx.recv_timeout(GENEROUS); // silent: never sends a frame
        drop(conn);
    });
    let (mut conn, _) =
        connect_uds_with_timeout(&sock, &Handshake::new("probe"), HANDSHAKE_TIMEOUT).unwrap();
    let start = Instant::now();
    let err = conn.recv_frame().expect_err("silent server must time out");
    let took = start.elapsed();
    assert!(is_timeout(&err), "expected a timeout error, got {err:?}");
    assert!(
        took >= Duration::from_millis(200),
        "returned too early: {took:?}"
    );
    assert!(
        took < Duration::from_secs(10),
        "timeout did not bound the read: {took:?}"
    );
    assert_eq!(
        conn.get_ref().read_timeout().unwrap(),
        Some(HANDSHAKE_TIMEOUT)
    );
    release_tx.send(()).unwrap();
    server.join().unwrap();
}

fn uds_pair_with_client_handshake() -> (UnixStream, thread::JoinHandle<()>) {
    let dir = TempDir::new().unwrap();
    let sock = dir.path().join("s.sock");
    let listener = bind_uds_listener(&sock).unwrap();
    let client = thread::spawn(move || {
        let _keep = dir;
        let (conn, _) =
            connect_uds_with_timeout(&sock, &Handshake::new("cli"), Duration::from_secs(30))
                .unwrap();
        thread::sleep(Duration::from_millis(300));
        drop(conn);
    });
    (accept_one(&listener), client)
}

#[test]
fn accept_uds_removes_the_default_timeouts_it_set_itself() {
    let (stream, client) = uds_pair_with_client_handshake();
    let (conn, _) = accept_uds(stream, &Handshake::new("srv")).unwrap();
    assert_eq!(conn.get_ref().read_timeout().unwrap(), None);
    assert_eq!(conn.get_ref().write_timeout().unwrap(), None);
    client.join().unwrap();
}

#[test]
fn accept_uds_keeps_timeouts_the_caller_set_before_accepting() {
    let (stream, client) = uds_pair_with_client_handshake();
    stream
        .set_read_timeout(Some(Duration::from_secs(7)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(9)))
        .unwrap();
    let (conn, _) = accept_uds(stream, &Handshake::new("srv")).unwrap();
    assert_eq!(
        conn.get_ref().read_timeout().unwrap(),
        Some(Duration::from_secs(7))
    );
    assert_eq!(
        conn.get_ref().write_timeout().unwrap(),
        Some(Duration::from_secs(9))
    );
    client.join().unwrap();
}

#[test]
fn accept_uds_with_timeout_keeps_its_timeout_as_steady_state() {
    let (stream, client) = uds_pair_with_client_handshake();
    let (conn, _) =
        accept_uds_with_timeout(stream, &Handshake::new("srv"), Duration::from_secs(11)).unwrap();
    assert_eq!(
        conn.get_ref().read_timeout().unwrap(),
        Some(Duration::from_secs(11))
    );
    assert_eq!(
        conn.get_ref().write_timeout().unwrap(),
        Some(Duration::from_secs(11))
    );
    client.join().unwrap();
}

fn serve_tls_handshake_then(
    t: TlsPair,
    then: impl FnOnce(FrameConn<rustls::StreamOwned<rustls::ServerConnection, std::net::TcpStream>>)
    + Send
    + 'static,
) -> (
    String,
    std::sync::Arc<rustls::ClientConfig>,
    thread::JoinHandle<()>,
) {
    let addr = t.addr;
    let client_cfg = t.client_cfg;
    let server_cfg = t.server_cfg;
    let listener = t.listener;
    let server = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let (conn, _) = accept_tls_with_timeout(
            tcp,
            server_cfg,
            &Handshake::new("srv"),
            Duration::from_secs(30),
        )
        .unwrap();
        conn.get_ref().sock.set_read_timeout(None).unwrap();
        conn.get_ref().sock.set_write_timeout(None).unwrap();
        then(conn);
    });
    (addr, client_cfg, server)
}

/// A long-lived TLS subscriber idles for longer than the 5 s default handshake timeout.
#[test]
fn connect_tls_subscriber_survives_idle_longer_than_handshake_timeout() {
    let (addr, client_cfg, server) = serve_tls_handshake_then(tls_pair(), |mut conn| {
        thread::sleep(DEFAULT_TLS_HANDSHAKE_TIMEOUT + Duration::from_secs(1));
        conn.send_frame(&Frame {
            topic_id: TOPIC_EVENT,
            flags: FLAG_NONE,
            payload: b"late-tls".to_vec(),
        })
        .unwrap();
    });
    let (mut conn, _) =
        connect_tls(&addr, "localhost", client_cfg, &Handshake::new("sub")).unwrap();
    let frame = conn
        .recv_frame()
        .expect("idle TLS subscriber must still receive");
    assert_eq!(frame.payload, b"late-tls");
    server.join().unwrap();
}

/// An accepted TLS server connection idles for longer than the 5 s default handshake timeout.
#[test]
fn accept_tls_survives_idle_longer_than_handshake_timeout() {
    let t = tls_pair();
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let addr = t.addr.clone();
    let client_cfg = Arc::clone(&t.client_cfg);
    let client = thread::spawn(move || {
        let (mut conn, _) =
            connect_tls(&addr, "localhost", client_cfg, &Handshake::new("cli")).unwrap();
        thread::sleep(DEFAULT_TLS_HANDSHAKE_TIMEOUT + Duration::from_secs(1));
        conn.send_frame(&Frame {
            topic_id: TOPIC_EVENT,
            flags: FLAG_NONE,
            payload: b"late-from-client".to_vec(),
        })
        .unwrap();
        let _ = done_rx.recv_timeout(GENEROUS);
    });
    let (tcp, _) = t.listener.accept().unwrap();
    let (mut conn, _) = accept_tls(tcp, t.server_cfg, &Handshake::new("srv")).unwrap();
    let frame = conn
        .recv_frame()
        .expect("idle accept_tls must still receive");
    assert_eq!(frame.payload, b"late-from-client");
    done_tx.send(()).unwrap();
    client.join().unwrap();
}

/// Explicit `connect_tls_with_timeout` keeps its timeout as the steady-state read/write bound.
#[test]
fn connect_tls_with_timeout_keeps_timeout_as_steady_state_read_bound() {
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let (addr, client_cfg, server) = serve_tls_handshake_then(tls_pair(), move |conn| {
        let _ = release_rx.recv_timeout(GENEROUS); // silent: never sends a frame
        drop(conn);
    });
    let (mut conn, _) = connect_tls_with_timeout(
        &addr,
        "localhost",
        client_cfg,
        &Handshake::new("probe"),
        HANDSHAKE_TIMEOUT,
    )
    .unwrap();
    let start = Instant::now();
    let err = conn.recv_frame().expect_err("silent server must time out");
    let took = start.elapsed();
    assert!(is_timeout(&err), "expected a timeout error, got {err:?}");
    assert!(
        took >= Duration::from_millis(200),
        "returned too early: {took:?}"
    );
    assert!(
        took < HANDSHAKE_BOUND,
        "timeout did not bound the read: {took:?}"
    );
    assert_eq!(
        conn.get_ref().sock.read_timeout().unwrap(),
        Some(HANDSHAKE_TIMEOUT)
    );
    release_tx.send(()).unwrap();
    server.join().unwrap();
}

// ---------------------------------------------------------------------------------------------
// #44: reading a large frame in small chunks must be linear, not re-zero the tail per read.
// ---------------------------------------------------------------------------------------------

struct Chunked {
    data: std::io::Cursor<Vec<u8>>,
    max: usize,
}

impl std::io::Read for Chunked {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = buf.len().min(self.max);
        self.data.read(&mut buf[..n])
    }
}

impl Write for Chunked {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn large_frame_read_in_small_chunks_is_linear() {
    let frame = Frame {
        topic_id: TOPIC_EVENT,
        flags: FLAG_NONE,
        payload: (0..16 * 1024 * 1024).map(|i| i as u8).collect(),
    };
    let mut conn = FrameConn::new(Chunked {
        data: std::io::Cursor::new(wire_bytes(&frame)),
        max: 16 * 1024,
    });
    let start = Instant::now();
    let got = conn.recv_frame().unwrap();
    let took = start.elapsed();
    assert!(got.payload == frame.payload, "payload corrupted");
    eprintln!("16 MiB frame read in 16 KiB chunks: {took:?}");
    // Timing only means something in an optimized build. Linear is ~15 ms, quadratic 550+ ms; the
    // bound leaves headroom for a loaded CI host.
    if !cfg!(debug_assertions) {
        assert!(
            took < Duration::from_millis(200),
            "quadratic read: {took:?}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// #44: PEM parsing behavior, pinned across the rustls-pemfile -> rustls PEM API swap.
// ---------------------------------------------------------------------------------------------

fn tls_err(res: Result<Arc<rustls::ServerConfig>, IpcError>) -> String {
    match res {
        Err(IpcError::TlsConfig(msg)) => msg,
        Err(other) => panic!("expected TlsConfig error, got {other:?}"),
        Ok(_) => panic!("expected an error"),
    }
}

fn rcgen_pair() -> (String, String) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    (cert.cert.pem(), cert.key_pair.serialize_pem())
}

#[test]
fn pem_rcgen_pair_builds_server_config() {
    let (cert, key) = rcgen_pair();
    tls_server_config_from_pem(cert.as_bytes(), key.as_bytes()).unwrap();
}

#[test]
fn pem_cert_without_certificates_is_rejected() {
    let (_, key) = rcgen_pair();
    let msg = tls_err(tls_server_config_from_pem(
        b"not pem at all",
        key.as_bytes(),
    ));
    assert!(msg.contains("contained no certificates"), "{msg}");
}

#[test]
fn pem_key_missing_is_rejected() {
    let (cert, _) = rcgen_pair();
    let msg = tls_err(tls_server_config_from_pem(cert.as_bytes(), cert.as_bytes()));
    assert!(msg.contains("contained no private key"), "{msg}");
}

#[test]
fn pem_garbage_base64_is_rejected() {
    let (_, key) = rcgen_pair();
    let bad = "-----BEGIN CERTIFICATE-----\n!!!not base64!!!\n-----END CERTIFICATE-----\n";
    let msg = tls_err(tls_server_config_from_pem(bad.as_bytes(), key.as_bytes()));
    assert!(
        msg.contains("failed to parse server certificate PEM"),
        "{msg}"
    );
}

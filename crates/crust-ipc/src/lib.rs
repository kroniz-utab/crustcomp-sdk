#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Dual-plane versioned IPC primitives (`UDS`, `mmap shm://` ringbuffer, and `TLS` framing).

mod error;
mod protocol;
mod shm;
mod transport;

pub use error::IpcError;
pub use protocol::{
    FLAG_ERROR, FLAG_JSON, FLAG_NONE, Frame, Handshake, IPC_MAGIC, IPC_PROTO_MAJOR,
    IPC_PROTO_MINOR, MAX_FRAME_PAYLOAD_LEN, TOPIC_CONTROL_REQ, TOPIC_CONTROL_RESP, TOPIC_EVENT,
    TOPIC_HEARTBEAT, TOPIC_WAVEFORM,
};
pub use shm::{ReadOutcome, ShmRingReader, ShmRingWriter, parse_shm_uri, resolve_shm_uri};
pub use transport::{
    DEFAULT_TLS_HANDSHAKE_TIMEOUT, DEFAULT_UDS_HANDSHAKE_TIMEOUT, FrameConn, accept_tls,
    accept_tls_with_timeout, accept_uds, accept_uds_with_timeout, bind_uds_listener, connect_tls,
    connect_tls_with_timeout, connect_uds, connect_uds_with_timeout, tls_client_config_from_ca_pem,
    tls_client_config_mtls, tls_server_config_from_pem, tls_server_config_mtls,
    verify_uds_peer_cred,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::ErrorKind;
    use std::net::TcpListener;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};
    use tempfile::TempDir;

    #[test]
    fn uds_handshake_major_mismatch_fails_fast_and_minor_mismatch_succeeds() {
        let dir = TempDir::new().expect("tempdir");
        let sock_path = dir.path().join("ipc.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind uds");

        let server = thread::spawn(move || {
            let (stream1, _) = listener.accept().expect("accept 1");
            let res1 = accept_uds(stream1, &Handshake::new("server"));
            assert!(
                matches!(
                    res1,
                    Err(IpcError::IncompatibleProtocol {
                        expected_major: 1,
                        found_major: 2,
                        ..
                    })
                ),
                "expected IncompatibleProtocol on major mismatch, got {res1:?}"
            );

            let (stream2, _) = listener.accept().expect("accept 2");
            let (mut conn2, peer2) =
                accept_uds(stream2, &Handshake::new("server")).expect("accept minor diff");
            assert_eq!(peer2.proto_major, 1);
            assert_eq!(peer2.proto_minor, 3);
            let frame = conn2.recv_frame().expect("recv frame");
            assert_eq!(frame.topic_id, TOPIC_WAVEFORM);
            assert_eq!(frame.payload, b"mseed-bytes");
        });

        let err = connect_uds(&sock_path, &Handshake::with_version(2, 0, "bad-client"));
        assert!(
            matches!(
                err,
                Err(IpcError::IncompatibleProtocol {
                    expected_major: 2,
                    found_major: 1,
                    ..
                })
            ),
            "client should fail fast on major mismatch, got {err:?}"
        );

        let (mut conn, peer) =
            connect_uds(&sock_path, &Handshake::with_version(1, 3, "good-client"))
                .expect("minor diff should succeed");
        assert_eq!(peer.client_name, "server");
        conn.send_frame(&Frame {
            topic_id: TOPIC_WAVEFORM,
            flags: FLAG_NONE,
            payload: b"mseed-bytes".to_vec(),
        })
        .expect("send frame");

        server.join().expect("server thread");
    }

    #[test]
    fn tls_loopback_uses_same_frame_conn_abstraction() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("generate self-signed cert");
        let cert_pem = cert.cert.pem();
        let key_pem = cert.key_pair.serialize_pem();

        let server_cfg = tls_server_config_from_pem(cert_pem.as_bytes(), key_pem.as_bytes())
            .expect("server tls config");
        let client_cfg =
            tls_client_config_from_ca_pem(cert_pem.as_bytes()).expect("client tls config");

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind tcp");
        let addr = listener.local_addr().expect("local addr").to_string();

        let server = thread::spawn(move || {
            let (tcp, _) = listener.accept().expect("accept tcp");
            let (mut conn, peer) =
                accept_tls(tcp, server_cfg, &Handshake::new("tls-server")).expect("accept tls");
            assert_eq!(peer.client_name, "tls-client");
            let frame = conn.recv_frame().expect("recv tls frame");
            assert_eq!(frame.topic_id, TOPIC_EVENT);
            assert_eq!(frame.payload, b"pick-event");
            conn.send_frame(&Frame {
                topic_id: TOPIC_CONTROL_RESP,
                flags: FLAG_JSON,
                payload: br#"{"ok":true}"#.to_vec(),
            })
            .expect("send tls reply");
        });

        let (mut conn, peer) = connect_tls(
            &addr,
            "localhost",
            client_cfg,
            &Handshake::new("tls-client"),
        )
        .expect("connect tls");
        assert_eq!(peer.client_name, "tls-server");
        conn.send_frame(&Frame {
            topic_id: TOPIC_EVENT,
            flags: FLAG_NONE,
            payload: b"pick-event".to_vec(),
        })
        .expect("send tls frame");
        let reply = conn.recv_frame().expect("recv tls reply");
        assert_eq!(reply.topic_id, TOPIC_CONTROL_RESP);
        assert_eq!(reply.payload, br#"{"ok":true}"#);

        server.join().expect("server join");
    }

    #[test]
    fn shm_ring_lock_free_read_and_overrun_gap_detection() {
        let dir = TempDir::new().expect("tempdir");
        let shm_path = dir.path().join("waveforms.shm");
        let uri = format!("shm://{}", shm_path.display());
        assert_eq!(parse_shm_uri(&uri).expect("parse shm uri"), shm_path);

        let mut writer = ShmRingWriter::create(&shm_path, 4, 256).expect("create shm ring");
        let mut reader = ShmRingReader::open(&shm_path).expect("open shm reader");

        assert_eq!(reader.try_read().expect("empty read"), ReadOutcome::Empty);

        writer
            .write_frame(&Frame {
                topic_id: TOPIC_WAVEFORM,
                flags: FLAG_NONE,
                payload: b"pkt-0".to_vec(),
            })
            .expect("write 0");
        writer
            .write_frame(&Frame {
                topic_id: TOPIC_WAVEFORM,
                flags: FLAG_NONE,
                payload: b"pkt-1".to_vec(),
            })
            .expect("write 1");

        match reader.try_read().expect("read 0") {
            ReadOutcome::Frame(f) => assert_eq!(f.payload, b"pkt-0"),
            other => panic!("expected frame 0, got {other:?}"),
        }
        match reader.try_read().expect("read 1") {
            ReadOutcome::Frame(f) => assert_eq!(f.payload, b"pkt-1"),
            other => panic!("expected frame 1, got {other:?}"),
        }
        assert_eq!(reader.try_read().expect("empty"), ReadOutcome::Empty);

        // Overrun the 4-slot ring without reading (writes 2..10, keeping 6..10 in 4 slots)
        for i in 2..10u32 {
            writer
                .write_frame(&Frame {
                    topic_id: TOPIC_WAVEFORM,
                    flags: FLAG_NONE,
                    payload: format!("pkt-{i}").into_bytes(),
                })
                .expect("write overrun");
        }

        match reader.try_read().expect("overrun check") {
            ReadOutcome::OverrunGap { missed } => assert_eq!(missed, 4),
            other => panic!("expected OverrunGap, got {other:?}"),
        }

        // Next 4 reads recover frames 6..10 cleanly
        for i in 6..10u32 {
            match reader.try_read().expect("read recovered") {
                ReadOutcome::Frame(f) => assert_eq!(f.payload, format!("pkt-{i}").as_bytes()),
                other => panic!("expected pkt-{i}, got {other:?}"),
            }
        }
        assert_eq!(reader.try_read().expect("caught up"), ReadOutcome::Empty);
    }

    #[test]
    fn shm_concurrent_reader_survives_writer_recreate_without_sigbus() {
        let dir = TempDir::new().expect("tempdir");
        let shm_path = dir.path().join("restart.shm");

        let mut writer = ShmRingWriter::create(&shm_path, 8, 256).expect("create initial");
        for i in 0..5u32 {
            writer
                .write_frame(&Frame {
                    topic_id: TOPIC_WAVEFORM,
                    flags: FLAG_NONE,
                    payload: format!("old-{i}").into_bytes(),
                })
                .expect("write old");
        }

        let mut old_reader = ShmRingReader::open(&shm_path).expect("open old reader");
        match old_reader.try_read().expect("read old-0") {
            ReadOutcome::Frame(f) => assert_eq!(f.payload, b"old-0"),
            other => panic!("expected old-0, got {other:?}"),
        }

        let done = Arc::new(AtomicBool::new(false));
        let done_reader = Arc::clone(&done);
        let opener_path = shm_path.clone();

        // Concurrently reopen and poll the path while the writer recreates it repeatedly.
        let opener = thread::spawn(move || {
            while !done_reader.load(Ordering::Acquire) {
                let mut reader = ShmRingReader::open(&opener_path).expect("concurrent open");
                let _ = reader.try_read().expect("concurrent try_read");
            }
        });

        // Recreate writer in-place via atomic rename while `old_reader` and `opener` are active.
        for generation in 0..5u32 {
            let mut new_writer =
                ShmRingWriter::create(&shm_path, 8, 256).expect("recreate shm ring");
            new_writer
                .write_frame(&Frame {
                    topic_id: TOPIC_WAVEFORM,
                    flags: FLAG_NONE,
                    payload: format!("gen-{generation}-pkt-0").into_bytes(),
                })
                .expect("write new");
            drop(writer);
            writer = new_writer;
        }

        done.store(true, Ordering::Release);
        opener.join().expect("opener thread");

        // Old reader keeps mapping the previous inode cleanly without SIGBUS.
        for i in 1..5u32 {
            match old_reader.try_read().expect("read remaining old") {
                ReadOutcome::Frame(f) => assert_eq!(f.payload, format!("old-{i}").as_bytes()),
                other => panic!("expected old-{i}, got {other:?}"),
            }
        }
        // Once drained, the old reader follows the latest generation instead of stalling.
        assert_eq!(
            old_reader.try_read().expect("restart gap"),
            ReadOutcome::OverrunGap { missed: 0 }
        );
        match old_reader.try_read().expect("read latest via old reader") {
            ReadOutcome::Frame(f) => assert_eq!(f.payload, b"gen-4-pkt-0"),
            other => panic!("expected gen-4-pkt-0, got {other:?}"),
        }
        assert_eq!(
            old_reader.try_read().expect("old reader caught up"),
            ReadOutcome::Empty
        );

        // Fresh reader attaches to the latest generation cleanly.
        let mut latest_reader = ShmRingReader::open(&shm_path).expect("open latest");
        match latest_reader.try_read().expect("read latest") {
            ReadOutcome::Frame(f) => assert_eq!(f.payload, b"gen-4-pkt-0"),
            other => panic!("expected gen-4-pkt-0, got {other:?}"),
        }
    }

    #[test]
    fn shm_open_and_create_reject_overflowed_header_geometry() {
        let dir = TempDir::new().expect("tempdir");
        let shm_path = dir.path().join("overflow.shm");

        let mut header = [0u8; 64];
        header[0..4].copy_from_slice(b"CSHM");
        header[4..8].copy_from_slice(&1u32.to_le_bytes());
        header[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        header[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        fs::write(&shm_path, header).expect("write corrupt header");

        let err = match ShmRingReader::open(&shm_path) {
            Ok(_) => panic!("overflowed SHM header must be rejected"),
            Err(err) => err,
        };
        assert!(
            matches!(err, IpcError::CorruptShm { .. }),
            "expected CorruptShm on overflowed header, got {err:?}"
        );

        let create_err = match ShmRingWriter::create(&shm_path, u32::MAX, u32::MAX) {
            Ok(_) => panic!("overflowed SHM geometry in create must be rejected"),
            Err(err) => err,
        };
        assert!(
            matches!(create_err, IpcError::CorruptShm { .. }),
            "expected CorruptShm on overflowed create geometry, got {create_err:?}"
        );
    }

    #[test]
    fn uds_frozen_peer_times_out_before_handshake_completes() {
        let dir = TempDir::new().expect("tempdir");
        let sock_path = dir.path().join("frozen.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind uds");

        // 1. Frozen server accepts connection and neither reads nor writes.
        let (hold_tx, hold_rx) = std::sync::mpsc::channel();
        let server = thread::spawn(move || {
            let (frozen_stream, _) = listener.accept().expect("accept frozen");
            let _ = hold_rx.recv();
            drop(frozen_stream);

            // 2. Frozen client connects and never writes a handshake; server accept must time out.
            let (client_stream, _) = listener.accept().expect("accept 2");
            let started = Instant::now();
            let res = accept_uds_with_timeout(
                client_stream,
                &Handshake::new("server"),
                Duration::from_millis(80),
            );
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "server accept_uds_with_timeout took too long"
            );
            let err = res.expect_err("frozen client must time out");
            assert!(
                matches!(
                    err,
                    IpcError::Io(ref io_err)
                        if matches!(io_err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
                ),
                "expected timeout Io error on server side, got {err:?}"
            );

            // 3. Default connect_uds / accept_uds only guard the handshake: no timeout afterwards.
            let (stream3, _) = listener.accept().expect("accept 3");
            let (conn3, _) = accept_uds(stream3, &Handshake::new("server")).expect("accept 3");
            assert_eq!(conn3.get_ref().read_timeout().expect("read_timeout"), None);
            assert_eq!(
                conn3.get_ref().write_timeout().expect("write_timeout"),
                None
            );
        });

        let started = Instant::now();
        let client_err = connect_uds_with_timeout(
            &sock_path,
            &Handshake::new("caller"),
            Duration::from_millis(80),
        )
        .expect_err("frozen server must time out");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "connect_uds_with_timeout took too long"
        );
        assert!(
            matches!(
                client_err,
                IpcError::Io(ref io_err)
                    if matches!(io_err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
            ),
            "expected timeout Io error on client side, got {client_err:?}"
        );
        let _ = hold_tx.send(());

        // Frozen client for step 2.
        let frozen_client = UnixStream::connect(&sock_path).expect("connect frozen client");
        thread::sleep(Duration::from_millis(200));
        drop(frozen_client);

        // Normal connection for step 3.
        let (conn, _) = connect_uds(&sock_path, &Handshake::new("client")).expect("connect 3");
        assert_eq!(conn.get_ref().read_timeout().expect("read_timeout"), None);
        assert_eq!(conn.get_ref().write_timeout().expect("write_timeout"), None);

        server.join().expect("server join");
    }

    fn generate_ca(cn: &str) -> (rcgen::Certificate, rcgen::KeyPair) {
        let mut params = rcgen::CertificateParams::new(Vec::new()).expect("ca params");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        let key_pair = rcgen::KeyPair::generate().expect("ca key");
        let cert = params.self_signed(&key_pair).expect("self-sign ca");
        (cert, key_pair)
    }

    fn generate_leaf(
        sans: Vec<String>,
        cn: &str,
        eku: rcgen::ExtendedKeyUsagePurpose,
        ca_cert: &rcgen::Certificate,
        ca_key: &rcgen::KeyPair,
    ) -> (String, String) {
        let mut params = rcgen::CertificateParams::new(sans).expect("leaf params");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        params.extended_key_usages = vec![eku];
        let key_pair = rcgen::KeyPair::generate().expect("leaf key");
        let cert = params
            .signed_by(&key_pair, ca_cert, ca_key)
            .expect("sign leaf");
        (cert.pem(), key_pair.serialize_pem())
    }

    #[test]
    fn mtls_accepts_trusted_client_and_rejects_untrusted_or_missing_client_cert() {
        let (ca_cert, ca_key) = generate_ca("crustcomp-test-ca");
        let ca_pem = ca_cert.pem();

        let (server_cert_pem, server_key_pem) = generate_leaf(
            vec!["localhost".to_string()],
            "crustcomp-server",
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
            &ca_cert,
            &ca_key,
        );
        let (trusted_client_cert_pem, trusted_client_key_pem) = generate_leaf(
            vec!["client.crustcomp.local".to_string()],
            "trusted-client",
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            &ca_cert,
            &ca_key,
        );

        let (rogue_ca_cert, rogue_ca_key) = generate_ca("rogue-ca");
        let (untrusted_client_cert_pem, untrusted_client_key_pem) = generate_leaf(
            vec!["rogue.local".to_string()],
            "rogue-client",
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            &rogue_ca_cert,
            &rogue_ca_key,
        );

        let server_cfg = tls_server_config_mtls(
            server_cert_pem.as_bytes(),
            server_key_pem.as_bytes(),
            ca_pem.as_bytes(),
        )
        .expect("mtls server config");

        let trusted_client_cfg = tls_client_config_mtls(
            ca_pem.as_bytes(),
            trusted_client_cert_pem.as_bytes(),
            trusted_client_key_pem.as_bytes(),
        )
        .expect("trusted mtls client config");

        let untrusted_client_cfg = tls_client_config_mtls(
            ca_pem.as_bytes(),
            untrusted_client_cert_pem.as_bytes(),
            untrusted_client_key_pem.as_bytes(),
        )
        .expect("untrusted mtls client config");

        let no_cert_client_cfg =
            tls_client_config_from_ca_pem(ca_pem.as_bytes()).expect("no-cert client config");

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind tcp");
        let addr = listener.local_addr().expect("local addr").to_string();

        let server = thread::spawn(move || {
            // 1. Trusted mTLS client succeeds.
            let (tcp1, _) = listener.accept().expect("accept 1");
            let (mut conn1, peer1) = accept_tls(
                tcp1,
                Arc::clone(&server_cfg),
                &Handshake::new("mtls-server"),
            )
            .expect("trusted mtls client should succeed");
            assert_eq!(peer1.client_name, "trusted-mtls-client");
            let frame = conn1.recv_frame().expect("recv mtls frame");
            assert_eq!(frame.payload, b"mtls-ping");
            conn1
                .send_frame(&Frame {
                    topic_id: TOPIC_CONTROL_RESP,
                    flags: FLAG_JSON,
                    payload: br#"{"mtls":true}"#.to_vec(),
                })
                .expect("send mtls reply");

            // 2. Untrusted client certificate is rejected.
            let (tcp2, _) = listener.accept().expect("accept 2");
            let res2 = accept_tls(
                tcp2,
                Arc::clone(&server_cfg),
                &Handshake::new("mtls-server"),
            );
            assert!(res2.is_err(), "untrusted client cert must be rejected");

            // 3. Client without client certificate is rejected.
            let (tcp3, _) = listener.accept().expect("accept 3");
            let res3 = accept_tls(tcp3, server_cfg, &Handshake::new("mtls-server"));
            assert!(res3.is_err(), "missing client cert must be rejected");
        });

        let (mut conn, peer) = connect_tls(
            &addr,
            "localhost",
            trusted_client_cfg,
            &Handshake::new("trusted-mtls-client"),
        )
        .expect("trusted mtls connect");
        assert_eq!(peer.client_name, "mtls-server");
        conn.send_frame(&Frame {
            topic_id: TOPIC_EVENT,
            flags: FLAG_NONE,
            payload: b"mtls-ping".to_vec(),
        })
        .expect("send mtls ping");
        let reply = conn.recv_frame().expect("recv mtls reply");
        assert_eq!(reply.payload, br#"{"mtls":true}"#);

        let untrusted_res = connect_tls(
            &addr,
            "localhost",
            untrusted_client_cfg,
            &Handshake::new("rogue-client"),
        );
        assert!(
            untrusted_res.is_err(),
            "client with untrusted cert must fail mTLS handshake"
        );

        let no_cert_res = connect_tls(
            &addr,
            "localhost",
            no_cert_client_cfg,
            &Handshake::new("no-cert-client"),
        );
        assert!(
            no_cert_res.is_err(),
            "client without cert must fail mTLS handshake"
        );

        server.join().expect("server join");
    }

    #[test]
    fn uds_peer_cred_allows_same_uid_and_root_and_rejects_mismatched_uid() {
        assert!(transport::peer_uid_allowed(1000, 1000));
        assert!(transport::peer_uid_allowed(0, 1000));
        assert!(!transport::peer_uid_allowed(1001, 1000));

        let (sock_a, sock_b) = UnixStream::pair().expect("unix stream pair");
        // SAFETY: `geteuid()` has no failure mode.
        let euid = unsafe { libc::geteuid() };
        transport::verify_uds_peer_cred_for_euid(&sock_a, euid)
            .expect("same-UID peer must pass SO_PEERCRED check");

        let mismatched_euid = if euid == 1000 { 1001 } else { 1000 };
        if euid != 0 {
            let err = transport::verify_uds_peer_cred_for_euid(&sock_a, mismatched_euid)
                .expect_err("mismatched UID must be rejected");
            assert!(
                matches!(
                    err,
                    IpcError::Io(ref io_err) if io_err.kind() == ErrorKind::PermissionDenied
                ),
                "expected PermissionDenied on UID mismatch, got {err:?}"
            );
        }
        drop(sock_b);
    }

    #[test]
    fn tls_frozen_peer_times_out_before_handshake_completes() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("generate self-signed cert");
        let cert_pem = cert.cert.pem();
        let key_pem = cert.key_pair.serialize_pem();

        let server_cfg = tls_server_config_from_pem(cert_pem.as_bytes(), key_pem.as_bytes())
            .expect("server tls config");
        let client_cfg =
            tls_client_config_from_ca_pem(cert_pem.as_bytes()).expect("client tls config");

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind tcp");
        let addr = listener.local_addr().expect("local addr").to_string();

        let (hold_tx, hold_rx) = std::sync::mpsc::channel();
        let server_cfg_clone = Arc::clone(&server_cfg);
        let server = thread::spawn(move || {
            // 1. Frozen server accepts TCP and never speaks TLS.
            let (frozen_tcp, _) = listener.accept().expect("accept frozen");
            let _ = hold_rx.recv();
            drop(frozen_tcp);

            // 2. Frozen client connects TCP and never sends ClientHello; accept_tls_with_timeout times out.
            let (client_tcp, _) = listener.accept().expect("accept 2");
            let started = Instant::now();
            let res = accept_tls_with_timeout(
                client_tcp,
                Arc::clone(&server_cfg_clone),
                &Handshake::new("tls-server"),
                Duration::from_millis(80),
            );
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "accept_tls_with_timeout took too long"
            );
            let err = res.expect_err("frozen TLS client must time out");
            assert!(
                matches!(
                    err,
                    IpcError::Io(ref io_err)
                        if matches!(io_err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
                ),
                "expected timeout Io error on TLS server side, got {err:?}"
            );

            // 3. Default accept_tls only guards the handshake: no timeout afterwards.
            let (tcp3, _) = listener.accept().expect("accept 3");
            let (conn3, _) = accept_tls(tcp3, server_cfg_clone, &Handshake::new("tls-server"))
                .expect("accept 3");
            assert_eq!(
                conn3.get_ref().sock.read_timeout().expect("read_timeout"),
                None
            );
            assert_eq!(
                conn3.get_ref().sock.write_timeout().expect("write_timeout"),
                None
            );
        });

        let started = Instant::now();
        let client_err = connect_tls_with_timeout(
            &addr,
            "localhost",
            Arc::clone(&client_cfg),
            &Handshake::new("tls-client"),
            Duration::from_millis(80),
        )
        .expect_err("frozen TLS server must time out");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "connect_tls_with_timeout took too long"
        );
        assert!(
            matches!(
                client_err,
                IpcError::Io(ref io_err)
                    if matches!(io_err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
            ),
            "expected timeout Io error on TLS client side, got {client_err:?}"
        );
        let _ = hold_tx.send(());

        // Step 2: frozen client connects and stays silent past server timeout.
        let frozen_client = std::net::TcpStream::connect(&addr).expect("connect frozen tcp");
        thread::sleep(Duration::from_millis(200));
        drop(frozen_client);

        // Step 3: default connect_tls only guards the handshake: no timeout afterwards.
        let (conn, _) = connect_tls(
            &addr,
            "localhost",
            Arc::clone(&client_cfg),
            &Handshake::new("tls-client"),
        )
        .expect("connect 3");
        assert_eq!(
            conn.get_ref().sock.read_timeout().expect("read_timeout"),
            None
        );
        assert_eq!(
            conn.get_ref().sock.write_timeout().expect("write_timeout"),
            None
        );

        // Zero timeout is rejected cleanly.
        let zero_err = connect_tls_with_timeout(
            &addr,
            "localhost",
            client_cfg,
            &Handshake::new("tls-client"),
            Duration::ZERO,
        )
        .expect_err("zero timeout must be rejected");
        assert!(matches!(
            zero_err,
            IpcError::Io(ref io_err) if io_err.kind() == ErrorKind::InvalidInput
        ));

        server.join().expect("server join");
    }
}

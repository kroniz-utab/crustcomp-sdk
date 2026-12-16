//! Regression tests for confirmed SDK bugs (control-loop starvation, socket cleanup identity,
//! oversized event responses, filter/sort edge cases). Real `UnixStream`s, no mocks.

use std::io::Write;
use std::os::unix::net::UnixStream;
use std::thread;
use std::time::{Duration, Instant};

use crust_config::{CrustRoot, init_root};
use crust_ipc::{FrameConn, Handshake, connect_uds};
use crust_plugin_sdk::*;
use tempfile::TempDir;

fn setup(name: &str) -> (TempDir, PluginRuntime) {
    let dir = TempDir::new().unwrap();
    let root = CrustRoot::from_path(dir.path()).unwrap();
    init_root(&root).unwrap();
    let ctx = PluginContext::load_with_root(root, name).unwrap();
    (dir, PluginRuntime::new(ctx).unwrap())
}

/// Idle (silent) clients used to stall the single-threaded control loop for 2 s per read, so a
/// supervisor `Health` probe (500 ms timeout) failed while three of them were connected.
#[test]
fn idle_connections_do_not_starve_health_probe() {
    let (_d, mut rt) = setup("stall");
    rt.bind().unwrap();
    let sock = rt.socket_path().to_path_buf();
    let handle = rt.shutdown_handle();
    let run = thread::spawn(move || {
        let _ = rt.run();
    });
    thread::sleep(Duration::from_millis(100));
    let _idle: Vec<UnixStream> = (0..3)
        .map(|_| UnixStream::connect(&sock).unwrap())
        .collect();
    thread::sleep(Duration::from_millis(100));
    let probe = send_control_request_with_timeout(
        &sock,
        "crustcompd",
        &ControlRequest::Health,
        Duration::from_millis(500),
    );
    handle.request_shutdown();
    let _ = run.join();
    assert!(
        probe.is_ok(),
        "Health probe starved by idle connections: {probe:?}"
    );
}

/// A client that finishes the handshake and then drips one byte/second of a frame used to keep
/// `run()` inside `handle_connection` (timeouts were per read), ignoring `request_shutdown`.
#[test]
fn shutdown_is_honoured_while_a_slow_client_drips_a_frame() {
    let (_d, mut rt) = setup("drip");
    rt.bind().unwrap();
    let sock = rt.socket_path().to_path_buf();
    let handle = rt.shutdown_handle();
    let run = thread::spawn(move || {
        let t = Instant::now();
        let _ = rt.run();
        t.elapsed()
    });
    thread::sleep(Duration::from_millis(200));
    let (conn, _) = connect_uds(&sock, &Handshake::new("slow")).unwrap();
    let mut s = conn.get_ref().try_clone().unwrap();
    // header: body_len = 3 + 100, topic 1 (control req), flags JSON; then 1 byte / 1 s.
    let mut hdr = Vec::new();
    hdr.extend_from_slice(&103u32.to_be_bytes());
    hdr.extend_from_slice(&1u16.to_be_bytes());
    hdr.push(1);
    s.write_all(&hdr).unwrap();
    thread::sleep(Duration::from_millis(500));
    handle.request_shutdown();
    let dripper = thread::spawn(move || {
        for _ in 0..12 {
            if s.write_all(b" ").is_err() {
                break;
            }
            thread::sleep(Duration::from_secs(1));
        }
        drop(conn);
    });
    let elapsed = run.join().unwrap();
    let _ = dripper.join();
    assert!(
        elapsed < Duration::from_secs(4),
        "shutdown delayed by slow client: {elapsed:?}"
    );
}

/// A stop request arriving while a client is still inside its handshake budget used to make the
/// budgeted stream return `Interrupted`, which the frame/handshake readers retry forever: the
/// runtime spun at 100% CPU and never returned from `run()`.
#[test]
fn shutdown_inside_a_clients_budget_returns_promptly() {
    let (_d, mut rt) = setup("midbudget");
    rt.bind().unwrap();
    let sock = rt.socket_path().to_path_buf();
    let handle = rt.shutdown_handle();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let _ = rt.run();
        let _ = done_tx.send(());
    });
    thread::sleep(Duration::from_millis(100));
    // Start a handshake but stop after two magic bytes, so the runtime is mid-read.
    let mut client = UnixStream::connect(&sock).unwrap();
    client.write_all(&[0x43, 0x43]).unwrap();
    thread::sleep(Duration::from_millis(40)); // accepted (25 ms step) and well inside 150 ms
    handle.request_shutdown();
    // One more byte wakes the blocked read; the runtime's next read then sees the stop flag.
    client.write_all(&[0x00]).unwrap();
    assert!(
        done_rx.recv_timeout(Duration::from_secs(3)).is_ok(),
        "run() did not return after a shutdown requested inside a client's budget"
    );
    drop(client);
}

/// Dropping an old runtime used to unlink the socket path unconditionally, deleting the socket
/// that a newer runtime had bound at the same path.
#[test]
fn dropping_stale_runtime_keeps_newer_runtimes_socket() {
    let dir = TempDir::new().unwrap();
    let root = CrustRoot::from_path(dir.path()).unwrap();
    init_root(&root).unwrap();
    let new = |root: &CrustRoot| {
        PluginRuntime::new(PluginContext::load_with_root(root.clone(), "dup").unwrap()).unwrap()
    };
    let mut a = new(&root);
    a.bind().unwrap();
    let mut b = new(&root);
    // A live listener can no longer be stolen (crust-ipc refuses with AddrInUse) ...
    assert!(
        b.bind().is_err(),
        "second runtime must not steal a live socket"
    );
    // ... but the path can still be replaced behind the old runtime's back (e.g. removed by
    // hand), and then the old runtime's cleanup must leave the new owner's socket alone.
    let sock = b.socket_path().to_path_buf();
    std::fs::remove_file(&sock).unwrap();
    b.bind().unwrap();
    drop(a);
    assert!(
        sock.exists(),
        "dropping the old runtime removed the live runtime's socket"
    );
    drop(b);
    assert!(
        !sock.exists(),
        "the owning runtime must still clean up its own socket"
    );
}

struct BigHandler;

impl EventStoreHandler for BigHandler {
    fn query_events(&mut self, _q: EventQuery) -> Result<EventQueryPage, EventIpcError> {
        // 10 events x 2 MB of QuakeML = ~20 MB > MAX_FRAME_PAYLOAD_LEN (16 MiB).
        let n = 10;
        let xml = "x".repeat(2_000_000);
        let events = (0..n)
            .map(|i| EventRecord {
                public_id: format!("e{i}"),
                preferred_origin_id: None,
                preferred_magnitude_id: None,
                preferred_focal_mechanism_id: None,
                catalog: String::new(),
                contributor: String::new(),
                event_type: None,
                author: String::new(),
                region_name: String::new(),
                updated_ns: 0,
                origins: vec![],
                magnitudes: vec![],
                arrivals: vec![],
                quakeml_event_xml: Some(xml.clone()),
            })
            .collect();
        Ok(EventQueryPage {
            events,
            total_count: Some(10),
            truncated: false,
        })
    }
    fn list_catalogs(&mut self) -> Result<Vec<String>, EventIpcError> {
        Ok(vec!["cat".into()])
    }
    fn list_contributors(&mut self) -> Result<Vec<String>, EventIpcError> {
        Ok(vec![])
    }
    fn upsert_events(&mut self, e: Vec<EventRecord>) -> Result<usize, EventIpcError> {
        Ok(e.len())
    }
}

/// A response above `MAX_FRAME_PAYLOAD_LEN` used to fail inside `send_event_response` with
/// `FrameTooLarge`; the connection died and the client only saw EOF.
#[test]
fn oversized_event_response_yields_limit_exceeded_and_keeps_connection() {
    let (srv, cli) = UnixStream::pair().unwrap();
    cli.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    let server = thread::spawn(move || {
        let mut conn = FrameConn::new(srv);
        serve_event_connection(&mut conn, &mut BigHandler).map_err(|e| e.to_string())
    });
    let mut conn = FrameConn::new(cli);
    let big = send_event_request(&mut conn, &EventStoreRequest::Query(EventQuery::default()));
    match big {
        Err(PluginSdkError::Event(e)) => {
            assert_eq!(e.code, EventErrorCode::LimitExceeded, "{e:?}");
            assert!(e.message.contains("16 MiB"), "{e:?}");
        }
        other => panic!("expected structured LimitExceeded error, got {other:?}"),
    }
    // The same connection must stay usable for the next request.
    let next = send_event_request(&mut conn, &EventStoreRequest::ListCatalogs);
    assert!(
        next.is_ok(),
        "connection unusable after oversized response: {next:?}"
    );
    drop(conn);
    server.join().unwrap().unwrap();
}

/// Same guard for pushed notifications: an oversized one is reported, not a dead connection.
#[test]
fn oversized_event_notification_is_a_structured_error() {
    let (srv, _cli) = UnixStream::pair().unwrap();
    let mut conn = FrameConn::new(srv);
    let event = EventRecord {
        public_id: "e".into(),
        preferred_origin_id: None,
        preferred_magnitude_id: None,
        preferred_focal_mechanism_id: None,
        catalog: String::new(),
        contributor: String::new(),
        event_type: None,
        author: String::new(),
        region_name: String::new(),
        updated_ns: 0,
        origins: vec![],
        magnitudes: vec![],
        arrivals: vec![],
        quakeml_event_xml: Some("x".repeat(17 * 1024 * 1024)),
    };
    let r = send_event_notification(
        &mut conn,
        &EventBusNotification::EventUpserted {
            seq: 1,
            timestamp_ns: 0,
            event,
        },
    );
    assert!(
        matches!(r, Err(PluginSdkError::Event(ref e)) if e.code == EventErrorCode::LimitExceeded),
        "expected LimitExceeded, got {r:?}"
    );
}

/// Radial bounds are documented inclusive, but haversine float error (3.0000000000000004)
/// excluded points exactly on the circle.
#[test]
fn radial_filter_bounds_are_inclusive() {
    for k in 1..90 {
        let max = EventGeoFilter::Radial {
            lat: 0.0,
            lon: 0.0,
            min_radius: None,
            max_radius: Some(f64::from(k)),
        };
        assert!(
            max.contains(f64::from(k), 0.0),
            "max_radius {k} excluded its boundary"
        );
        let min = EventGeoFilter::Radial {
            lat: 0.0,
            lon: 0.0,
            min_radius: Some(f64::from(k)),
            max_radius: None,
        };
        assert!(
            min.contains(f64::from(k), 0.0),
            "min_radius {k} excluded its boundary"
        );
    }
}

fn ev(id: &str, time_ns: i64, mag: f64) -> EventRecord {
    EventRecord {
        public_id: id.into(),
        preferred_origin_id: None,
        preferred_magnitude_id: None,
        preferred_focal_mechanism_id: None,
        catalog: String::new(),
        contributor: String::new(),
        event_type: None,
        author: String::new(),
        region_name: String::new(),
        updated_ns: 0,
        origins: vec![OriginRecord {
            public_id: format!("{id}-o"),
            time_ns,
            latitude: 0.0,
            longitude: 0.0,
            depth_km: None,
            author: None,
            agency_id: None,
            evaluation_mode: None,
            evaluation_status: None,
            horizontal_uncertainty_km: None,
            depth_uncertainty_km: None,
            time_uncertainty_s: None,
            used_phase_count: None,
            used_station_count: None,
            standard_error: None,
            azimuthal_gap: None,
            minimum_distance_deg: None,
            is_preferred: true,
        }],
        magnitudes: vec![MagnitudeRecord {
            public_id: format!("{id}-m"),
            origin_id: None,
            mag_type: "ML".into(),
            value: mag,
            uncertainty: None,
            station_count: None,
            author: String::new(),
            is_preferred: true,
        }],
        arrivals: vec![],
        quakeml_event_xml: None,
    }
}

/// `total_cmp` ordered -0.0 before 0.0, so equal magnitudes skipped the time tie-break.
#[test]
fn negative_zero_magnitude_ties_with_zero() {
    let mut v = vec![ev("a", 100, 0.0), ev("b", 200, -0.0)];
    sort_events(&mut v, EventOrderBy::MagnitudeDesc);
    let ids: Vec<_> = v.iter().map(|e| e.public_id.as_str()).collect();
    assert_eq!(
        ids,
        ["b", "a"],
        "equal magnitudes must tie-break on newest time first"
    );
}

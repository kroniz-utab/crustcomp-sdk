use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::net::TcpListener;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};
use std::thread;

use crust_config::{CrustRoot, init_root};
use crust_ipc::{
    FLAG_ERROR, FLAG_JSON, FLAG_NONE, Frame, FrameConn, Handshake, IPC_PROTO_MAJOR,
    IPC_PROTO_MINOR, TOPIC_CONTROL_RESP, TOPIC_EVENT, accept_tls, accept_uds, bind_uds_listener,
    connect_tls, connect_uds, tls_client_config_mtls, tls_server_config_mtls,
};
use crust_plugin_sdk::{
    ArrivalRecord, CAPABILITY_EVENT_STORE, ControlRequest, EventBusNotification, EventErrorCode,
    EventGeoFilter, EventIpcError, EventOrderBy, EventQuery, EventQueryPage, EventRecord,
    EventStoreHandler, EventStoreRequest, EventStoreResponse, EventSubscriptionFilter,
    MagnitudeRecord, OriginRecord, PluginContext, PluginRuntime, PluginSdkError, compare_events,
    discover_event_store_providers, expand_event_types, handle_event_connection,
    haversine_distance_deg, recv_event_notification, send_control_request, send_event_error,
    send_event_notification, send_event_request, send_event_request_uds, serve_event_connection,
    sort_events,
};
use tempfile::TempDir;

#[derive(Default)]
struct InMemoryEventStore {
    events: BTreeMap<String, EventRecord>,
    subscriptions: BTreeMap<String, EventSubscriptionFilter>,
    next_sub_id: u64,
    fail_unavailable: bool,
}

impl EventStoreHandler for InMemoryEventStore {
    fn query_events(&mut self, query: EventQuery) -> Result<EventQueryPage, EventIpcError> {
        if self.fail_unavailable {
            return Err(EventIpcError::unavailable("event store backend offline"));
        }

        let mut matched: Vec<EventRecord> = if !query.event_ids.is_empty() {
            query
                .event_ids
                .iter()
                .filter_map(|id| self.events.get(id).cloned())
                .collect()
        } else {
            self.events
                .values()
                .filter(|ev| {
                    if !query.catalogs.is_empty()
                        && !query
                            .catalogs
                            .iter()
                            .any(|c| c.eq_ignore_ascii_case(&ev.catalog))
                    {
                        return false;
                    }
                    if !query.contributors.is_empty()
                        && !query
                            .contributors
                            .iter()
                            .any(|c| c.eq_ignore_ascii_case(&ev.contributor))
                    {
                        return false;
                    }
                    if let Some(after) = query.updated_after_ns
                        && ev.updated_ns <= after
                    {
                        return false;
                    }
                    if let Some(origin) = ev.preferred_origin() {
                        if let Some(start) = query.start_time_ns
                            && origin.time_ns < start
                        {
                            return false;
                        }
                        if let Some(end) = query.end_time_ns
                            && origin.time_ns > end
                        {
                            return false;
                        }
                        if let Some(geo) = &query.geo
                            && !geo.contains(origin.latitude, origin.longitude)
                        {
                            return false;
                        }
                        if let Some(min_d) = query.min_depth_km
                            && origin.depth_km.is_none_or(|d| d < min_d)
                        {
                            return false;
                        }
                        if let Some(max_d) = query.max_depth_km
                            && origin.depth_km.is_none_or(|d| d > max_d)
                        {
                            return false;
                        }
                    } else if query.start_time_ns.is_some()
                        || query.end_time_ns.is_some()
                        || query.geo.is_some()
                    {
                        return false;
                    }
                    if let Some(min_m) = query.min_magnitude
                        && ev.primary_magnitude_value().is_none_or(|m| m < min_m)
                    {
                        return false;
                    }
                    if let Some(max_m) = query.max_magnitude
                        && ev.primary_magnitude_value().is_none_or(|m| m > max_m)
                    {
                        return false;
                    }
                    true
                })
                .cloned()
                .collect()
        };

        sort_events(&mut matched, query.order_by);
        let total_count = u64::try_from(matched.len()).ok();

        let start = usize::try_from(query.offset).unwrap_or(usize::MAX);
        let mut sliced: Vec<EventRecord> = matched.into_iter().skip(start).collect();
        let mut truncated = false;
        if let Some(limit) = query.limit {
            let cap = usize::try_from(limit).unwrap_or(usize::MAX);
            if sliced.len() > cap {
                sliced.truncate(cap);
                truncated = true;
            }
        }
        if let Some(max_results) = query.max_results
            && sliced.len() > max_results
        {
            return Err(EventIpcError::limit_exceeded(format!(
                "query result count {} exceeds max_results {max_results}",
                sliced.len()
            )));
        }

        for ev in &mut sliced {
            if !query.include_all_origins
                && let Some(pref) = ev.preferred_origin().cloned()
            {
                ev.origins = vec![pref];
            }
            if !query.include_all_magnitudes
                && let Some(pref) = ev.preferred_magnitude().cloned()
            {
                ev.magnitudes = vec![pref];
            }
            if !query.include_arrivals {
                ev.arrivals.clear();
            }
        }

        Ok(EventQueryPage {
            events: sliced,
            total_count,
            truncated,
        })
    }

    fn list_catalogs(&mut self) -> Result<Vec<String>, EventIpcError> {
        let set: BTreeSet<String> = self
            .events
            .values()
            .filter(|e| !e.catalog.is_empty())
            .map(|e| e.catalog.clone())
            .collect();
        Ok(set.into_iter().collect())
    }

    fn list_contributors(&mut self) -> Result<Vec<String>, EventIpcError> {
        let set: BTreeSet<String> = self
            .events
            .values()
            .filter(|e| !e.contributor.is_empty())
            .map(|e| e.contributor.clone())
            .collect();
        Ok(set.into_iter().collect())
    }

    fn upsert_events(&mut self, events: Vec<EventRecord>) -> Result<usize, EventIpcError> {
        let count = events.len();
        for ev in events {
            self.events.insert(ev.public_id.clone(), ev);
        }
        Ok(count)
    }

    fn subscribe(&mut self, filter: EventSubscriptionFilter) -> Result<String, EventIpcError> {
        self.next_sub_id += 1;
        let id = format!("sub-{}", self.next_sub_id);
        self.subscriptions.insert(id.clone(), filter);
        Ok(id)
    }

    fn unsubscribe(&mut self, subscription_id: &str) -> Result<(), EventIpcError> {
        if self.subscriptions.remove(subscription_id).is_none() {
            return Err(EventIpcError::bad_request(format!(
                "unknown subscription '{subscription_id}'"
            )));
        }
        Ok(())
    }
}

fn make_event(
    id: &str,
    time_ns: i64,
    lat: f64,
    lon: f64,
    mag: Option<f64>,
    catalog: &str,
    contributor: &str,
) -> EventRecord {
    EventRecord {
        public_id: id.to_string(),
        preferred_origin_id: Some(format!("{id}-orig-pref")),
        preferred_magnitude_id: mag.map(|_| format!("{id}-mag-pref")),
        preferred_focal_mechanism_id: None,
        catalog: catalog.to_string(),
        contributor: contributor.to_string(),
        event_type: Some("earthquake".to_string()),
        author: "crust-test".to_string(),
        region_name: "Test Region".to_string(),
        updated_ns: time_ns + 500,
        origins: vec![
            OriginRecord {
                public_id: format!("{id}-orig-sec"),
                time_ns: time_ns - 10,
                latitude: lat + 0.1,
                longitude: lon,
                depth_km: Some(12.0),
                author: Some("secondary".to_string()),
                agency_id: Some("TEST".to_string()),
                evaluation_mode: Some("automatic".to_string()),
                evaluation_status: Some("preliminary".to_string()),
                horizontal_uncertainty_km: Some(1.2),
                depth_uncertainty_km: Some(2.4),
                time_uncertainty_s: Some(0.25),
                used_phase_count: Some(14),
                used_station_count: Some(9),
                standard_error: Some(0.18),
                azimuthal_gap: Some(72.0),
                minimum_distance_deg: Some(0.4),
                is_preferred: false,
            },
            OriginRecord {
                public_id: format!("{id}-orig-pref"),
                time_ns,
                latitude: lat,
                longitude: lon,
                depth_km: Some(8.5),
                author: Some("primary".to_string()),
                agency_id: Some("TEST".to_string()),
                evaluation_mode: Some("manual".to_string()),
                evaluation_status: Some("reviewed".to_string()),
                horizontal_uncertainty_km: Some(0.5),
                depth_uncertainty_km: Some(1.0),
                time_uncertainty_s: Some(0.1),
                used_phase_count: Some(24),
                used_station_count: Some(15),
                standard_error: Some(0.09),
                azimuthal_gap: Some(45.0),
                minimum_distance_deg: Some(0.2),
                is_preferred: true,
            },
        ],
        magnitudes: mag
            .map(|v| {
                vec![
                    MagnitudeRecord {
                        public_id: format!("{id}-mag-sec"),
                        origin_id: Some(format!("{id}-orig-pref")),
                        mag_type: "ML".to_string(),
                        value: v - 0.2,
                        uncertainty: Some(0.15),
                        station_count: Some(8),
                        author: "auto".to_string(),
                        is_preferred: false,
                    },
                    MagnitudeRecord {
                        public_id: format!("{id}-mag-pref"),
                        origin_id: Some(format!("{id}-orig-pref")),
                        mag_type: "Mw".to_string(),
                        value: v,
                        uncertainty: Some(0.1),
                        station_count: Some(12),
                        author: "analyst".to_string(),
                        is_preferred: true,
                    },
                ]
            })
            .unwrap_or_default(),
        arrivals: vec![ArrivalRecord {
            public_id: format!("{id}-arr-1"),
            origin_id: format!("{id}-orig-pref"),
            pick_id: Some(format!("{id}-pick-1")),
            network: "IU".to_string(),
            station: "ANMO".to_string(),
            location: "00".to_string(),
            channel: "BHZ".to_string(),
            phase: "P".to_string(),
            time_ns: Some(time_ns + 1_000_000_000),
            azimuth: Some(120.0),
            distance_deg: Some(3.5),
            time_residual_s: Some(-0.04),
            time_weight: Some(1.0),
            takeoff_angle_deg: Some(48.0),
        }],
        quakeml_event_xml: Some(format!("<event publicID=\"{id}\"/>")),
    }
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
fn uds_roundtrips_all_event_store_operations_and_notifications() {
    assert_eq!(IPC_PROTO_MAJOR, 1);
    assert_eq!(IPC_PROTO_MINOR, 0);
    assert_eq!(TOPIC_EVENT, 4);
    assert_eq!(CAPABILITY_EVENT_STORE, "event-store");

    let dir = TempDir::new().expect("tempdir");
    let sock_path = dir.path().join("var/run/crust-bus.sock");
    let listener = bind_uds_listener(&sock_path).expect("bind uds");
    listener.set_nonblocking(false).expect("blocking accept");

    let store = Arc::new(Mutex::new(InMemoryEventStore::default()));
    let store_srv = Arc::clone(&store);

    let server = thread::spawn(move || {
        // 6 single-shot UDS RPC connections + 1 persistent RPC connection + 1 notification stream.
        for _ in 0..6 {
            let (stream, _) = listener.accept().expect("accept uds rpc");
            let (mut conn, _) =
                accept_uds(stream, &Handshake::new("crust-bus")).expect("handshake");
            let mut guard = store_srv.lock().expect("lock store");
            handle_event_connection(&mut conn, &mut *guard).expect("handle one frame");
        }

        let (persistent_stream, _) = listener.accept().expect("accept persistent rpc");
        let (mut persistent_conn, _) =
            accept_uds(persistent_stream, &Handshake::new("crust-bus")).expect("handshake");
        {
            let mut guard = store_srv.lock().expect("lock store");
            serve_event_connection(&mut persistent_conn, &mut *guard).expect("serve persistent");
        }

        let (notif_stream, _) = listener.accept().expect("accept notif stream");
        let (mut notif_conn, _) =
            accept_uds(notif_stream, &Handshake::new("crust-bus")).expect("handshake");
        let ev = make_event("ev-push", 9_000, 10.0, 175.0, Some(6.1), "NEIC", "USGS");
        send_event_notification(
            &mut notif_conn,
            &EventBusNotification::EventUpserted {
                seq: 1,
                timestamp_ns: 9_100,
                event: ev,
            },
        )
        .expect("send upsert notif");
        send_event_notification(
            &mut notif_conn,
            &EventBusNotification::EventDeleted {
                seq: 2,
                timestamp_ns: 9_200,
                public_id: "ev-old".to_string(),
            },
        )
        .expect("send delete notif");
        send_event_notification(
            &mut notif_conn,
            &EventBusNotification::Heartbeat {
                timestamp_ns: 9_300,
            },
        )
        .expect("send heartbeat notif");
    });

    let ev1 = make_event("ev-1", 1_000, 10.0, 175.0, Some(5.4), "NEIC", "USGS");
    let ev2 = make_event("ev-2", 2_000, -5.0, -175.0, Some(6.2), "ISC", "EMSC");
    let ev3 = make_event("ev-3", 3_000, 0.0, 0.0, None, "NEIC", "GFZ");

    let upserted = send_event_request_uds(
        &sock_path,
        "crust-fdsnws",
        &EventStoreRequest::UpsertEvents {
            events: vec![ev1, ev2, ev3],
        },
    )
    .expect("upsert");
    assert_eq!(upserted, EventStoreResponse::Upserted { count: 3 });

    let catalogs =
        send_event_request_uds(&sock_path, "crust-fdsnws", &EventStoreRequest::ListCatalogs)
            .expect("list catalogs");
    assert_eq!(
        catalogs,
        EventStoreResponse::Catalogs {
            catalogs: vec!["ISC".to_string(), "NEIC".to_string()]
        }
    );

    let contributors = send_event_request_uds(
        &sock_path,
        "crust-fdsnws",
        &EventStoreRequest::ListContributors,
    )
    .expect("list contributors");
    assert_eq!(
        contributors,
        EventStoreResponse::Contributors {
            contributors: vec!["EMSC".to_string(), "GFZ".to_string(), "USGS".to_string()]
        }
    );

    // Antimeridian BBox query + trimmed detail flags.
    let queried = send_event_request_uds(
        &sock_path,
        "crust-fdsnws",
        &EventStoreRequest::Query(EventQuery {
            geo: Some(EventGeoFilter::BBox {
                min_lat: Some(-20.0),
                max_lat: Some(20.0),
                min_lon: Some(170.0),
                max_lon: Some(-170.0),
            }),
            order_by: EventOrderBy::MagnitudeDesc,
            ..Default::default()
        }),
    )
    .expect("antimeridian query");
    match queried {
        EventStoreResponse::Events {
            events,
            total_count,
            truncated,
        } => {
            assert_eq!(total_count, Some(2));
            assert!(!truncated);
            assert_eq!(events.len(), 2);
            assert_eq!(events[0].public_id, "ev-2");
            assert_eq!(events[1].public_id, "ev-1");
            assert_eq!(events[0].origins.len(), 1);
            assert_eq!(events[0].magnitudes.len(), 1);
            assert!(events[0].arrivals.is_empty());
        }
        other => panic!("unexpected response: {other:?}"),
    }

    // Subscribe + Unsubscribe.
    let sub = send_event_request_uds(
        &sock_path,
        "crust-fdsnws",
        &EventStoreRequest::Subscribe {
            filter: EventSubscriptionFilter {
                catalogs: vec!["NEIC".to_string()],
                min_magnitude: Some(4.0),
                include_arrivals: true,
                ..Default::default()
            },
        },
    )
    .expect("subscribe");
    let sub_id = match sub {
        EventStoreResponse::Subscribed { subscription_id } => subscription_id,
        other => panic!("expected Subscribed, got {other:?}"),
    };

    let unsub = send_event_request_uds(
        &sock_path,
        "crust-fdsnws",
        &EventStoreRequest::Unsubscribe {
            subscription_id: sub_id,
        },
    )
    .expect("unsubscribe");
    assert_eq!(unsub, EventStoreResponse::Unsubscribed);

    // Persistent multi-request connection with full details + event_ids query.
    {
        let (mut conn, _) =
            connect_uds(&sock_path, &Handshake::new("crust-fdsnws")).expect("connect persistent");
        let resp = send_event_request(
            &mut conn,
            &EventStoreRequest::Query(EventQuery {
                event_ids: vec!["ev-1".to_string()],
                include_all_origins: true,
                include_all_magnitudes: true,
                include_arrivals: true,
                ..Default::default()
            }),
        )
        .expect("query by id");
        match resp {
            EventStoreResponse::Events { events, .. } => {
                assert_eq!(events.len(), 1);
                assert_eq!(events[0].origins.len(), 2);
                assert_eq!(events[0].magnitudes.len(), 2);
                assert_eq!(events[0].arrivals.len(), 1);
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }

    // Notification stream over UDS ending on clean EOF.
    let (mut notif_conn, _) =
        connect_uds(&sock_path, &Handshake::new("subscriber")).expect("connect notif");
    assert!(matches!(
        recv_event_notification(&mut notif_conn).expect("notif 1"),
        Some(EventBusNotification::EventUpserted { seq: 1, .. })
    ));
    assert!(matches!(
        recv_event_notification(&mut notif_conn).expect("notif 2"),
        Some(EventBusNotification::EventDeleted { seq: 2, .. })
    ));
    assert!(matches!(
        recv_event_notification(&mut notif_conn).expect("notif 3"),
        Some(EventBusNotification::Heartbeat {
            timestamp_ns: 9_300
        })
    ));
    assert_eq!(
        recv_event_notification(&mut notif_conn).expect("clean eof"),
        None
    );

    server.join().expect("server thread");
}

#[test]
fn mtls_transport_supports_event_rpcs_and_streaming_notifications() {
    let (ca_cert, ca_key) = generate_ca("crustcomp-event-ca");
    let ca_pem = ca_cert.pem();

    let (srv_cert, srv_key) = generate_leaf(
        vec!["localhost".to_string()],
        "event-bus-server",
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
        &ca_cert,
        &ca_key,
    );
    let (cli_cert, cli_key) = generate_leaf(
        vec!["fdsnws.crustcomp.local".to_string()],
        "crust-fdsnws",
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        &ca_cert,
        &ca_key,
    );

    let server_cfg =
        tls_server_config_mtls(srv_cert.as_bytes(), srv_key.as_bytes(), ca_pem.as_bytes())
            .expect("server mtls");
    let client_cfg =
        tls_client_config_mtls(ca_pem.as_bytes(), cli_cert.as_bytes(), cli_key.as_bytes())
            .expect("client mtls");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind tcp");
    let addr = listener.local_addr().expect("local addr").to_string();

    let server = thread::spawn(move || {
        let mut store = InMemoryEventStore::default();
        let (tcp1, _) = listener.accept().expect("accept rpc tcp");
        let (mut conn1, peer1) =
            accept_tls(tcp1, Arc::clone(&server_cfg), &Handshake::new("event-bus"))
                .expect("accept mtls rpc");
        assert_eq!(peer1.client_name, "crust-fdsnws");
        serve_event_connection(&mut conn1, &mut store).expect("serve mtls rpc");

        let (tcp2, _) = listener.accept().expect("accept stream tcp");
        let (mut conn2, _) =
            accept_tls(tcp2, server_cfg, &Handshake::new("event-bus")).expect("accept mtls stream");
        send_event_notification(
            &mut conn2,
            &EventBusNotification::Heartbeat {
                timestamp_ns: 42_000,
            },
        )
        .expect("send mtls heartbeat");
        conn2.get_mut().conn.send_close_notify();
        let _ = conn2.get_mut().flush();
    });

    {
        let (mut conn, peer) = connect_tls(
            &addr,
            "localhost",
            Arc::clone(&client_cfg),
            &Handshake::new("crust-fdsnws"),
        )
        .expect("connect mtls rpc");
        assert_eq!(peer.client_name, "event-bus");

        let ev = make_event("mtls-ev-1", 5_000, 34.9, -106.4, Some(4.8), "ANSS", "USGS");
        assert_eq!(
            send_event_request(
                &mut conn,
                &EventStoreRequest::UpsertEvents {
                    events: vec![ev.clone()],
                },
            )
            .expect("mtls upsert"),
            EventStoreResponse::Upserted { count: 1 }
        );
        let resp = send_event_request(
            &mut conn,
            &EventStoreRequest::Query(EventQuery {
                geo: Some(EventGeoFilter::Radial {
                    lat: 35.0,
                    lon: -106.0,
                    min_radius: Some(0.0),
                    max_radius: Some(1.0),
                }),
                ..Default::default()
            }),
        )
        .expect("mtls radial query");
        match resp {
            EventStoreResponse::Events { events, .. } => {
                assert_eq!(events.len(), 1);
                assert_eq!(events[0].public_id, "mtls-ev-1");
            }
            other => panic!("unexpected response: {other:?}"),
        }
        conn.get_mut().conn.send_close_notify();
        let _ = conn.get_mut().flush();
    }

    let (mut stream_conn, _) = connect_tls(
        &addr,
        "localhost",
        client_cfg,
        &Handshake::new("crust-fdsnws"),
    )
    .expect("connect mtls stream");
    assert_eq!(
        recv_event_notification(&mut stream_conn).expect("mtls heartbeat"),
        Some(EventBusNotification::Heartbeat {
            timestamp_ns: 42_000
        })
    );
    assert_eq!(
        recv_event_notification(&mut stream_conn).expect("mtls clean eof"),
        None
    );

    server.join().expect("server thread");
}

#[test]
fn flag_error_and_protocol_mismatch_propagate_cleanly() {
    let (srv_stream, cli_stream) = UnixStream::pair().expect("unix pair");
    let server = thread::spawn(move || {
        let mut store = InMemoryEventStore::default();
        let mut conn = FrameConn::new(srv_stream);

        // 1. Server validation produces FLAG_JSON | FLAG_ERROR (`BadRequest` and `LimitExceeded`).
        handle_event_connection(&mut conn, &mut store).expect("bad request handled");
        handle_event_connection(&mut conn, &mut store).expect("limit exceeded handled");

        // 2. Handler `Unavailable` propagates.
        store.fail_unavailable = true;
        handle_event_connection(&mut conn, &mut store).expect("unavailable handled");

        // 3. Wrong topic from client triggers `BadRequest` error frame from server.
        handle_event_connection(&mut conn, &mut store).expect("bad topic handled");

        // 4. Raw bare EventIpcError JSON with FLAG_JSON | FLAG_ERROR.
        let _ = conn.recv_frame().expect("recv req 5");
        let bare = serde_json::to_vec(&EventIpcError::internal("bare internal error"))
            .expect("serialize bare error");
        conn.send_frame(&Frame {
            topic_id: TOPIC_EVENT,
            flags: FLAG_JSON | FLAG_ERROR,
            payload: bare,
        })
        .expect("send bare error");

        // 5. Non-JSON error frame with FLAG_ERROR.
        let _ = conn.recv_frame().expect("recv req 6");
        conn.send_frame(&Frame {
            topic_id: TOPIC_EVENT,
            flags: FLAG_ERROR,
            payload: b"plain failure".to_vec(),
        })
        .expect("send plain error");

        // 6. Wrong topic from server.
        let _ = conn.recv_frame().expect("recv req 7");
        conn.send_json(TOPIC_CONTROL_RESP, &serde_json::json!({"ok": true}))
            .expect("send wrong topic");

        // 7. Missing FLAG_JSON from server.
        let _ = conn.recv_frame().expect("recv req 8");
        conn.send_frame(&Frame {
            topic_id: TOPIC_EVENT,
            flags: FLAG_NONE,
            payload: b"{}".to_vec(),
        })
        .expect("send missing flag_json");

        // 8. Notification error frame via send_event_error.
        send_event_error(&mut conn, &EventIpcError::unavailable("stream closed"))
            .expect("send notif error");
    });

    let mut conn = FrameConn::new(cli_stream);

    // 1a. BadRequest
    let err1 = send_event_request(
        &mut conn,
        &EventStoreRequest::Query(EventQuery {
            limit: Some(0),
            ..Default::default()
        }),
    )
    .expect_err("limit=0 must error");
    assert!(matches!(
        err1,
        PluginSdkError::Event(EventIpcError {
            code: EventErrorCode::BadRequest,
            ..
        })
    ));

    // 1b. LimitExceeded
    let err2 = send_event_request(
        &mut conn,
        &EventStoreRequest::Query(EventQuery {
            limit: Some(200),
            max_results: Some(100),
            ..Default::default()
        }),
    )
    .expect_err("limit > max_results must error");
    assert!(matches!(
        err2,
        PluginSdkError::Event(EventIpcError {
            code: EventErrorCode::LimitExceeded,
            ..
        })
    ));

    // 2. Unavailable
    let err3 = send_event_request(&mut conn, &EventStoreRequest::Query(EventQuery::default()))
        .expect_err("unavailable must error");
    assert!(matches!(
        err3,
        PluginSdkError::Event(EventIpcError {
            code: EventErrorCode::Unavailable,
            ..
        })
    ));

    // 3. Client sends wrong topic -> receives FLAG_ERROR BadRequest.
    conn.send_json(TOPIC_CONTROL_RESP, &EventStoreRequest::ListCatalogs)
        .expect("send wrong topic");
    let frame3 = conn.recv_frame().expect("recv err frame");
    assert_eq!(frame3.topic_id, TOPIC_EVENT);
    assert_eq!(frame3.flags, FLAG_JSON | FLAG_ERROR);

    // 4. Bare EventIpcError JSON with FLAG_ERROR.
    let err5 = send_event_request(&mut conn, &EventStoreRequest::ListCatalogs)
        .expect_err("bare error must propagate");
    assert!(matches!(
        err5,
        PluginSdkError::Event(EventIpcError {
            code: EventErrorCode::Internal,
            ref message,
        }) if message == "bare internal error"
    ));

    // 5. Plain text FLAG_ERROR.
    let err6 = send_event_request(&mut conn, &EventStoreRequest::ListCatalogs)
        .expect_err("plain error must propagate");
    assert!(matches!(
        err6,
        PluginSdkError::Event(EventIpcError {
            code: EventErrorCode::Internal,
            ref message,
        }) if message == "plain failure"
    ));

    // 6. Wrong topic on response.
    let err7 = send_event_request(&mut conn, &EventStoreRequest::ListCatalogs)
        .expect_err("wrong topic must fail");
    assert!(matches!(err7, PluginSdkError::Protocol(_)));

    // 7. Missing FLAG_JSON on response.
    let err8 = send_event_request(&mut conn, &EventStoreRequest::ListCatalogs)
        .expect_err("missing FLAG_JSON must fail");
    assert!(matches!(err8, PluginSdkError::Protocol(_)));

    // 8. Notification stream error frame.
    let err9 = recv_event_notification(&mut conn).expect_err("notif error must fail");
    assert!(matches!(
        err9,
        PluginSdkError::Event(EventIpcError {
            code: EventErrorCode::Unavailable,
            ..
        })
    ));

    server.join().expect("server thread");
}

#[test]
fn query_geo_ordering_and_record_validation_edge_cases() {
    assert_eq!(EventOrderBy::parse("time"), Some(EventOrderBy::TimeDesc));
    assert_eq!(EventOrderBy::parse("time-asc"), Some(EventOrderBy::TimeAsc));
    assert_eq!(
        EventOrderBy::parse("magnitude"),
        Some(EventOrderBy::MagnitudeDesc)
    );
    assert_eq!(
        EventOrderBy::parse("magnitude-asc"),
        Some(EventOrderBy::MagnitudeAsc)
    );
    assert_eq!(EventOrderBy::TimeAsc.as_fdsn_str(), "time-asc");
    assert_eq!(EventOrderBy::parse("unknown"), None);

    let (include_null, expanded) = expand_event_types(&[
        "unknown".to_string(),
        "induced or triggered event".to_string(),
        "other event".to_string(),
    ]);
    assert!(include_null);
    assert!(expanded.contains(&"unknown".to_string()));
    assert!(expanded.contains(&"induced earthquake".to_string()));
    assert!(expanded.contains(&"duplicate".to_string()));

    let unknown_filter = EventSubscriptionFilter {
        event_types: vec!["unknown".to_string()],
        ..Default::default()
    };
    let mut ev_unknown = make_event("ev-unk", 100, 0.0, 0.0, Some(3.0), "C", "A");
    ev_unknown.event_type = Some("unknown".to_string());
    assert!(unknown_filter.matches(&ev_unknown));
    ev_unknown.event_type = None;
    assert!(unknown_filter.matches(&ev_unknown));
    ev_unknown.event_type = Some("  ".to_string());
    assert!(unknown_filter.matches(&ev_unknown));

    let blank_mag_query = EventQuery {
        magnitude_type: Some("  ".to_string()),
        ..Default::default()
    };
    assert_eq!(
        blank_mag_query
            .validate()
            .expect_err("whitespace magnitude_type")
            .code,
        EventErrorCode::BadRequest
    );

    // Pole-clamped outer_bbox & unbounded 180 deg radial.
    let north_cap = EventGeoFilter::Radial {
        lat: 85.0,
        lon: 20.0,
        min_radius: None,
        max_radius: Some(10.0),
    };
    let cap_box = north_cap.outer_bbox().expect("pole cap bbox");
    assert!(cap_box.validate().is_ok());
    assert!(cap_box.contains(89.5, -170.0));

    let full_sphere = EventGeoFilter::Radial {
        lat: 0.0,
        lon: 0.0,
        min_radius: Some(0.0),
        max_radius: Some(180.0),
    };
    assert!(full_sphere.outer_bbox().is_none());
    assert!((haversine_distance_deg(12.3, 45.6, 12.3, 45.6)).abs() < 1e-12);

    // Record validation rejects out-of-range latitude and NaN magnitude.
    let mut bad_ev = make_event("ev-bad", 100, 91.0, 0.0, Some(3.0), "C", "A");
    assert_eq!(
        bad_ev.validate().expect_err("lat > 90").code,
        EventErrorCode::BadRequest
    );
    bad_ev.origins[1].latitude = 10.0;
    bad_ev.origins[0].latitude = 10.0;
    bad_ev.magnitudes[0].value = f64::NAN;
    assert_eq!(
        bad_ev.validate().expect_err("NaN mag").code,
        EventErrorCode::BadRequest
    );

    let ev_a = make_event("ev-a", 100, 0.0, 0.0, Some(3.0), "C", "A");
    let ev_b = make_event("ev-b", 100, 0.0, 0.0, None, "C", "A");
    assert_eq!(
        compare_events(&ev_a, &ev_b, EventOrderBy::MagnitudeAsc),
        std::cmp::Ordering::Less
    );
}

#[test]
fn discover_event_store_providers_supports_installed_and_manifest_fallback() {
    let dir = TempDir::new().expect("tempdir");
    let root = CrustRoot::from_path(dir.path()).expect("root");
    init_root(&root).expect("init root");

    // Empty root returns no providers.
    assert!(
        discover_event_store_providers(&root)
            .expect("empty root")
            .is_empty()
    );

    // Fallback scanning of plugins/<name>/plugin.toml (skipping hidden dot-dirs).
    fs::create_dir_all(root.plugins_dir().join(".staging/bus-tmp")).expect("mkdir dot");
    fs::write(
        root.plugins_dir().join(".staging/bus-tmp/plugin.toml"),
        "name = \"hidden-bus\"\nversion = \"0.1.0\"\nipc_proto = \"1.0\"\nprovides = [\"event-store\"]\n",
    )
    .expect("write hidden");

    fs::create_dir_all(root.plugins_dir().join("bus-fallback")).expect("mkdir fallback");
    fs::write(
        root.plugins_dir().join("bus-fallback/plugin.toml"),
        "name = \"bus\\u002dfallback\"\n\
         version = \"0.2.0\"\n\
         ipc_proto = \"1.0\"\n\
         description = \"\"\"\n\
         line1\n\
         line2\n\
         \"\"\"\n\
         literal_note = '''\n\
         keep \\n literal\n\
         '''\n\
         provides = [\"event-store\", \"broker\"]\n\
         [\"weird]section\"]\n\
         name = \"must-not-override\"\n",
    )
    .expect("write fallback");

    let fallback_only = discover_event_store_providers(&root).expect("fallback scan");
    assert_eq!(fallback_only.len(), 1);
    assert_eq!(fallback_only[0].plugin_name, "bus-fallback");
    assert!(!fallback_only[0].enabled);
    assert!(!fallback_only[0].socket_exists);

    // Authoritative installed.toml + enabled.toml + live socket sorting.
    fs::write(
        root.plugins_dir().join("installed.toml"),
        r#"
[[plugins]]
name = "crust-fdsnws"
version = "0.1.2"
ipc_proto = "1.0"
provides = ["fdsnws"]

[[plugins]]
name = "bus-alpha"
version = "0.3.0"
ipc_proto = "1.0"
provides = ["event-store"]

[[plugins]]
name = "bus-beta"
version = "0.4.0"
ipc_proto = "1.0"
provides = ["event-store"]

[[plugins]]
name = "bus-disabled"
version = "0.1.0"
ipc_proto = "1.0"
provides = ["event-store"]
"#,
    )
    .expect("write installed.toml");

    fs::write(
        root.etc_dir().join("enabled.toml"),
        "plugins = [\"bus-alpha\", \"bus-beta\"]\n",
    )
    .expect("write enabled.toml");

    // Create socket file for bus-beta so it sorts before bus-alpha (enabled + socket_exists).
    fs::create_dir_all(root.var_run_dir()).expect("mkdir var/run");
    let _beta_sock = bind_uds_listener(&root.var_run_dir().join("bus-beta.sock")).expect("sock");

    let discovered = discover_event_store_providers(&root).expect("discover installed");
    let names: Vec<&str> = discovered.iter().map(|p| p.plugin_name.as_str()).collect();
    assert_eq!(
        names,
        vec!["bus-beta", "bus-alpha", "bus-disabled", "bus-fallback"]
    );
    assert!(discovered[0].enabled && discovered[0].socket_exists);
    assert!(discovered[1].enabled && !discovered[1].socket_exists);
    assert!(!discovered[2].enabled);
    assert!(!discovered[3].enabled);

    // Malformed installed.toml fails with PluginSdkError::Protocol.
    fs::write(
        root.plugins_dir().join("installed.toml"),
        "[[plugins]\nname = \"broken\"\n",
    )
    .expect("write broken installed.toml");
    assert!(matches!(
        discover_event_store_providers(&root),
        Err(PluginSdkError::Protocol(_))
    ));
}

#[test]
fn plugin_runtime_multiplexes_control_and_topic_event_on_uds() {
    let dir = TempDir::new().expect("tempdir");
    let root = CrustRoot::from_path(dir.path()).expect("root");
    init_root(&root).expect("init root");

    // Runtime without an event handler returns EventErrorCode::Unavailable on TOPIC_EVENT.
    let ctx_plain = PluginContext::load_with_root(root.clone(), "plain").expect("load plain ctx");
    let sock_plain = ctx_plain.socket_path();
    let mut rt_plain = PluginRuntime::new(ctx_plain).expect("plain runtime");
    rt_plain.bind().expect("bind plain");

    let client_plain = thread::spawn(move || {
        let health = send_control_request(&sock_plain, "cli", &ControlRequest::Health)
            .expect("plain health");
        assert!(health.ok);

        let err = send_event_request_uds(
            &sock_plain,
            "crust-fdsnws",
            &EventStoreRequest::ListCatalogs,
        )
        .expect_err("plain runtime must reject TOPIC_EVENT");
        assert!(matches!(
            err,
            PluginSdkError::Event(EventIpcError {
                code: EventErrorCode::Unavailable,
                ..
            })
        ));

        send_control_request(&sock_plain, "cli", &ControlRequest::Shutdown).expect("shutdown");
    });

    while rt_plain.step_once().expect("step plain") {
        thread::sleep(std::time::Duration::from_millis(5));
    }
    client_plain.join().expect("join plain client");

    // Runtime with an attached EventStoreHandler serves both ControlRequest and TOPIC_EVENT.
    let mut store = InMemoryEventStore::default();
    store
        .upsert_events(vec![make_event(
            "ev-rt",
            5_000,
            34.9,
            -106.4,
            Some(4.8),
            "NEIC",
            "USGS",
        )])
        .expect("seed event");

    let ctx_bus = PluginContext::load_with_root(root, "crust-bus").expect("load bus ctx");
    let sock_bus = ctx_bus.socket_path();
    let mut rt_bus = PluginRuntime::new(ctx_bus)
        .expect("bus runtime")
        .with_event_handler(Box::new(store));
    rt_bus.bind().expect("bind bus");

    let client_bus = thread::spawn(move || {
        let health =
            send_control_request(&sock_bus, "cli", &ControlRequest::Health).expect("bus health");
        assert!(health.ok);

        let resp = send_event_request_uds(
            &sock_bus,
            "crust-fdsnws",
            &EventStoreRequest::Query(EventQuery::default()),
        )
        .expect("query event-store over runtime socket");
        match resp {
            EventStoreResponse::Events { events, .. } => {
                assert_eq!(events.len(), 1);
                assert_eq!(events[0].public_id, "ev-rt");
            }
            other => panic!("unexpected event response: {other:?}"),
        }

        send_control_request(&sock_bus, "cli", &ControlRequest::Shutdown).expect("shutdown");
    });

    while rt_bus.step_once().expect("step bus") {
        thread::sleep(std::time::Duration::from_millis(5));
    }
    client_bus.join().expect("join bus client");
}

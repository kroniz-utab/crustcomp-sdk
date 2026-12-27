//! #5: configured credentials are not sent on SeedLink v3, and the operator must hear about it once.

#![allow(clippy::unwrap_used)]

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crust_ipc::ShmRingWriter;
use crust_mseed::{Encoding, NsTime, PackOptions, SampleSlice, SourceId, pack_v2};
use crust_recordstream::{
    BackoffPolicy, ProtocolPreference, RecordStream, RecordStreamConfig, RecordStreamError,
    SeedLinkEndpoint, StateEntry, StateFile, StreamEndpoint, WaveformEnvelope,
};
use crust_slink_proto::{AuthCredentials, StreamConfig, V3Frame, V4Frame};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(3);
const WARNING: &str = "credentials are not sent on SeedLink v3";

#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl Write for Logs {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Logs {
    fn capture() -> (Self, tracing::subscriber::DefaultGuard) {
        let logs = Self::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        (logs, tracing::subscriber::set_default(subscriber))
    }

    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }

    fn assert_warnings(&self, expected: usize) {
        let text = self.text();
        assert_eq!(text.matches(WARNING).count(), expected, "{text}");
        for secret in ["secret-user", "secret-password", "secret-token"] {
            assert!(!text.contains(secret), "{text}");
        }
    }
}

fn record() -> Vec<u8> {
    let sid = SourceId::from_nslc("XX", "TEST", "00", "BHZ").unwrap();
    let start = NsTime::from_ymd_hms_ns(2024, 1, 1, 0, 0, 0, 0).unwrap();
    let mut opts = PackOptions::new(sid, start, 100.0);
    opts.encoding = Encoding::Steim2;
    opts.record_len = 512;
    let (mut records, _) = pack_v2(&opts, SampleSlice::I32(&[1, 2, 3])).unwrap();
    records.pop().unwrap()
}

/// Each connection serves the next sequence and closes, so a live client reconnects. `INFO` is not
/// served (the connection closes).
async fn spawn_server(v4: bool) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut seq = 1u32;
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let (reader, mut writer) = socket.into_split();
            let mut lines = BufReader::new(reader).lines();
            let mut fetch = false;
            while let Ok(Some(line)) = lines.next_line().await {
                let reply: &[u8] = match line.split_ascii_whitespace().next() {
                    Some("HELLO") if v4 => {
                        b"SeedLink v4.0 (mock) :: SLPROTO:4.0 SLPROTO:3.1\r\nmock\r\n"
                    }
                    Some("HELLO") => b"SeedLink v3.1 (mock)\r\nmock\r\n",
                    Some("INFO") => break,
                    Some("STATION") if line.contains("REFUSED") => b"ERROR\r\n",
                    Some("FETCH") => {
                        fetch = true;
                        b"OK\r\n"
                    }
                    Some("END") => {
                        seq += 1;
                        let frame = if v4 {
                            V4Frame::mseed_data(2, u64::from(seq), "XX_TEST", record())
                                .unwrap()
                                .encode()
                        } else {
                            V3Frame::Data {
                                seq,
                                payload: record(),
                            }
                            .encode()
                        };
                        let _ = writer.write_all(&frame.unwrap()).await;
                        if fetch {
                            let _ = writer.write_all(b"END").await;
                        }
                        break;
                    }
                    _ => b"OK\r\n",
                };
                let _ = writer.write_all(reply).await;
            }
        }
    });
    port
}

fn endpoint(port: u16, protocol: ProtocolPreference, auth: bool) -> SeedLinkEndpoint {
    let mut ep = SeedLinkEndpoint::plaintext("127.0.0.1", port);
    ep.protocol = protocol;
    ep.auth = auth.then(|| AuthCredentials::UserPass {
        username: "secret-user".into(),
        password: "secret-password".into(),
    });
    ep
}

fn config(endpoint: StreamEndpoint) -> RecordStreamConfig {
    let mut cfg = RecordStreamConfig::new(
        endpoint,
        vec![StreamConfig {
            station_id: "XX_TEST".into(),
            selectors: Vec::new(),
            last_seq: None,
            last_timestamp: None,
        }],
    );
    cfg.io_timeout = LIMIT;
    cfg.backoff = BackoffPolicy {
        initial: Duration::from_millis(10),
        max: Duration::from_millis(10),
        multiplier: 1.0,
    };
    cfg
}

/// Read three records, each over its own connection.
async fn run(v4: bool, protocol: ProtocolPreference, auth: bool) -> Logs {
    let (logs, _guard) = Logs::capture();
    let port = spawn_server(v4).await;
    let cfg = config(StreamEndpoint::SeedLink(endpoint(port, protocol, auth)));
    let mut stream = RecordStream::connect(cfg).await.unwrap();
    for _ in 0..3 {
        let rec = timeout(LIMIT, stream.next_record()).await.unwrap();
        assert_eq!(rec.unwrap().unwrap().station_id, "XX_TEST");
    }
    logs
}

#[tokio::test]
async fn auto_negotiated_v3_warns_once_across_reconnects() {
    run(false, ProtocolPreference::Auto, true)
        .await
        .assert_warnings(1);
}

#[tokio::test]
async fn pinned_v3_warns_once_across_reconnects() {
    run(false, ProtocolPreference::PinV3, true)
        .await
        .assert_warnings(1);
}

#[tokio::test]
async fn v4_or_no_credentials_does_not_warn() {
    run(true, ProtocolPreference::Auto, true)
        .await
        .assert_warnings(0);
    run(false, ProtocolPreference::Auto, false)
        .await
        .assert_warnings(0);
}

/// The missing login may be the very reason for the refusal, so the hint must not wait for success.
#[tokio::test]
async fn auto_negotiated_v3_warns_when_every_station_is_refused() {
    let (logs, _guard) = Logs::capture();
    let port = spawn_server(false).await;
    let mut cfg = config(StreamEndpoint::SeedLink(endpoint(
        port,
        ProtocolPreference::Auto,
        true,
    )));
    cfg.streams[0].station_id = "XX_REFUSED".into();
    let result = timeout(LIMIT, RecordStream::connect(cfg)).await.unwrap();
    assert!(matches!(
        result.err(),
        Some(RecordStreamError::NoStationsAccepted(_))
    ));
    logs.assert_warnings(1);
}

#[tokio::test]
async fn pinned_v3_warns_before_connecting() {
    let (logs, _guard) = Logs::capture();
    let mut cfg = config(StreamEndpoint::SeedLink(endpoint(
        1,
        ProtocolPreference::PinV3,
        false,
    )));
    // A token, and a server that cannot be reached.
    let StreamEndpoint::SeedLink(ep) = &mut cfg.endpoint else {
        unreachable!()
    };
    ep.auth = Some(AuthCredentials::Jwt("secret-token".into()));
    assert!(RecordStream::connect_info_only(cfg).await.is_err());
    logs.assert_warnings(1);
}

/// A startup gap against the SHM ring is backfilled over SeedLink, with the ring epoch probe on.
async fn run_shm_backfill(protocol: ProtocolPreference) {
    let (logs, _guard) = Logs::capture();
    let port = spawn_server(false).await;
    let dir = tempfile::tempdir().unwrap();
    let ring = dir.path().join("wave.shm");
    let mut writer = ShmRingWriter::create(&ring, 4, 4352).unwrap();
    let mut cfg = config(StreamEndpoint::Shm {
        path: ring,
        backfill: Some(Box::new(endpoint(port, protocol, true))),
    });
    cfg.check_ring_epoch = true;
    let mut stream = RecordStream::connect(cfg).await.unwrap();
    stream.apply_state_file(&StateFile::new(vec![StateEntry {
        station_id: "XX_TEST".into(),
        sequence: Some(1),
        timestamp: None,
    }]));
    let env = WaveformEnvelope::from_mseed_record(9, record()).unwrap();
    writer.write_frame(&env.to_ipc_frame().unwrap()).unwrap();

    let mut sequences = Vec::new();
    while sequences.last() != Some(&9) {
        let rec = timeout(LIMIT, stream.next_record()).await.unwrap();
        sequences.push(rec.unwrap().unwrap().envelope.sequence);
    }
    assert!(sequences.len() > 1, "no backfilled record: {sequences:?}");
    logs.assert_warnings(1);
}

#[tokio::test]
async fn shm_backfill_over_v3_warns_once() {
    run_shm_backfill(ProtocolPreference::Auto).await;
    run_shm_backfill(ProtocolPreference::PinV3).await;
}

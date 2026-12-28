//! #4: reconnects and the last error are readable while the stream is failing.

#![allow(clippy::unwrap_used)]

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use crust_mseed::{Encoding, NsTime, PackOptions, SampleSlice, SourceId, pack_v2};
use crust_recordstream::{
    BackoffPolicy, ConnectionStatus, RecordStream, RecordStreamConfig, RecordStreamError,
    SeedLinkEndpoint, StreamEndpoint,
};
use crust_slink_proto::{AuthCredentials, InfoLevel, StreamConfig, V4Frame};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(3);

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

    fn count(&self, level: &str) -> usize {
        self.text()
            .lines()
            .filter(|l| l.contains(level) && l.contains("crust_recordstream"))
            .count()
    }
}

/// What happens after the first connection, which serves one record and closes.
#[derive(Clone, Copy)]
enum Then {
    /// The listener is gone: connections are refused.
    Refuse,
    /// Each further connection serves one record and closes.
    Serve,
    /// The reply to this command is an error that echoes the password.
    Echo(&'static str),
    /// Station `XX_NOPE` is rejected with a reason that echoes the password.
    RejectOne,
}

async fn spawn_server(then: Then) -> u16 {
    spawn_server_on(0, then).await
}

async fn spawn_server_on(port: u16, then: Then) -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        for connection in 1u64.. {
            let (socket, _) = listener.accept().await.unwrap();
            let (reader, mut writer) = socket.into_split();
            let mut lines = BufReader::new(reader).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let command = line.split_ascii_whitespace().next().unwrap_or_default();
                let reply: &[u8] = match (command, then) {
                    ("HELLO", _) => b"SeedLink v4.0 (mock) :: SLPROTO:4.0\r\nmock\r\n",
                    (_, Then::Echo(failing)) if connection > 1 && command == failing => {
                        b"ERROR AUTH no such login secret-password\r\n"
                    }
                    ("STATION", Then::RejectOne) if line.contains("NOPE") => {
                        b"ERROR ARGUMENTS no such login secret-password\r\n"
                    }
                    ("END", _) => {
                        let frame = V4Frame::mseed_data(2, connection, "XX_TEST", record())
                            .unwrap()
                            .encode()
                            .unwrap();
                        let _ = writer.write_all(&frame).await;
                        break;
                    }
                    _ => b"OK\r\n",
                };
                let _ = writer.write_all(reply).await;
            }
            if matches!(then, Then::Refuse) {
                return;
            }
        }
    });
    port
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

async fn connect(then: Then) -> (RecordStream, ConnectionStatus) {
    let cfg = config(spawn_server(then).await, then);
    let mut stream = RecordStream::connect(cfg).await.unwrap();
    assert!(stream.next_record().await.unwrap().is_some());
    let status = stream.connection_status();
    (stream, status)
}

fn config(port: u16, then: Then) -> RecordStreamConfig {
    let mut endpoint = SeedLinkEndpoint::plaintext("127.0.0.1", port);
    endpoint.auth = Some(AuthCredentials::UserPass {
        username: "user".into(),
        password: "secret-password".into(),
    });
    let mut cfg = RecordStreamConfig::new(
        StreamEndpoint::SeedLink(endpoint),
        ["XX_TEST", "XX_NOPE"]
            .map(|station_id| StreamConfig {
                station_id: station_id.into(),
                selectors: Vec::new(),
                last_seq: None,
                last_timestamp: None,
            })
            .into_iter()
            .take(if matches!(then, Then::RejectOne) {
                2
            } else {
                1
            })
            .collect(),
    );
    cfg.io_timeout = LIMIT;
    cfg.backoff = BackoffPolicy {
        initial: Duration::from_millis(5),
        max: Duration::from_millis(5),
        multiplier: 1.0,
    };
    cfg
}

async fn wait_for_failures(status: &ConnectionStatus, attempts: u32) {
    timeout(LIMIT, async {
        while status.failed_attempts() < attempts {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn refused_reconnects_are_readable_while_next_record_waits() {
    let (logs, _guard) = Logs::capture();
    let started = SystemTime::now();
    let (mut stream, status) = connect(Then::Refuse).await;
    assert_eq!((status.reconnects(), status.failed_attempts()), (0, 0));
    assert!(status.last_error().is_none());

    let consumer = tokio::spawn(async move { stream.next_record().await.map(drop) });
    wait_for_failures(&status, 5).await;
    let error = status.last_error().unwrap();
    assert!(!error.message.is_empty());
    assert!(error.at >= started);
    assert_eq!(status.reconnects(), 0);
    assert!(!consumer.is_finished());
    consumer.abort();

    assert_eq!(logs.count(" WARN "), 1, "{}", logs.text());
    assert!(logs.count("DEBUG") >= 5, "{}", logs.text());
}

#[tokio::test]
async fn reconnects_are_counted_and_a_flapping_server_warns_once() {
    let (logs, _guard) = Logs::capture();
    let (mut stream, status) = connect(Then::Serve).await;
    for _ in 0..3 {
        assert!(stream.next_record().await.unwrap().is_some());
    }
    assert_eq!((status.reconnects(), status.failed_attempts()), (3, 0));
    // The last error is kept after recovery.
    assert!(status.last_error().is_some());
    assert_eq!(logs.count(" WARN "), 1, "{}", logs.text());
    assert_eq!(logs.count(" INFO "), 1, "{}", logs.text());
}

#[tokio::test]
async fn an_echoed_password_is_redacted_in_status_and_logs() {
    let (logs, _guard) = Logs::capture();
    let (mut stream, status) = connect(Then::Echo("STATION")).await;
    let consumer = tokio::spawn(async move { stream.next_record().await.map(drop) });
    wait_for_failures(&status, 3).await;
    consumer.abort();
    let message = status.last_error().unwrap().message;
    assert!(message.contains("no such login <redacted>"), "{message}");
    assert!(!logs.text().contains("secret-password"), "{}", logs.text());
}

#[tokio::test]
async fn an_error_that_ends_the_stream_is_recorded_too() {
    // Without a subscriber here, tracing may cache the log callsites as disabled for other tests.
    let (_logs, _guard) = Logs::capture();
    let (mut stream, status) = connect(Then::Echo("AUTH")).await;
    let error = timeout(LIMIT, stream.next_record()).await.unwrap();
    assert!(matches!(error, Err(RecordStreamError::AuthFailed(_))));
    let message = status.last_error().unwrap().message;
    assert!(message.contains("authentication failed"), "{message}");
    assert!(!message.contains("secret-password"), "{message}");
}

#[tokio::test]
async fn an_echoed_password_is_redacted_in_the_rejected_station_warning() {
    let (logs, _guard) = Logs::capture();
    let _connected = connect(Then::RejectOne).await;
    let text = logs.text();
    assert!(text.contains("no such login <redacted>"), "{text}");
    assert!(!text.contains("secret-password"), "{text}");
}

#[tokio::test]
async fn a_connection_lost_during_request_info_is_recorded() {
    let (_logs, _guard) = Logs::capture();
    let (mut stream, status) = connect(Then::Serve).await;
    assert_eq!(status.last_error(), None);
    // The first connection has closed by now, which only the request notices.
    assert!(stream.request_info(InfoLevel::Id).await.is_err());
    assert!(status.last_error().is_some());
}

#[tokio::test]
async fn failures_before_the_first_connection_are_readable() {
    let (_logs, _guard) = Logs::capture();
    // A port nothing listens on yet.
    let free = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);

    let status = ConnectionStatus::default();
    let connecting = tokio::spawn(RecordStream::connect_with_status(
        config(port, Then::Serve),
        status.clone(),
    ));
    wait_for_failures(&status, 3).await;
    assert!(!status.last_error().unwrap().message.is_empty());
    assert!(!connecting.is_finished());

    spawn_server_on(port, Then::Serve).await;
    let mut stream = timeout(LIMIT, connecting).await.unwrap().unwrap().unwrap();
    assert_eq!((status.reconnects(), status.failed_attempts()), (0, 0));
    // The stream goes on reporting into the same status.
    for _ in 0..2 {
        assert!(stream.next_record().await.unwrap().is_some());
    }
    assert_eq!(status.reconnects(), 1);
}

#[tokio::test]
async fn an_echoed_password_is_redacted_before_the_first_connection() {
    let (logs, _guard) = Logs::capture();
    let then = Then::Echo("DATA");
    let port = spawn_server(then).await;
    // The mock behaves on its first connection only.
    drop(tokio::net::TcpStream::connect(("127.0.0.1", port)).await);

    let status = ConnectionStatus::default();
    let connecting = tokio::spawn(RecordStream::connect_with_status(
        config(port, then),
        status.clone(),
    ));
    wait_for_failures(&status, 2).await;
    connecting.abort();
    let message = status.last_error().unwrap().message;
    assert!(message.contains("no such login <redacted>"), "{message}");
    assert!(!logs.text().contains("secret-password"), "{}", logs.text());
}

#[tokio::test]
async fn a_refused_station_at_startup_is_recorded() {
    let (_logs, _guard) = Logs::capture();
    let mut cfg = config(spawn_server(Then::RejectOne).await, Then::RejectOne);
    cfg.streams.retain(|s| s.station_id == "XX_NOPE");
    let status = ConnectionStatus::default();
    let result = RecordStream::connect_with_status(cfg, status.clone()).await;
    assert!(matches!(
        result.err(),
        Some(RecordStreamError::NoStationsAccepted(_))
    ));
    let message = status.last_error().unwrap().message;
    assert!(!message.contains("secret-password"), "{message}");
}

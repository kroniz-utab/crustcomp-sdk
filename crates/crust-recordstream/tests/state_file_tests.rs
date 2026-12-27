#![allow(clippy::unwrap_used)]

use crust_ipc::ShmRingWriter;
use crust_recordstream::{
    RecordStream, RecordStreamConfig, StateEntry, StateFile, StateFileFormat, StreamEndpoint,
};
use crust_slink_proto::StreamConfig;

fn assert_send_static<T: Send + 'static>(_: &T) {}

#[tokio::test]
async fn state_file_writes_the_same_bytes_as_save_state() {
    let dir = tempfile::tempdir().unwrap();
    let ring = dir.path().join("wave.shm");
    let _writer = ShmRingWriter::create(&ring, 4, 4352).unwrap();
    let config = RecordStreamConfig::new(
        StreamEndpoint::Shm {
            path: ring,
            backfill: None,
        },
        vec![StreamConfig {
            station_id: "YY_*".into(),
            selectors: Vec::new(),
            last_seq: Some(5),
            last_timestamp: None,
        }],
    );
    let mut stream = RecordStream::connect(config).await.unwrap();
    let mut saved = StateFile::new(vec![StateEntry {
        station_id: "YY_AAA".into(),
        sequence: Some(42),
        timestamp: Some("2024-01-01T00:00:00Z".into()),
    }]);
    saved.ring_epoch = Some("00ab12cd34ef5678".into());
    stream.apply_state_file(&saved);

    let state = stream.state_file();
    assert_send_static(&state);
    assert!(!dir.path().join("a.state").exists());

    for format in [StateFileFormat::V2, StateFileFormat::Legacy] {
        let (a, b) = (dir.path().join("a.state"), dir.path().join("b.state"));
        stream.save_state(&a, format).unwrap();
        state.write_atomic(&b, format).unwrap();
        assert_eq!(std::fs::read(&a).unwrap(), std::fs::read(&b).unwrap());
    }
    assert_eq!(state.ring_epoch.as_deref(), Some("00ab12cd34ef5678"));
    let ids: Vec<&str> = state
        .entries
        .iter()
        .map(|e| e.station_id.as_str())
        .collect();
    assert_eq!(ids, ["YY_*", "YY_AAA"]);
}

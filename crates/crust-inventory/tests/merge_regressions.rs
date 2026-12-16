//! Characterization of inventory merge semantics (first-seen wins, fill only empty fields).
use std::fs;
use std::time::{Duration, Instant};

use crust_inventory::parsers::parse_inventory_file;
use crust_inventory::*;

fn chan(code: &str, start: &str) -> Channel {
    Channel {
        location: String::new(),
        code: code.into(),
        latitude: 0.0,
        longitude: 0.0,
        elevation: 0.0,
        depth: 0.0,
        azimuth: 0.0,
        dip: -90.0,
        sample_rate: 20.0,
        sensor_description: String::new(),
        stage_gain: 1.0,
        gain_units: "M/S".into(),
        start: Some(start.into()),
        end: None,
    }
}

fn sta(
    net: &str,
    code: &str,
    start: &str,
    site: &str,
    end: Option<&str>,
    ch: Vec<Channel>,
) -> Station {
    Station {
        network: net.into(),
        code: code.into(),
        latitude: 1.0,
        longitude: 2.0,
        elevation: 3.0,
        site_name: site.into(),
        start: Some(start.into()),
        end: end.map(Into::into),
        channels: ch,
    }
}

fn net(code: &str, desc: Option<&str>, stations: Vec<Station>) -> Network {
    Network {
        code: code.into(),
        description: desc.map(Into::into),
        start: None,
        end: None,
        stations,
    }
}

fn snap(networks: Vec<Network>) -> InventorySnapshot {
    let mut s = InventorySnapshot::empty("files");
    s.networks = networks;
    s
}

#[test]
fn merge_keeps_first_seen_and_fills_only_empty_fields() {
    let mut a = snap(vec![net(
        "IU",
        None,
        vec![sta("IU", "ANMO", "s1", "", None, vec![chan("BHZ", "c1")])],
    )]);
    let b = snap(vec![
        net(
            "IU",
            Some("x"),
            vec![
                sta(
                    "IU",
                    "ANMO",
                    "s1",
                    "Albuquerque",
                    Some("e1"),
                    vec![chan("BHZ", "c1"), chan("BHN", "c1")],
                ),
                sta("IU", "ANMO", "s2", "second", None, vec![]),
                sta(
                    "IU",
                    "ANMO",
                    "s1",
                    "other",
                    Some("e2"),
                    vec![chan("BHE", "c1")],
                ),
            ],
        ),
        net("GE", None, vec![]),
    ]);
    a.merge_from(b);
    a.normalize();

    let expected = snap(vec![
        net("GE", None, vec![]),
        net(
            "IU",
            Some("x"),
            vec![
                sta(
                    "IU",
                    "ANMO",
                    "s1",
                    "Albuquerque",
                    Some("e1"),
                    vec![chan("BHE", "c1"), chan("BHN", "c1"), chan("BHZ", "c1")],
                ),
                sta("IU", "ANMO", "s2", "second", None, vec![]),
            ],
        ),
    ]);
    assert_eq!(a, expected);
}

fn stationxml(net: &str, sta: &str, start: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<FDSNStationXML xmlns="http://www.fdsn.org/xml/station/1" schemaVersion="1.1"><Source>t</Source>
 <Network code="{net}"><Station code="{sta}" startDate="{start}">
   <Latitude>1</Latitude><Longitude>2</Longitude><Elevation>3</Elevation><Site><Name>S</Name></Site>
   <Channel code="BHZ" locationCode="00" startDate="{start}">
    <Latitude>1</Latitude><Longitude>2</Longitude><Elevation>3</Elevation>
    <Depth>0</Depth><Azimuth>0</Azimuth><Dip>-90</Dip><SampleRate>20</SampleRate>
    <Response><InstrumentSensitivity><Value>100</Value><Frequency>1</Frequency>
     <InputUnits><Name>M/S</Name></InputUnits><OutputUnits><Name>COUNTS</Name></OutputUnits>
    </InstrumentSensitivity></Response>
   </Channel></Station></Network></FDSNStationXML>"#
    )
}

#[test]
fn directory_merge_equals_pairwise_merge() {
    let dir = tempfile::tempdir().unwrap();
    // Overlapping (same station repeated across files) and disjoint stations, two networks.
    for i in 0..12 {
        let net = if i % 4 == 0 { "GE" } else { "XX" };
        let code = format!("S{}", i % 5);
        let start = if i % 3 == 0 {
            "2020-01-01T00:00:00"
        } else {
            "2021-01-01T00:00:00"
        };
        fs::write(
            dir.path().join(format!("f{i:02}.xml")),
            stationxml(net, &code, start),
        )
        .unwrap();
    }
    let mut paths: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    paths.sort();
    let mut expected = InventorySnapshot::empty("files");
    for p in &paths {
        expected.merge_from(parse_inventory_file(p).unwrap());
    }
    expected.normalize();

    let got = DirectInventory::load_dir(dir.path()).unwrap();
    assert_eq!(got.snapshot(), &expected);
}

#[test]
fn merging_overlapping_stations_is_not_quadratic() {
    let stations = |tag: &str| -> Vec<Station> {
        (0..20_000)
            .map(|i| {
                sta(
                    "XX",
                    &format!("S{i}"),
                    "s",
                    tag,
                    None,
                    vec![chan("BHZ", "c")],
                )
            })
            .collect()
    };
    let mut combined = snap(vec![net("XX", None, stations(""))]);
    let incoming = snap(vec![net("XX", None, stations("x"))]);
    let start = Instant::now();
    combined.merge_from(incoming);
    let took = start.elapsed();
    assert_eq!(combined.networks[0].stations.len(), 20_000);
    assert_eq!(combined.networks[0].stations[7].site_name, "x");
    if !cfg!(debug_assertions) {
        assert!(
            took < Duration::from_millis(200),
            "quadratic merge: {took:?}"
        );
    }
}

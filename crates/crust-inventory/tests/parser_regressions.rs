//! Public-API regression tests for Tier 1 / Tier 2 Inventory parser bugs.
use std::fs;
use std::path::Path;

use crust_config::CrustRoot;
use crust_inventory::*;

fn stationxml(sta_attrs: &str, chan_attrs: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<FDSNStationXML xmlns="http://www.fdsn.org/xml/station/1" schemaVersion="1.1">
 <Source>t</Source>
 <Network code="XX"><Station code="STA" {sta_attrs}>
   <Latitude>1</Latitude><Longitude>2</Longitude><Elevation>3</Elevation>
   <Site><Name>S</Name></Site>
   <Channel code="BHZ" locationCode="00" {chan_attrs}>
    <Latitude>1</Latitude><Longitude>2</Longitude><Elevation>3</Elevation>
    <Depth>0</Depth><Azimuth>0</Azimuth><Dip>-90</Dip><SampleRate>20</SampleRate>
    <Response><InstrumentSensitivity><Value>100</Value><Frequency>1</Frequency>
     <InputUnits><Name>M/S</Name></InputUnits><OutputUnits><Name>COUNTS</Name></OutputUnits>
    </InstrumentSensitivity></Response>
   </Channel></Station></Network></FDSNStationXML>"#
    )
}

fn sc3ml(start: &str, end: &str, stream_gain: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<seiscomp xmlns="http://geofon.gfz-potsdam.de/ns/seiscomp3-schema/0.12" version="0.12"><Inventory>
 <responsePAZ publicID="PAZ/1"><type>A</type><gain>1500.0</gain><gainFrequency>1.0</gainFrequency>
  <normalizationFactor>1.0</normalizationFactor><normalizationFrequency>1.0</normalizationFrequency>
  <zeros>(0,0)</zeros><poles>(-1,1) (-1,-1)</poles></responsePAZ>
 <sensor publicID="Sensor/1" name="S"><unit>M/S</unit><response>PAZ/1</response></sensor>
 <datalogger publicID="DL/1" name="D"><gain>400000.0</gain>
  <decimation sampleRateNumerator="20" sampleRateDenominator="1"><analogueFilterChain></analogueFilterChain><digitalFilterChain></digitalFilterChain></decimation></datalogger>
 <network publicID="N/XX" code="XX"><station publicID="S/XX/STA" code="STA">
   <start>{start}</start>{end}
   <latitude>1</latitude><longitude>2</longitude><elevation>3</elevation>
   <sensorLocation publicID="L/00" code="00">
    <stream code="BHZ" sensor="Sensor/1" datalogger="DL/1"><start>{start}</start>{end}
     <sampleRate>20</sampleRate>{stream_gain}</stream>
   </sensorLocation></station></network></Inventory></seiscomp>"#
    )
}

fn seed(rec_len: usize, start: &str, end: &str, net: &str) -> Vec<u8> {
    let fb = |kind: &str, body: &str| format!("{kind}{:04}{body}", 7 + body.len());
    let pad = |seq: usize, kind: char, payload: &[u8]| -> Vec<u8> {
        let mut rec = format!("{seq:06}{kind} ").into_bytes();
        rec.extend_from_slice(payload);
        rec.resize(rec_len, b' ');
        rec
    };
    let mut out = Vec::new();
    let b010 = fb(
        "010",
        "02.409,1995,001,00:00:00~2030,001,00:00:00~2026,001,00:00:00~Org~Lbl~",
    );
    out.extend(pad(1, 'V', b010.as_bytes()));
    let abbr = format!(
        "{}{}",
        fb("033", "001Guralp~"),
        fb("034", "001M/S~Meters per Second~")
    );
    out.extend(pad(2, 'A', abbr.as_bytes()));
    let b050 = fb(
        "050",
        &format!("TEST  10.000000  20.000000  100.00002000Test Site~000321021{start}~{end}~N{net}"),
    );
    let b052 = fb(
        "052",
        &format!(
            "00HHZ0000001~001000 10.000000  20.000000  100.0  0.0  0.0-90.00001091.0000E+020.0000E+000000CG~{start}~{end}~N"
        ),
    );
    let b058 = fb("058", "00 1.50000E+09 1.00000E+0000");
    out.extend(pad(3, 'S', format!("{b050}{b052}{b058}").as_bytes()));
    out
}

/// Tier 1 must emit ISO-8601 epochs and drop open-epoch sentinels (model.rs doc; Tier 2 does).
#[test]
fn tier1_seed_epochs_are_iso_and_sentinel_end_is_open() {
    let b = seed(512, "2020,001,00:00:00", "2599,365,23:59:59.9999", "XX");
    let p = Some(Path::new("x.dataless"));
    let t1 = parse_inventory_bytes(p, &b).unwrap();
    let t2 = parse_response_inventory_bytes(p, &b).unwrap();
    let (s1, s2) = (&t1.networks[0].stations[0], &t2.networks[0].stations[0]);
    assert_eq!(s2.end, None, "Tier 2 control");
    assert_eq!(
        s1.start.as_deref(),
        s2.start.as_deref(),
        "Tier1 start must match Tier2 ISO"
    );
    assert_eq!(s1.end, None, "sentinel end must be open-ended");
    assert_eq!(s1.channels[0].end, None);
}

#[test]
fn tier1_stationxml_sentinel_end_is_open() {
    let xml = stationxml(
        r#"endDate="2599-12-31T23:59:59Z""#,
        r#"endDate="2599-12-31T23:59:59Z""#,
    );
    let t1 = parse_inventory_bytes(None, xml.as_bytes()).unwrap();
    assert_eq!(t1.networks[0].stations[0].end, None);
    assert_eq!(t1.networks[0].stations[0].channels[0].end, None);
}

#[test]
fn tier1_sc3ml_sentinel_end_is_open() {
    let xml = sc3ml(
        "2010-01-01T00:00:00.0000Z",
        "<end>2599-12-31T23:59:59.0000Z</end>",
        "",
    );
    let t1 = parse_inventory_bytes(None, xml.as_bytes()).unwrap();
    assert_eq!(t1.networks[0].stations[0].end, None);
}

/// Same instant spelled two ways in two files must not yield two station epochs.
#[test]
fn same_instant_spelled_differently_is_one_station_epoch() {
    let tmp = tempfile::tempdir().unwrap();
    let root = CrustRoot::from_path(tmp.path()).unwrap();
    crust_config::init_root(&root).unwrap();
    let dir = root.inventory_dir();
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("a.sc3ml"),
        sc3ml("2010-01-01T00:00:00.0000Z", "", ""),
    )
    .unwrap();
    fs::write(
        dir.join("b.xml"),
        stationxml(
            r#"startDate="2010-01-01T00:00:00Z""#,
            r#"startDate="2010-01-01T00:00:00Z""#,
        ),
    )
    .unwrap();
    let rep = sync_inventory(&root).unwrap();
    assert_eq!(
        rep.stations, 1,
        "one physical station epoch, got duplicates"
    );
}

/// Epoch strings are canonical UTC `YYYY-MM-DDTHH:MM:SS[.f]Z` so equality and ordering are correct.
#[test]
fn epochs_are_canonical_utc_with_offsets_and_fractions_resolved() {
    for (raw, want) in [
        ("2010-01-01T00:00:00.0000Z", "2010-01-01T00:00:00Z"),
        ("2010-01-01T00:00:00", "2010-01-01T00:00:00Z"),
        ("2010-01-01", "2010-01-01T00:00:00Z"),
        ("2010-01-01T00:00:00.120Z", "2010-01-01T00:00:00.12Z"),
        ("2010-01-01T01:00:00+01:00", "2010-01-01T00:00:00Z"),
        ("2009-12-31T19:00:00-05:00", "2010-01-01T00:00:00Z"),
        ("2010-01-01T00:30:00.5+05:30", "2009-12-31T19:00:00.5Z"),
        ("2016-12-31T23:59:60Z", "2016-12-31T23:59:60Z"),
    ] {
        let xml = stationxml(&format!(r#"startDate="{raw}""#), "");
        let snap = parse_inventory_bytes(None, xml.as_bytes()).unwrap();
        assert_eq!(
            snap.networks[0].stations[0].start.as_deref(),
            Some(want),
            "input {raw}"
        );
    }
    let b = seed(512, "2010,001,00:00:00.1200", "", "XX");
    let snap = parse_inventory_bytes(Some(Path::new("x.dataless")), &b).unwrap();
    assert_eq!(
        snap.networks[0].stations[0].start.as_deref(),
        Some("2010-01-01T00:00:00.12Z")
    );
}

/// Tier 1 `stage_gain` ("overall sensitivity") must include the sensor stage when the stream has no `<gain>`.
#[test]
fn sc3ml_tier1_gain_without_stream_gain_matches_tier2_overall_sensitivity() {
    let xml = sc3ml("2010-01-01T00:00:00.0000Z", "", "");
    let t1 = parse_inventory_bytes(None, xml.as_bytes()).unwrap();
    let t2 = parse_response_inventory_bytes(None, xml.as_bytes()).unwrap();
    let g1 = t1.networks[0].stations[0].channels[0].stage_gain;
    let g2 = t2.networks[0].stations[0].channels[0].stage_gain;
    assert_eq!(g2, 1500.0 * 400000.0, "Tier 2 control");
    assert_eq!(g1, g2, "Tier 1 stage_gain is datalogger-only");
}

/// Tier 1 and Tier 2 must agree on a blank SEED network code (`XX`).
#[test]
fn seed_blank_network_code_is_same_in_both_tiers() {
    let b = seed(512, "2020,001,00:00:00", "", "  ");
    let p = Some(Path::new("x.dataless"));
    let t1 = parse_inventory_bytes(p, &b).unwrap();
    let t2 = parse_response_inventory_bytes(p, &b).unwrap();
    assert_eq!(t1.networks[0].code, t2.networks[0].code);
}

/// The XML root element is found even behind a prolog longer than any fixed scan window.
#[test]
fn detect_format_finds_root_after_long_leading_comment() {
    let xml = stationxml("", "").replacen(
        "<FDSNStationXML",
        &format!("<!-- {} -->\n<FDSNStationXML", "license ".repeat(700)),
        1,
    );
    assert_eq!(
        detect_format(Some(Path::new("a.xml")), xml.as_bytes()).unwrap(),
        InventoryFormat::StationXml
    );
    let sc = sc3ml("2010-01-01T00:00:00Z", "", "").replacen(
        "<seiscomp",
        &format!(
            "<!DOCTYPE x>\u{feff}<!-- {} -->\n<seiscomp",
            "c".repeat(9000)
        ),
        1,
    );
    assert_eq!(
        detect_format(None, sc.as_bytes()).unwrap(),
        InventoryFormat::Sc3ml
    );
}

/// A StationXML-looking word in a comment must not make an unrelated XML file StationXML.
#[test]
fn detect_format_ignores_root_names_inside_comments() {
    let xml = r#"<?xml version="1.0"?><!-- <FDSNStationXML> --><other/>"#;
    assert!(detect_format(None, xml.as_bytes()).is_err());
}

fn latin1_stationxml(declared: &str) -> Vec<u8> {
    let mut xml = stationxml("", "")
        .replace("UTF-8", declared)
        .replace("<Name>S</Name>", "<Name>S\u{1}o Paulo</Name>")
        .into_bytes();
    let at = xml.iter().position(|b| *b == 1).unwrap();
    xml[at] = 0xE3; // 'ã' in Latin-1, invalid as UTF-8
    xml
}

/// Non-UTF-8 input fails with an explicit, actionable error naming the file (not "unknown format").
#[test]
fn xml_in_unsupported_encoding_is_reported_explicitly() {
    let p = Some(Path::new("/data/legacy.xml"));
    for (declared, name) in [("ISO-8859-1", "ISO-8859-1"), ("UTF-8", "invalid UTF-8")] {
        let xml = latin1_stationxml(declared);
        for err in [
            parse_inventory_bytes(p, &xml).unwrap_err().to_string(),
            parse_response_inventory_bytes(p, &xml)
                .unwrap_err()
                .to_string(),
        ] {
            assert!(err.contains("unsupported encoding"), "{err}");
            assert!(err.contains(name), "{err}");
            assert!(err.contains("convert the file to UTF-8"), "{err}");
            assert!(err.contains("/data/legacy.xml"), "{err}");
            assert!(!err.contains("unrecognized inventory format"), "{err}");
        }
    }
}

/// A file that merely declares another encoding but is pure ASCII is byte-identical UTF-8 and still parses.
#[test]
fn ascii_only_xml_declaring_latin1_still_parses() {
    let xml = stationxml("", "").replace("UTF-8", "ISO-8859-1");
    assert!(parse_inventory_bytes(None, xml.as_bytes()).is_ok());
}

/// `<Latitude>`/`<Longitude>` are required by the StationXML schema; missing ones must not become (0, 0).
#[test]
fn stationxml_station_without_coordinates_is_rejected() {
    let xml = r#"<?xml version="1.0"?>
<FDSNStationXML xmlns="http://www.fdsn.org/xml/station/1" schemaVersion="1.1"><Source>t</Source>
 <Network code="XX"><Station code="STA"><Site><Name>S</Name></Site>
 <Channel code="BHZ" locationCode=""><SampleRate>20</SampleRate></Channel></Station></Network></FDSNStationXML>"#;
    let errs = [
        parse_inventory_bytes(None, xml.as_bytes())
            .unwrap_err()
            .to_string(),
        parse_response_inventory_bytes(None, xml.as_bytes())
            .unwrap_err()
            .to_string(),
    ];
    for err in errs {
        assert!(err.contains("XX.STA"), "{err}");
        assert!(err.contains("Latitude"), "{err}");
    }
    let only_lat = xml.replace("<Site>", "<Latitude>1</Latitude><Site>");
    let err = parse_inventory_bytes(None, only_lat.as_bytes())
        .unwrap_err()
        .to_string();
    assert!(err.contains("Longitude") && err.contains("XX.STA"), "{err}");
}

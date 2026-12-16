use std::fs;
use std::path::Path;

use crust_config::CrustRoot;
use crust_inventory::{
    ChannelResponse, DirectResponseInventory, InventoryConfig, InventoryError, InventoryReader,
    MmapInventory, MmapResponseInventory, RESPONSE_CACHE_FILE_NAME,
    RESPONSE_INVENTORY_SCHEMA_VERSION, ResponseChannel, ResponseFilter, ResponseInventoryReader,
    ResponseInventorySnapshot, ResponseNetwork, ResponseStation, RestrictedStatus,
    parse_response_inventory_bytes, sync_inventory, sync_response_inventory,
};
use tempfile::TempDir;

fn format_blockette(kind: &str, body: &str) -> String {
    format!("{kind}{:04}{body}", 7 + body.len())
}

fn pack_seed_records(
    rec_len: usize,
    exp: &str,
    abbr_blockettes: &str,
    sta_blockettes: &str,
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut seq = 1usize;
    let mut push_stream = |kind: char, payload: &[u8]| {
        let cap = rec_len - 8;
        if payload.is_empty() {
            let mut rec = format!("{seq:06}{kind} ").into_bytes();
            rec.resize(rec_len, b' ');
            out.extend_from_slice(&rec);
            seq += 1;
            return;
        }
        for (idx, chunk) in payload.chunks(cap).enumerate() {
            let cont = if idx == 0 { ' ' } else { '*' };
            let mut rec = format!("{seq:06}{kind}{cont}").into_bytes();
            rec.extend_from_slice(chunk);
            rec.resize(rec_len, b' ');
            out.extend_from_slice(&rec);
            seq += 1;
        }
    };

    let b010 = format_blockette(
        "010",
        &format!("02.4{exp}1995,001,00:00:00~2030,001,00:00:00~2026,001,00:00:00~Org~Lbl~"),
    );
    push_stream('V', b010.as_bytes());
    push_stream('A', abbr_blockettes.as_bytes());
    push_stream('S', sta_blockettes.as_bytes());
    out
}

#[test]
fn lightweight_inventory_rkyv_preserved_and_opt_in_config_respected() {
    let temp = TempDir::new().expect("tempdir");
    let root = CrustRoot::from_path(temp.path()).expect("root");
    crust_config::init_root(&root).expect("init");

    let default_cfg = InventoryConfig::load_from_root(&root).expect("load default config");
    assert!(!default_cfg.sync_responses);

    let xml = r#"<?xml version="1.0"?>
<FDSNStationXML xmlns="http://www.fdsn.org/xml/station/1" schemaVersion="1.1">
  <Network code="IU" restrictedStatus="open">
    <Station code="ANMO" restrictedStatus="closed">
      <Latitude>34.9459</Latitude><Longitude>-106.4572</Longitude><Elevation>1820.0</Elevation>
      <Site><Name>Albuquerque, New Mexico</Name></Site>
      <Channel code="BHZ" locationCode="00" restrictedStatus="closed">
        <Depth>100.0</Depth><Azimuth>0.0</Azimuth><Dip>-90.0</Dip>
        <SampleRate>20.0</SampleRate>
        <Sensor><Model>KS-54000</Model></Sensor>
        <Response>
          <InstrumentSensitivity>
            <Value>2.5e9</Value><Frequency>0.02</Frequency>
            <InputUnits><Name>M/S</Name></InputUnits>
            <OutputUnits><Name>COUNTS</Name></OutputUnits>
          </InstrumentSensitivity>
          <Stage number="1">
            <PolesZeros>
              <InputUnits><Name>M/S</Name></InputUnits>
              <OutputUnits><Name>V</Name></OutputUnits>
              <PzTransferFunctionType>LAPLACE (RADIANS/SECOND)</PzTransferFunctionType>
              <NormalizationFactor>8.6e4</NormalizationFactor>
              <NormalizationFrequency>0.02</NormalizationFrequency>
              <Zero number="0"><Real>0.0</Real><Imaginary>0.0</Imaginary></Zero>
              <Pole number="0"><Real>-0.012</Real><Imaginary>0.012</Imaginary></Pole>
            </PolesZeros>
            <StageGain><Value>2000.0</Value><Frequency>0.02</Frequency></StageGain>
          </Stage>
        </Response>
      </Channel>
    </Station>
  </Network>
</FDSNStationXML>"#;
    fs::write(root.inventory_dir().join("anmo.xml"), xml).expect("write xml");

    let sync_report = sync_inventory(&root).expect("default sync_inventory");
    assert_eq!(sync_report.channels, 1);

    let entries_default: Vec<String> = fs::read_dir(root.var_cache_dir())
        .expect("read var/cache")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries_default, vec!["inventory.rkyv".to_string()]);
    let primary_bytes_before =
        fs::read(root.var_cache_dir().join("inventory.rkyv")).expect("read primary cache");

    let resp_report = sync_response_inventory(&root).expect("sync_response_inventory");
    assert_eq!(resp_report.files_parsed, 1);
    assert_eq!(resp_report.networks, 1);
    assert_eq!(resp_report.stations, 1);
    assert_eq!(resp_report.channels, 1);
    assert_eq!(resp_report.unique_responses, 1);

    let mut entries_after: Vec<String> = fs::read_dir(root.var_cache_dir())
        .expect("read var/cache")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    entries_after.sort();
    assert_eq!(
        entries_after,
        vec![
            "inventory-responses.rkyv".to_string(),
            "inventory.rkyv".to_string()
        ]
    );
    let primary_bytes_after =
        fs::read(root.var_cache_dir().join("inventory.rkyv")).expect("read primary cache");
    assert_eq!(primary_bytes_before, primary_bytes_after);
    assert!(resp_report.bytes_written > primary_bytes_before.len());

    // Enabling [inventory].sync_responses = true causes sync_inventory to emit both caches.
    fs::remove_file(root.var_cache_dir().join(RESPONSE_CACHE_FILE_NAME))
        .expect("remove resp cache");
    fs::write(
        root.global_config_path(),
        "[inventory]\nsource = \"files\"\nsync_responses = true\n",
    )
    .expect("write global.toml");
    let enabled_cfg = InventoryConfig::load_from_root(&root).expect("load enabled config");
    assert!(enabled_cfg.sync_responses);

    sync_inventory(&root).expect("sync_inventory with sync_responses=true");
    assert!(
        root.var_cache_dir()
            .join(RESPONSE_CACHE_FILE_NAME)
            .is_file()
    );
    let primary_bytes_opt_in =
        fs::read(root.var_cache_dir().join("inventory.rkyv")).expect("read primary cache");
    assert_eq!(primary_bytes_before, primary_bytes_opt_in);
}

#[test]
fn stationxml_full_metadata_all_five_filters_polynomial_and_empty_tags() {
    let temp = TempDir::new().expect("tempdir");
    let root = CrustRoot::from_path(temp.path()).expect("root");
    crust_config::init_root(&root).expect("init");

    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<FDSNStationXML xmlns="http://www.fdsn.org/xml/station/1" schemaVersion="1.2">
  <Network code="IU" startDate="1988-01-01T00:00:00Z" restrictedStatus="open" sourceID="FDSN:IU" alternateCode="IU_ALT" historicalCode="IU_HIST">
    <Description>Global Seismograph Network</Description>
    <Identifier>doi:10.7914/SN/IU</Identifier>
    <TotalNumberStations>1</TotalNumberStations>
    <Comment id="1" subject="Network Note">
      <Value>Primary backbone</Value>
      <BeginEffectiveTime>2020-01-01T00:00:00Z</BeginEffectiveTime>
      <Author><Name>USGS</Name></Author>
    </Comment>
    <Operator>
      <Agency>USGS ASL</Agency>
      <Contact><Name>Operations</Name></Contact>
      <WebSite>https://earthquake.usgs.gov</WebSite>
    </Operator>
    <Station code="COLA" startDate="2005-01-01T00:00:00Z" endDate="2500-12-31T23:59:59Z" restrictedStatus="partial" sourceID="FDSN:IU_COLA" alternateCode="COLA_ALT">
      <Latitude>64.8736</Latitude><Longitude>-147.8616</Longitude><Elevation>84.0</Elevation>
      <WaterLevel>12.5</WaterLevel>
      <Vault>Borehole vault</Vault>
      <Geology>Schist</Geology>
      <CreationDate>2005-01-01T00:00:00Z</CreationDate>
      <TerminationDate>2500-12-31T23:59:59Z</TerminationDate>
      <Site><Name>College Outpost</Name><Country>USA</Country></Site>
      <Equipment resourceId="EQ/STA/1">
        <Type>UPS</Type><Manufacturer>APC</Manufacturer><Model>SmartUPS</Model>
        <SerialNumber>SN-1</SerialNumber>
      </Equipment>
      <Channel code="BHZ" locationCode="00" startDate="2020-01-01T00:00:00Z" restrictedStatus="closed" alternateCode="BHZ_ALT" historicalCode="BHZ_OLD">
        <Depth>10.0</Depth><Azimuth>0.0</Azimuth><Dip>-90.0</Dip>
        <WaterLevel>1.5</WaterLevel>
        <Type>CONTINUOUS</Type>
        <Type>GEOPHYSICAL</Type>
        <SampleRateRatio><NumberSamples>40</NumberSamples><NumberSeconds>1</NumberSeconds></SampleRateRatio>
        <ClockDrift>0.0001</ClockDrift>
        <CalibrationUnits><Name>A</Name><Description>Amperes</Description></CalibrationUnits>
        <Sensor resourceId="EQ/SENS/1">
          <Type>Broadband</Type>
          <Description>Streckeisen STS-2</Description>
          <Manufacturer>Streckeisen</Manufacturer>
          <Model>STS-2</Model>
          <SerialNumber>12345</SerialNumber>
        </Sensor>
        <PreAmplifier resourceId="EQ/PRE/1"><Model>Pre-1</Model></PreAmplifier>
        <DataLogger resourceId="EQ/DL/1"><Model>Q330</Model></DataLogger>
        <Equipment resourceId="EQ/CHAN/1"/>
        <Comment id="7" subject="Calibration"><Value>Annual cal</Value></Comment>
        <Response>
          <InstrumentSensitivity>
            <Value>1.25e9</Value><Frequency>0.05</Frequency>
            <InputUnits><Name>M/S</Name><Description>Velocity</Description></InputUnits>
            <OutputUnits><Name>COUNTS</Name></OutputUnits>
          </InstrumentSensitivity>
          <Stage number="1">
            <PolesZeros>
              <InputUnits><Name>M/S</Name></InputUnits>
              <OutputUnits><Name>V</Name></OutputUnits>
              <PzTransferFunctionType>LAPLACE (RADIANS/SECOND)</PzTransferFunctionType>
              <NormalizationFactor>6e7</NormalizationFactor>
              <NormalizationFrequency>1.0</NormalizationFrequency>
              <Zero number="1"><Real>1.0</Real><Imaginary>0.0</Imaginary></Zero>
              <Zero number="0"><Real>0.0</Real><Imaginary>0.0</Imaginary></Zero>
              <Pole number="1"><Real>-0.037</Real><Imaginary>-0.037</Imaginary></Pole>
              <Pole number="0"><Real>-0.037</Real><Imaginary>0.037</Imaginary></Pole>
            </PolesZeros>
            <StageGain><Value>1500.0</Value><Frequency>0.05</Frequency></StageGain>
          </Stage>
          <Stage number="2">
            <Coefficients>
              <InputUnits><Name>V</Name></InputUnits>
              <OutputUnits><Name>COUNTS</Name></OutputUnits>
              <CfTransferFunctionType>DIGITAL</CfTransferFunctionType>
              <Numerator number="1">0.5</Numerator>
              <Numerator number="0">1.0</Numerator>
              <Denominator number="0">1.0</Denominator>
            </Coefficients>
            <Decimation>
              <InputSampleRate>40.0</InputSampleRate>
              <Factor>1</Factor><Offset>0</Offset><Delay>0.0</Delay><Correction>0.0</Correction>
            </Decimation>
            <StageGain><Value>833333.33</Value><Frequency>0.0</Frequency></StageGain>
          </Stage>
          <Stage number="3">
            <FIR>
              <InputUnits><Name>COUNTS</Name></InputUnits>
              <OutputUnits><Name>COUNTS</Name></OutputUnits>
              <Symmetry>EVEN</Symmetry>
              <NumeratorCoefficient i="2">-0.25</NumeratorCoefficient>
              <NumeratorCoefficient i="1">0.5</NumeratorCoefficient>
            </FIR>
            <Decimation>
              <InputSampleRate>80.0</InputSampleRate>
              <Factor>2</Factor><Offset>0</Offset><Delay>0.025</Delay><Correction>0.025</Correction>
            </Decimation>
            <StageGain><Value>1.0</Value><Frequency>0.0</Frequency></StageGain>
          </Stage>
          <Stage number="4">
            <ResponseList>
              <InputUnits><Name>COUNTS</Name></InputUnits>
              <OutputUnits><Name>COUNTS</Name></OutputUnits>
              <ResponseListElement><Frequency>1.0</Frequency><Amplitude>1.0</Amplitude><Phase>0.0</Phase></ResponseListElement>
            </ResponseList>
            <StageGain><Value>1.0</Value><Frequency>1.0</Frequency></StageGain>
          </Stage>
        </Response>
      </Channel>
      <Channel code="LDA" locationCode="30" startDate="2020-01-01T00:00:00Z">
        <SampleRate>1.0</SampleRate>
        <Response>
          <InstrumentPolynomial>
            <InputUnits><Name>PA</Name></InputUnits>
            <OutputUnits><Name>COUNTS</Name></OutputUnits>
            <ApproximationType>MACLAURIN</ApproximationType>
            <FrequencyLowerBound>0.0</FrequencyLowerBound>
            <FrequencyUpperBound>0.5</FrequencyUpperBound>
            <ApproximationLowerBound>80000.0</ApproximationLowerBound>
            <ApproximationUpperBound>110000.0</ApproximationUpperBound>
            <MaximumError>0.1</MaximumError>
            <Coefficient number="2">0.002</Coefficient>
            <Coefficient number="1">100.0</Coefficient>
          </InstrumentPolynomial>
          <Stage number="1">
            <Polynomial>
              <InputUnits><Name>PA</Name></InputUnits>
              <OutputUnits><Name>COUNTS</Name></OutputUnits>
              <ApproximationType>MACLAURIN</ApproximationType>
              <FrequencyLowerBound>0.0</FrequencyLowerBound>
              <FrequencyUpperBound>0.5</FrequencyUpperBound>
              <ApproximationLowerBound>80000.0</ApproximationLowerBound>
              <ApproximationUpperBound>110000.0</ApproximationUpperBound>
              <MaximumError>0.1</MaximumError>
              <Coefficient number="2">0.002</Coefficient>
              <Coefficient number="1">100.0</Coefficient>
            </Polynomial>
          </Stage>
        </Response>
      </Channel>
    </Station>
  </Network>
</FDSNStationXML>"#;
    fs::write(root.inventory_dir().join("cola.xml"), xml).expect("write stationxml");
    sync_response_inventory(&root).expect("sync response inventory");

    let mmap_reader = MmapResponseInventory::open_root(&root).expect("open mmap");
    let direct_reader = DirectResponseInventory::load_root(&root).expect("load direct");
    assert_eq!(mmap_reader.networks(), direct_reader.networks());

    let net = &mmap_reader.networks()[0];
    assert_eq!(net.restricted_status, RestrictedStatus::Open);
    assert_eq!(net.source_id.as_deref(), Some("FDSN:IU"));
    assert_eq!(net.comments.len(), 1);
    assert_eq!(net.operators[0].agency, "USGS ASL");

    let sta = mmap_reader.find_station("IU", "COLA").expect("find COLA");
    assert_eq!(sta.restricted_status, RestrictedStatus::Partial);
    assert_eq!(sta.end, None);
    assert_eq!(sta.termination_date, None);
    assert_eq!(sta.site_country.as_deref(), Some("USA"));
    assert_eq!(sta.vault.as_deref(), Some("Borehole vault"));
    assert_eq!(sta.geology.as_deref(), Some("Schist"));
    assert_eq!(sta.water_level, Some(12.5));
    assert_eq!(sta.equipment.len(), 1);

    let bhz = sta.channels.iter().find(|c| c.code == "BHZ").expect("BHZ");
    assert_eq!(bhz.restricted_status, RestrictedStatus::Closed);
    assert_eq!(bhz.source_id, "FDSN:IU_COLA_00_B_H_Z");
    assert_eq!(bhz.latitude, 64.8736);
    assert_eq!(bhz.sample_rate, 40.0);
    assert_eq!(bhz.sample_rate_num, Some(40));
    assert_eq!(bhz.sample_rate_den, Some(1));
    assert_eq!(bhz.types, vec!["CONTINUOUS", "GEOPHYSICAL"]);
    assert_eq!(bhz.equipment.len(), 1);
    assert_eq!(bhz.equipment[0].resource_id.as_deref(), Some("EQ/CHAN/1"));
    assert_eq!(
        bhz.sensor.as_ref().and_then(|s| s.eq_type.as_deref()),
        Some("Broadband")
    );
    assert_eq!(
        bhz.pre_amplifier.as_ref().and_then(|p| p.model.as_deref()),
        Some("Pre-1")
    );
    assert_eq!(
        bhz.data_logger.as_ref().and_then(|d| d.model.as_deref()),
        Some("Q330")
    );
    assert_eq!(
        bhz.calibration_units,
        Some(("A".to_string(), Some("Amperes".to_string())))
    );
    assert_eq!(bhz.gain_frequency, Some(0.05));

    let bhz_resp = mmap_reader
        .channel_response(bhz.response_id.expect("bhz response_id"))
        .expect("bhz response");
    assert_eq!(bhz_resp.stages.len(), 4);
    assert!(bhz_resp.sensitivity.is_some());
    assert_eq!(
        bhz_resp.sensitivity.as_ref().map(|s| s.frequency),
        Some(0.05)
    );
    let xml_str = bhz_resp.response_xml.as_deref().expect("response_xml");
    assert!(!xml_str.contains("xmlns="));
    if let Some(ResponseFilter::PolesZeros { zeros, poles, .. }) = &bhz_resp.stages[0].filter {
        assert_eq!(zeros[0].real, 0.0);
        assert_eq!(zeros[1].real, 1.0);
        assert_eq!(poles[0].imaginary, 0.037);
        assert_eq!(poles[1].imaginary, -0.037);
    } else {
        panic!("expected PolesZeros in stage 1");
    }
    if let Some(ResponseFilter::Coefficients { numerators, .. }) = &bhz_resp.stages[1].filter {
        assert_eq!(numerators, &[1.0, 0.5]);
    } else {
        panic!("expected Coefficients in stage 2");
    }
    if let Some(ResponseFilter::Fir {
        numerator_coefficients,
        ..
    }) = &bhz_resp.stages[2].filter
    {
        assert_eq!(numerator_coefficients, &[0.5, -0.25]);
    } else {
        panic!("expected Fir in stage 3");
    }
    assert!(matches!(
        bhz_resp.stages[3].filter,
        Some(ResponseFilter::ResponseList { .. })
    ));

    let lda = sta.channels.iter().find(|c| c.code == "LDA").expect("LDA");
    assert_eq!(lda.source_id, "FDSN:IU_COLA_30_L_D_A");
    let lda_resp = mmap_reader
        .channel_response(lda.response_id.expect("lda response_id"))
        .expect("lda response");
    assert!(lda_resp.sensitivity.is_none());
    let poly = lda_resp.polynomial.as_ref().expect("polynomial");
    assert_eq!(poly.coefficients, vec![100.0, 0.002]);
    assert!(lda_resp.stages[0].stage_gain.is_none());
    assert!(matches!(
        lda_resp.stages[0].filter,
        Some(ResponseFilter::Polynomial(_))
    ));
}

#[test]
fn sc3ml_full_response_cascades_attributes_and_sample_to_second_conversion() {
    let sc3ml = r#"<?xml version="1.0" encoding="UTF-8"?>
<seiscomp xmlns="http://geofon.gfz-potsdam.de/ns/seiscomp3-schema/0.12" version="0.12">
  <Inventory>
    <responsePAZ publicID="ResponsePAZ/1">
      <type>A</type>
      <gain>1500.0</gain>
      <gainFrequency>1.0</gainFrequency>
      <normalizationFactor>6e7</normalizationFactor>
      <normalizationFrequency>1.0</normalizationFrequency>
      <zeros>(0,0) (0, 0)</zeros>
      <poles>(-0.037,0.037) (-0.037,-0.037)</poles>
    </responsePAZ>
    <responsePAZ publicID="ResponsePAZ/PreAmp">
      <type>A</type>
      <gain>2.0</gain>
      <gainFrequency>1.0</gainFrequency>
      <normalizationFactor>1.0</normalizationFactor>
      <normalizationFrequency>1.0</normalizationFrequency>
    </responsePAZ>
    <responseIIR publicID="ResponseIIR/1">
      <type>D</type>
      <gain>1.0</gain>
      <gainFrequency>0.0</gainFrequency>
      <numerators>1.0 0.5</numerators>
      <denominators>1.0 -0.25</denominators>
    </responseIIR>
    <responseFIR publicID="ResponseFIR/1">
      <gain>1.0</gain>
      <gainFrequency>0.0</gainFrequency>
      <decimationFactor>5</decimationFactor>
      <delay>10.0</delay>
      <correction>5.0</correction>
      <symmetry>B</symmetry>
      <coefficients>0.1 0.8 0.1</coefficients>
    </responseFIR>
    <responseFIR publicID="ResponseFIR/2">
      <gain>1.0</gain>
      <gainFrequency>0.0</gainFrequency>
      <decimationFactor>2</decimationFactor>
      <delay>4.0</delay>
      <correction>2.0</correction>
      <symmetry>C</symmetry>
      <coefficients>0.5 0.5</coefficients>
    </responseFIR>
    <responsePolynomial publicID="ResponsePoly/1">
      <approximationType>MACLAURIN</approximationType>
      <frequencyLowerBound>0.0</frequencyLowerBound>
      <frequencyUpperBound>0.5</frequencyUpperBound>
      <approximationLowerBound>0.0</approximationLowerBound>
      <approximationUpperBound>100.0</approximationUpperBound>
      <approximationError>0.01</approximationError>
      <coefficients>0.0 10.0</coefficients>
    </responsePolynomial>
    <responseFAP publicID="ResponseFAP/1">
      <gain>2.0</gain>
      <gainFrequency>1.0</gainFrequency>
      <tuples>(0.1,1.0,-10.0) (1.0,2.0,0.0)</tuples>
    </responseFAP>
    <responseFAP publicID="ResponseFAP/2">
      <gain>3.0</gain>
      <gainFrequency>1.0</gainFrequency>
      <tuples>0.5 1.5 -5.0 2.0 2.5 5.0</tuples>
    </responseFAP>
    <sensor publicID="Sensor/1" name="STS-2" response="ResponsePAZ/1"/>
    <sensor publicID="Sensor/Poly" name="Baro">
      <unit>PA</unit>
      <response>ResponsePoly/1</response>
    </sensor>
    <sensor publicID="Sensor/Fap1" name="FAP1" response="ResponseFAP/1">
      <unit>M/S</unit>
    </sensor>
    <sensor publicID="Sensor/Fap2" name="FAP2" response="ResponseFAP/2">
      <unit>M/S</unit>
    </sensor>
    <datalogger publicID="Datalogger/1" name="Q330">
      <digitizerManufacturer>Kinemetrics</digitizerManufacturer>
      <digitizerModel>Q330S</digitizerModel>
      <gain>419430.4</gain>
      <maxClockDrift>0.0002</maxClockDrift>
      <decimation sampleRateNumerator="100" sampleRateDenominator="1">
        <analogueFilterChain>ResponsePAZ/PreAmp ResponseIIR/1</analogueFilterChain>
        <digitalFilterChain>ResponseFIR/1 ResponseFIR/2</digitalFilterChain>
      </decimation>
    </datalogger>
    <network publicID="Net/GE" code="GE" restricted="true">
      <description>GEOFON</description>
      <station publicID="Sta/GE/APE" code="APE">
        <description>Apiranthos</description>
        <country>Greece</country>
        <latitude>37.07</latitude><longitude>25.53</longitude><elevation>620.0</elevation>
        <sensorLocation publicID="Loc/00" code="00">
          <stream code="HHZ" sensor="Sensor/1" datalogger="Datalogger/1">
            <sampleRate>100</sampleRate>
            <gain>629145600.0</gain>
            <gainFrequency>1.0</gainFrequency>
            <gainUnit>M/S</gainUnit>
            <restricted>true</restricted>
          </stream>
          <stream code="LDO" sensor="Sensor/Poly">
            <sampleRateNumerator>1</sampleRateNumerator>
            <sampleRateDenominator>1</sampleRateDenominator>
          </stream>
          <stream code="BH1" sensor="Sensor/Fap1">
            <sampleRate>20</sampleRate>
          </stream>
          <stream code="BH2" sensor="Sensor/Fap2">
            <sampleRate>20</sampleRate>
          </stream>
        </sensorLocation>
      </station>
    </network>
  </Inventory>
</seiscomp>"#;

    let snap = parse_response_inventory_bytes(Some(Path::new("sc3.sc3ml")), sc3ml.as_bytes())
        .expect("parse sc3ml");
    let net = &snap.networks[0];
    assert_eq!(net.restricted_status, RestrictedStatus::Closed);
    let sta = &net.stations[0];
    assert_eq!(sta.site_country.as_deref(), Some("Greece"));

    let hhz = sta.channels.iter().find(|c| c.code == "HHZ").expect("HHZ");
    assert_eq!(hhz.restricted_status, RestrictedStatus::Closed);
    assert_eq!(hhz.clock_drift, Some(0.0002));
    assert_eq!(hhz.sensor_description, "STS-2");
    assert_eq!(hhz.source_id, "FDSN:GE_APE_00_H_H_Z");

    let resp = &snap.responses[hhz.response_id.expect("HHZ response_id") as usize];
    assert_eq!(resp.stages.len(), 6);
    assert!(matches!(
        resp.stages[0].filter,
        Some(ResponseFilter::PolesZeros { .. })
    ));
    assert!(matches!(
        resp.stages[1].filter,
        Some(ResponseFilter::PolesZeros { .. })
    ));
    assert!(resp.stages[1].decimation.is_none());
    assert_eq!(resp.stages[1].stage_gain, Some(2.0));
    assert!(matches!(
        resp.stages[2].filter,
        Some(ResponseFilter::Coefficients { .. })
    ));
    assert!(matches!(
        resp.stages[3].filter,
        Some(ResponseFilter::Coefficients { .. })
    ));
    let dec4 = resp.stages[4].decimation.expect("stage 5 decimation");
    assert!((dec4.input_sample_rate - 1000.0).abs() < 1e-6);
    assert!((dec4.delay - 0.01).abs() < 1e-9);
    assert!((dec4.correction - 0.005).abs() < 1e-9);
    let dec5 = resp.stages[5].decimation.expect("stage 6 decimation");
    assert!((dec5.input_sample_rate - 200.0).abs() < 1e-6);
    assert!((dec5.delay - 0.02).abs() < 1e-9);
    assert!((dec5.correction - 0.01).abs() < 1e-9);

    let ldo = sta.channels.iter().find(|c| c.code == "LDO").expect("LDO");
    let ldo_resp = &snap.responses[ldo.response_id.expect("LDO response_id") as usize];
    assert!(ldo_resp.sensitivity.is_none());
    assert!(ldo_resp.polynomial.is_some());
    assert!(ldo_resp.stages[0].stage_gain.is_none());
    let ldo_xml = ldo_resp.response_xml.as_deref().expect("LDO response xml");
    assert!(ldo_xml.contains("<Polynomial>"));
    assert!(!ldo_xml.contains("<StageGain>"));

    let bh1 = sta.channels.iter().find(|c| c.code == "BH1").expect("BH1");
    let bh2 = sta.channels.iter().find(|c| c.code == "BH2").expect("BH2");
    for ch in [bh1, bh2] {
        let r = &snap.responses[ch.response_id.expect("fap response_id") as usize];
        if let Some(ResponseFilter::ResponseList { elements, .. }) = &r.stages[0].filter {
            assert_eq!(elements.len(), 2);
        } else {
            panic!("expected ResponseList from responseFAP");
        }
    }
}

#[test]
fn dataless_seed_blockettes_031_041_to_048_051_053_to_062_and_sentinels() {
    let b031_sta = format_blockette("031", "0001SStation maintenance note~000~");
    let b031_cha = format_blockette("031", "0002CChannel comment note~000~");
    let b033 = format_blockette("033", "001STS-2~");
    let b034_ms = format_blockette("034", "001M/S~Meters per Second~");
    let b034_v = format_blockette("034", "002V~Volts~");
    let b034_cnt = format_blockette("034", "003COUNTS~Digital Counts~");
    let b034_cal = format_blockette("034", "004A~Amperes~");
    let b034_pa = format_blockette("034", "005PA~Pascals~");

    let b041 = format_blockette(
        "041",
        "0011FIR_DICT~C0030030002 5.0000000E-01 5.0000000E-01",
    );
    let b042 = format_blockette(
        "042",
        "0012POLY_DICT~P005003MH 0.00000E+00 5.00000E-01 0.00000E+00 1.00000E+02 1.00000E-02002 0.00000E+00 0.00000E+00 1.00000E+01 0.00000E+00",
    );
    let b043 = format_blockette(
        "043",
        "0013PAZ_DICT~A001002 1.00000E+00 1.00000E+00001 0.00000E+00 0.00000E+00 0.00000E+00 0.00000E+00001-3.70000E-02 3.70000E-02 0.00000E+00 0.00000E+00",
    );
    let b044 = format_blockette("044", "0014CF_DICT~D0020030001 1.00000E+00 0.00000E+000000");
    let b045 = format_blockette(
        "045",
        "0015RL_DICT~0010020001 1.00000E+00 2.00000E+00 0.00000E+00 4.50000E+01 0.00000E+00",
    );
    let b046 = format_blockette("046", "0016GEN_DICT~0010020000");
    let b047 = format_blockette(
        "047",
        "0017DEC_DICT~1.0000E+020000100000 0.0000E+00 0.0000E+00",
    );
    let b048 = format_blockette("048", "0018GAIN_DICT~ 1.50000E+09 1.00000E+00");
    let abbr = format!(
        "{b031_sta}{b031_cha}{b033}{b034_ms}{b034_v}{b034_cnt}{b034_cal}{b034_pa}{b041}{b042}{b043}{b044}{b045}{b046}{b047}{b048}"
    );

    let b050 = format_blockette(
        "050",
        "TEST  10.000000  20.000000  100.00002000Test Site Name~0003210212020,001,00:00:00~2038,019,03:14:07.0000~NIU",
    );
    let b051 = format_blockette("051", "2020,001,00:00:00~2500,365,23:59:59.0000~0001000000");

    // Channel 1: inline 053, 054, 055, 057, 058 (stage 0 + 1), 059, 061, sentinel end
    let b052_1 = format_blockette(
        "052",
        "00HHZ0000001~001004 10.000000  20.000000  100.0  0.0  0.0-90.00001091.0000E+021.2500E-040000CG~2020,001,00:00:00~2500,365,23:59:59.0000~N",
    );
    let b059_1 = format_blockette("059", "2020,001,00:00:00~~0002000000");
    let b053_1 = format_blockette(
        "053",
        "A01001002 6.00000E+07 1.00000E+00001 0.00000E+00 0.00000E+00 0.00000E+00 0.00000E+00001-3.70000E-02 3.70000E-02 0.00000E+00 0.00000E+00",
    );
    let b054_1 = format_blockette("054", "D020020030001 1.00000E+00 0.00000E+000000");
    let b055_1 = format_blockette(
        "055",
        "030010020001 1.00000E+00 2.00000E+00 0.00000E+00 4.50000E+01 0.00000E+00",
    );
    let b057_1 = format_blockette("057", "021.0000E+020000100000 0.0000E+00 0.0000E+00");
    let b058_1_0 = format_blockette("058", "00 1.50000E+09 1.00000E+0000");
    let b058_1_1 = format_blockette("058", "01 1.50000E+03 5.00000E-0100");
    let b061_1 = format_blockette(
        "061",
        "04FIR_INLINE~C0030030002 5.0000000E-01 5.0000000E-01",
    );

    // Channel 2: dictionary references via 060 (including valid unsupported Blockette 046 key 0016)
    let b052_2 = format_blockette(
        "052",
        "00HHN0000001~001000 10.000000  20.000000  100.0  0.0  0.0  0.00001091.0000E+020.0000E+000000CG~2020,001,00:00:00~~N",
    );
    let b060_2 = format_blockette("060", "05000100180102001300160202001400170301001504010011");

    // Channel 3: inline 062 polynomial
    let b052_3 = format_blockette(
        "052",
        "30LDO0000001~005000 10.000000  20.000000  100.0  0.0  0.0  0.00001091.0000E+000.0000E+000000CG~2020,001,00:00:00~~N",
    );
    let b062_3 = format_blockette(
        "062",
        "P01005003MH 0.00000E+00 5.00000E-01 0.00000E+00 1.00000E+02 1.00000E-02002 0.00000E+00 0.00000E+00 1.00000E+01 0.00000E+00",
    );

    let sta_raw = format!(
        "{b050}{b051}{b052_1}{b059_1}{b053_1}{b054_1}{b055_1}{b057_1}{b058_1_0}{b058_1_1}{b061_1}{b052_2}{b060_2}{b052_3}{b062_3}"
    );
    let bytes = pack_seed_records(256, "08", &abbr, &sta_raw);

    let snap = parse_response_inventory_bytes(Some(Path::new("test.dataless")), &bytes)
        .expect("parse dataless seed responses");
    let net = &snap.networks[0];
    assert_eq!(net.code, "IU");
    let sta = &net.stations[0];
    assert_eq!(sta.start.as_deref(), Some("2020-01-01T00:00:00Z"));
    assert_eq!(sta.end, None);
    assert_eq!(sta.comments.len(), 1);
    assert_eq!(sta.comments[0].value, "Station maintenance note");
    assert_eq!(sta.comments[0].end_effective, None);

    let hhz = &sta.channels[0];
    assert_eq!(hhz.end, None);
    assert_eq!(hhz.clock_drift, Some(1.25e-4));
    assert_eq!(
        hhz.calibration_units,
        Some(("A".to_string(), Some("Amperes".to_string())))
    );
    assert_eq!(hhz.comments[0].value, "Channel comment note");
    assert_eq!(hhz.gain_frequency, Some(1.0));
    let r1 = &snap.responses[hhz.response_id.expect("hhz resp") as usize];
    assert_eq!(r1.stages.len(), 4);
    assert_eq!(r1.stages[0].stage_gain, Some(1500.0));
    assert_eq!(r1.stages[0].stage_gain_frequency, Some(0.5));
    if let Some(ResponseFilter::ResponseList { elements, .. }) = &r1.stages[2].filter {
        assert_eq!(elements[0].phase, 45.0);
    } else {
        panic!("expected ResponseList in stage 3");
    }

    let hhn = &sta.channels[1];
    let r2 = &snap.responses[hhn.response_id.expect("hhn resp") as usize];
    assert_eq!(r2.stages.len(), 4);
    assert_eq!(r2.sensitivity.as_ref().map(|s| s.value), Some(1.5e9));

    let ldo = &sta.channels[2];
    let r3 = &snap.responses[ldo.response_id.expect("ldo resp") as usize];
    assert!(r3.sensitivity.is_none());
    assert!(r3.polynomial.is_some());
    assert!(r3.stages[0].stage_gain.is_none());
    let ldo_xml = r3.response_xml.as_deref().expect("ldo xml");
    assert!(!ldo_xml.contains("<StageGain>"));
}

#[test]
fn cross_file_merging_restricted_status_dedup_and_deterministic_ordering() {
    let temp = TempDir::new().expect("tempdir");
    let root = CrustRoot::from_path(temp.path()).expect("root");
    crust_config::init_root(&root).expect("init");

    let file_z = r#"<?xml version="1.0"?>
<FDSNStationXML xmlns="http://www.fdsn.org/xml/station/1" schemaVersion="1.1">
  <Network code="IU" restrictedStatus="closed">
    <Station code="ANMO" startDate="1990-01-01T00:00:00Z" endDate="2005-01-01T00:00:00Z">
      <Latitude>34.9</Latitude><Longitude>-106.4</Longitude><Elevation>1820.0</Elevation>
      <Site><Name>ANMO Historical</Name></Site>
      <Channel code="BHE" locationCode="00" startDate="1990-01-01T00:00:00Z">
        <SampleRate>20.0</SampleRate>
        <Response>
          <InstrumentSensitivity><Value>1e9</Value><Frequency>1.0</Frequency><InputUnits><Name>M/S</Name></InputUnits><OutputUnits><Name>COUNTS</Name></OutputUnits></InstrumentSensitivity>
        </Response>
      </Channel>
    </Station>
  </Network>
</FDSNStationXML>"#;

    let file_a = r#"<?xml version="1.0"?>
<FDSNStationXML xmlns="http://www.fdsn.org/xml/station/1" schemaVersion="1.1">
  <Network code="IU" restrictedStatus="open">
    <Station code="ANMO" startDate="2005-01-01T00:00:00Z">
      <Latitude>34.95</Latitude><Longitude>-106.45</Longitude><Elevation>1820.0</Elevation>
      <Site><Name>ANMO Active</Name></Site>
      <Channel code="BHZ" locationCode="00" startDate="2005-01-01T00:00:00Z">
        <SampleRate>20.0</SampleRate>
        <Response>
          <InstrumentSensitivity><Value>1e9</Value><Frequency>1.0</Frequency><InputUnits><Name>M/S</Name></InputUnits><OutputUnits><Name>COUNTS</Name></OutputUnits></InstrumentSensitivity>
        </Response>
      </Channel>
      <Channel code="BHN" locationCode="00" startDate="2005-01-01T00:00:00Z">
        <SampleRate>20.0</SampleRate>
        <Response>
          <InstrumentSensitivity><Value>1e9</Value><Frequency>1.0</Frequency><InputUnits><Name>M/S</Name></InputUnits><OutputUnits><Name>COUNTS</Name></OutputUnits></InstrumentSensitivity>
        </Response>
      </Channel>
    </Station>
  </Network>
</FDSNStationXML>"#;

    fs::write(root.inventory_dir().join("z_hist.xml"), file_z).expect("write z_hist");
    fs::write(root.inventory_dir().join("a_curr.xml"), file_a).expect("write a_curr");

    sync_inventory(&root).expect("sync primary");
    let resp_report = sync_response_inventory(&root).expect("sync response");
    assert_eq!(resp_report.networks, 1);
    assert_eq!(resp_report.stations, 2);
    assert_eq!(resp_report.channels, 3);
    assert_eq!(resp_report.unique_responses, 1);

    let pri_mmap = MmapInventory::open_root(&root).expect("open primary mmap");
    let resp_mmap = MmapResponseInventory::open_root(&root).expect("open resp mmap");
    let resp_direct = DirectResponseInventory::load_root(&root).expect("load resp direct");

    assert_eq!(pri_mmap.network_count(), resp_mmap.network_count());
    assert_eq!(pri_mmap.station_count(), resp_mmap.station_count());
    assert_eq!(pri_mmap.channel_count(), resp_mmap.channel_count());
    assert_eq!(resp_mmap.networks(), resp_direct.networks());
    assert_eq!(resp_mmap.response_count(), 1);

    let net = &resp_mmap.networks()[0];
    assert_eq!(net.restricted_status, RestrictedStatus::Partial);

    let preferred = resp_mmap.find_station("IU", "ANMO").expect("find ANMO");
    assert_eq!(preferred.site_name, "ANMO Active");
    assert_eq!(
        preferred.site_name,
        pri_mmap
            .find_station("IU", "ANMO")
            .expect("pri ANMO")
            .site_name
    );
    let codes: Vec<(&str, &str)> = resp_mmap.station_codes().collect();
    assert_eq!(codes, vec![("IU", "ANMO"), ("IU", "ANMO")]);

    // DirectResponseInventory::from_snapshot compacts orphaned responses deterministically.
    let orphaned = ResponseInventorySnapshot {
        schema_version: RESPONSE_INVENTORY_SCHEMA_VERSION,
        source: "files".to_string(),
        networks: vec![ResponseNetwork {
            code: "XX".to_string(),
            stations: vec![ResponseStation {
                network: "XX".to_string(),
                code: "STA1".to_string(),
                channels: vec![ResponseChannel {
                    network: "XX".to_string(),
                    station: "STA1".to_string(),
                    code: "BHZ".to_string(),
                    response_id: Some(1),
                    ..ResponseChannel::default()
                }],
                ..ResponseStation::default()
            }],
            ..ResponseNetwork::default()
        }],
        responses: vec![
            ChannelResponse::default(),
            ChannelResponse {
                response_xml: Some("<Response/>".to_string()),
                ..ChannelResponse::default()
            },
        ],
    };
    let compacted = DirectResponseInventory::from_snapshot(orphaned);
    assert_eq!(compacted.response_count(), 1);
    assert_eq!(
        compacted.channels_for_station("XX", "STA1")[0].response_id,
        Some(0)
    );
}

#[test]
fn mmap_response_inventory_optional_missing_corrupt_and_atomic_preservation() {
    let temp = TempDir::new().expect("tempdir");
    let root = CrustRoot::from_path(temp.path()).expect("root");
    crust_config::init_root(&root).expect("init");

    assert!(
        MmapResponseInventory::open_optional_root(&root)
            .expect("optional open when absent")
            .is_none()
    );

    let valid_xml = r#"<?xml version="1.0"?>
<FDSNStationXML xmlns="http://www.fdsn.org/xml/station/1" schemaVersion="1.1">
  <Network code="IU"><Station code="COLA">
    <Latitude>64.8</Latitude><Longitude>-147.8</Longitude><Elevation>84.0</Elevation>
    <Site><Name>College</Name></Site>
  </Station></Network>
</FDSNStationXML>"#;
    fs::write(root.inventory_dir().join("valid.xml"), valid_xml).expect("write valid");
    sync_inventory(&root).expect("sync primary");
    sync_response_inventory(&root).expect("sync response");

    assert!(
        MmapResponseInventory::open_optional_root(&root)
            .expect("optional open when present")
            .is_some()
    );

    // Failed sync_response_inventory must preserve the existing valid cache without temp leftovers.
    fs::write(
        root.inventory_dir().join("broken.xml"),
        "<FDSNStationXML><unclosed>",
    )
    .expect("write broken");
    assert!(sync_response_inventory(&root).is_err());
    let preserved = MmapResponseInventory::open_root(&root).expect("preserved valid cache");
    assert_eq!(preserved.station_count(), 1);
    let mut cache_entries: Vec<String> = fs::read_dir(root.var_cache_dir())
        .expect("read var/cache")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    cache_entries.sort();
    assert_eq!(
        cache_entries,
        vec![
            "inventory-responses.rkyv".to_string(),
            "inventory.rkyv".to_string()
        ]
    );

    // Wrong schema_version must fail CacheValidation cleanly.
    let bad_ver = ResponseInventorySnapshot {
        schema_version: 99,
        source: "files".to_string(),
        networks: Vec::new(),
        responses: Vec::new(),
    };
    let bad_ver_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&bad_ver).expect("serialize");
    fs::write(
        root.var_cache_dir().join(RESPONSE_CACHE_FILE_NAME),
        &bad_ver_bytes,
    )
    .expect("write bad version");
    assert!(matches!(
        MmapResponseInventory::open_optional_root(&root),
        Err(InventoryError::CacheValidation { .. })
    ));

    // Corrupt bytes in inventory-responses.rkyv must fail CacheValidation without affecting inventory.rkyv.
    fs::write(
        root.var_cache_dir().join(RESPONSE_CACHE_FILE_NAME),
        b"corrupt response cache bytes",
    )
    .expect("write corrupt");
    assert!(matches!(
        MmapResponseInventory::open_root(&root),
        Err(InventoryError::CacheValidation { .. })
    ));
    let primary = MmapInventory::open_root(&root).expect("primary cache unaffected");
    assert_eq!(primary.station_count(), 1);
}

#[test]
fn detect_format_handles_multibyte_utf8_at_4096_boundary() {
    let mut xml = String::from(
        "<?xml version=\"1.0\"?><FDSNStationXML xmlns=\"http://www.fdsn.org/xml/station/1\"><!-- ",
    );
    // Put a 2-byte UTF-8 character spanning byte 4096 while <FDSNStationXML> is within the prefix.
    while xml.len() < 4095 {
        xml.push('a');
    }
    xml.push_str("ü --></FDSNStationXML>");
    let snap = parse_response_inventory_bytes(Some(Path::new("utf8.xml")), xml.as_bytes())
        .expect("parse StationXML with multibyte UTF-8 across byte 4096");
    assert!(snap.networks.is_empty());
}

#[test]
fn dataless_seed_rejects_dangling_blockette_060_and_preserves_cache() {
    let temp = TempDir::new().expect("tempdir");
    let root = CrustRoot::from_path(temp.path()).expect("root");
    crust_config::init_root(&root).expect("init");

    let valid_xml = r#"<?xml version="1.0"?>
<FDSNStationXML xmlns="http://www.fdsn.org/xml/station/1" schemaVersion="1.1">
  <Network code="IU"><Station code="COLA">
    <Latitude>64.8</Latitude><Longitude>-147.8</Longitude><Elevation>84.0</Elevation>
    <Site><Name>College</Name></Site>
  </Station></Network>
</FDSNStationXML>"#;
    fs::write(root.inventory_dir().join("valid.xml"), valid_xml).expect("write valid");
    sync_response_inventory(&root).expect("initial sync response");

    let b050 = format_blockette(
        "050",
        "TEST  10.000000  20.000000  100.00002000Test Site~0003210212020,001,00:00:00~~NIU",
    );
    let b052 = format_blockette(
        "052",
        "00HHN0000000~000000 10.000000  20.000000  100.0  0.0  0.0  0.00001091.0000E+020.0000E+000000CG~2020,001,00:00:00~~N",
    );
    let b060_dangling = format_blockette("060", "0101019999");
    let bad_seed = pack_seed_records(256, "08", "", &format!("{b050}{b052}{b060_dangling}"));

    assert!(matches!(
        parse_response_inventory_bytes(Some(Path::new("dangling.dataless")), &bad_seed),
        Err(InventoryError::Parse { .. })
    ));

    fs::write(root.inventory_dir().join("dangling.dataless"), &bad_seed).expect("write bad seed");
    assert!(matches!(
        sync_response_inventory(&root),
        Err(InventoryError::Parse { .. })
    ));

    let preserved = MmapResponseInventory::open_root(&root).expect("open preserved cache");
    assert_eq!(preserved.station_count(), 1);
    assert!(preserved.find_station("IU", "COLA").is_some());
}

#[test]
fn stationxml_out_of_order_stages_are_sorted_and_deduplicated() {
    let xml = r#"<?xml version="1.0"?>
<FDSNStationXML xmlns="http://www.fdsn.org/xml/station/1" schemaVersion="1.1">
  <Network code="IU">
    <Station code="ANMO">
      <Latitude>34.9</Latitude><Longitude>-106.4</Longitude><Elevation>1820.0</Elevation>
      <Site><Name>Albuquerque</Name></Site>
      <Channel code="BHZ" locationCode="00">
        <SampleRate>20.0</SampleRate>
        <Response>
          <InstrumentSensitivity>
            <Value>2.5e9</Value><Frequency>0.02</Frequency>
            <InputUnits><Name>M/S</Name></InputUnits>
            <OutputUnits><Name>COUNTS</Name></OutputUnits>
          </InstrumentSensitivity>
          <Stage number="2">
            <Coefficients>
              <InputUnits><Name>V</Name></InputUnits>
              <OutputUnits><Name>COUNTS</Name></OutputUnits>
              <CfTransferFunctionType>DIGITAL</CfTransferFunctionType>
              <Numerator number="0">1.0</Numerator>
            </Coefficients>
            <StageGain><Value>1250000.0</Value><Frequency>0.0</Frequency></StageGain>
          </Stage>
          <Stage number="1">
            <PolesZeros>
              <InputUnits><Name>M/S</Name></InputUnits>
              <OutputUnits><Name>V</Name></OutputUnits>
              <PzTransferFunctionType>LAPLACE (RADIANS/SECOND)</PzTransferFunctionType>
              <NormalizationFactor>1.0</NormalizationFactor>
              <NormalizationFrequency>0.02</NormalizationFrequency>
              <Zero number="0"><Real>0.0</Real><Imaginary>0.0</Imaginary></Zero>
              <Pole number="0"><Real>-0.012</Real><Imaginary>0.012</Imaginary></Pole>
            </PolesZeros>
            <StageGain><Value>2000.0</Value><Frequency>0.02</Frequency></StageGain>
          </Stage>
        </Response>
      </Channel>
      <Channel code="BHN" locationCode="00">
        <SampleRate>20.0</SampleRate>
        <Response>
          <InstrumentSensitivity>
            <Value>2.5e9</Value><Frequency>0.02</Frequency>
            <InputUnits><Name>M/S</Name></InputUnits>
            <OutputUnits><Name>COUNTS</Name></OutputUnits>
          </InstrumentSensitivity>
          <Stage number="1">
            <PolesZeros>
              <InputUnits><Name>M/S</Name></InputUnits>
              <OutputUnits><Name>V</Name></OutputUnits>
              <PzTransferFunctionType>LAPLACE (RADIANS/SECOND)</PzTransferFunctionType>
              <NormalizationFactor>1.0</NormalizationFactor>
              <NormalizationFrequency>0.02</NormalizationFrequency>
              <Zero number="0"><Real>0.0</Real><Imaginary>0.0</Imaginary></Zero>
              <Pole number="0"><Real>-0.012</Real><Imaginary>0.012</Imaginary></Pole>
            </PolesZeros>
            <StageGain><Value>2000.0</Value><Frequency>0.02</Frequency></StageGain>
          </Stage>
          <Stage number="2">
            <Coefficients>
              <InputUnits><Name>V</Name></InputUnits>
              <OutputUnits><Name>COUNTS</Name></OutputUnits>
              <CfTransferFunctionType>DIGITAL</CfTransferFunctionType>
              <Numerator number="0">1.0</Numerator>
            </Coefficients>
            <StageGain><Value>1250000.0</Value><Frequency>0.0</Frequency></StageGain>
          </Stage>
        </Response>
      </Channel>
    </Station>
  </Network>
</FDSNStationXML>"#;

    let snap = parse_response_inventory_bytes(Some(Path::new("stages.xml")), xml.as_bytes())
        .expect("parse out-of-order stages");
    assert_eq!(snap.responses.len(), 1);
    let bhz = &snap.networks[0].stations[0].channels[0];
    let bhn = &snap.networks[0].stations[0].channels[1];
    assert_eq!(bhz.response_id, Some(0));
    assert_eq!(bhn.response_id, Some(0));
    let stage_nums: Vec<u32> = snap.responses[0].stages.iter().map(|s| s.number).collect();
    assert_eq!(stage_nums, vec![1, 2]);
    let resp_xml = snap.responses[0]
        .response_xml
        .as_deref()
        .expect("response_xml");
    let pos1 = resp_xml.find("<Stage number=\"1\">").expect("stage 1");
    let pos2 = resp_xml.find("<Stage number=\"2\">").expect("stage 2");
    assert!(pos1 < pos2);
}

#[test]
fn cross_file_network_merge_recomputes_total_number_stations() {
    let temp = TempDir::new().expect("tempdir");
    let root = CrustRoot::from_path(temp.path()).expect("root");
    crust_config::init_root(&root).expect("init");

    let file_anmo = r#"<?xml version="1.0"?>
<FDSNStationXML xmlns="http://www.fdsn.org/xml/station/1" schemaVersion="1.1">
  <Network code="IU">
    <TotalNumberStations>1</TotalNumberStations>
    <Station code="ANMO">
      <Latitude>34.9</Latitude><Longitude>-106.4</Longitude><Elevation>1820.0</Elevation>
      <Site><Name>Albuquerque</Name></Site>
    </Station>
  </Network>
</FDSNStationXML>"#;

    let file_cola = r#"<?xml version="1.0"?>
<FDSNStationXML xmlns="http://www.fdsn.org/xml/station/1" schemaVersion="1.1">
  <Network code="IU">
    <TotalNumberStations>1</TotalNumberStations>
    <Station code="COLA">
      <Latitude>64.8</Latitude><Longitude>-147.8</Longitude><Elevation>84.0</Elevation>
      <Site><Name>College</Name></Site>
    </Station>
  </Network>
</FDSNStationXML>"#;

    fs::write(root.inventory_dir().join("anmo.xml"), file_anmo).expect("write anmo");
    fs::write(root.inventory_dir().join("cola.xml"), file_cola).expect("write cola");

    let direct = DirectResponseInventory::load_dir(root.inventory_dir()).expect("direct load_dir");
    assert_eq!(direct.networks().len(), 1);
    assert_eq!(direct.networks()[0].stations.len(), 2);
    assert_eq!(direct.networks()[0].total_number_stations, Some(2));

    let report = sync_response_inventory(&root).expect("sync_response_inventory");
    assert_eq!(report.networks, 1);
    assert_eq!(report.stations, 2);

    let mmap = MmapResponseInventory::open_root(&root).expect("open mmap");
    assert_eq!(mmap.networks().len(), 1);
    assert_eq!(mmap.networks()[0].stations.len(), 2);
    assert_eq!(mmap.networks()[0].total_number_stations, Some(2));
}

#[test]
fn sync_inventory_with_sync_responses_true_preserves_both_caches_on_tier2_error() {
    let temp = TempDir::new().expect("tempdir");
    let root = CrustRoot::from_path(temp.path()).expect("root");
    crust_config::init_root(&root).expect("init");
    fs::write(
        root.global_config_path(),
        "[inventory]\nsync_responses = true\n",
    )
    .expect("write global config");

    let valid_xml = r#"<?xml version="1.0"?>
<FDSNStationXML xmlns="http://www.fdsn.org/xml/station/1" schemaVersion="1.1">
  <Network code="IU"><Station code="COLA">
    <Latitude>64.8</Latitude><Longitude>-147.8</Longitude><Elevation>84.0</Elevation>
    <Site><Name>College</Name></Site>
  </Station></Network>
</FDSNStationXML>"#;
    fs::write(root.inventory_dir().join("valid.xml"), valid_xml).expect("write valid");
    sync_inventory(&root).expect("initial dual sync");

    let prior_inv = fs::read(root.var_cache_dir().join("inventory.rkyv")).expect("read inv");
    let prior_resp =
        fs::read(root.var_cache_dir().join(RESPONSE_CACHE_FILE_NAME)).expect("read resp");

    // Add a SEED volume that passes Tier 1 (`050`/`052`) but fails Tier 2 (`060` dangling ref).
    let b050 = format_blockette(
        "050",
        "TEST  10.000000  20.000000  100.00002000Test Site~0003210212020,001,00:00:00~~NIU",
    );
    let b052 = format_blockette(
        "052",
        "00HHN0000000~000000 10.000000  20.000000  100.0  0.0  0.0  0.00001091.0000E+020.0000E+000000CG~2020,001,00:00:00~~N",
    );
    let b060_dangling = format_blockette("060", "0101019999");
    let bad_seed = pack_seed_records(256, "08", "", &format!("{b050}{b052}{b060_dangling}"));
    fs::write(root.inventory_dir().join("dangling.dataless"), bad_seed).expect("write bad seed");

    assert!(matches!(
        sync_inventory(&root),
        Err(InventoryError::Parse { .. })
    ));

    assert_eq!(
        fs::read(root.var_cache_dir().join("inventory.rkyv")).expect("read inv after err"),
        prior_inv
    );
    assert_eq!(
        fs::read(root.var_cache_dir().join(RESPONSE_CACHE_FILE_NAME)).expect("read resp after err"),
        prior_resp
    );
}

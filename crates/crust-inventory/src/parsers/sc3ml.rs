use std::collections::HashMap;
use std::path::Path;

use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};

use crate::error::InventoryError;
use crate::model::{Channel, InventorySnapshot, Network, Station};
use crate::parsers::response_xml::{
    cf_transfer_function_type, fir_symmetry_name, pz_transfer_function_type,
    render_channel_response_xml,
};
use crate::parsers::xml_util::{
    attr_value, decode_general_ref, derive_channel_source_id, normalize_optional_time, parse_f64,
    parse_u32, required_attr,
};
use crate::response::{
    ChannelResponse, ComplexNumber, DecimationStage, EquipmentEntry, InstrumentPolynomial,
    InstrumentSensitivity, ResponseChannel, ResponseFilter, ResponseInventorySnapshot,
    ResponseListElement, ResponseNetwork, ResponsePoolBuilder, ResponseStage, ResponseStation,
    RestrictedStatus,
};

const FORMAT: &str = "SC3ML";

#[derive(Default, Clone)]
struct SensorMeta {
    name: String,
    description: String,
    model: String,
    unit: String,
    response_ref: Option<String>,
}

impl SensorMeta {
    fn resolved_description(&self) -> String {
        if !self.description.is_empty() {
            self.description.clone()
        } else if !self.model.is_empty() {
            self.model.clone()
        } else {
            self.name.clone()
        }
    }
}

#[derive(Default, Clone)]
struct DataloggerMeta {
    gain: Option<f64>,
}

struct RawStream {
    location: String,
    code: String,
    latitude: f64,
    longitude: f64,
    elevation: f64,
    depth: f64,
    azimuth: f64,
    dip: f64,
    sample_rate: Option<f64>,
    sample_rate_num: Option<f64>,
    sample_rate_den: Option<f64>,
    gain: Option<f64>,
    gain_unit: String,
    sensor_ref: Option<String>,
    datalogger_ref: Option<String>,
    start: Option<String>,
    end: Option<String>,
}

struct LocationBuilder {
    code: String,
    latitude: Option<f64>,
    longitude: Option<f64>,
    elevation: Option<f64>,
}

struct StationBuilder {
    network: String,
    code: String,
    latitude: f64,
    longitude: f64,
    elevation: f64,
    site_name: String,
    start: Option<String>,
    end: Option<String>,
    streams: Vec<RawStream>,
}

struct NetworkBuilder {
    code: String,
    description: Option<String>,
    start: Option<String>,
    end: Option<String>,
    stations: Vec<StationBuilder>,
}

pub(crate) fn parse_sc3ml(xml: &str, path: &Path) -> Result<InventorySnapshot, InventoryError> {
    // Preserve whitespace across Text/GeneralRef boundaries; trim only on element close.
    let mut reader = Reader::from_str(xml);

    let mut stack: Vec<String> = Vec::new();
    let mut text_buf = String::new();
    let mut saw_root = false;

    let mut sensors: HashMap<String, SensorMeta> = HashMap::new();
    let mut dataloggers: HashMap<String, DataloggerMeta> = HashMap::new();
    let mut paz_gains: HashMap<String, f64> = HashMap::new();
    let mut networks: Vec<NetworkBuilder> = Vec::new();

    let mut cur_sensor: Option<(String, SensorMeta)> = None;
    let mut cur_datalogger: Option<(String, DataloggerMeta)> = None;
    let mut cur_paz: Option<(String, Option<f64>)> = None;
    let mut cur_net: Option<NetworkBuilder> = None;
    let mut cur_sta: Option<StationBuilder> = None;
    let mut cur_loc: Option<LocationBuilder> = None;
    let mut cur_stream: Option<RawStream> = None;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let name = e.local_name().as_ref().to_string();
                text_buf.clear();

                if !saw_root && (name == "seiscomp" || name == "Inventory") {
                    saw_root = true;
                }

                match name.as_str() {
                    "sensor" if cur_stream.is_none() => {
                        if let Some(id) = attr_value(&e, "publicID", FORMAT, path)? {
                            let response_ref = attr_value(&e, "response", FORMAT, path)?
                                .map(|r| r.trim().to_string())
                                .filter(|r| !r.is_empty());
                            cur_sensor = Some((
                                id,
                                SensorMeta {
                                    response_ref,
                                    ..SensorMeta::default()
                                },
                            ));
                        }
                    }
                    "responsePAZ" => {
                        if let Some(id) = attr_value(&e, "publicID", FORMAT, path)? {
                            cur_paz = Some((id, None));
                        }
                    }
                    "datalogger" if cur_stream.is_none() => {
                        if let Some(id) = attr_value(&e, "publicID", FORMAT, path)? {
                            cur_datalogger = Some((id, DataloggerMeta::default()));
                        }
                    }
                    "network" => {
                        let code = required_attr(&e, "code", "network", FORMAT, path)?;
                        cur_net = Some(NetworkBuilder {
                            code,
                            description: None,
                            start: None,
                            end: None,
                            stations: Vec::new(),
                        });
                    }
                    "station" => {
                        let net_code =
                            cur_net.as_ref().map(|n| n.code.clone()).ok_or_else(|| {
                                InventoryError::Parse {
                                    format: FORMAT,
                                    path: path.to_path_buf(),
                                    reason: "<station> encountered outside <network>".to_string(),
                                }
                            })?;
                        let code = required_attr(&e, "code", "station", FORMAT, path)?;
                        cur_sta = Some(StationBuilder {
                            network: net_code,
                            code,
                            latitude: 0.0,
                            longitude: 0.0,
                            elevation: 0.0,
                            site_name: String::new(),
                            start: None,
                            end: None,
                            streams: Vec::new(),
                        });
                    }
                    "sensorLocation" => {
                        let code = attr_value(&e, "code", FORMAT, path)?
                            .unwrap_or_default()
                            .trim()
                            .to_string();
                        cur_loc = Some(LocationBuilder {
                            code,
                            latitude: None,
                            longitude: None,
                            elevation: None,
                        });
                    }
                    "stream" => {
                        let sta = cur_sta.as_ref().ok_or_else(|| InventoryError::Parse {
                            format: FORMAT,
                            path: path.to_path_buf(),
                            reason: "<stream> encountered outside <station>".to_string(),
                        })?;
                        let code = required_attr(&e, "code", "stream", FORMAT, path)?;
                        let sensor_ref = attr_value(&e, "sensor", FORMAT, path)?;
                        let datalogger_ref = attr_value(&e, "datalogger", FORMAT, path)?;
                        let (loc_code, loc_lat, loc_lon, loc_elev) = match cur_loc.as_ref() {
                            Some(loc) => (
                                loc.code.clone(),
                                loc.latitude.unwrap_or(sta.latitude),
                                loc.longitude.unwrap_or(sta.longitude),
                                loc.elevation.unwrap_or(sta.elevation),
                            ),
                            None => (String::new(), sta.latitude, sta.longitude, sta.elevation),
                        };
                        cur_stream = Some(RawStream {
                            location: loc_code,
                            code,
                            latitude: loc_lat,
                            longitude: loc_lon,
                            elevation: loc_elev,
                            depth: 0.0,
                            azimuth: 0.0,
                            dip: 0.0,
                            sample_rate: None,
                            sample_rate_num: None,
                            sample_rate_den: None,
                            gain: None,
                            gain_unit: String::new(),
                            sensor_ref,
                            datalogger_ref,
                            start: None,
                            end: None,
                        });
                    }
                    _ => {}
                }

                stack.push(name);
            }
            Ok(Event::Empty(e)) => {
                let local = e.local_name();
                let name = local.as_ref();
                if !saw_root && (name == "seiscomp" || name == "Inventory") {
                    saw_root = true;
                }
            }
            Ok(Event::Text(e)) => {
                text_buf.push_str(&e.xml10_content());
            }
            Ok(Event::CData(e)) => {
                text_buf.push_str(&e.xml10_content());
            }
            Ok(Event::GeneralRef(e)) => {
                decode_general_ref(&e, FORMAT, path, &mut text_buf)?;
            }
            Ok(Event::End(e)) => {
                let local = e.local_name();
                let end_name = local.as_ref();
                let expected = stack.pop();
                if expected.as_deref() != Some(end_name) {
                    return Err(InventoryError::Parse {
                        format: FORMAT,
                        path: path.to_path_buf(),
                        reason: format!("mismatched closing tag </{end_name}>"),
                    });
                }

                let parent = stack.last().map(String::as_str);
                let trimmed = text_buf.trim();

                if let Some((_, sensor)) = cur_sensor.as_mut() {
                    if parent == Some("sensor") {
                        match end_name {
                            "name" if !trimmed.is_empty() => sensor.name = trimmed.to_string(),
                            "description" if !trimmed.is_empty() => {
                                sensor.description = trimmed.to_string()
                            }
                            "model" if !trimmed.is_empty() => sensor.model = trimmed.to_string(),
                            "unit" if !trimmed.is_empty() => sensor.unit = trimmed.to_string(),
                            "response" if !trimmed.is_empty() => {
                                sensor.response_ref = Some(trimmed.to_string())
                            }
                            _ => {}
                        }
                    }
                } else if let Some((_, gain)) = cur_paz.as_mut() {
                    if parent == Some("responsePAZ") && end_name == "gain" && !trimmed.is_empty() {
                        *gain = Some(parse_f64(trimmed, "gain", FORMAT, path)?);
                    }
                } else if let Some((_, dl)) = cur_datalogger.as_mut() {
                    if parent == Some("datalogger") && end_name == "gain" && !trimmed.is_empty() {
                        dl.gain = Some(parse_f64(trimmed, "gain", FORMAT, path)?);
                    }
                } else if let Some(stream) = cur_stream.as_mut() {
                    if parent == Some("stream") && !trimmed.is_empty() {
                        match end_name {
                            "start" => {
                                stream.start =
                                    normalize_optional_time(Some(trimmed.to_string()), false)
                            }
                            "end" => {
                                stream.end =
                                    normalize_optional_time(Some(trimmed.to_string()), true)
                            }
                            "depth" => stream.depth = parse_f64(trimmed, "depth", FORMAT, path)?,
                            "azimuth" => {
                                stream.azimuth = parse_f64(trimmed, "azimuth", FORMAT, path)?
                            }
                            "dip" => stream.dip = parse_f64(trimmed, "dip", FORMAT, path)?,
                            "sampleRate" => {
                                stream.sample_rate =
                                    Some(parse_f64(trimmed, "sampleRate", FORMAT, path)?)
                            }
                            "sampleRateNumerator" => {
                                stream.sample_rate_num =
                                    Some(parse_f64(trimmed, "sampleRateNumerator", FORMAT, path)?)
                            }
                            "sampleRateDenominator" => {
                                stream.sample_rate_den =
                                    Some(parse_f64(trimmed, "sampleRateDenominator", FORMAT, path)?)
                            }
                            "gain" => stream.gain = Some(parse_f64(trimmed, "gain", FORMAT, path)?),
                            "gainUnit" => stream.gain_unit = trimmed.to_string(),
                            "sensor" => stream.sensor_ref = Some(trimmed.to_string()),
                            "datalogger" => stream.datalogger_ref = Some(trimmed.to_string()),
                            _ => {}
                        }
                    }
                } else if let Some(loc) = cur_loc.as_mut() {
                    if parent == Some("sensorLocation") && !trimmed.is_empty() {
                        match end_name {
                            "latitude" => {
                                loc.latitude = Some(parse_f64(trimmed, "latitude", FORMAT, path)?)
                            }
                            "longitude" => {
                                loc.longitude = Some(parse_f64(trimmed, "longitude", FORMAT, path)?)
                            }
                            "elevation" => {
                                loc.elevation = Some(parse_f64(trimmed, "elevation", FORMAT, path)?)
                            }
                            _ => {}
                        }
                    }
                } else if let Some(sta) = cur_sta.as_mut() {
                    if parent == Some("station") && !trimmed.is_empty() {
                        match end_name {
                            "start" => {
                                sta.start =
                                    normalize_optional_time(Some(trimmed.to_string()), false)
                            }
                            "end" => {
                                sta.end = normalize_optional_time(Some(trimmed.to_string()), true)
                            }
                            "description" => sta.site_name = trimmed.to_string(),
                            "place" if sta.site_name.is_empty() => {
                                sta.site_name = trimmed.to_string()
                            }
                            "latitude" => {
                                sta.latitude = parse_f64(trimmed, "latitude", FORMAT, path)?
                            }
                            "longitude" => {
                                sta.longitude = parse_f64(trimmed, "longitude", FORMAT, path)?
                            }
                            "elevation" => {
                                sta.elevation = parse_f64(trimmed, "elevation", FORMAT, path)?
                            }
                            _ => {}
                        }
                    }
                } else if let Some(net) = cur_net.as_mut() {
                    match (parent, end_name) {
                        (Some("network"), "start") if !trimmed.is_empty() => {
                            net.start = normalize_optional_time(Some(trimmed.to_string()), false)
                        }
                        (Some("network"), "end") if !trimmed.is_empty() => {
                            net.end = normalize_optional_time(Some(trimmed.to_string()), true)
                        }
                        (Some("network"), "description") if !trimmed.is_empty() => {
                            net.description = Some(trimmed.to_string())
                        }
                        _ => {}
                    }
                }

                match end_name {
                    "responsePAZ" => {
                        if let Some((id, Some(gain))) = cur_paz.take() {
                            paz_gains.insert(id, gain);
                        }
                    }
                    "sensor" if cur_stream.is_none() => {
                        if let Some((id, sensor)) = cur_sensor.take() {
                            sensors.insert(id, sensor);
                        }
                    }
                    "datalogger" if cur_stream.is_none() => {
                        if let Some((id, dl)) = cur_datalogger.take() {
                            dataloggers.insert(id, dl);
                        }
                    }
                    "stream" => {
                        if let (Some(sta), Some(stream)) = (cur_sta.as_mut(), cur_stream.take()) {
                            sta.streams.push(stream);
                        }
                    }
                    "sensorLocation" => {
                        cur_loc = None;
                    }
                    "station" => {
                        if let (Some(net), Some(sta)) = (cur_net.as_mut(), cur_sta.take()) {
                            net.stations.push(sta);
                        }
                    }
                    "network" => {
                        if let Some(net) = cur_net.take() {
                            networks.push(net);
                        }
                    }
                    _ => {}
                }

                text_buf.clear();
            }
            Ok(Event::Eof) => break,
            Err(err) => {
                return Err(InventoryError::Parse {
                    format: FORMAT,
                    path: path.to_path_buf(),
                    reason: format!("XML parse error: {err}"),
                });
            }
            _ => {}
        }
    }

    if !stack.is_empty() {
        return Err(InventoryError::Parse {
            format: FORMAT,
            path: path.to_path_buf(),
            reason: format!("unclosed XML element(s): {}", stack.join(", ")),
        });
    }
    if !saw_root {
        return Err(InventoryError::Parse {
            format: FORMAT,
            path: path.to_path_buf(),
            reason: "missing <seiscomp> or <Inventory> root element".to_string(),
        });
    }

    let mut snapshot = InventorySnapshot::empty("files");
    for net in networks {
        let mut resolved_stations = Vec::with_capacity(net.stations.len());
        for sta in net.stations {
            let mut channels = Vec::with_capacity(sta.streams.len());
            for stream in sta.streams {
                let sensor_meta = stream.sensor_ref.as_deref().and_then(|id| sensors.get(id));
                let dl_meta = stream
                    .datalogger_ref
                    .as_deref()
                    .and_then(|id| dataloggers.get(id));

                let sample_rate = match stream.sample_rate {
                    Some(r) => r,
                    None => match (stream.sample_rate_num, stream.sample_rate_den) {
                        (Some(num), Some(den)) if den != 0.0 => num / den,
                        _ => 0.0,
                    },
                };

                let sensor_description = sensor_meta
                    .map(SensorMeta::resolved_description)
                    .unwrap_or_default();
                let gain_units = if !stream.gain_unit.is_empty() {
                    stream.gain_unit
                } else {
                    sensor_meta.map(|s| s.unit.clone()).unwrap_or_default()
                };
                // No stream <gain>: overall sensitivity = sensor PAZ gain x datalogger gain (as Tier 2).
                let stage_gain = stream
                    .gain
                    .or_else(|| {
                        let dl_gain = dl_meta.and_then(|d| d.gain)?;
                        let paz_gain = sensor_meta
                            .and_then(|s| s.response_ref.as_deref())
                            .and_then(|id| paz_gains.get(id));
                        Some(dl_gain * paz_gain.copied().unwrap_or(1.0))
                    })
                    .unwrap_or(0.0);

                channels.push(Channel {
                    location: stream.location,
                    code: stream.code,
                    latitude: stream.latitude,
                    longitude: stream.longitude,
                    elevation: stream.elevation,
                    depth: stream.depth,
                    azimuth: stream.azimuth,
                    dip: stream.dip,
                    sample_rate,
                    sensor_description,
                    stage_gain,
                    gain_units,
                    start: stream.start,
                    end: stream.end,
                });
            }

            resolved_stations.push(Station {
                network: sta.network,
                code: sta.code,
                latitude: sta.latitude,
                longitude: sta.longitude,
                elevation: sta.elevation,
                site_name: sta.site_name,
                start: sta.start,
                end: sta.end,
                channels,
            });
        }

        snapshot.networks.push(Network {
            code: net.code,
            description: net.description,
            start: net.start,
            end: net.end,
            stations: resolved_stations,
        });
    }

    Ok(snapshot)
}

#[derive(Default, Clone)]
struct RespSensorMeta {
    public_id: String,
    name: String,
    description: String,
    model: String,
    manufacturer: String,
    sensor_type: String,
    unit: String,
    response_ref: Option<String>,
}

impl RespSensorMeta {
    fn resolved_description(&self) -> String {
        if !self.description.is_empty() {
            self.description.clone()
        } else if !self.model.is_empty() {
            self.model.clone()
        } else {
            self.name.clone()
        }
    }

    fn to_equipment(&self) -> EquipmentEntry {
        use super::xml_util::nonempty_str;
        EquipmentEntry {
            resource_id: Some(self.public_id.clone()),
            eq_type: nonempty_str(&self.sensor_type),
            description: nonempty_str(&self.description).or_else(|| nonempty_str(&self.name)),
            manufacturer: nonempty_str(&self.manufacturer),
            model: nonempty_str(&self.model),
            ..EquipmentEntry::default()
        }
    }
}

#[derive(Default, Clone)]
struct DecimationEntry {
    sample_rate_num: Option<u32>,
    sample_rate_den: Option<u32>,
    analogue_chain: Vec<String>,
    digital_chain: Vec<String>,
}

#[derive(Default, Clone)]
struct RespDataloggerMeta {
    public_id: String,
    name: String,
    description: String,
    model: String,
    manufacturer: String,
    gain: Option<f64>,
    max_clock_drift: Option<f64>,
    decimations: Vec<DecimationEntry>,
}

impl RespDataloggerMeta {
    fn to_equipment(&self) -> EquipmentEntry {
        use super::xml_util::nonempty_str;
        EquipmentEntry {
            resource_id: Some(self.public_id.clone()),
            description: nonempty_str(&self.description).or_else(|| nonempty_str(&self.name)),
            manufacturer: nonempty_str(&self.manufacturer),
            model: nonempty_str(&self.model),
            ..EquipmentEntry::default()
        }
    }
}

#[derive(Default, Clone)]
struct Sc3mlPaz {
    pz_type: String,
    gain: Option<f64>,
    gain_frequency: Option<f64>,
    normalization_factor: f64,
    normalization_frequency: f64,
    zeros: Vec<ComplexNumber>,
    poles: Vec<ComplexNumber>,
}

#[derive(Default, Clone)]
struct Sc3mlFir {
    gain: Option<f64>,
    gain_frequency: Option<f64>,
    decimation_factor: Option<u32>,
    delay: f64,
    correction: f64,
    symmetry: String,
    coefficients: Vec<f64>,
}

#[derive(Default, Clone)]
struct Sc3mlIir {
    iir_type: String,
    gain: Option<f64>,
    gain_frequency: Option<f64>,
    decimation_factor: Option<u32>,
    delay: f64,
    correction: f64,
    numerators: Vec<f64>,
    denominators: Vec<f64>,
}

#[derive(Default, Clone)]
struct Sc3mlPolynomial {
    approximation_type: String,
    frequency_lower_bound: f64,
    frequency_upper_bound: f64,
    approximation_lower_bound: f64,
    approximation_upper_bound: f64,
    maximum_error: f64,
    coefficients: Vec<f64>,
}

#[derive(Default, Clone)]
struct Sc3mlFap {
    gain: Option<f64>,
    gain_frequency: Option<f64>,
    elements: Vec<ResponseListElement>,
}

#[derive(Default)]
struct RespRawStream {
    location: String,
    code: String,
    latitude: f64,
    longitude: f64,
    elevation: f64,
    depth: f64,
    azimuth: f64,
    dip: f64,
    sample_rate: Option<f64>,
    sample_rate_num: Option<u32>,
    sample_rate_den: Option<u32>,
    gain: Option<f64>,
    gain_freq: Option<f64>,
    gain_unit: String,
    sensor_ref: Option<String>,
    datalogger_ref: Option<String>,
    start: Option<String>,
    end: Option<String>,
    restricted_status: RestrictedStatus,
}

struct RespLocationBuilder {
    code: String,
    latitude: Option<f64>,
    longitude: Option<f64>,
    elevation: Option<f64>,
}

struct RespStationBuilder {
    network: String,
    code: String,
    latitude: f64,
    longitude: f64,
    elevation: f64,
    site_name: String,
    site_country: Option<String>,
    start: Option<String>,
    end: Option<String>,
    restricted_status: RestrictedStatus,
    streams: Vec<RespRawStream>,
}

struct RespNetworkBuilder {
    code: String,
    description: Option<String>,
    start: Option<String>,
    end: Option<String>,
    restricted_status: RestrictedStatus,
    stations: Vec<RespStationBuilder>,
}

fn parse_bool_flag(raw: &str) -> bool {
    matches!(raw.trim().to_ascii_lowercase().as_str(), "true" | "1")
}

fn parse_f64_list(raw: &str, field: &str, path: &Path) -> Result<Vec<f64>, InventoryError> {
    raw.split_whitespace()
        .map(|tok| parse_f64(tok, field, FORMAT, path))
        .collect()
}

fn parse_complex_list(
    raw: &str,
    field: &str,
    path: &Path,
) -> Result<Vec<ComplexNumber>, InventoryError> {
    let mut out = Vec::new();
    for chunk in raw.split(')') {
        let inner = chunk.trim().trim_start_matches('(').trim();
        if inner.is_empty() {
            continue;
        }
        let (re_s, im_s) = inner.split_once(',').ok_or_else(|| InventoryError::Parse {
            format: FORMAT,
            path: path.to_path_buf(),
            reason: format!("invalid complex pair '{inner}' in <{field}>"),
        })?;
        out.push(ComplexNumber {
            real: parse_f64(re_s, field, FORMAT, path)?,
            imaginary: parse_f64(im_s, field, FORMAT, path)?,
        });
    }
    Ok(out)
}

fn parse_fap_tuples(raw: &str, path: &Path) -> Result<Vec<ResponseListElement>, InventoryError> {
    if raw.contains('(') {
        let mut out = Vec::new();
        for chunk in raw.split(')') {
            let inner = chunk.trim().trim_start_matches('(').trim();
            if inner.is_empty() {
                continue;
            }
            let parts: Vec<&str> = inner.split(',').collect();
            if parts.len() != 3 {
                return Err(InventoryError::Parse {
                    format: FORMAT,
                    path: path.to_path_buf(),
                    reason: format!("invalid FAP tuple '{inner}' in <tuples>"),
                });
            }
            out.push(ResponseListElement {
                frequency: parse_f64(parts[0], "tuples", FORMAT, path)?,
                amplitude: parse_f64(parts[1], "tuples", FORMAT, path)?,
                phase: parse_f64(parts[2], "tuples", FORMAT, path)?,
            });
        }
        return Ok(out);
    }

    let floats = parse_f64_list(raw, "tuples", path)?;
    if floats.len() % 3 != 0 {
        return Err(InventoryError::Parse {
            format: FORMAT,
            path: path.to_path_buf(),
            reason: "FAP <tuples> float count is not a multiple of 3".to_string(),
        });
    }
    Ok(floats
        .as_chunks::<3>()
        .0
        .iter()
        .map(|c| ResponseListElement {
            frequency: c[0],
            amplitude: c[1],
            phase: c[2],
        })
        .collect())
}

struct Sc3mlDicts {
    sensors: HashMap<String, RespSensorMeta>,
    dataloggers: HashMap<String, RespDataloggerMeta>,
    paz: HashMap<String, Sc3mlPaz>,
    fir: HashMap<String, Sc3mlFir>,
    iir: HashMap<String, Sc3mlIir>,
    polynomial: HashMap<String, Sc3mlPolynomial>,
    fap: HashMap<String, Sc3mlFap>,
}

impl Sc3mlDicts {
    fn new() -> Self {
        Self {
            sensors: HashMap::new(),
            dataloggers: HashMap::new(),
            paz: HashMap::new(),
            fir: HashMap::new(),
            iir: HashMap::new(),
            polynomial: HashMap::new(),
            fap: HashMap::new(),
        }
    }
}

fn find_datalogger_decimation(
    dl: &RespDataloggerMeta,
    num: Option<u32>,
    den: Option<u32>,
    sample_rate: f64,
) -> Option<&DecimationEntry> {
    if let (Some(n), Some(d)) = (num, den)
        && let Some(found) = dl
            .decimations
            .iter()
            .find(|dec| dec.sample_rate_num == Some(n) && dec.sample_rate_den == Some(d))
    {
        return Some(found);
    }
    if sample_rate > 0.0 {
        let tol = 1e-6 * sample_rate.max(1.0);
        return dl.decimations.iter().find(|dec| {
            match (dec.sample_rate_num, dec.sample_rate_den) {
                (Some(n), Some(d)) if d != 0 => {
                    (f64::from(n) / f64::from(d) - sample_rate).abs() <= tol
                }
                _ => false,
            }
        });
    }
    None
}

fn digital_filter_factor(id: &str, dicts: &Sc3mlDicts) -> u32 {
    if let Some(fir) = dicts.fir.get(id) {
        return fir.decimation_factor.unwrap_or(1).max(1);
    }
    if let Some(iir) = dicts.iir.get(id) {
        return iir.decimation_factor.unwrap_or(1).max(1);
    }
    1
}

fn build_sc3ml_decimation(
    decimation_factor: Option<u32>,
    raw_delay: f64,
    raw_correction: f64,
    current_sr: Option<&mut f64>,
) -> Option<DecimationStage> {
    let factor = decimation_factor.unwrap_or(1).max(1);
    current_sr.map(|sr| {
        let input_sr = *sr;
        let delay = if input_sr > 0.0 {
            raw_delay / input_sr
        } else {
            raw_delay
        };
        let correction = if input_sr > 0.0 {
            raw_correction / input_sr
        } else {
            raw_correction
        };
        *sr /= f64::from(factor);
        DecimationStage {
            input_sample_rate: input_sr,
            factor,
            offset: 0,
            delay,
            correction,
        }
    })
}

fn build_filter_stage(
    stage_num: u32,
    id: &str,
    in_units: &str,
    out_units: &str,
    dicts: &Sc3mlDicts,
    current_sr: Option<&mut f64>,
) -> Option<ResponseStage> {
    if let Some(fir) = dicts.fir.get(id) {
        let decimation =
            build_sc3ml_decimation(fir.decimation_factor, fir.delay, fir.correction, current_sr);
        return Some(ResponseStage {
            number: stage_num,
            filter: Some(ResponseFilter::Fir {
                input_units: in_units.to_string(),
                input_units_description: None,
                output_units: out_units.to_string(),
                output_units_description: None,
                symmetry: fir_symmetry_name(&fir.symmetry).to_string(),
                numerator_coefficients: fir.coefficients.clone(),
            }),
            decimation,
            stage_gain: fir.gain,
            stage_gain_frequency: fir.gain_frequency,
        });
    }

    if let Some(iir) = dicts.iir.get(id) {
        let decimation =
            build_sc3ml_decimation(iir.decimation_factor, iir.delay, iir.correction, current_sr);
        return Some(ResponseStage {
            number: stage_num,
            filter: Some(ResponseFilter::Coefficients {
                input_units: in_units.to_string(),
                input_units_description: None,
                output_units: out_units.to_string(),
                output_units_description: None,
                cf_transfer_function_type: cf_transfer_function_type(&iir.iir_type).to_string(),
                numerators: iir.numerators.clone(),
                denominators: iir.denominators.clone(),
            }),
            decimation,
            stage_gain: iir.gain,
            stage_gain_frequency: iir.gain_frequency,
        });
    }

    if current_sr.is_none()
        && let Some(paz) = dicts.paz.get(id)
    {
        return Some(ResponseStage {
            number: stage_num,
            filter: Some(ResponseFilter::PolesZeros {
                input_units: in_units.to_string(),
                input_units_description: None,
                output_units: out_units.to_string(),
                output_units_description: None,
                pz_transfer_function_type: pz_transfer_function_type(&paz.pz_type).to_string(),
                normalization_factor: paz.normalization_factor,
                normalization_frequency: paz.normalization_frequency,
                zeros: paz.zeros.clone(),
                poles: paz.poles.clone(),
            }),
            decimation: None,
            stage_gain: paz.gain,
            stage_gain_frequency: paz.gain_frequency,
        });
    }

    None
}

fn compile_sc3ml_response(
    stream: &RespRawStream,
    sample_rate: f64,
    sensor_meta: Option<&RespSensorMeta>,
    dl_meta: Option<&RespDataloggerMeta>,
    dicts: &Sc3mlDicts,
    path: &Path,
) -> Result<(Option<ChannelResponse>, f64, Option<f64>, String), InventoryError> {
    let sensor_unit = sensor_meta
        .map(|s| s.unit.clone())
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| "M/S".to_string());
    let gain_units = if !stream.gain_unit.is_empty() {
        stream.gain_unit.clone()
    } else {
        sensor_meta
            .map(|s| s.unit.clone())
            .filter(|u| !u.is_empty())
            .unwrap_or_default()
    };

    let mut stages: Vec<ResponseStage> = Vec::new();
    let mut polynomial: Option<InstrumentPolynomial> = None;
    let mut is_polynomial = false;

    if let Some(resp_id) = sensor_meta.and_then(|s| s.response_ref.as_deref()) {
        if let Some(paz) = dicts.paz.get(resp_id) {
            stages.push(ResponseStage {
                number: 1,
                filter: Some(ResponseFilter::PolesZeros {
                    input_units: sensor_unit.clone(),
                    input_units_description: None,
                    output_units: "V".to_string(),
                    output_units_description: None,
                    pz_transfer_function_type: pz_transfer_function_type(&paz.pz_type).to_string(),
                    normalization_factor: paz.normalization_factor,
                    normalization_frequency: paz.normalization_frequency,
                    zeros: paz.zeros.clone(),
                    poles: paz.poles.clone(),
                }),
                decimation: None,
                stage_gain: paz.gain,
                stage_gain_frequency: paz.gain_frequency,
            });
        } else if let Some(fap) = dicts.fap.get(resp_id) {
            stages.push(ResponseStage {
                number: 1,
                filter: Some(ResponseFilter::ResponseList {
                    input_units: sensor_unit.clone(),
                    input_units_description: None,
                    output_units: "V".to_string(),
                    output_units_description: None,
                    elements: fap.elements.clone(),
                }),
                decimation: None,
                stage_gain: fap.gain,
                stage_gain_frequency: fap.gain_frequency,
            });
        } else if let Some(poly) = dicts.polynomial.get(resp_id) {
            let built_poly = InstrumentPolynomial {
                input_units: sensor_unit.clone(),
                input_units_description: None,
                output_units: "COUNTS".to_string(),
                output_units_description: None,
                approximation_type: if poly.approximation_type.is_empty() {
                    "MACLAURIN".to_string()
                } else {
                    poly.approximation_type.clone()
                },
                frequency_lower_bound: poly.frequency_lower_bound,
                frequency_upper_bound: poly.frequency_upper_bound,
                approximation_lower_bound: poly.approximation_lower_bound,
                approximation_upper_bound: poly.approximation_upper_bound,
                maximum_error: poly.maximum_error,
                coefficients: poly.coefficients.clone(),
            };
            is_polynomial = true;
            polynomial = Some(built_poly.clone());
            stages.push(ResponseStage {
                number: 1,
                filter: Some(ResponseFilter::Polynomial(built_poly)),
                decimation: None,
                stage_gain: None,
                stage_gain_frequency: None,
            });
        }
    }

    if !is_polynomial && let Some(dl) = dl_meta {
        let decim = find_datalogger_decimation(
            dl,
            stream.sample_rate_num,
            stream.sample_rate_den,
            sample_rate,
        );
        if let Some(dec) = decim {
            for id in &dec.analogue_chain {
                let stage_num = stages.len() as u32 + 1;
                if let Some(stage) = build_filter_stage(stage_num, id, "V", "V", dicts, None) {
                    stages.push(stage);
                }
            }
        }
        if let Some(dl_gain) = dl.gain {
            let stage_num = stages.len() as u32 + 1;
            stages.push(ResponseStage {
                number: stage_num,
                filter: Some(ResponseFilter::Coefficients {
                    input_units: "V".to_string(),
                    input_units_description: None,
                    output_units: "COUNTS".to_string(),
                    output_units_description: None,
                    cf_transfer_function_type: "DIGITAL".to_string(),
                    numerators: Vec::new(),
                    denominators: Vec::new(),
                }),
                decimation: None,
                stage_gain: Some(dl_gain),
                stage_gain_frequency: Some(0.0),
            });
        }
        if let Some(dec) = decim {
            let total_factor: u32 = dec
                .digital_chain
                .iter()
                .map(|id| digital_filter_factor(id, dicts))
                .try_fold(1u32, |acc, f| acc.checked_mul(f))
                .unwrap_or(1)
                .max(1);
            let mut current_sr = if sample_rate > 0.0 {
                sample_rate * f64::from(total_factor)
            } else {
                0.0
            };
            for id in &dec.digital_chain {
                let stage_num = stages.len() as u32 + 1;
                if let Some(stage) = build_filter_stage(
                    stage_num,
                    id,
                    "COUNTS",
                    "COUNTS",
                    dicts,
                    Some(&mut current_sr),
                ) {
                    stages.push(stage);
                }
            }
        }
    }

    let product_gain = if stages.iter().any(|s| s.stage_gain.is_some()) {
        let mut prod = 1.0;
        let mut any = false;
        for s in &stages {
            if let Some(g) = s.stage_gain {
                prod *= g;
                any = true;
            }
        }
        if any && prod != 0.0 { Some(prod) } else { None }
    } else {
        None
    };

    let overall_gain = stream
        .gain
        .or(product_gain)
        .or_else(|| dl_meta.and_then(|d| d.gain));
    let overall_freq = stream
        .gain_freq
        .or_else(|| stages.first().and_then(|s| s.stage_gain_frequency));

    let sensitivity = if !is_polynomial {
        overall_gain.map(|value| InstrumentSensitivity {
            value,
            frequency: overall_freq.unwrap_or(1.0),
            input_units: if !gain_units.is_empty() {
                gain_units.clone()
            } else {
                sensor_unit.clone()
            },
            input_units_description: None,
            output_units: "COUNTS".to_string(),
            output_units_description: None,
        })
    } else {
        None
    };

    let stage_gain_scalar = overall_gain.unwrap_or(0.0);
    if sensitivity.is_none() && polynomial.is_none() && stages.is_empty() {
        return Ok((None, stage_gain_scalar, overall_freq, gain_units));
    }

    let mut resp = ChannelResponse {
        sensitivity,
        polynomial,
        stages,
        response_xml: None,
    };
    resp.response_xml = Some(render_channel_response_xml(&resp, FORMAT, path)?);
    Ok((Some(resp), stage_gain_scalar, overall_freq, gain_units))
}

pub(crate) fn parse_sc3ml_responses(
    xml: &str,
    path: &Path,
    updated: Option<&str>,
) -> Result<ResponseInventorySnapshot, InventoryError> {
    let mut reader = Reader::from_str(xml);

    let mut stack: Vec<String> = Vec::new();
    let mut text_buf = String::new();
    let mut saw_root = false;

    let mut dicts = Sc3mlDicts::new();
    let mut networks: Vec<RespNetworkBuilder> = Vec::new();

    let mut cur_sensor: Option<(String, RespSensorMeta)> = None;
    let mut cur_datalogger: Option<(String, RespDataloggerMeta)> = None;
    let mut cur_decimation: Option<DecimationEntry> = None;
    let mut cur_paz: Option<(String, Sc3mlPaz)> = None;
    let mut cur_fir: Option<(String, Sc3mlFir)> = None;
    let mut cur_iir: Option<(String, Sc3mlIir)> = None;
    let mut cur_poly: Option<(String, Sc3mlPolynomial)> = None;
    let mut cur_fap: Option<(String, Sc3mlFap)> = None;
    let mut cur_net: Option<RespNetworkBuilder> = None;
    let mut cur_sta: Option<RespStationBuilder> = None;
    let mut cur_loc: Option<RespLocationBuilder> = None;
    let mut cur_stream: Option<RespRawStream> = None;

    struct ParseState<'a> {
        path: &'a Path,
        saw_root: &'a mut bool,
        dicts: &'a mut Sc3mlDicts,
        networks: &'a mut Vec<RespNetworkBuilder>,
        cur_sensor: &'a mut Option<(String, RespSensorMeta)>,
        cur_datalogger: &'a mut Option<(String, RespDataloggerMeta)>,
        cur_decimation: &'a mut Option<DecimationEntry>,
        cur_paz: &'a mut Option<(String, Sc3mlPaz)>,
        cur_fir: &'a mut Option<(String, Sc3mlFir)>,
        cur_iir: &'a mut Option<(String, Sc3mlIir)>,
        cur_poly: &'a mut Option<(String, Sc3mlPolynomial)>,
        cur_fap: &'a mut Option<(String, Sc3mlFap)>,
        cur_net: &'a mut Option<RespNetworkBuilder>,
        cur_sta: &'a mut Option<RespStationBuilder>,
        cur_loc: &'a mut Option<RespLocationBuilder>,
        cur_stream: &'a mut Option<RespRawStream>,
    }

    let mut st = ParseState {
        path,
        saw_root: &mut saw_root,
        dicts: &mut dicts,
        networks: &mut networks,
        cur_sensor: &mut cur_sensor,
        cur_datalogger: &mut cur_datalogger,
        cur_decimation: &mut cur_decimation,
        cur_paz: &mut cur_paz,
        cur_fir: &mut cur_fir,
        cur_iir: &mut cur_iir,
        cur_poly: &mut cur_poly,
        cur_fap: &mut cur_fap,
        cur_net: &mut cur_net,
        cur_sta: &mut cur_sta,
        cur_loc: &mut cur_loc,
        cur_stream: &mut cur_stream,
    };

    fn on_start(
        e: &BytesStart<'_>,
        name: &str,
        st: &mut ParseState<'_>,
    ) -> Result<(), InventoryError> {
        if !*st.saw_root && (name == "seiscomp" || name == "Inventory") {
            *st.saw_root = true;
        }

        match name {
            "sensor" if st.cur_stream.is_none() => {
                if let Some(id) = attr_value(e, "publicID", FORMAT, st.path)? {
                    let sensor_name = attr_value(e, "name", FORMAT, st.path)?.unwrap_or_default();
                    let response_ref = attr_value(e, "response", FORMAT, st.path)?
                        .filter(|s| !s.trim().is_empty());
                    *st.cur_sensor = Some((
                        id.clone(),
                        RespSensorMeta {
                            public_id: id,
                            name: sensor_name,
                            response_ref,
                            ..RespSensorMeta::default()
                        },
                    ));
                }
            }
            "datalogger" if st.cur_stream.is_none() => {
                if let Some(id) = attr_value(e, "publicID", FORMAT, st.path)? {
                    let dl_name = attr_value(e, "name", FORMAT, st.path)?.unwrap_or_default();
                    *st.cur_datalogger = Some((
                        id.clone(),
                        RespDataloggerMeta {
                            public_id: id,
                            name: dl_name,
                            ..RespDataloggerMeta::default()
                        },
                    ));
                }
            }
            "decimation" if st.cur_datalogger.is_some() => {
                let sample_rate_num = attr_value(e, "sampleRateNumerator", FORMAT, st.path)?
                    .and_then(|v| v.trim().parse::<u32>().ok());
                let sample_rate_den = attr_value(e, "sampleRateDenominator", FORMAT, st.path)?
                    .and_then(|v| v.trim().parse::<u32>().ok());
                *st.cur_decimation = Some(DecimationEntry {
                    sample_rate_num,
                    sample_rate_den,
                    ..DecimationEntry::default()
                });
            }
            "responsePAZ" => {
                if let Some(id) = attr_value(e, "publicID", FORMAT, st.path)? {
                    *st.cur_paz = Some((id, Sc3mlPaz::default()));
                }
            }
            "responseFIR" => {
                if let Some(id) = attr_value(e, "publicID", FORMAT, st.path)? {
                    *st.cur_fir = Some((id, Sc3mlFir::default()));
                }
            }
            "responseIIR" => {
                if let Some(id) = attr_value(e, "publicID", FORMAT, st.path)? {
                    *st.cur_iir = Some((id, Sc3mlIir::default()));
                }
            }
            "responsePolynomial" => {
                if let Some(id) = attr_value(e, "publicID", FORMAT, st.path)? {
                    *st.cur_poly = Some((id, Sc3mlPolynomial::default()));
                }
            }
            "responseFAP" => {
                if let Some(id) = attr_value(e, "publicID", FORMAT, st.path)? {
                    *st.cur_fap = Some((id, Sc3mlFap::default()));
                }
            }
            "network" => {
                let code = required_attr(e, "code", "network", FORMAT, st.path)?;
                let restricted_status = attr_value(e, "restricted", FORMAT, st.path)?
                    .filter(|v| parse_bool_flag(v))
                    .map(|_| RestrictedStatus::Closed)
                    .unwrap_or_default();
                *st.cur_net = Some(RespNetworkBuilder {
                    code,
                    description: None,
                    start: None,
                    end: None,
                    restricted_status,
                    stations: Vec::new(),
                });
            }
            "station" => {
                let net_code = st.cur_net.as_ref().map(|n| n.code.clone()).ok_or_else(|| {
                    InventoryError::Parse {
                        format: FORMAT,
                        path: st.path.to_path_buf(),
                        reason: "<station> encountered outside <network>".to_string(),
                    }
                })?;
                let code = required_attr(e, "code", "station", FORMAT, st.path)?;
                let restricted_status = attr_value(e, "restricted", FORMAT, st.path)?
                    .filter(|v| parse_bool_flag(v))
                    .map(|_| RestrictedStatus::Closed)
                    .unwrap_or_default();
                *st.cur_sta = Some(RespStationBuilder {
                    network: net_code,
                    code,
                    latitude: 0.0,
                    longitude: 0.0,
                    elevation: 0.0,
                    site_name: String::new(),
                    site_country: None,
                    start: None,
                    end: None,
                    restricted_status,
                    streams: Vec::new(),
                });
            }
            "sensorLocation" => {
                let code = attr_value(e, "code", FORMAT, st.path)?
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                *st.cur_loc = Some(RespLocationBuilder {
                    code,
                    latitude: None,
                    longitude: None,
                    elevation: None,
                });
            }
            "stream" => {
                let sta = st.cur_sta.as_ref().ok_or_else(|| InventoryError::Parse {
                    format: FORMAT,
                    path: st.path.to_path_buf(),
                    reason: "<stream> encountered outside <station>".to_string(),
                })?;
                let code = required_attr(e, "code", "stream", FORMAT, st.path)?;
                let sensor_ref = attr_value(e, "sensor", FORMAT, st.path)?;
                let datalogger_ref = attr_value(e, "datalogger", FORMAT, st.path)?;
                let restricted_status = attr_value(e, "restricted", FORMAT, st.path)?
                    .filter(|v| parse_bool_flag(v))
                    .map(|_| RestrictedStatus::Closed)
                    .unwrap_or_default();
                let (loc_code, loc_lat, loc_lon, loc_elev) = match st.cur_loc.as_ref() {
                    Some(loc) => (
                        loc.code.clone(),
                        loc.latitude.unwrap_or(sta.latitude),
                        loc.longitude.unwrap_or(sta.longitude),
                        loc.elevation.unwrap_or(sta.elevation),
                    ),
                    None => (String::new(), sta.latitude, sta.longitude, sta.elevation),
                };
                *st.cur_stream = Some(RespRawStream {
                    location: loc_code,
                    code,
                    latitude: loc_lat,
                    longitude: loc_lon,
                    elevation: loc_elev,
                    sensor_ref,
                    datalogger_ref,
                    restricted_status,
                    ..RespRawStream::default()
                });
            }
            _ => {}
        }
        Ok(())
    }

    fn on_end(
        end_name: &str,
        stack: &[String],
        trimmed: &str,
        st: &mut ParseState<'_>,
    ) -> Result<(), InventoryError> {
        let parent = stack.last().map(String::as_str);

        if let Some((_, paz)) = st.cur_paz.as_mut() {
            if parent == Some("responsePAZ") && !trimmed.is_empty() {
                match end_name {
                    "type" => paz.pz_type = trimmed.to_string(),
                    "gain" => paz.gain = Some(parse_f64(trimmed, "gain", FORMAT, st.path)?),
                    "gainFrequency" => {
                        paz.gain_frequency =
                            Some(parse_f64(trimmed, "gainFrequency", FORMAT, st.path)?)
                    }
                    "normalizationFactor" => {
                        paz.normalization_factor =
                            parse_f64(trimmed, "normalizationFactor", FORMAT, st.path)?
                    }
                    "normalizationFrequency" => {
                        paz.normalization_frequency =
                            parse_f64(trimmed, "normalizationFrequency", FORMAT, st.path)?
                    }
                    "zeros" => paz.zeros = parse_complex_list(trimmed, "zeros", st.path)?,
                    "poles" => paz.poles = parse_complex_list(trimmed, "poles", st.path)?,
                    _ => {}
                }
            }
            if end_name == "responsePAZ"
                && let Some((id, paz)) = st.cur_paz.take()
            {
                st.dicts.paz.insert(id, paz);
            }
            return Ok(());
        }

        if let Some((_, fir)) = st.cur_fir.as_mut() {
            if parent == Some("responseFIR") && !trimmed.is_empty() {
                match end_name {
                    "gain" => fir.gain = Some(parse_f64(trimmed, "gain", FORMAT, st.path)?),
                    "gainFrequency" => {
                        fir.gain_frequency =
                            Some(parse_f64(trimmed, "gainFrequency", FORMAT, st.path)?)
                    }
                    "decimationFactor" => {
                        fir.decimation_factor =
                            Some(parse_u32(trimmed, "decimationFactor", FORMAT, st.path)?)
                    }
                    "delay" => fir.delay = parse_f64(trimmed, "delay", FORMAT, st.path)?,
                    "correction" => {
                        fir.correction = parse_f64(trimmed, "correction", FORMAT, st.path)?
                    }
                    "symmetry" => fir.symmetry = trimmed.to_string(),
                    "coefficients" => {
                        fir.coefficients = parse_f64_list(trimmed, "coefficients", st.path)?
                    }
                    _ => {}
                }
            }
            if end_name == "responseFIR"
                && let Some((id, fir)) = st.cur_fir.take()
            {
                st.dicts.fir.insert(id, fir);
            }
            return Ok(());
        }

        if let Some((_, iir)) = st.cur_iir.as_mut() {
            if parent == Some("responseIIR") && !trimmed.is_empty() {
                match end_name {
                    "type" => iir.iir_type = trimmed.to_string(),
                    "gain" => iir.gain = Some(parse_f64(trimmed, "gain", FORMAT, st.path)?),
                    "gainFrequency" => {
                        iir.gain_frequency =
                            Some(parse_f64(trimmed, "gainFrequency", FORMAT, st.path)?)
                    }
                    "decimationFactor" => {
                        iir.decimation_factor =
                            Some(parse_u32(trimmed, "decimationFactor", FORMAT, st.path)?)
                    }
                    "delay" => iir.delay = parse_f64(trimmed, "delay", FORMAT, st.path)?,
                    "correction" => {
                        iir.correction = parse_f64(trimmed, "correction", FORMAT, st.path)?
                    }
                    "numerators" => {
                        iir.numerators = parse_f64_list(trimmed, "numerators", st.path)?
                    }
                    "denominators" => {
                        iir.denominators = parse_f64_list(trimmed, "denominators", st.path)?
                    }
                    _ => {}
                }
            }
            if end_name == "responseIIR"
                && let Some((id, iir)) = st.cur_iir.take()
            {
                st.dicts.iir.insert(id, iir);
            }
            return Ok(());
        }

        if let Some((_, poly)) = st.cur_poly.as_mut() {
            if parent == Some("responsePolynomial") && !trimmed.is_empty() {
                match end_name {
                    "approximationType" => poly.approximation_type = trimmed.to_string(),
                    "frequencyLowerBound" => {
                        poly.frequency_lower_bound =
                            parse_f64(trimmed, "frequencyLowerBound", FORMAT, st.path)?
                    }
                    "frequencyUpperBound" => {
                        poly.frequency_upper_bound =
                            parse_f64(trimmed, "frequencyUpperBound", FORMAT, st.path)?
                    }
                    "approximationLowerBound" => {
                        poly.approximation_lower_bound =
                            parse_f64(trimmed, "approximationLowerBound", FORMAT, st.path)?
                    }
                    "approximationUpperBound" => {
                        poly.approximation_upper_bound =
                            parse_f64(trimmed, "approximationUpperBound", FORMAT, st.path)?
                    }
                    "approximationError" => {
                        poly.maximum_error =
                            parse_f64(trimmed, "approximationError", FORMAT, st.path)?
                    }
                    "coefficients" => {
                        poly.coefficients = parse_f64_list(trimmed, "coefficients", st.path)?
                    }
                    _ => {}
                }
            }
            if end_name == "responsePolynomial"
                && let Some((id, poly)) = st.cur_poly.take()
            {
                st.dicts.polynomial.insert(id, poly);
            }
            return Ok(());
        }

        if let Some((_, fap)) = st.cur_fap.as_mut() {
            if parent == Some("responseFAP") && !trimmed.is_empty() {
                match end_name {
                    "gain" => fap.gain = Some(parse_f64(trimmed, "gain", FORMAT, st.path)?),
                    "gainFrequency" => {
                        fap.gain_frequency =
                            Some(parse_f64(trimmed, "gainFrequency", FORMAT, st.path)?)
                    }
                    "tuples" => fap.elements = parse_fap_tuples(trimmed, st.path)?,
                    _ => {}
                }
            }
            if end_name == "responseFAP"
                && let Some((id, fap)) = st.cur_fap.take()
            {
                st.dicts.fap.insert(id, fap);
            }
            return Ok(());
        }

        if let Some((_, sensor)) = st.cur_sensor.as_mut() {
            if parent == Some("sensor") && !trimmed.is_empty() {
                match end_name {
                    "name" => sensor.name = trimmed.to_string(),
                    "description" => sensor.description = trimmed.to_string(),
                    "model" => sensor.model = trimmed.to_string(),
                    "manufacturer" => sensor.manufacturer = trimmed.to_string(),
                    "type" => sensor.sensor_type = trimmed.to_string(),
                    "unit" => sensor.unit = trimmed.to_string(),
                    "response" => sensor.response_ref = Some(trimmed.to_string()),
                    _ => {}
                }
            }
            if end_name == "sensor"
                && let Some((id, sensor)) = st.cur_sensor.take()
            {
                st.dicts.sensors.insert(id, sensor);
            }
            return Ok(());
        }

        if let Some((_, dl)) = st.cur_datalogger.as_mut() {
            if let Some(dec) = st.cur_decimation.as_mut() {
                if parent == Some("decimation") && !trimmed.is_empty() {
                    match end_name {
                        "sampleRateNumerator" => {
                            dec.sample_rate_num =
                                Some(parse_u32(trimmed, "sampleRateNumerator", FORMAT, st.path)?)
                        }
                        "sampleRateDenominator" => {
                            dec.sample_rate_den = Some(parse_u32(
                                trimmed,
                                "sampleRateDenominator",
                                FORMAT,
                                st.path,
                            )?)
                        }
                        "analogueFilterChain" => {
                            dec.analogue_chain =
                                trimmed.split_whitespace().map(str::to_string).collect();
                        }
                        "digitalFilterChain" => {
                            dec.digital_chain =
                                trimmed.split_whitespace().map(str::to_string).collect();
                        }
                        _ => {}
                    }
                }
                if end_name == "decimation"
                    && let Some(dec) = st.cur_decimation.take()
                {
                    dl.decimations.push(dec);
                }
                return Ok(());
            }

            if parent == Some("datalogger") && !trimmed.is_empty() {
                match end_name {
                    "name" => dl.name = trimmed.to_string(),
                    "description" => dl.description = trimmed.to_string(),
                    "digitizerModel" => dl.model = trimmed.to_string(),
                    "recorderModel" if dl.model.is_empty() => dl.model = trimmed.to_string(),
                    "digitizerManufacturer" => dl.manufacturer = trimmed.to_string(),
                    "recorderManufacturer" if dl.manufacturer.is_empty() => {
                        dl.manufacturer = trimmed.to_string()
                    }
                    "gain" => dl.gain = Some(parse_f64(trimmed, "gain", FORMAT, st.path)?),
                    "maxClockDrift" => {
                        dl.max_clock_drift =
                            Some(parse_f64(trimmed, "maxClockDrift", FORMAT, st.path)?)
                    }
                    _ => {}
                }
            }
            if end_name == "datalogger"
                && let Some((id, dl)) = st.cur_datalogger.take()
            {
                st.dicts.dataloggers.insert(id, dl);
            }
            return Ok(());
        }

        if let Some(stream) = st.cur_stream.as_mut() {
            if parent == Some("stream") && !trimmed.is_empty() {
                match end_name {
                    "start" => {
                        stream.start = normalize_optional_time(Some(trimmed.to_string()), false)
                    }
                    "end" => stream.end = normalize_optional_time(Some(trimmed.to_string()), true),
                    "depth" => stream.depth = parse_f64(trimmed, "depth", FORMAT, st.path)?,
                    "azimuth" => stream.azimuth = parse_f64(trimmed, "azimuth", FORMAT, st.path)?,
                    "dip" => stream.dip = parse_f64(trimmed, "dip", FORMAT, st.path)?,
                    "sampleRate" => {
                        stream.sample_rate =
                            Some(parse_f64(trimmed, "sampleRate", FORMAT, st.path)?)
                    }
                    "sampleRateNumerator" => {
                        stream.sample_rate_num =
                            Some(parse_u32(trimmed, "sampleRateNumerator", FORMAT, st.path)?)
                    }
                    "sampleRateDenominator" => {
                        stream.sample_rate_den = Some(parse_u32(
                            trimmed,
                            "sampleRateDenominator",
                            FORMAT,
                            st.path,
                        )?)
                    }
                    "gain" => stream.gain = Some(parse_f64(trimmed, "gain", FORMAT, st.path)?),
                    "gainFrequency" => {
                        stream.gain_freq =
                            Some(parse_f64(trimmed, "gainFrequency", FORMAT, st.path)?)
                    }
                    "gainUnit" => stream.gain_unit = trimmed.to_string(),
                    "sensor" => stream.sensor_ref = Some(trimmed.to_string()),
                    "datalogger" => stream.datalogger_ref = Some(trimmed.to_string()),
                    "restricted" if parse_bool_flag(trimmed) => {
                        stream.restricted_status = RestrictedStatus::Closed;
                    }
                    _ => {}
                }
            }
            if end_name == "stream"
                && let (Some(sta), Some(stream)) = (st.cur_sta.as_mut(), st.cur_stream.take())
            {
                sta.streams.push(stream);
            }
            return Ok(());
        }

        if let Some(loc) = st.cur_loc.as_mut() {
            if parent == Some("sensorLocation") && !trimmed.is_empty() {
                match end_name {
                    "latitude" => {
                        loc.latitude = Some(parse_f64(trimmed, "latitude", FORMAT, st.path)?)
                    }
                    "longitude" => {
                        loc.longitude = Some(parse_f64(trimmed, "longitude", FORMAT, st.path)?)
                    }
                    "elevation" => {
                        loc.elevation = Some(parse_f64(trimmed, "elevation", FORMAT, st.path)?)
                    }
                    _ => {}
                }
            }
            if end_name == "sensorLocation" {
                *st.cur_loc = None;
            }
            return Ok(());
        }

        if let Some(sta) = st.cur_sta.as_mut() {
            if parent == Some("station") && !trimmed.is_empty() {
                match end_name {
                    "start" => {
                        sta.start = normalize_optional_time(Some(trimmed.to_string()), false)
                    }
                    "end" => sta.end = normalize_optional_time(Some(trimmed.to_string()), true),
                    "description" => sta.site_name = trimmed.to_string(),
                    "place" if sta.site_name.is_empty() => sta.site_name = trimmed.to_string(),
                    "country" => sta.site_country = Some(trimmed.to_string()),
                    "latitude" => sta.latitude = parse_f64(trimmed, "latitude", FORMAT, st.path)?,
                    "longitude" => {
                        sta.longitude = parse_f64(trimmed, "longitude", FORMAT, st.path)?
                    }
                    "elevation" => {
                        sta.elevation = parse_f64(trimmed, "elevation", FORMAT, st.path)?
                    }
                    "restricted" if parse_bool_flag(trimmed) => {
                        sta.restricted_status = RestrictedStatus::Closed;
                    }
                    _ => {}
                }
            }
            if end_name == "station"
                && let (Some(net), Some(sta)) = (st.cur_net.as_mut(), st.cur_sta.take())
            {
                net.stations.push(sta);
            }
            return Ok(());
        }

        if let Some(net) = st.cur_net.as_mut() {
            if parent == Some("network") && !trimmed.is_empty() {
                match end_name {
                    "start" => {
                        net.start = normalize_optional_time(Some(trimmed.to_string()), false)
                    }
                    "end" => net.end = normalize_optional_time(Some(trimmed.to_string()), true),
                    "description" => net.description = Some(trimmed.to_string()),
                    "restricted" if parse_bool_flag(trimmed) => {
                        net.restricted_status = RestrictedStatus::Closed;
                    }
                    _ => {}
                }
            }
            if end_name == "network"
                && let Some(net) = st.cur_net.take()
            {
                st.networks.push(net);
            }
        }
        Ok(())
    }

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let name = e.local_name().as_ref().to_string();
                text_buf.clear();
                on_start(&e, &name, &mut st)?;
                stack.push(name);
            }
            Ok(Event::Empty(e)) => {
                let name = e.local_name().as_ref().to_string();
                text_buf.clear();
                on_start(&e, &name, &mut st)?;
                on_end(&name, &stack, "", &mut st)?;
            }
            Ok(Event::Text(e)) => {
                text_buf.push_str(&e.xml10_content());
            }
            Ok(Event::CData(e)) => {
                text_buf.push_str(&e.xml10_content());
            }
            Ok(Event::GeneralRef(e)) => {
                decode_general_ref(&e, FORMAT, path, &mut text_buf)?;
            }
            Ok(Event::End(e)) => {
                let local = e.local_name();
                let end_name = local.as_ref();
                let expected = stack.pop();
                if expected.as_deref() != Some(end_name) {
                    return Err(InventoryError::Parse {
                        format: FORMAT,
                        path: path.to_path_buf(),
                        reason: format!("mismatched closing tag </{end_name}>"),
                    });
                }
                on_end(end_name, &stack, text_buf.trim(), &mut st)?;
                text_buf.clear();
            }
            Ok(Event::Eof) => break,
            Err(err) => {
                return Err(InventoryError::Parse {
                    format: FORMAT,
                    path: path.to_path_buf(),
                    reason: format!("XML parse error: {err}"),
                });
            }
            _ => {}
        }
    }

    if !stack.is_empty() {
        return Err(InventoryError::Parse {
            format: FORMAT,
            path: path.to_path_buf(),
            reason: format!("unclosed XML element(s): {}", stack.join(", ")),
        });
    }
    if !saw_root {
        return Err(InventoryError::Parse {
            format: FORMAT,
            path: path.to_path_buf(),
            reason: "missing <seiscomp> or <Inventory> root element".to_string(),
        });
    }

    let mut snapshot = ResponseInventorySnapshot::empty("files");
    let mut pool = ResponsePoolBuilder::new();
    for net in networks {
        let mut resolved_stations = Vec::with_capacity(net.stations.len());
        for sta in net.stations {
            let mut channels = Vec::with_capacity(sta.streams.len());
            for stream in sta.streams {
                let sensor_meta = stream
                    .sensor_ref
                    .as_deref()
                    .and_then(|id| dicts.sensors.get(id));
                let dl_meta = stream
                    .datalogger_ref
                    .as_deref()
                    .and_then(|id| dicts.dataloggers.get(id));

                let sample_rate = match stream.sample_rate {
                    Some(r) => r,
                    None => match (stream.sample_rate_num, stream.sample_rate_den) {
                        (Some(num), Some(den)) if den != 0 => f64::from(num) / f64::from(den),
                        _ => 0.0,
                    },
                };

                let (resp_opt, stage_gain, gain_frequency, gain_units) = compile_sc3ml_response(
                    &stream,
                    sample_rate,
                    sensor_meta,
                    dl_meta,
                    &dicts,
                    path,
                )?;
                let response_id = match resp_opt {
                    Some(resp) => Some(pool.intern(resp)?),
                    None => None,
                };

                let sensor_description = sensor_meta
                    .map(RespSensorMeta::resolved_description)
                    .unwrap_or_default();
                let source_id = derive_channel_source_id(
                    &sta.network,
                    &sta.code,
                    &stream.location,
                    &stream.code,
                );

                channels.push(ResponseChannel {
                    network: sta.network.clone(),
                    station: sta.code.clone(),
                    location: stream.location,
                    code: stream.code,
                    latitude: stream.latitude,
                    longitude: stream.longitude,
                    elevation: stream.elevation,
                    depth: stream.depth,
                    azimuth: stream.azimuth,
                    dip: stream.dip,
                    water_level: None,
                    sample_rate,
                    sample_rate_num: stream.sample_rate_num,
                    sample_rate_den: stream.sample_rate_den,
                    clock_drift: dl_meta.and_then(|d| d.max_clock_drift),
                    calibration_units: None,
                    sensor_description,
                    sensor: sensor_meta.map(RespSensorMeta::to_equipment),
                    pre_amplifier: None,
                    data_logger: dl_meta.map(RespDataloggerMeta::to_equipment),
                    equipment: Vec::new(),
                    types: Vec::new(),
                    stage_gain,
                    gain_units,
                    gain_frequency,
                    start: stream.start,
                    end: stream.end,
                    updated: updated.map(str::to_string),
                    restricted_status: stream.restricted_status,
                    source_id,
                    alternate_code: None,
                    historical_code: None,
                    identifiers: Vec::new(),
                    comments: Vec::new(),
                    response_id,
                });
            }

            resolved_stations.push(ResponseStation {
                network: sta.network,
                code: sta.code,
                latitude: sta.latitude,
                longitude: sta.longitude,
                elevation: sta.elevation,
                site_name: sta.site_name,
                site_country: sta.site_country,
                vault: None,
                geology: None,
                water_level: None,
                start: sta.start,
                end: sta.end,
                creation_date: None,
                termination_date: None,
                updated: updated.map(str::to_string),
                restricted_status: sta.restricted_status,
                source_id: None,
                alternate_code: None,
                historical_code: None,
                identifiers: Vec::new(),
                comments: Vec::new(),
                operators: Vec::new(),
                equipment: Vec::new(),
                channels,
            });
        }

        snapshot.networks.push(ResponseNetwork {
            code: net.code,
            description: net.description,
            start: net.start,
            end: net.end,
            updated: updated.map(str::to_string),
            restricted_status: net.restricted_status,
            source_id: None,
            alternate_code: None,
            historical_code: None,
            identifiers: Vec::new(),
            comments: Vec::new(),
            operators: Vec::new(),
            total_number_stations: None,
            stations: resolved_stations,
        });
    }

    snapshot.responses = pool.into_responses();
    Ok(snapshot)
}

use std::io::Cursor;
use std::path::Path;

use quick_xml::events::{BytesEnd, BytesStart, BytesText, Event};
use quick_xml::{Reader, Writer};

use crate::error::InventoryError;
use crate::model::{Channel, InventorySnapshot, Network, Station};
use crate::parsers::xml_util::{
    attr_value, copy_attributes_to_tag, decode_general_ref, derive_channel_source_id,
    normalize_optional_time, parse_f64, parse_i32, parse_u32, required_attr,
};
use crate::response::{
    ChannelResponse, CommentEntry, ComplexNumber, DecimationStage, EquipmentEntry,
    InstrumentPolynomial, InstrumentSensitivity, OperatorEntry, ResponseChannel, ResponseFilter,
    ResponseInventorySnapshot, ResponseListElement, ResponseNetwork, ResponsePoolBuilder,
    ResponseStage, ResponseStation, RestrictedStatus,
};

const FORMAT: &str = "StationXML";

#[derive(Default)]
struct ChannelBuilder {
    location: String,
    code: String,
    latitude: Option<f64>,
    longitude: Option<f64>,
    elevation: Option<f64>,
    depth: f64,
    azimuth: f64,
    dip: f64,
    sample_rate: Option<f64>,
    sample_rate_num: Option<f64>,
    sample_rate_den: Option<f64>,
    sensor_description: String,
    instrument_sensitivity: Option<f64>,
    stage_gain: Option<f64>,
    gain_units: String,
    start: Option<String>,
    end: Option<String>,
}

impl ChannelBuilder {
    fn build(self, sta_lat: f64, sta_lon: f64, sta_elev: f64) -> Channel {
        let sample_rate = match self.sample_rate {
            Some(rate) => rate,
            None => match (self.sample_rate_num, self.sample_rate_den) {
                (Some(num), Some(den)) if den != 0.0 => num / den,
                _ => 0.0,
            },
        };
        let stage_gain = self
            .instrument_sensitivity
            .or(self.stage_gain)
            .unwrap_or(0.0);

        Channel {
            location: self.location,
            code: self.code,
            latitude: self.latitude.unwrap_or(sta_lat),
            longitude: self.longitude.unwrap_or(sta_lon),
            elevation: self.elevation.unwrap_or(sta_elev),
            depth: self.depth,
            azimuth: self.azimuth,
            dip: self.dip,
            sample_rate,
            sensor_description: self.sensor_description,
            stage_gain,
            gain_units: self.gain_units,
            start: self.start,
            end: self.end,
        }
    }
}

#[derive(Default)]
struct StationBuilder {
    network: String,
    code: String,
    latitude: f64,
    longitude: f64,
    elevation: f64,
    site_name: String,
    start: Option<String>,
    end: Option<String>,
    channels: Vec<Channel>,
    has_latitude: bool,
    has_longitude: bool,
}

impl StationBuilder {
    fn build(self) -> Station {
        Station {
            network: self.network,
            code: self.code,
            latitude: self.latitude,
            longitude: self.longitude,
            elevation: self.elevation,
            site_name: self.site_name,
            start: self.start,
            end: self.end,
            channels: self.channels,
        }
    }
}

struct NetworkBuilder {
    code: String,
    description: Option<String>,
    start: Option<String>,
    end: Option<String>,
    stations: Vec<Station>,
}

impl NetworkBuilder {
    fn build(self) -> Network {
        Network {
            code: self.code,
            description: self.description,
            start: self.start,
            end: self.end,
            stations: self.stations,
        }
    }
}

/// `<Latitude>`/`<Longitude>` are mandatory in StationXML; never default a station to (0, 0).
fn require_coordinates(
    network: &str,
    station: &str,
    has_latitude: bool,
    has_longitude: bool,
    path: &Path,
) -> Result<(), InventoryError> {
    let missing = match (has_latitude, has_longitude) {
        (true, true) => return Ok(()),
        (false, true) => "Latitude",
        (true, false) => "Longitude",
        (false, false) => "Latitude and Longitude",
    };
    Err(InventoryError::Parse {
        format: FORMAT,
        path: path.to_path_buf(),
        reason: format!("station {network}.{station} is missing required <{missing}>"),
    })
}

pub(crate) fn parse_stationxml(
    xml: &str,
    path: &Path,
) -> Result<InventorySnapshot, InventoryError> {
    // Preserve whitespace across Text/GeneralRef boundaries; trim only on element close.
    let mut reader = Reader::from_str(xml);

    let mut snapshot = InventorySnapshot::empty("files");
    let mut stack: Vec<String> = Vec::new();
    let mut text_buf = String::new();
    let mut saw_root = false;

    let mut cur_net: Option<NetworkBuilder> = None;
    let mut cur_sta: Option<StationBuilder> = None;
    let mut cur_chan: Option<ChannelBuilder> = None;
    let mut cur_stage_num: Option<u32> = None;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let name = e.local_name().as_ref().to_string();
                text_buf.clear();

                if !saw_root && name == "FDSNStationXML" {
                    saw_root = true;
                }

                match name.as_str() {
                    "Network" => {
                        let code = required_attr(&e, "code", "Network", FORMAT, path)?;
                        let start = normalize_optional_time(
                            attr_value(&e, "startDate", FORMAT, path)?,
                            false,
                        );
                        let end =
                            normalize_optional_time(attr_value(&e, "endDate", FORMAT, path)?, true);
                        cur_net = Some(NetworkBuilder {
                            code,
                            description: None,
                            start,
                            end,
                            stations: Vec::new(),
                        });
                    }
                    "Station" => {
                        let net_code =
                            cur_net.as_ref().map(|n| n.code.clone()).ok_or_else(|| {
                                InventoryError::Parse {
                                    format: FORMAT,
                                    path: path.to_path_buf(),
                                    reason: "<Station> encountered outside <Network>".to_string(),
                                }
                            })?;
                        let code = required_attr(&e, "code", "Station", FORMAT, path)?;
                        let start = normalize_optional_time(
                            attr_value(&e, "startDate", FORMAT, path)?,
                            false,
                        );
                        let end =
                            normalize_optional_time(attr_value(&e, "endDate", FORMAT, path)?, true);
                        cur_sta = Some(StationBuilder {
                            network: net_code,
                            code,
                            start,
                            end,
                            ..StationBuilder::default()
                        });
                    }
                    "Channel" => {
                        if cur_sta.is_none() {
                            return Err(InventoryError::Parse {
                                format: FORMAT,
                                path: path.to_path_buf(),
                                reason: "<Channel> encountered outside <Station>".to_string(),
                            });
                        }
                        let code = required_attr(&e, "code", "Channel", FORMAT, path)?;
                        let location = attr_value(&e, "locationCode", FORMAT, path)?
                            .unwrap_or_default()
                            .trim()
                            .to_string();
                        let start = normalize_optional_time(
                            attr_value(&e, "startDate", FORMAT, path)?,
                            false,
                        );
                        let end =
                            normalize_optional_time(attr_value(&e, "endDate", FORMAT, path)?, true);
                        cur_chan = Some(ChannelBuilder {
                            location,
                            code,
                            start,
                            end,
                            ..ChannelBuilder::default()
                        });
                    }
                    "Stage" => {
                        cur_stage_num = attr_value(&e, "number", FORMAT, path)?
                            .and_then(|v| v.trim().parse::<u32>().ok());
                    }
                    _ => {}
                }
                stack.push(name);
            }
            Ok(Event::Empty(e)) => {
                let local = e.local_name();
                let name = local.as_ref();
                if !saw_root && name == "FDSNStationXML" {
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
                let grandparent = stack
                    .len()
                    .checked_sub(2)
                    .and_then(|i| stack.get(i))
                    .map(String::as_str);
                let trimmed = text_buf.trim();

                if let Some(chan) = cur_chan.as_mut() {
                    match (grandparent, parent, end_name) {
                        (_, Some("Channel"), "Latitude") if !trimmed.is_empty() => {
                            chan.latitude = Some(parse_f64(trimmed, "Latitude", FORMAT, path)?);
                        }
                        (_, Some("Channel"), "Longitude") if !trimmed.is_empty() => {
                            chan.longitude = Some(parse_f64(trimmed, "Longitude", FORMAT, path)?);
                        }
                        (_, Some("Channel"), "Elevation") if !trimmed.is_empty() => {
                            chan.elevation = Some(parse_f64(trimmed, "Elevation", FORMAT, path)?);
                        }
                        (_, Some("Channel"), "Depth") if !trimmed.is_empty() => {
                            chan.depth = parse_f64(trimmed, "Depth", FORMAT, path)?;
                        }
                        (_, Some("Channel"), "Azimuth") if !trimmed.is_empty() => {
                            chan.azimuth = parse_f64(trimmed, "Azimuth", FORMAT, path)?;
                        }
                        (_, Some("Channel"), "Dip") if !trimmed.is_empty() => {
                            chan.dip = parse_f64(trimmed, "Dip", FORMAT, path)?;
                        }
                        (_, Some("Channel"), "SampleRate") if !trimmed.is_empty() => {
                            chan.sample_rate =
                                Some(parse_f64(trimmed, "SampleRate", FORMAT, path)?);
                        }
                        (_, Some("SampleRateRatio"), "NumberSamples") if !trimmed.is_empty() => {
                            chan.sample_rate_num =
                                Some(parse_f64(trimmed, "NumberSamples", FORMAT, path)?);
                        }
                        (_, Some("SampleRateRatio"), "NumberSeconds") if !trimmed.is_empty() => {
                            chan.sample_rate_den =
                                Some(parse_f64(trimmed, "NumberSeconds", FORMAT, path)?);
                        }
                        (_, Some("Sensor"), "Description") if !trimmed.is_empty() => {
                            chan.sensor_description = trimmed.to_string();
                        }
                        (_, Some("Sensor"), "Model")
                            if chan.sensor_description.is_empty() && !trimmed.is_empty() =>
                        {
                            chan.sensor_description = trimmed.to_string();
                        }
                        (_, Some("Sensor"), "Type")
                            if chan.sensor_description.is_empty() && !trimmed.is_empty() =>
                        {
                            chan.sensor_description = trimmed.to_string();
                        }
                        (Some("Response"), Some("InstrumentSensitivity"), "Value")
                            if !trimmed.is_empty() =>
                        {
                            chan.instrument_sensitivity =
                                Some(parse_f64(trimmed, "Value", FORMAT, path)?);
                        }
                        (Some("InstrumentSensitivity"), Some("InputUnits"), "Name")
                            if !trimmed.is_empty() =>
                        {
                            chan.gain_units = trimmed.to_string();
                        }
                        (Some("Stage"), Some("StageGain"), "Value")
                            if !trimmed.is_empty()
                                && (chan.stage_gain.is_none() || cur_stage_num == Some(1)) =>
                        {
                            chan.stage_gain = Some(parse_f64(trimmed, "StageGain", FORMAT, path)?);
                        }
                        _ => {}
                    }
                } else if let Some(sta) = cur_sta.as_mut() {
                    match (parent, end_name) {
                        (Some("Station"), "Latitude") if !trimmed.is_empty() => {
                            sta.latitude = parse_f64(trimmed, "Latitude", FORMAT, path)?;
                            sta.has_latitude = true;
                        }
                        (Some("Station"), "Longitude") if !trimmed.is_empty() => {
                            sta.longitude = parse_f64(trimmed, "Longitude", FORMAT, path)?;
                            sta.has_longitude = true;
                        }
                        (Some("Station"), "Elevation") if !trimmed.is_empty() => {
                            sta.elevation = parse_f64(trimmed, "Elevation", FORMAT, path)?;
                        }
                        (Some("Site"), "Name") if !trimmed.is_empty() => {
                            sta.site_name = trimmed.to_string();
                        }
                        _ => {}
                    }
                } else if let Some(net) = cur_net.as_mut() {
                    match (parent, end_name) {
                        (Some("Network"), "Description") if !trimmed.is_empty() => {
                            net.description = Some(trimmed.to_string());
                        }
                        _ => {}
                    }
                }

                match end_name {
                    "Stage" => cur_stage_num = None,
                    "Channel" => {
                        if let (Some(sta), Some(chan)) = (cur_sta.as_mut(), cur_chan.take()) {
                            sta.channels.push(chan.build(
                                sta.latitude,
                                sta.longitude,
                                sta.elevation,
                            ));
                        }
                    }
                    "Station" => {
                        if let (Some(net), Some(sta)) = (cur_net.as_mut(), cur_sta.take()) {
                            require_coordinates(
                                &net.code,
                                &sta.code,
                                sta.has_latitude,
                                sta.has_longitude,
                                path,
                            )?;
                            net.stations.push(sta.build());
                        }
                    }
                    "Network" => {
                        if let Some(net) = cur_net.take() {
                            snapshot.networks.push(net.build());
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
            reason: "missing <FDSNStationXML> root element".to_string(),
        });
    }

    Ok(snapshot)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CommentTarget {
    Network,
    Station,
    Channel,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OperatorTarget {
    Network,
    Station,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EquipTarget {
    StationEquipment,
    ChannelEquipment,
    ChannelSensor,
    ChannelPreAmplifier,
    ChannelDataLogger,
}

#[derive(Default)]
struct UnitsBuilder {
    name: String,
    description: Option<String>,
}

impl UnitsBuilder {
    fn into_pair(self) -> (String, Option<String>) {
        (self.name, self.description)
    }
}

fn apply_units_text(
    input: &mut UnitsBuilder,
    output: &mut UnitsBuilder,
    parent: Option<&str>,
    end_name: &str,
    trimmed: &str,
) -> bool {
    if trimmed.is_empty() {
        return false;
    }
    match (parent, end_name) {
        (Some("InputUnits"), "Name") => {
            input.name = trimmed.to_string();
            true
        }
        (Some("InputUnits"), "Description") => {
            input.description = Some(trimmed.to_string());
            true
        }
        (Some("OutputUnits"), "Name") => {
            output.name = trimmed.to_string();
            true
        }
        (Some("OutputUnits"), "Description") => {
            output.description = Some(trimmed.to_string());
            true
        }
        _ => false,
    }
}

#[derive(Default)]
struct SensitivityBuilder {
    value: f64,
    frequency: f64,
    input: UnitsBuilder,
    output: UnitsBuilder,
}

impl SensitivityBuilder {
    fn build(self) -> InstrumentSensitivity {
        let (input_units, input_units_description) = self.input.into_pair();
        let (output_units, output_units_description) = self.output.into_pair();
        InstrumentSensitivity {
            value: self.value,
            frequency: self.frequency,
            input_units,
            input_units_description,
            output_units,
            output_units_description,
        }
    }
}

#[derive(Default)]
struct PolynomialBuilder {
    input: UnitsBuilder,
    output: UnitsBuilder,
    approximation_type: String,
    frequency_lower_bound: f64,
    frequency_upper_bound: f64,
    approximation_lower_bound: f64,
    approximation_upper_bound: f64,
    maximum_error: f64,
    coefficients: Vec<(Option<i64>, usize, f64)>,
}

impl PolynomialBuilder {
    fn build(mut self) -> InstrumentPolynomial {
        self.coefficients
            .sort_by_key(|(num, seq, _)| (num.unwrap_or(i64::MAX), *seq));
        let (input_units, input_units_description) = self.input.into_pair();
        let (output_units, output_units_description) = self.output.into_pair();
        InstrumentPolynomial {
            input_units,
            input_units_description,
            output_units,
            output_units_description,
            approximation_type: self.approximation_type,
            frequency_lower_bound: self.frequency_lower_bound,
            frequency_upper_bound: self.frequency_upper_bound,
            approximation_lower_bound: self.approximation_lower_bound,
            approximation_upper_bound: self.approximation_upper_bound,
            maximum_error: self.maximum_error,
            coefficients: self.coefficients.into_iter().map(|(_, _, v)| v).collect(),
        }
    }
}

#[derive(Default)]
struct PolesZerosBuilder {
    input: UnitsBuilder,
    output: UnitsBuilder,
    pz_transfer_function_type: String,
    normalization_factor: f64,
    normalization_frequency: f64,
    zeros: Vec<(Option<i64>, usize, ComplexNumber)>,
    poles: Vec<(Option<i64>, usize, ComplexNumber)>,
    cur_complex: Option<(bool, Option<i64>, ComplexNumber)>,
}

impl PolesZerosBuilder {
    fn build(mut self) -> ResponseFilter {
        self.zeros
            .sort_by_key(|(num, seq, _)| (num.unwrap_or(i64::MAX), *seq));
        self.poles
            .sort_by_key(|(num, seq, _)| (num.unwrap_or(i64::MAX), *seq));
        let (input_units, input_units_description) = self.input.into_pair();
        let (output_units, output_units_description) = self.output.into_pair();
        ResponseFilter::PolesZeros {
            input_units,
            input_units_description,
            output_units,
            output_units_description,
            pz_transfer_function_type: self.pz_transfer_function_type,
            normalization_factor: self.normalization_factor,
            normalization_frequency: self.normalization_frequency,
            zeros: self.zeros.into_iter().map(|(_, _, c)| c).collect(),
            poles: self.poles.into_iter().map(|(_, _, c)| c).collect(),
        }
    }
}

#[derive(Default)]
struct CoefficientsBuilder {
    input: UnitsBuilder,
    output: UnitsBuilder,
    cf_transfer_function_type: String,
    numerators: Vec<(Option<i64>, usize, f64)>,
    denominators: Vec<(Option<i64>, usize, f64)>,
}

impl CoefficientsBuilder {
    fn build(mut self) -> ResponseFilter {
        self.numerators
            .sort_by_key(|(num, seq, _)| (num.unwrap_or(i64::MAX), *seq));
        self.denominators
            .sort_by_key(|(num, seq, _)| (num.unwrap_or(i64::MAX), *seq));
        let (input_units, input_units_description) = self.input.into_pair();
        let (output_units, output_units_description) = self.output.into_pair();
        ResponseFilter::Coefficients {
            input_units,
            input_units_description,
            output_units,
            output_units_description,
            cf_transfer_function_type: self.cf_transfer_function_type,
            numerators: self.numerators.into_iter().map(|(_, _, v)| v).collect(),
            denominators: self.denominators.into_iter().map(|(_, _, v)| v).collect(),
        }
    }
}

#[derive(Default)]
struct FirBuilder {
    input: UnitsBuilder,
    output: UnitsBuilder,
    symmetry: String,
    coefficients: Vec<(Option<i64>, usize, f64)>,
}

impl FirBuilder {
    fn build(mut self) -> ResponseFilter {
        self.coefficients
            .sort_by_key(|(num, seq, _)| (num.unwrap_or(i64::MAX), *seq));
        let (input_units, input_units_description) = self.input.into_pair();
        let (output_units, output_units_description) = self.output.into_pair();
        ResponseFilter::Fir {
            input_units,
            input_units_description,
            output_units,
            output_units_description,
            symmetry: self.symmetry,
            numerator_coefficients: self.coefficients.into_iter().map(|(_, _, v)| v).collect(),
        }
    }
}

#[derive(Default)]
struct ResponseListBuilder {
    input: UnitsBuilder,
    output: UnitsBuilder,
    elements: Vec<ResponseListElement>,
    cur_elem: Option<ResponseListElement>,
}

impl ResponseListBuilder {
    fn build(self) -> ResponseFilter {
        let (input_units, input_units_description) = self.input.into_pair();
        let (output_units, output_units_description) = self.output.into_pair();
        ResponseFilter::ResponseList {
            input_units,
            input_units_description,
            output_units,
            output_units_description,
            elements: self.elements,
        }
    }
}

enum StageFilterBuilder {
    PolesZeros(PolesZerosBuilder),
    Coefficients(CoefficientsBuilder),
    Fir(FirBuilder),
    ResponseList(ResponseListBuilder),
    Polynomial(PolynomialBuilder),
}

struct StageBuilder {
    number: u32,
    filter: Option<ResponseFilter>,
    cur_filter: Option<StageFilterBuilder>,
    decimation: Option<DecimationStage>,
    stage_gain: Option<f64>,
    stage_gain_frequency: Option<f64>,
    xml_writer: Writer<Cursor<Vec<u8>>>,
}

impl StageBuilder {
    fn new(number: u32) -> Self {
        Self {
            number,
            filter: None,
            cur_filter: None,
            decimation: None,
            stage_gain: None,
            stage_gain_frequency: None,
            xml_writer: Writer::new(Cursor::new(Vec::new())),
        }
    }

    fn build(self) -> (ResponseStage, Vec<u8>) {
        (
            ResponseStage {
                number: self.number,
                filter: self.filter,
                decimation: self.decimation,
                stage_gain: self.stage_gain,
                stage_gain_frequency: self.stage_gain_frequency,
            },
            self.xml_writer.into_inner().into_inner(),
        )
    }
}

struct ResponseBuilder {
    prefix_writer: Writer<Cursor<Vec<u8>>>,
    suffix_writer: Writer<Cursor<Vec<u8>>>,
    sensitivity: Option<InstrumentSensitivity>,
    cur_sensitivity: Option<SensitivityBuilder>,
    polynomial: Option<InstrumentPolynomial>,
    cur_inst_poly: Option<PolynomialBuilder>,
    stages: Vec<(ResponseStage, Vec<u8>)>,
    cur_stage: Option<StageBuilder>,
    cur_coeff_num: Option<i64>,
}

impl ResponseBuilder {
    fn new() -> Self {
        Self {
            prefix_writer: Writer::new(Cursor::new(Vec::new())),
            suffix_writer: Writer::new(Cursor::new(Vec::new())),
            sensitivity: None,
            cur_sensitivity: None,
            polynomial: None,
            cur_inst_poly: None,
            stages: Vec::new(),
            cur_stage: None,
            cur_coeff_num: None,
        }
    }

    fn active_writer(&mut self) -> &mut Writer<Cursor<Vec<u8>>> {
        if let Some(stage) = self.cur_stage.as_mut() {
            &mut stage.xml_writer
        } else if self.stages.is_empty() {
            &mut self.prefix_writer
        } else {
            &mut self.suffix_writer
        }
    }

    fn finish(mut self, path: &Path) -> Result<Option<ChannelResponse>, InventoryError> {
        if self.sensitivity.is_none() && self.polynomial.is_none() && self.stages.is_empty() {
            return Ok(None);
        }
        self.stages.sort_by_key(|(stage, _)| stage.number);
        let mut xml_bytes = self.prefix_writer.into_inner().into_inner();
        let mut stages = Vec::with_capacity(self.stages.len());
        for (stage, stage_xml) in self.stages {
            stages.push(stage);
            xml_bytes.extend_from_slice(&stage_xml);
        }
        xml_bytes.extend_from_slice(&self.suffix_writer.into_inner().into_inner());
        let response_xml = if xml_bytes.is_empty() {
            None
        } else {
            Some(
                String::from_utf8(xml_bytes).map_err(|err| InventoryError::Parse {
                    format: FORMAT,
                    path: path.to_path_buf(),
                    reason: format!("invalid UTF-8 in <Response> XML: {err}"),
                })?,
            )
        };
        Ok(Some(ChannelResponse {
            sensitivity: self.sensitivity,
            polynomial: self.polynomial,
            stages,
            response_xml,
        }))
    }
}

#[derive(Default)]
struct RespChannelBuilder {
    network: String,
    station: String,
    location: String,
    code: String,
    latitude: Option<f64>,
    longitude: Option<f64>,
    elevation: Option<f64>,
    depth: f64,
    azimuth: f64,
    dip: f64,
    water_level: Option<f64>,
    sample_rate: Option<f64>,
    sample_rate_num: Option<u32>,
    sample_rate_den: Option<u32>,
    clock_drift: Option<f64>,
    calibration_units: Option<(String, Option<String>)>,
    cur_calib_units: Option<UnitsBuilder>,
    sensor_description: String,
    sensor: Option<EquipmentEntry>,
    pre_amplifier: Option<EquipmentEntry>,
    data_logger: Option<EquipmentEntry>,
    equipment: Vec<EquipmentEntry>,
    types: Vec<String>,
    start: Option<String>,
    end: Option<String>,
    updated: Option<String>,
    restricted_status: RestrictedStatus,
    source_id: Option<String>,
    alternate_code: Option<String>,
    historical_code: Option<String>,
    identifiers: Vec<String>,
    comments: Vec<CommentEntry>,
    response: Option<ChannelResponse>,
    response_id: Option<u32>,
}

impl RespChannelBuilder {
    fn build(
        mut self,
        sta_lat: f64,
        sta_lon: f64,
        sta_elev: f64,
        pool: &mut ResponsePoolBuilder,
    ) -> Result<ResponseChannel, InventoryError> {
        let sample_rate = match self.sample_rate {
            Some(rate) => rate,
            None => match (self.sample_rate_num, self.sample_rate_den) {
                (Some(num), Some(den)) if den != 0 => f64::from(num) / f64::from(den),
                _ => 0.0,
            },
        };

        let (stage_gain, gain_frequency, gain_units) = if let Some(resp) = &self.response {
            let stage1 = resp
                .stages
                .iter()
                .find(|s| s.number == 1)
                .or_else(|| resp.stages.first());
            let gain = resp
                .sensitivity
                .as_ref()
                .map(|s| s.value)
                .or_else(|| stage1.and_then(|s| s.stage_gain))
                .unwrap_or(0.0);
            let freq = resp
                .sensitivity
                .as_ref()
                .map(|s| s.frequency)
                .or_else(|| stage1.and_then(|s| s.stage_gain_frequency));
            let units = resp
                .sensitivity
                .as_ref()
                .map(|s| s.input_units.clone())
                .or_else(|| resp.polynomial.as_ref().map(|p| p.input_units.clone()))
                .or_else(|| stage1.and_then(|s| s.filter.as_ref().map(filter_input_units)))
                .unwrap_or_default();
            (gain, freq, units)
        } else {
            (0.0, None, String::new())
        };

        if let Some(resp) = self.response.take() {
            self.response_id = Some(pool.intern(resp)?);
        }

        if self.sensor_description.is_empty()
            && let Some(sensor) = &self.sensor
        {
            self.sensor_description = sensor.summary_description();
        }

        let source_id = self.source_id.filter(|s| !s.is_empty()).unwrap_or_else(|| {
            derive_channel_source_id(&self.network, &self.station, &self.location, &self.code)
        });

        Ok(ResponseChannel {
            network: self.network,
            station: self.station,
            location: self.location,
            code: self.code,
            latitude: self.latitude.unwrap_or(sta_lat),
            longitude: self.longitude.unwrap_or(sta_lon),
            elevation: self.elevation.unwrap_or(sta_elev),
            depth: self.depth,
            azimuth: self.azimuth,
            dip: self.dip,
            water_level: self.water_level,
            sample_rate,
            sample_rate_num: self.sample_rate_num,
            sample_rate_den: self.sample_rate_den,
            clock_drift: self.clock_drift,
            calibration_units: self.calibration_units,
            sensor_description: self.sensor_description,
            sensor: self.sensor,
            pre_amplifier: self.pre_amplifier,
            data_logger: self.data_logger,
            equipment: self.equipment,
            types: self.types,
            stage_gain,
            gain_units,
            gain_frequency,
            start: self.start,
            end: self.end,
            updated: self.updated,
            restricted_status: self.restricted_status,
            source_id,
            alternate_code: self.alternate_code,
            historical_code: self.historical_code,
            identifiers: self.identifiers,
            comments: self.comments,
            response_id: self.response_id,
        })
    }
}

fn filter_input_units(filter: &ResponseFilter) -> String {
    match filter {
        ResponseFilter::PolesZeros { input_units, .. }
        | ResponseFilter::Coefficients { input_units, .. }
        | ResponseFilter::Fir { input_units, .. }
        | ResponseFilter::ResponseList { input_units, .. } => input_units.clone(),
        ResponseFilter::Polynomial(poly) => poly.input_units.clone(),
    }
}

#[derive(Default)]
struct RespStationBuilder {
    station: ResponseStation,
    has_latitude: bool,
    has_longitude: bool,
}

#[derive(Default)]
struct RespNetworkBuilder {
    network: ResponseNetwork,
}

fn nonempty_attr(
    tag: &quick_xml::events::BytesStart<'_>,
    name: &str,
    path: &Path,
) -> Result<Option<String>, InventoryError> {
    Ok(attr_value(tag, name, FORMAT, path)?
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty()))
}

fn apply_polynomial_text(
    poly: &mut PolynomialBuilder,
    parent: Option<&str>,
    end_name: &str,
    trimmed: &str,
    coeff_num: Option<i64>,
    path: &Path,
) -> Result<(), InventoryError> {
    if apply_units_text(&mut poly.input, &mut poly.output, parent, end_name, trimmed) {
        return Ok(());
    }
    match (parent, end_name) {
        (Some("Polynomial" | "InstrumentPolynomial"), "ApproximationType")
            if !trimmed.is_empty() =>
        {
            poly.approximation_type = trimmed.to_string();
        }
        (Some("Polynomial" | "InstrumentPolynomial"), "FrequencyLowerBound")
            if !trimmed.is_empty() =>
        {
            poly.frequency_lower_bound = parse_f64(trimmed, "FrequencyLowerBound", FORMAT, path)?;
        }
        (Some("Polynomial" | "InstrumentPolynomial"), "FrequencyUpperBound")
            if !trimmed.is_empty() =>
        {
            poly.frequency_upper_bound = parse_f64(trimmed, "FrequencyUpperBound", FORMAT, path)?;
        }
        (Some("Polynomial" | "InstrumentPolynomial"), "ApproximationLowerBound")
            if !trimmed.is_empty() =>
        {
            poly.approximation_lower_bound =
                parse_f64(trimmed, "ApproximationLowerBound", FORMAT, path)?;
        }
        (Some("Polynomial" | "InstrumentPolynomial"), "ApproximationUpperBound")
            if !trimmed.is_empty() =>
        {
            poly.approximation_upper_bound =
                parse_f64(trimmed, "ApproximationUpperBound", FORMAT, path)?;
        }
        (Some("Polynomial" | "InstrumentPolynomial"), "MaximumError") if !trimmed.is_empty() => {
            poly.maximum_error = parse_f64(trimmed, "MaximumError", FORMAT, path)?;
        }
        (Some("Polynomial" | "InstrumentPolynomial"), "Coefficient") if !trimmed.is_empty() => {
            let val = parse_f64(trimmed, "Coefficient", FORMAT, path)?;
            let seq = poly.coefficients.len();
            poly.coefficients.push((coeff_num, seq, val));
        }
        _ => {}
    }
    Ok(())
}

pub(crate) fn parse_stationxml_responses(
    xml: &str,
    path: &Path,
    updated: Option<&str>,
) -> Result<ResponseInventorySnapshot, InventoryError> {
    let mut reader = Reader::from_str(xml);

    let mut snapshot = ResponseInventorySnapshot::empty("files");
    let mut pool = ResponsePoolBuilder::new();
    let mut stack: Vec<String> = Vec::new();
    let mut text_buf = String::new();
    let mut saw_root = false;

    let mut cur_net: Option<RespNetworkBuilder> = None;
    let mut cur_sta: Option<RespStationBuilder> = None;
    let mut cur_chan: Option<RespChannelBuilder> = None;
    let mut cur_comment: Option<(CommentTarget, CommentEntry)> = None;
    let mut cur_operator: Option<(OperatorTarget, OperatorEntry)> = None;
    let mut cur_equip: Option<(EquipTarget, EquipmentEntry)> = None;
    let mut cur_resp: Option<ResponseBuilder> = None;

    struct ParseState<'a> {
        path: &'a Path,
        updated: Option<&'a str>,
        snapshot: &'a mut ResponseInventorySnapshot,
        pool: &'a mut ResponsePoolBuilder,
        saw_root: &'a mut bool,
        cur_net: &'a mut Option<RespNetworkBuilder>,
        cur_sta: &'a mut Option<RespStationBuilder>,
        cur_chan: &'a mut Option<RespChannelBuilder>,
        cur_comment: &'a mut Option<(CommentTarget, CommentEntry)>,
        cur_operator: &'a mut Option<(OperatorTarget, OperatorEntry)>,
        cur_equip: &'a mut Option<(EquipTarget, EquipmentEntry)>,
        cur_resp: &'a mut Option<ResponseBuilder>,
    }

    let mut state = ParseState {
        path,
        updated,
        snapshot: &mut snapshot,
        pool: &mut pool,
        saw_root: &mut saw_root,
        cur_net: &mut cur_net,
        cur_sta: &mut cur_sta,
        cur_chan: &mut cur_chan,
        cur_comment: &mut cur_comment,
        cur_operator: &mut cur_operator,
        cur_equip: &mut cur_equip,
        cur_resp: &mut cur_resp,
    };

    fn on_start(
        e: &BytesStart<'_>,
        name: &str,
        is_empty: bool,
        stack: &[String],
        st: &mut ParseState<'_>,
    ) -> Result<(), InventoryError> {
        if !*st.saw_root && name == "FDSNStationXML" {
            *st.saw_root = true;
        }

        if let Some(resp) = st.cur_resp.as_mut() {
            let mut clean_tag = BytesStart::new(name);
            copy_attributes_to_tag(e, &mut clean_tag, true, FORMAT, st.path)?;
            let ev = if is_empty {
                Event::Empty(clean_tag)
            } else {
                Event::Start(clean_tag)
            };
            if name == "Stage"
                && resp.cur_stage.is_none()
                && stack.last().map(String::as_str) == Some("Response")
            {
                let num = attr_value(e, "number", FORMAT, st.path)?
                    .and_then(|v| v.trim().parse::<u32>().ok())
                    .unwrap_or(resp.stages.len() as u32 + 1);
                let mut stage = StageBuilder::new(num);
                stage
                    .xml_writer
                    .write_event(ev)
                    .map_err(|err| InventoryError::Parse {
                        format: FORMAT,
                        path: st.path.to_path_buf(),
                        reason: format!("failed to write <Response> XML: {err}"),
                    })?;
                resp.cur_stage = Some(stage);
                return Ok(());
            }
            resp.active_writer()
                .write_event(ev)
                .map_err(|err| InventoryError::Parse {
                    format: FORMAT,
                    path: st.path.to_path_buf(),
                    reason: format!("failed to write <Response> XML: {err}"),
                })?;

            match name {
                "InstrumentSensitivity" => {
                    resp.cur_sensitivity = Some(SensitivityBuilder::default());
                }
                "InstrumentPolynomial" => {
                    resp.cur_inst_poly = Some(PolynomialBuilder::default());
                }
                "PolesZeros" if resp.cur_stage.is_some() => {
                    if let Some(stage) = resp.cur_stage.as_mut() {
                        stage.cur_filter =
                            Some(StageFilterBuilder::PolesZeros(PolesZerosBuilder::default()));
                    }
                }
                "Coefficients" if resp.cur_stage.is_some() => {
                    if let Some(stage) = resp.cur_stage.as_mut() {
                        stage.cur_filter = Some(StageFilterBuilder::Coefficients(
                            CoefficientsBuilder::default(),
                        ));
                    }
                }
                "FIR" if resp.cur_stage.is_some() => {
                    if let Some(stage) = resp.cur_stage.as_mut() {
                        stage.cur_filter = Some(StageFilterBuilder::Fir(FirBuilder::default()));
                    }
                }
                "ResponseList" if resp.cur_stage.is_some() => {
                    if let Some(stage) = resp.cur_stage.as_mut() {
                        stage.cur_filter = Some(StageFilterBuilder::ResponseList(
                            ResponseListBuilder::default(),
                        ));
                    }
                }
                "Polynomial" if resp.cur_stage.is_some() => {
                    if let Some(stage) = resp.cur_stage.as_mut() {
                        stage.cur_filter =
                            Some(StageFilterBuilder::Polynomial(PolynomialBuilder::default()));
                    }
                }
                "Zero" | "Pole" => {
                    if let Some(StageFilterBuilder::PolesZeros(pz)) = st
                        .cur_resp
                        .as_mut()
                        .and_then(|r| r.cur_stage.as_mut())
                        .and_then(|s| s.cur_filter.as_mut())
                    {
                        let num = attr_value(e, "number", FORMAT, st.path)?
                            .and_then(|v| v.trim().parse::<i64>().ok());
                        pz.cur_complex = Some((name == "Pole", num, ComplexNumber::default()));
                    }
                }
                "ResponseListElement" => {
                    if let Some(StageFilterBuilder::ResponseList(rl)) = st
                        .cur_resp
                        .as_mut()
                        .and_then(|r| r.cur_stage.as_mut())
                        .and_then(|s| s.cur_filter.as_mut())
                    {
                        rl.cur_elem = Some(ResponseListElement::default());
                    }
                }
                "Decimation" => {
                    if let Some(stage) = resp.cur_stage.as_mut() {
                        stage.decimation = Some(DecimationStage::default());
                    }
                }
                "Coefficient" | "Numerator" | "Denominator" => {
                    resp.cur_coeff_num = attr_value(e, "number", FORMAT, st.path)?
                        .and_then(|v| v.trim().parse::<i64>().ok());
                }
                "NumeratorCoefficient" => {
                    resp.cur_coeff_num = attr_value(e, "i", FORMAT, st.path)?
                        .and_then(|v| v.trim().parse::<i64>().ok());
                }
                _ => {}
            }
            return Ok(());
        }

        let parent = stack.last().map(String::as_str);

        match name {
            "Network" => {
                let code = required_attr(e, "code", "Network", FORMAT, st.path)?;
                let start =
                    normalize_optional_time(attr_value(e, "startDate", FORMAT, st.path)?, false);
                let end = normalize_optional_time(attr_value(e, "endDate", FORMAT, st.path)?, true);
                let restricted_status = attr_value(e, "restrictedStatus", FORMAT, st.path)?
                    .map(|v| RestrictedStatus::parse(&v))
                    .unwrap_or_default();
                let source_id = nonempty_attr(e, "sourceID", st.path)?;
                let alternate_code = nonempty_attr(e, "alternateCode", st.path)?;
                let historical_code = nonempty_attr(e, "historicalCode", st.path)?;
                *st.cur_net = Some(RespNetworkBuilder {
                    network: ResponseNetwork {
                        code,
                        start,
                        end,
                        updated: st.updated.map(str::to_string),
                        restricted_status,
                        source_id,
                        alternate_code,
                        historical_code,
                        ..ResponseNetwork::default()
                    },
                });
            }
            "Station" => {
                let net_code = st
                    .cur_net
                    .as_ref()
                    .map(|n| n.network.code.clone())
                    .ok_or_else(|| InventoryError::Parse {
                        format: FORMAT,
                        path: st.path.to_path_buf(),
                        reason: "<Station> encountered outside <Network>".to_string(),
                    })?;
                let code = required_attr(e, "code", "Station", FORMAT, st.path)?;
                let start =
                    normalize_optional_time(attr_value(e, "startDate", FORMAT, st.path)?, false);
                let end = normalize_optional_time(attr_value(e, "endDate", FORMAT, st.path)?, true);
                let restricted_status = attr_value(e, "restrictedStatus", FORMAT, st.path)?
                    .map(|v| RestrictedStatus::parse(&v))
                    .unwrap_or_default();
                let source_id = nonempty_attr(e, "sourceID", st.path)?;
                let alternate_code = nonempty_attr(e, "alternateCode", st.path)?;
                let historical_code = nonempty_attr(e, "historicalCode", st.path)?;
                *st.cur_sta = Some(RespStationBuilder {
                    station: ResponseStation {
                        network: net_code,
                        code,
                        start,
                        end,
                        updated: st.updated.map(str::to_string),
                        restricted_status,
                        source_id,
                        alternate_code,
                        historical_code,
                        ..ResponseStation::default()
                    },
                    has_latitude: false,
                    has_longitude: false,
                });
            }
            "Channel" => {
                let sta = st.cur_sta.as_ref().ok_or_else(|| InventoryError::Parse {
                    format: FORMAT,
                    path: st.path.to_path_buf(),
                    reason: "<Channel> encountered outside <Station>".to_string(),
                })?;
                let code = required_attr(e, "code", "Channel", FORMAT, st.path)?;
                let location = attr_value(e, "locationCode", FORMAT, st.path)?
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                let start =
                    normalize_optional_time(attr_value(e, "startDate", FORMAT, st.path)?, false);
                let end = normalize_optional_time(attr_value(e, "endDate", FORMAT, st.path)?, true);
                let restricted_status = attr_value(e, "restrictedStatus", FORMAT, st.path)?
                    .map(|v| RestrictedStatus::parse(&v))
                    .unwrap_or_default();
                let source_id = nonempty_attr(e, "sourceID", st.path)?;
                let alternate_code = nonempty_attr(e, "alternateCode", st.path)?;
                let historical_code = nonempty_attr(e, "historicalCode", st.path)?;
                *st.cur_chan = Some(RespChannelBuilder {
                    network: sta.station.network.clone(),
                    station: sta.station.code.clone(),
                    location,
                    code,
                    start,
                    end,
                    updated: st.updated.map(str::to_string),
                    restricted_status,
                    source_id,
                    alternate_code,
                    historical_code,
                    ..RespChannelBuilder::default()
                });
            }
            "Comment" => {
                let target = match parent {
                    Some("Channel") if st.cur_chan.is_some() => Some(CommentTarget::Channel),
                    Some("Station") if st.cur_sta.is_some() => Some(CommentTarget::Station),
                    Some("Network") if st.cur_net.is_some() => Some(CommentTarget::Network),
                    _ => None,
                };
                if let Some(target) = target {
                    let id = attr_value(e, "id", FORMAT, st.path)?
                        .and_then(|v| v.trim().parse::<u32>().ok());
                    let subject = nonempty_attr(e, "subject", st.path)?;
                    *st.cur_comment = Some((
                        target,
                        CommentEntry {
                            id,
                            subject,
                            ..CommentEntry::default()
                        },
                    ));
                }
            }
            "Operator" => {
                let target = match parent {
                    Some("Station") if st.cur_sta.is_some() => Some(OperatorTarget::Station),
                    Some("Network") if st.cur_net.is_some() => Some(OperatorTarget::Network),
                    _ => None,
                };
                if let Some(target) = target {
                    *st.cur_operator = Some((target, OperatorEntry::default()));
                }
            }
            "Equipment" | "Sensor" | "PreAmplifier" | "DataLogger" if st.cur_equip.is_none() => {
                let target = match (parent, name) {
                    (Some("Station"), "Equipment") if st.cur_sta.is_some() => {
                        Some(EquipTarget::StationEquipment)
                    }
                    (Some("Channel"), "Equipment") if st.cur_chan.is_some() => {
                        Some(EquipTarget::ChannelEquipment)
                    }
                    (Some("Channel"), "Sensor") if st.cur_chan.is_some() => {
                        Some(EquipTarget::ChannelSensor)
                    }
                    (Some("Channel"), "PreAmplifier") if st.cur_chan.is_some() => {
                        Some(EquipTarget::ChannelPreAmplifier)
                    }
                    (Some("Channel"), "DataLogger") if st.cur_chan.is_some() => {
                        Some(EquipTarget::ChannelDataLogger)
                    }
                    _ => None,
                };
                if let Some(target) = target {
                    let resource_id = nonempty_attr(e, "resourceId", st.path)?;
                    *st.cur_equip = Some((
                        target,
                        EquipmentEntry {
                            resource_id,
                            ..EquipmentEntry::default()
                        },
                    ));
                }
            }
            "CalibrationUnits" if parent == Some("Channel") => {
                if let Some(ch) = st.cur_chan.as_mut() {
                    ch.cur_calib_units = Some(UnitsBuilder::default());
                }
            }
            "Response" if parent == Some("Channel") && st.cur_chan.is_some() => {
                let mut builder = ResponseBuilder::new();
                let mut clean_tag = BytesStart::new("Response");
                copy_attributes_to_tag(e, &mut clean_tag, true, FORMAT, st.path)?;
                let ev = if is_empty {
                    Event::Empty(clean_tag)
                } else {
                    Event::Start(clean_tag)
                };
                builder
                    .active_writer()
                    .write_event(ev)
                    .map_err(|err| InventoryError::Parse {
                        format: FORMAT,
                        path: st.path.to_path_buf(),
                        reason: format!("failed to write <Response> XML: {err}"),
                    })?;
                *st.cur_resp = Some(builder);
            }
            _ => {}
        }
        Ok(())
    }

    fn on_end(
        end_name: &str,
        is_empty: bool,
        stack: &[String],
        trimmed: &str,
        st: &mut ParseState<'_>,
    ) -> Result<(), InventoryError> {
        let parent = stack.last().map(String::as_str);
        let grandparent = stack
            .len()
            .checked_sub(2)
            .and_then(|i| stack.get(i))
            .map(String::as_str);

        if let Some(resp) = st.cur_resp.as_mut() {
            if !is_empty {
                let writer = resp.active_writer();
                if !trimmed.is_empty() {
                    writer
                        .write_event(Event::Text(BytesText::new(trimmed)))
                        .map_err(|err| InventoryError::Parse {
                            format: FORMAT,
                            path: st.path.to_path_buf(),
                            reason: format!("failed to write <Response> text: {err}"),
                        })?;
                }
                writer
                    .write_event(Event::End(BytesEnd::new(end_name)))
                    .map_err(|err| InventoryError::Parse {
                        format: FORMAT,
                        path: st.path.to_path_buf(),
                        reason: format!("failed to write </{end_name}>: {err}"),
                    })?;
            }

            if end_name == "Response" && parent == Some("Channel") {
                if let Some(builder) = st.cur_resp.take()
                    && let Some(chan) = st.cur_chan.as_mut()
                {
                    chan.response = builder.finish(st.path)?;
                }
                return Ok(());
            }

            if let Some(stage) = resp.cur_stage.as_mut() {
                if let Some(sf) = stage.cur_filter.as_mut() {
                    match sf {
                        StageFilterBuilder::PolesZeros(pz) => {
                            if !apply_units_text(
                                &mut pz.input,
                                &mut pz.output,
                                parent,
                                end_name,
                                trimmed,
                            ) {
                                match (parent, end_name) {
                                    (Some("PolesZeros"), "PzTransferFunctionType")
                                        if !trimmed.is_empty() =>
                                    {
                                        pz.pz_transfer_function_type = trimmed.to_string();
                                    }
                                    (Some("PolesZeros"), "NormalizationFactor")
                                        if !trimmed.is_empty() =>
                                    {
                                        pz.normalization_factor = parse_f64(
                                            trimmed,
                                            "NormalizationFactor",
                                            FORMAT,
                                            st.path,
                                        )?;
                                    }
                                    (Some("PolesZeros"), "NormalizationFrequency")
                                        if !trimmed.is_empty() =>
                                    {
                                        pz.normalization_frequency = parse_f64(
                                            trimmed,
                                            "NormalizationFrequency",
                                            FORMAT,
                                            st.path,
                                        )?;
                                    }
                                    (Some("Zero" | "Pole"), "Real") if !trimmed.is_empty() => {
                                        if let Some((_, _, c)) = pz.cur_complex.as_mut() {
                                            c.real = parse_f64(trimmed, "Real", FORMAT, st.path)?;
                                        }
                                    }
                                    (Some("Zero" | "Pole"), "Imaginary") if !trimmed.is_empty() => {
                                        if let Some((_, _, c)) = pz.cur_complex.as_mut() {
                                            c.imaginary =
                                                parse_f64(trimmed, "Imaginary", FORMAT, st.path)?;
                                        }
                                    }
                                    (Some("PolesZeros"), "Zero" | "Pole") => {
                                        if let Some((is_pole, num, c)) = pz.cur_complex.take() {
                                            if is_pole {
                                                let seq = pz.poles.len();
                                                pz.poles.push((num, seq, c));
                                            } else {
                                                let seq = pz.zeros.len();
                                                pz.zeros.push((num, seq, c));
                                            }
                                        }
                                    }
                                    (Some("Stage"), "PolesZeros") => {
                                        if let Some(StageFilterBuilder::PolesZeros(built)) =
                                            stage.cur_filter.take()
                                        {
                                            stage.filter = Some(built.build());
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                        StageFilterBuilder::Coefficients(cf) => {
                            if !apply_units_text(
                                &mut cf.input,
                                &mut cf.output,
                                parent,
                                end_name,
                                trimmed,
                            ) {
                                match (parent, end_name) {
                                    (Some("Coefficients"), "CfTransferFunctionType")
                                        if !trimmed.is_empty() =>
                                    {
                                        cf.cf_transfer_function_type = trimmed.to_string();
                                    }
                                    (Some("Coefficients"), "Numerator") if !trimmed.is_empty() => {
                                        let v = parse_f64(trimmed, "Numerator", FORMAT, st.path)?;
                                        let seq = cf.numerators.len();
                                        cf.numerators.push((resp.cur_coeff_num.take(), seq, v));
                                    }
                                    (Some("Coefficients"), "Denominator")
                                        if !trimmed.is_empty() =>
                                    {
                                        let v = parse_f64(trimmed, "Denominator", FORMAT, st.path)?;
                                        let seq = cf.denominators.len();
                                        cf.denominators.push((resp.cur_coeff_num.take(), seq, v));
                                    }
                                    (Some("Stage"), "Coefficients") => {
                                        if let Some(StageFilterBuilder::Coefficients(built)) =
                                            stage.cur_filter.take()
                                        {
                                            stage.filter = Some(built.build());
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                        StageFilterBuilder::Fir(fir) => {
                            if !apply_units_text(
                                &mut fir.input,
                                &mut fir.output,
                                parent,
                                end_name,
                                trimmed,
                            ) {
                                match (parent, end_name) {
                                    (Some("FIR"), "Symmetry") if !trimmed.is_empty() => {
                                        fir.symmetry = trimmed.to_string();
                                    }
                                    (Some("FIR"), "NumeratorCoefficient")
                                        if !trimmed.is_empty() =>
                                    {
                                        let v = parse_f64(
                                            trimmed,
                                            "NumeratorCoefficient",
                                            FORMAT,
                                            st.path,
                                        )?;
                                        let seq = fir.coefficients.len();
                                        fir.coefficients.push((resp.cur_coeff_num.take(), seq, v));
                                    }
                                    (Some("Stage"), "FIR") => {
                                        if let Some(StageFilterBuilder::Fir(built)) =
                                            stage.cur_filter.take()
                                        {
                                            stage.filter = Some(built.build());
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                        StageFilterBuilder::ResponseList(rl) => {
                            if !apply_units_text(
                                &mut rl.input,
                                &mut rl.output,
                                parent,
                                end_name,
                                trimmed,
                            ) {
                                match (parent, end_name) {
                                    (Some("ResponseListElement"), "Frequency")
                                        if !trimmed.is_empty() =>
                                    {
                                        if let Some(el) = rl.cur_elem.as_mut() {
                                            el.frequency =
                                                parse_f64(trimmed, "Frequency", FORMAT, st.path)?;
                                        }
                                    }
                                    (Some("ResponseListElement"), "Amplitude")
                                        if !trimmed.is_empty() =>
                                    {
                                        if let Some(el) = rl.cur_elem.as_mut() {
                                            el.amplitude =
                                                parse_f64(trimmed, "Amplitude", FORMAT, st.path)?;
                                        }
                                    }
                                    (Some("ResponseListElement"), "Phase")
                                        if !trimmed.is_empty() =>
                                    {
                                        if let Some(el) = rl.cur_elem.as_mut() {
                                            el.phase =
                                                parse_f64(trimmed, "Phase", FORMAT, st.path)?;
                                        }
                                    }
                                    (Some("ResponseList"), "ResponseListElement") => {
                                        if let Some(el) = rl.cur_elem.take() {
                                            rl.elements.push(el);
                                        }
                                    }
                                    (Some("Stage"), "ResponseList") => {
                                        if let Some(StageFilterBuilder::ResponseList(built)) =
                                            stage.cur_filter.take()
                                        {
                                            stage.filter = Some(built.build());
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                        StageFilterBuilder::Polynomial(poly) => {
                            if parent == Some("Stage") && end_name == "Polynomial" {
                                if let Some(StageFilterBuilder::Polynomial(built)) =
                                    stage.cur_filter.take()
                                {
                                    let built = built.build();
                                    if resp.polynomial.is_none() {
                                        resp.polynomial = Some(built.clone());
                                    }
                                    stage.filter = Some(ResponseFilter::Polynomial(built));
                                }
                            } else {
                                apply_polynomial_text(
                                    poly,
                                    parent,
                                    end_name,
                                    trimmed,
                                    resp.cur_coeff_num.take(),
                                    st.path,
                                )?;
                            }
                        }
                    }
                    return Ok(());
                }

                match (parent, end_name) {
                    (Some("Decimation"), "InputSampleRate") if !trimmed.is_empty() => {
                        if let Some(dec) = stage.decimation.as_mut() {
                            dec.input_sample_rate =
                                parse_f64(trimmed, "InputSampleRate", FORMAT, st.path)?;
                        }
                    }
                    (Some("Decimation"), "Factor") if !trimmed.is_empty() => {
                        if let Some(dec) = stage.decimation.as_mut() {
                            dec.factor = parse_u32(trimmed, "Factor", FORMAT, st.path)?;
                        }
                    }
                    (Some("Decimation"), "Offset") if !trimmed.is_empty() => {
                        if let Some(dec) = stage.decimation.as_mut() {
                            dec.offset = parse_i32(trimmed, "Offset", FORMAT, st.path)?;
                        }
                    }
                    (Some("Decimation"), "Delay") if !trimmed.is_empty() => {
                        if let Some(dec) = stage.decimation.as_mut() {
                            dec.delay = parse_f64(trimmed, "Delay", FORMAT, st.path)?;
                        }
                    }
                    (Some("Decimation"), "Correction") if !trimmed.is_empty() => {
                        if let Some(dec) = stage.decimation.as_mut() {
                            dec.correction = parse_f64(trimmed, "Correction", FORMAT, st.path)?;
                        }
                    }
                    (Some("StageGain"), "Value") if !trimmed.is_empty() => {
                        stage.stage_gain = Some(parse_f64(trimmed, "Value", FORMAT, st.path)?);
                    }
                    (Some("StageGain"), "Frequency") if !trimmed.is_empty() => {
                        stage.stage_gain_frequency =
                            Some(parse_f64(trimmed, "Frequency", FORMAT, st.path)?);
                    }
                    (Some("Response"), "Stage") => {
                        if let Some(built) = resp.cur_stage.take() {
                            resp.stages.push(built.build());
                        }
                    }
                    _ => {}
                }
                return Ok(());
            }

            if let Some(sens) = resp.cur_sensitivity.as_mut() {
                if !apply_units_text(&mut sens.input, &mut sens.output, parent, end_name, trimmed) {
                    match (parent, end_name) {
                        (Some("InstrumentSensitivity"), "Value") if !trimmed.is_empty() => {
                            sens.value = parse_f64(trimmed, "Value", FORMAT, st.path)?;
                        }
                        (Some("InstrumentSensitivity"), "Frequency") if !trimmed.is_empty() => {
                            sens.frequency = parse_f64(trimmed, "Frequency", FORMAT, st.path)?;
                        }
                        (Some("Response"), "InstrumentSensitivity") => {
                            if let Some(built) = resp.cur_sensitivity.take() {
                                resp.sensitivity = Some(built.build());
                            }
                        }
                        _ => {}
                    }
                }
                return Ok(());
            }

            if let Some(poly) = resp.cur_inst_poly.as_mut() {
                if parent == Some("Response") && end_name == "InstrumentPolynomial" {
                    if let Some(built) = resp.cur_inst_poly.take() {
                        resp.polynomial = Some(built.build());
                    }
                } else {
                    apply_polynomial_text(
                        poly,
                        parent,
                        end_name,
                        trimmed,
                        resp.cur_coeff_num.take(),
                        st.path,
                    )?;
                }
                return Ok(());
            }

            return Ok(());
        }

        if let Some((_, comment)) = st.cur_comment.as_mut() {
            match (parent, end_name) {
                (Some("Comment"), "Value") if !trimmed.is_empty() => {
                    comment.value = trimmed.to_string();
                }
                (Some("Comment"), "BeginEffectiveTime") if !trimmed.is_empty() => {
                    comment.begin_effective =
                        normalize_optional_time(Some(trimmed.to_string()), false);
                }
                (Some("Comment"), "EndEffectiveTime") if !trimmed.is_empty() => {
                    comment.end_effective =
                        normalize_optional_time(Some(trimmed.to_string()), true);
                }
                (Some("Author"), "Name") if !trimmed.is_empty() => {
                    comment.authors.push(trimmed.to_string());
                }
                (_, "Comment") => {
                    if let Some((target, comment)) = st.cur_comment.take() {
                        match target {
                            CommentTarget::Network => {
                                if let Some(net) = st.cur_net.as_mut() {
                                    net.network.comments.push(comment);
                                }
                            }
                            CommentTarget::Station => {
                                if let Some(sta) = st.cur_sta.as_mut() {
                                    sta.station.comments.push(comment);
                                }
                            }
                            CommentTarget::Channel => {
                                if let Some(chan) = st.cur_chan.as_mut() {
                                    chan.comments.push(comment);
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
            return Ok(());
        }

        if let Some((_, op)) = st.cur_operator.as_mut() {
            match (parent, end_name) {
                (Some("Operator"), "Agency") if !trimmed.is_empty() => {
                    op.agency = trimmed.to_string();
                }
                (Some("Contact"), "Name") if !trimmed.is_empty() => {
                    op.contacts.push(trimmed.to_string());
                }
                (Some("Operator"), "WebSite") if !trimmed.is_empty() => {
                    op.website = Some(trimmed.to_string());
                }
                (_, "Operator") => {
                    if let Some((target, op)) = st.cur_operator.take() {
                        match target {
                            OperatorTarget::Network => {
                                if let Some(net) = st.cur_net.as_mut() {
                                    net.network.operators.push(op);
                                }
                            }
                            OperatorTarget::Station => {
                                if let Some(sta) = st.cur_sta.as_mut() {
                                    sta.station.operators.push(op);
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
            return Ok(());
        }

        if let Some((_, eq)) = st.cur_equip.as_mut() {
            match (parent, end_name) {
                (Some("Equipment" | "Sensor" | "PreAmplifier" | "DataLogger"), "Type")
                    if !trimmed.is_empty() =>
                {
                    eq.eq_type = Some(trimmed.to_string());
                }
                (Some("Equipment" | "Sensor" | "PreAmplifier" | "DataLogger"), "Description")
                    if !trimmed.is_empty() =>
                {
                    eq.description = Some(trimmed.to_string());
                }
                (Some("Equipment" | "Sensor" | "PreAmplifier" | "DataLogger"), "Manufacturer")
                    if !trimmed.is_empty() =>
                {
                    eq.manufacturer = Some(trimmed.to_string());
                }
                (Some("Equipment" | "Sensor" | "PreAmplifier" | "DataLogger"), "Vendor")
                    if !trimmed.is_empty() =>
                {
                    eq.vendor = Some(trimmed.to_string());
                }
                (Some("Equipment" | "Sensor" | "PreAmplifier" | "DataLogger"), "Model")
                    if !trimmed.is_empty() =>
                {
                    eq.model = Some(trimmed.to_string());
                }
                (Some("Equipment" | "Sensor" | "PreAmplifier" | "DataLogger"), "SerialNumber")
                    if !trimmed.is_empty() =>
                {
                    eq.serial_number = Some(trimmed.to_string());
                }
                (
                    Some("Equipment" | "Sensor" | "PreAmplifier" | "DataLogger"),
                    "InstallationDate",
                ) if !trimmed.is_empty() => {
                    eq.installation_date =
                        normalize_optional_time(Some(trimmed.to_string()), false);
                }
                (Some("Equipment" | "Sensor" | "PreAmplifier" | "DataLogger"), "RemovalDate")
                    if !trimmed.is_empty() =>
                {
                    eq.removal_date = normalize_optional_time(Some(trimmed.to_string()), true);
                }
                (
                    Some("Station" | "Channel"),
                    "Equipment" | "Sensor" | "PreAmplifier" | "DataLogger",
                ) => {
                    if let Some((target, eq)) = st.cur_equip.take() {
                        match target {
                            EquipTarget::StationEquipment => {
                                if let Some(sta) = st.cur_sta.as_mut() {
                                    sta.station.equipment.push(eq);
                                }
                            }
                            EquipTarget::ChannelEquipment => {
                                if let Some(chan) = st.cur_chan.as_mut() {
                                    chan.equipment.push(eq);
                                }
                            }
                            EquipTarget::ChannelSensor => {
                                if let Some(chan) = st.cur_chan.as_mut() {
                                    if chan.sensor_description.is_empty() {
                                        chan.sensor_description = eq.summary_description();
                                    }
                                    chan.sensor = Some(eq);
                                }
                            }
                            EquipTarget::ChannelPreAmplifier => {
                                if let Some(chan) = st.cur_chan.as_mut() {
                                    chan.pre_amplifier = Some(eq);
                                }
                            }
                            EquipTarget::ChannelDataLogger => {
                                if let Some(chan) = st.cur_chan.as_mut() {
                                    chan.data_logger = Some(eq);
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
            return Ok(());
        }

        if let Some(chan) = st.cur_chan.as_mut() {
            match (grandparent, parent, end_name) {
                (_, Some("Channel"), "Latitude") if !trimmed.is_empty() => {
                    chan.latitude = Some(parse_f64(trimmed, "Latitude", FORMAT, st.path)?);
                }
                (_, Some("Channel"), "Longitude") if !trimmed.is_empty() => {
                    chan.longitude = Some(parse_f64(trimmed, "Longitude", FORMAT, st.path)?);
                }
                (_, Some("Channel"), "Elevation") if !trimmed.is_empty() => {
                    chan.elevation = Some(parse_f64(trimmed, "Elevation", FORMAT, st.path)?);
                }
                (_, Some("Channel"), "Depth") if !trimmed.is_empty() => {
                    chan.depth = parse_f64(trimmed, "Depth", FORMAT, st.path)?;
                }
                (_, Some("Channel"), "Azimuth") if !trimmed.is_empty() => {
                    chan.azimuth = parse_f64(trimmed, "Azimuth", FORMAT, st.path)?;
                }
                (_, Some("Channel"), "Dip") if !trimmed.is_empty() => {
                    chan.dip = parse_f64(trimmed, "Dip", FORMAT, st.path)?;
                }
                (_, Some("Channel"), "WaterLevel") if !trimmed.is_empty() => {
                    chan.water_level = Some(parse_f64(trimmed, "WaterLevel", FORMAT, st.path)?);
                }
                (_, Some("Channel"), "Type") if !trimmed.is_empty() => {
                    chan.types.push(trimmed.to_string());
                }
                (_, Some("Channel"), "SampleRate") if !trimmed.is_empty() => {
                    chan.sample_rate = Some(parse_f64(trimmed, "SampleRate", FORMAT, st.path)?);
                }
                (_, Some("SampleRateRatio"), "NumberSamples") if !trimmed.is_empty() => {
                    chan.sample_rate_num =
                        Some(parse_u32(trimmed, "NumberSamples", FORMAT, st.path)?);
                }
                (_, Some("SampleRateRatio"), "NumberSeconds") if !trimmed.is_empty() => {
                    chan.sample_rate_den =
                        Some(parse_u32(trimmed, "NumberSeconds", FORMAT, st.path)?);
                }
                (_, Some("Channel"), "ClockDrift") if !trimmed.is_empty() => {
                    chan.clock_drift = Some(parse_f64(trimmed, "ClockDrift", FORMAT, st.path)?);
                }
                (_, Some("CalibrationUnits"), "Name") if !trimmed.is_empty() => {
                    if let Some(cu) = chan.cur_calib_units.as_mut() {
                        cu.name = trimmed.to_string();
                    }
                }
                (_, Some("CalibrationUnits"), "Description") if !trimmed.is_empty() => {
                    if let Some(cu) = chan.cur_calib_units.as_mut() {
                        cu.description = Some(trimmed.to_string());
                    }
                }
                (_, Some("Channel"), "CalibrationUnits") => {
                    if let Some(cu) = chan.cur_calib_units.take()
                        && !cu.name.is_empty()
                    {
                        chan.calibration_units = Some(cu.into_pair());
                    }
                }
                (_, Some("Channel"), "Identifier") if !trimmed.is_empty() => {
                    chan.identifiers.push(trimmed.to_string());
                }
                (_, _, "Channel") => {
                    if let (Some(sta), Some(chan)) = (st.cur_sta.as_mut(), st.cur_chan.take()) {
                        let built = chan.build(
                            sta.station.latitude,
                            sta.station.longitude,
                            sta.station.elevation,
                            st.pool,
                        )?;
                        sta.station.channels.push(built);
                    }
                }
                _ => {}
            }
            return Ok(());
        }

        if let Some(sta) = st.cur_sta.as_mut() {
            match (parent, end_name) {
                (Some("Station"), "Latitude") if !trimmed.is_empty() => {
                    sta.station.latitude = parse_f64(trimmed, "Latitude", FORMAT, st.path)?;
                    sta.has_latitude = true;
                }
                (Some("Station"), "Longitude") if !trimmed.is_empty() => {
                    sta.station.longitude = parse_f64(trimmed, "Longitude", FORMAT, st.path)?;
                    sta.has_longitude = true;
                }
                (Some("Station"), "Elevation") if !trimmed.is_empty() => {
                    sta.station.elevation = parse_f64(trimmed, "Elevation", FORMAT, st.path)?;
                }
                (Some("Station"), "WaterLevel") if !trimmed.is_empty() => {
                    sta.station.water_level =
                        Some(parse_f64(trimmed, "WaterLevel", FORMAT, st.path)?);
                }
                (Some("Station"), "Vault") if !trimmed.is_empty() => {
                    sta.station.vault = Some(trimmed.to_string());
                }
                (Some("Station"), "Geology") if !trimmed.is_empty() => {
                    sta.station.geology = Some(trimmed.to_string());
                }
                (Some("Station"), "CreationDate") if !trimmed.is_empty() => {
                    sta.station.creation_date =
                        normalize_optional_time(Some(trimmed.to_string()), false);
                }
                (Some("Station"), "TerminationDate") if !trimmed.is_empty() => {
                    sta.station.termination_date =
                        normalize_optional_time(Some(trimmed.to_string()), true);
                }
                (Some("Site"), "Name") if !trimmed.is_empty() => {
                    sta.station.site_name = trimmed.to_string();
                }
                (Some("Site"), "Country") if !trimmed.is_empty() => {
                    sta.station.site_country = Some(trimmed.to_string());
                }
                (Some("Station"), "Identifier") if !trimmed.is_empty() => {
                    sta.station.identifiers.push(trimmed.to_string());
                }
                (_, "Station") => {
                    if let (Some(net), Some(sta)) = (st.cur_net.as_mut(), st.cur_sta.take()) {
                        require_coordinates(
                            &sta.station.network,
                            &sta.station.code,
                            sta.has_latitude,
                            sta.has_longitude,
                            st.path,
                        )?;
                        net.network.stations.push(sta.station);
                    }
                }
                _ => {}
            }
            return Ok(());
        }

        if let Some(net) = st.cur_net.as_mut() {
            match (parent, end_name) {
                (Some("Network"), "Description") if !trimmed.is_empty() => {
                    net.network.description = Some(trimmed.to_string());
                }
                (Some("Network"), "Identifier") if !trimmed.is_empty() => {
                    net.network.identifiers.push(trimmed.to_string());
                }
                (Some("Network"), "TotalNumberStations") if !trimmed.is_empty() => {
                    net.network.total_number_stations =
                        Some(parse_u32(trimmed, "TotalNumberStations", FORMAT, st.path)?);
                }
                (_, "Network") => {
                    if let Some(net) = st.cur_net.take() {
                        st.snapshot.networks.push(net.network);
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let name = e.local_name().as_ref().to_string();
                text_buf.clear();
                on_start(&e, &name, false, &stack, &mut state)?;
                stack.push(name);
            }
            Ok(Event::Empty(e)) => {
                let name = e.local_name().as_ref().to_string();
                text_buf.clear();
                on_start(&e, &name, true, &stack, &mut state)?;
                on_end(&name, true, &stack, "", &mut state)?;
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
                on_end(end_name, false, &stack, text_buf.trim(), &mut state)?;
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
            reason: "missing <FDSNStationXML> root element".to_string(),
        });
    }

    snapshot.responses = pool.into_responses();
    Ok(snapshot)
}

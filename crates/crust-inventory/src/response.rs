use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crust_config::{ConfigError, CrustRoot, write_file_atomic};
use memmap2::{Mmap, MmapOptions};
use rkyv::rancor::Error as RkyvError;
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use serde::{Deserialize, Serialize};

use crate::config::{InventoryConfig, InventorySourceConfig};
use crate::error::InventoryError;
use crate::parsers::parse_response_inventory_file;
use crate::store::collect_inventory_files;

/// Current binary schema version stored in `var/cache/inventory-responses.rkyv`.
pub const RESPONSE_INVENTORY_SCHEMA_VERSION: u32 = 1;

/// Secondary cache filename stored under `$CRUSTCOMP_ROOT/var/cache/`.
pub const RESPONSE_CACHE_FILE_NAME: &str = "inventory-responses.rkyv";

/// FDSN StationXML `restrictedStatus` state.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Default,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum RestrictedStatus {
    /// Data and metadata are publicly accessible.
    #[default]
    Open,
    /// Data or metadata are restricted.
    Closed,
    /// Merged epochs or channels contain both open and closed entries.
    Partial,
}

impl RestrictedStatus {
    /// Parse an attribute value (`"open"`, `"closed"`, `"partial"`), defaulting unknown values to `Open`.
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "closed" => Self::Closed,
            "partial" => Self::Partial,
            _ => Self::Open,
        }
    }

    /// Return the canonical FDSN string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
            Self::Partial => "partial",
        }
    }

    /// Return `true` when restricted (`Closed`).
    pub const fn is_closed(self) -> bool {
        matches!(self, Self::Closed)
    }

    /// Combine two `restrictedStatus` values across merged nodes.
    pub const fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::Open, Self::Open) => Self::Open,
            (Self::Closed, Self::Closed) => Self::Closed,
            _ => Self::Partial,
        }
    }
}

/// StationXML `<Comment>` entry attached to a network, station, or channel.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    Default,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct CommentEntry {
    pub id: Option<u32>,
    pub subject: Option<String>,
    pub value: String,
    pub begin_effective: Option<String>,
    pub end_effective: Option<String>,
    pub authors: Vec<String>,
}

/// StationXML `<Operator>` entry attached to a network or station.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    Default,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct OperatorEntry {
    pub agency: String,
    pub contacts: Vec<String>,
    pub website: Option<String>,
}

/// StationXML `<Equipment>`, `<Sensor>`, `<PreAmplifier>`, or `<DataLogger>` metadata.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    Default,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct EquipmentEntry {
    pub resource_id: Option<String>,
    pub eq_type: Option<String>,
    pub description: Option<String>,
    pub manufacturer: Option<String>,
    pub vendor: Option<String>,
    pub model: Option<String>,
    pub serial_number: Option<String>,
    pub installation_date: Option<String>,
    pub removal_date: Option<String>,
}

impl EquipmentEntry {
    /// Return a concise human-readable description suitable for `sensor_description`.
    pub fn summary_description(&self) -> String {
        if let Some(desc) = self.description.as_deref().map(str::trim)
            && !desc.is_empty()
        {
            return desc.to_string();
        }
        [
            self.manufacturer.as_deref(),
            self.model.as_deref(),
            self.eq_type.as_deref(),
        ]
        .into_iter()
        .flatten()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
    }
}

/// Complex pole or zero coordinate.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Default,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct ComplexNumber {
    pub real: f64,
    pub imaginary: f64,
}

/// StationXML `<Decimation>` stage parameters.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Default,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct DecimationStage {
    pub input_sample_rate: f64,
    pub factor: u32,
    pub offset: i32,
    pub delay: f64,
    pub correction: f64,
}

/// StationXML `<ResponseListElement>` frequency-amplitude-phase tuple.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Default,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct ResponseListElement {
    pub frequency: f64,
    pub amplitude: f64,
    pub phase: f64,
}

/// StationXML `<Polynomial>` / `<InstrumentPolynomial>` filter parameters.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Default,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct InstrumentPolynomial {
    pub input_units: String,
    pub input_units_description: Option<String>,
    pub output_units: String,
    pub output_units_description: Option<String>,
    pub approximation_type: String,
    pub frequency_lower_bound: f64,
    pub frequency_upper_bound: f64,
    pub approximation_lower_bound: f64,
    pub approximation_upper_bound: f64,
    pub maximum_error: f64,
    pub coefficients: Vec<f64>,
}

/// Stage filter component within a [`ResponseStage`].
#[derive(
    Debug, Clone, PartialEq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub enum ResponseFilter {
    PolesZeros {
        input_units: String,
        input_units_description: Option<String>,
        output_units: String,
        output_units_description: Option<String>,
        pz_transfer_function_type: String,
        normalization_factor: f64,
        normalization_frequency: f64,
        zeros: Vec<ComplexNumber>,
        poles: Vec<ComplexNumber>,
    },
    Coefficients {
        input_units: String,
        input_units_description: Option<String>,
        output_units: String,
        output_units_description: Option<String>,
        cf_transfer_function_type: String,
        numerators: Vec<f64>,
        denominators: Vec<f64>,
    },
    Fir {
        input_units: String,
        input_units_description: Option<String>,
        output_units: String,
        output_units_description: Option<String>,
        symmetry: String,
        numerator_coefficients: Vec<f64>,
    },
    ResponseList {
        input_units: String,
        input_units_description: Option<String>,
        output_units: String,
        output_units_description: Option<String>,
        elements: Vec<ResponseListElement>,
    },
    Polynomial(InstrumentPolynomial),
}

/// Single stage in a multi-stage instrument response cascade.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Default,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct ResponseStage {
    pub number: u32,
    pub filter: Option<ResponseFilter>,
    pub decimation: Option<DecimationStage>,
    pub stage_gain: Option<f64>,
    pub stage_gain_frequency: Option<f64>,
}

/// Overall `<InstrumentSensitivity>` summary for a channel response.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Default,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct InstrumentSensitivity {
    pub value: f64,
    pub frequency: f64,
    pub input_units: String,
    pub input_units_description: Option<String>,
    pub output_units: String,
    pub output_units_description: Option<String>,
}

/// Complete channel instrument response stored in the deduplicated response pool.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Default,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct ChannelResponse {
    pub sensitivity: Option<InstrumentSensitivity>,
    pub polynomial: Option<InstrumentPolynomial>,
    pub stages: Vec<ResponseStage>,
    pub response_xml: Option<String>,
}

/// Rich network metadata with extended FDSN attributes and stations.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Default,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct ResponseNetwork {
    pub code: String,
    pub description: Option<String>,
    pub start: Option<String>,
    pub end: Option<String>,
    pub updated: Option<String>,
    pub restricted_status: RestrictedStatus,
    pub source_id: Option<String>,
    pub alternate_code: Option<String>,
    pub historical_code: Option<String>,
    pub identifiers: Vec<String>,
    pub comments: Vec<CommentEntry>,
    pub operators: Vec<OperatorEntry>,
    pub total_number_stations: Option<u32>,
    pub stations: Vec<ResponseStation>,
}

/// Rich station metadata with extended FDSN attributes, equipment, and channels.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Default,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct ResponseStation {
    pub network: String,
    pub code: String,
    pub latitude: f64,
    pub longitude: f64,
    pub elevation: f64,
    pub site_name: String,
    pub site_country: Option<String>,
    pub vault: Option<String>,
    pub geology: Option<String>,
    pub water_level: Option<f64>,
    pub start: Option<String>,
    pub end: Option<String>,
    pub creation_date: Option<String>,
    pub termination_date: Option<String>,
    pub updated: Option<String>,
    pub restricted_status: RestrictedStatus,
    pub source_id: Option<String>,
    pub alternate_code: Option<String>,
    pub historical_code: Option<String>,
    pub identifiers: Vec<String>,
    pub comments: Vec<CommentEntry>,
    pub operators: Vec<OperatorEntry>,
    pub equipment: Vec<EquipmentEntry>,
    pub channels: Vec<ResponseChannel>,
}

/// Rich channel metadata referencing a deduplicated [`ChannelResponse`] in `responses`.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Default,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct ResponseChannel {
    pub network: String,
    pub station: String,
    pub location: String,
    pub code: String,
    pub latitude: f64,
    pub longitude: f64,
    pub elevation: f64,
    pub depth: f64,
    pub azimuth: f64,
    pub dip: f64,
    pub water_level: Option<f64>,
    pub sample_rate: f64,
    pub sample_rate_num: Option<u32>,
    pub sample_rate_den: Option<u32>,
    pub clock_drift: Option<f64>,
    pub calibration_units: Option<(String, Option<String>)>,
    pub sensor_description: String,
    pub sensor: Option<EquipmentEntry>,
    pub pre_amplifier: Option<EquipmentEntry>,
    pub data_logger: Option<EquipmentEntry>,
    pub equipment: Vec<EquipmentEntry>,
    pub types: Vec<String>,
    pub stage_gain: f64,
    pub gain_units: String,
    pub gain_frequency: Option<f64>,
    pub start: Option<String>,
    pub end: Option<String>,
    pub updated: Option<String>,
    pub restricted_status: RestrictedStatus,
    pub source_id: String,
    pub alternate_code: Option<String>,
    pub historical_code: Option<String>,
    pub identifiers: Vec<String>,
    pub comments: Vec<CommentEntry>,
    pub response_id: Option<u32>,
}

/// Canonical compiled Inventory snapshot with full metadata and deduplicated response pool.
#[derive(
    Debug, Clone, PartialEq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct ResponseInventorySnapshot {
    pub schema_version: u32,
    pub source: String,
    pub networks: Vec<ResponseNetwork>,
    pub responses: Vec<ChannelResponse>,
}

/// Exact byte-keyed deduplication pool for [`ChannelResponse`] cascades.
#[derive(Debug, Default)]
pub struct ResponsePoolBuilder {
    responses: Vec<ChannelResponse>,
    by_key: HashMap<Vec<u8>, u32>,
}

impl ResponsePoolBuilder {
    /// Create an empty response pool builder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Intern `response`, returning its deduplicated `u32` pool index.
    pub fn intern(&mut self, response: ChannelResponse) -> Result<u32, InventoryError> {
        self.intern_or_return(response).map_err(|err| err.1)
    }

    fn intern_or_return(
        &mut self,
        response: ChannelResponse,
    ) -> Result<u32, Box<(ChannelResponse, InventoryError)>> {
        let key = match rkyv::to_bytes::<RkyvError>(&response) {
            Ok(bytes) => bytes.into_vec(),
            Err(err) => {
                return Err(Box::new((
                    response,
                    InventoryError::Serialize(err.to_string()),
                )));
            }
        };
        if let Some(&id) = self.by_key.get(&key) {
            return Ok(id);
        }
        let id = match u32::try_from(self.responses.len()) {
            Ok(id) => id,
            Err(_) => {
                return Err(Box::new((
                    response,
                    InventoryError::Serialize("response pool exceeded u32::MAX".to_string()),
                )));
            }
        };
        self.responses.push(response);
        self.by_key.insert(key, id);
        Ok(id)
    }

    pub(crate) fn intern_infallible(&mut self, response: ChannelResponse) -> u32 {
        match self.intern_or_return(response) {
            Ok(id) => id,
            Err(err_box) => {
                let (response, _) = *err_box;
                if let Some(pos) = self.responses.iter().position(|r| r == &response) {
                    return u32::try_from(pos).unwrap_or(u32::MAX);
                }
                let id = u32::try_from(self.responses.len()).unwrap_or(u32::MAX);
                self.responses.push(response);
                id
            }
        }
    }

    /// Consume the builder and return the deduplicated response pool.
    pub fn into_responses(self) -> Vec<ChannelResponse> {
        self.responses
    }

    /// Number of unique responses currently in the pool.
    pub fn len(&self) -> usize {
        self.responses.len()
    }

    /// Return `true` when the pool contains no responses.
    pub fn is_empty(&self) -> bool {
        self.responses.is_empty()
    }
}

impl ResponseInventorySnapshot {
    /// Create an empty snapshot with the current response schema version.
    pub fn empty(source: impl Into<String>) -> Self {
        Self {
            schema_version: RESPONSE_INVENTORY_SCHEMA_VERSION,
            source: source.into(),
            networks: Vec::new(),
            responses: Vec::new(),
        }
    }

    /// Merge another snapshot into `self`, remapping channel `response_id`s into `pool`.
    ///
    /// Callers must assign `self.responses = pool.into_responses()` and call
    /// [`Self::normalize`] after merging to compact orphaned responses and
    /// deterministically deduplicate epochs.
    pub fn merge_from(
        &mut self,
        mut other: ResponseInventorySnapshot,
        pool: &mut ResponsePoolBuilder,
    ) -> Result<(), InventoryError> {
        for net in &mut other.networks {
            for sta in &mut net.stations {
                for ch in &mut sta.channels {
                    if let Some(old_id) = ch.response_id {
                        if let Some(resp) = other.responses.get(old_id as usize) {
                            ch.response_id = Some(pool.intern(resp.clone())?);
                        } else {
                            ch.response_id = None;
                        }
                    }
                }
            }
        }

        for incoming_net in other.networks {
            if let Some(existing_net) = self
                .networks
                .iter_mut()
                .find(|net| net.code == incoming_net.code)
            {
                merge_network_into(existing_net, incoming_net);
            } else {
                self.networks.push(incoming_net);
            }
        }
        Ok(())
    }

    /// Deterministically merge epochs, sort all levels, and compact the response pool.
    pub fn normalize(&mut self) {
        let mut by_net: BTreeMap<String, (ResponseNetwork, bool)> = BTreeMap::new();
        for net in self.networks.drain(..) {
            match by_net.get_mut(&net.code) {
                Some((existing, merged)) => {
                    *merged = true;
                    merge_network_into(existing, net);
                }
                None => {
                    by_net.insert(net.code.clone(), (net, false));
                }
            }
        }

        let old_responses = std::mem::take(&mut self.responses);
        let mut compact_pool = ResponsePoolBuilder::new();

        let mut networks = Vec::with_capacity(by_net.len());
        for (_, (mut net, net_merged)) in by_net {
            let sta_count_before = net.stations.len();
            let mut by_sta: BTreeMap<(String, String, Option<String>), ResponseStation> =
                BTreeMap::new();
            for sta in net.stations.drain(..) {
                let key = (sta.network.clone(), sta.code.clone(), sta.start.clone());
                match by_sta.get_mut(&key) {
                    Some(existing) => merge_station_into(existing, sta),
                    None => {
                        by_sta.insert(key, sta);
                    }
                }
            }

            let mut stations = Vec::with_capacity(by_sta.len());
            for (_, mut sta) in by_sta {
                let mut by_ch: BTreeMap<(String, String, Option<String>), ResponseChannel> =
                    BTreeMap::new();
                for ch in sta.channels.drain(..) {
                    let key = (ch.location.clone(), ch.code.clone(), ch.start.clone());
                    match by_ch.get_mut(&key) {
                        Some(existing) => merge_channel_into(existing, ch),
                        None => {
                            by_ch.insert(key, ch);
                        }
                    }
                }

                let mut channels: Vec<ResponseChannel> = by_ch.into_values().collect();
                for ch in &mut channels {
                    if let Some(old_id) = ch.response_id {
                        if let Some(resp) = old_responses.get(old_id as usize) {
                            ch.response_id = Some(compact_pool.intern_infallible(resp.clone()));
                        } else {
                            ch.response_id = None;
                        }
                    }
                }
                sta.channels = channels;
                stations.push(sta);
            }

            let sta_merged = stations.len() < sta_count_before;
            net.stations = stations;
            if let Some(total) = net.total_number_stations
                && (net_merged || sta_merged || (total as usize) < net.stations.len())
            {
                net.total_number_stations = u32::try_from(net.stations.len()).ok();
            }
            networks.push(net);
        }

        self.networks = networks;
        self.responses = compact_pool.into_responses();
    }
}

fn fill_none<T>(dst: &mut Option<T>, src: Option<T>) {
    if dst.is_none() {
        *dst = src;
    }
}

fn fill_empty_string(dst: &mut String, src: String) {
    if dst.is_empty() && !src.is_empty() {
        *dst = src;
    }
}

fn extend_unique<T: PartialEq>(dst: &mut Vec<T>, src: Vec<T>) {
    for item in src {
        if !dst.contains(&item) {
            dst.push(item);
        }
    }
}

fn max_opt_str(a: Option<String>, b: Option<String>) -> Option<String> {
    match (a, b) {
        (Some(x), Some(y)) => Some(if y > x { y } else { x }),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

fn merge_network_into(existing: &mut ResponseNetwork, incoming: ResponseNetwork) {
    fill_none(&mut existing.description, incoming.description);
    fill_none(&mut existing.start, incoming.start);
    fill_none(&mut existing.end, incoming.end);
    existing.updated = max_opt_str(existing.updated.take(), incoming.updated);
    existing.restricted_status = existing.restricted_status.merge(incoming.restricted_status);
    fill_none(&mut existing.source_id, incoming.source_id);
    fill_none(&mut existing.alternate_code, incoming.alternate_code);
    fill_none(&mut existing.historical_code, incoming.historical_code);
    fill_none(
        &mut existing.total_number_stations,
        incoming.total_number_stations,
    );
    extend_unique(&mut existing.identifiers, incoming.identifiers);
    extend_unique(&mut existing.comments, incoming.comments);
    extend_unique(&mut existing.operators, incoming.operators);
    existing.stations.extend(incoming.stations);
    if existing.total_number_stations.is_some() {
        existing.total_number_stations = u32::try_from(existing.stations.len()).ok();
    }
}

fn merge_station_into(existing: &mut ResponseStation, incoming: ResponseStation) {
    fill_empty_string(&mut existing.site_name, incoming.site_name);
    if existing.latitude == 0.0
        && existing.longitude == 0.0
        && (incoming.latitude != 0.0 || incoming.longitude != 0.0)
    {
        existing.latitude = incoming.latitude;
        existing.longitude = incoming.longitude;
        existing.elevation = incoming.elevation;
    }
    fill_none(&mut existing.site_country, incoming.site_country);
    fill_none(&mut existing.vault, incoming.vault);
    fill_none(&mut existing.geology, incoming.geology);
    fill_none(&mut existing.water_level, incoming.water_level);
    fill_none(&mut existing.end, incoming.end);
    fill_none(&mut existing.creation_date, incoming.creation_date);
    fill_none(&mut existing.termination_date, incoming.termination_date);
    existing.updated = max_opt_str(existing.updated.take(), incoming.updated);
    existing.restricted_status = existing.restricted_status.merge(incoming.restricted_status);
    fill_none(&mut existing.source_id, incoming.source_id);
    fill_none(&mut existing.alternate_code, incoming.alternate_code);
    fill_none(&mut existing.historical_code, incoming.historical_code);
    extend_unique(&mut existing.identifiers, incoming.identifiers);
    extend_unique(&mut existing.comments, incoming.comments);
    extend_unique(&mut existing.operators, incoming.operators);
    extend_unique(&mut existing.equipment, incoming.equipment);
    existing.channels.extend(incoming.channels);
}

fn merge_channel_into(existing: &mut ResponseChannel, incoming: ResponseChannel) {
    if existing.response_id.is_none() && incoming.response_id.is_some() {
        existing.response_id = incoming.response_id;
        if existing.stage_gain == 0.0 && incoming.stage_gain != 0.0 {
            existing.stage_gain = incoming.stage_gain;
        }
        fill_empty_string(&mut existing.gain_units, incoming.gain_units);
    }
    fill_none(&mut existing.water_level, incoming.water_level);
    fill_none(&mut existing.sample_rate_num, incoming.sample_rate_num);
    fill_none(&mut existing.sample_rate_den, incoming.sample_rate_den);
    fill_none(&mut existing.clock_drift, incoming.clock_drift);
    fill_none(&mut existing.calibration_units, incoming.calibration_units);
    fill_empty_string(
        &mut existing.sensor_description,
        incoming.sensor_description,
    );
    fill_none(&mut existing.sensor, incoming.sensor);
    fill_none(&mut existing.pre_amplifier, incoming.pre_amplifier);
    fill_none(&mut existing.data_logger, incoming.data_logger);
    fill_none(&mut existing.gain_frequency, incoming.gain_frequency);
    fill_none(&mut existing.end, incoming.end);
    existing.updated = max_opt_str(existing.updated.take(), incoming.updated);
    existing.restricted_status = existing.restricted_status.merge(incoming.restricted_status);
    fill_empty_string(&mut existing.source_id, incoming.source_id);
    fill_none(&mut existing.alternate_code, incoming.alternate_code);
    fill_none(&mut existing.historical_code, incoming.historical_code);
    extend_unique(&mut existing.identifiers, incoming.identifiers);
    extend_unique(&mut existing.comments, incoming.comments);
    extend_unique(&mut existing.equipment, incoming.equipment);
    extend_unique(&mut existing.types, incoming.types);
}

/// Read interface shared across `MmapResponseInventory` and `DirectResponseInventory`.
pub trait ResponseInventoryReader {
    fn schema_version(&self) -> u32;
    fn source(&self) -> &str;
    fn network_count(&self) -> usize;
    fn station_count(&self) -> usize;
    fn channel_count(&self) -> usize;
    fn response_count(&self) -> usize;
    fn networks(&self) -> Vec<ResponseNetwork>;
    fn stations(&self) -> Vec<ResponseStation>;
    fn find_station(&self, network: &str, station: &str) -> Option<ResponseStation>;
    fn channels_for_station(&self, network: &str, station: &str) -> Vec<ResponseChannel>;
    fn channel_response(&self, response_id: u32) -> Option<ChannelResponse>;
}

/// Zero-copy memory-mapped Tier 2 response cache reader (`var/cache/inventory-responses.rkyv`).
pub struct MmapResponseInventory {
    path: PathBuf,
    mmap: Mmap,
}

impl MmapResponseInventory {
    /// Open and bytecheck-validate a compiled `inventory-responses.rkyv` cache file.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, InventoryError> {
        let path = path.as_ref().to_path_buf();
        let file = File::open(&path).map_err(|source| InventoryError::Io {
            path: path.clone(),
            source,
        })?;
        // SAFETY: `sync_response_inventory` writes atomically via a temp file + `persist()`.
        let mmap =
            unsafe { MmapOptions::new().map(&file) }.map_err(|source| InventoryError::Io {
                path: path.clone(),
                source,
            })?;

        let archived = rkyv::access::<ArchivedResponseInventorySnapshot, RkyvError>(&mmap)
            .map_err(|err| InventoryError::CacheValidation {
                path: path.clone(),
                reason: err.to_string(),
            })?;

        let version = archived.schema_version.to_native();
        if version != RESPONSE_INVENTORY_SCHEMA_VERSION {
            return Err(InventoryError::CacheValidation {
                path,
                reason: format!(
                    "unsupported response inventory schema version {version} (expected {RESPONSE_INVENTORY_SCHEMA_VERSION})"
                ),
            });
        }

        Ok(Self { path, mmap })
    }

    /// Open `$CRUSTCOMP_ROOT/var/cache/inventory-responses.rkyv`.
    pub fn open_root(root: &CrustRoot) -> Result<Self, InventoryError> {
        Self::open(root.var_cache_dir().join(RESPONSE_CACHE_FILE_NAME))
    }

    /// Open `$CRUSTCOMP_ROOT/var/cache/inventory-responses.rkyv`, returning `Ok(None)` when absent.
    pub fn open_optional_root(root: &CrustRoot) -> Result<Option<Self>, InventoryError> {
        match Self::open_root(root) {
            Ok(inv) => Ok(Some(inv)),
            Err(InventoryError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => {
                Ok(None)
            }
            Err(err) => Err(err),
        }
    }

    /// Path to the mapped response cache file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Iterate over `(network, station)` code pairs without deserializing channels or responses.
    pub fn station_codes(&self) -> impl Iterator<Item = (&str, &str)> + '_ {
        self.archived()
            .networks
            .iter()
            .flat_map(|net| net.stations.iter())
            .map(|sta| (sta.network.as_str(), sta.code.as_str()))
    }

    /// Borrow the bytecheck-validated `rkyv` root directly.
    pub fn archived(&self) -> &ArchivedResponseInventorySnapshot {
        // SAFETY: `MmapResponseInventory::open` validated `self.mmap` via `rkyv::access`.
        unsafe { rkyv::access_unchecked::<ArchivedResponseInventorySnapshot>(&self.mmap) }
    }
}

impl ResponseInventoryReader for MmapResponseInventory {
    fn schema_version(&self) -> u32 {
        self.archived().schema_version.to_native()
    }

    fn source(&self) -> &str {
        self.archived().source.as_str()
    }

    fn network_count(&self) -> usize {
        self.archived().networks.len()
    }

    fn station_count(&self) -> usize {
        self.archived()
            .networks
            .iter()
            .map(|net| net.stations.len())
            .sum()
    }

    fn channel_count(&self) -> usize {
        self.archived()
            .networks
            .iter()
            .flat_map(|net| net.stations.iter())
            .map(|sta| sta.channels.len())
            .sum()
    }

    fn response_count(&self) -> usize {
        self.archived().responses.len()
    }

    fn networks(&self) -> Vec<ResponseNetwork> {
        self.archived()
            .networks
            .iter()
            .map(archived_network_to_owned)
            .collect()
    }

    fn stations(&self) -> Vec<ResponseStation> {
        self.archived()
            .networks
            .iter()
            .flat_map(|net| net.stations.iter().map(archived_station_to_owned))
            .collect()
    }

    fn find_station(&self, network: &str, station: &str) -> Option<ResponseStation> {
        self.archived()
            .networks
            .iter()
            .filter(|net| net.code.as_str() == network)
            .flat_map(|net| net.stations.iter())
            .filter(|sta| sta.code.as_str() == station)
            .max_by(|a, b| {
                (a.end.is_none(), a.start.as_deref(), a.end.as_deref()).cmp(&(
                    b.end.is_none(),
                    b.start.as_deref(),
                    b.end.as_deref(),
                ))
            })
            .map(archived_station_to_owned)
    }

    fn channels_for_station(&self, network: &str, station: &str) -> Vec<ResponseChannel> {
        self.find_station(network, station)
            .map(|sta| sta.channels)
            .unwrap_or_default()
    }

    fn channel_response(&self, response_id: u32) -> Option<ChannelResponse> {
        self.archived()
            .responses
            .get(response_id as usize)
            .map(archived_channel_response_to_owned)
    }
}

/// Direct in-memory Tier 2 reader parsed from `etc/inventory/` files (parity reference for `MmapResponseInventory`).
#[derive(Debug, Clone)]
pub struct DirectResponseInventory {
    snapshot: ResponseInventorySnapshot,
}

impl DirectResponseInventory {
    /// Parse all Inventory files in `dir` directly without touching the `rkyv` cache.
    pub fn load_dir(dir: impl AsRef<Path>) -> Result<Self, InventoryError> {
        let (snapshot, _) = compile_response_snapshot_from_dir(dir.as_ref(), "files")?;
        Ok(Self { snapshot })
    }

    /// Parse all Inventory files in `$CRUSTCOMP_ROOT/etc/inventory/`.
    pub fn load_root(root: &CrustRoot) -> Result<Self, InventoryError> {
        Self::load_dir(root.inventory_dir())
    }

    /// Wrap and normalize an already-constructed [`ResponseInventorySnapshot`].
    pub fn from_snapshot(mut snapshot: ResponseInventorySnapshot) -> Self {
        snapshot.normalize();
        Self { snapshot }
    }

    /// Borrow the underlying owned snapshot.
    pub fn snapshot(&self) -> &ResponseInventorySnapshot {
        &self.snapshot
    }
}

impl ResponseInventoryReader for DirectResponseInventory {
    fn schema_version(&self) -> u32 {
        self.snapshot.schema_version
    }

    fn source(&self) -> &str {
        &self.snapshot.source
    }

    fn network_count(&self) -> usize {
        self.snapshot.networks.len()
    }

    fn station_count(&self) -> usize {
        self.snapshot
            .networks
            .iter()
            .map(|net| net.stations.len())
            .sum()
    }

    fn channel_count(&self) -> usize {
        self.snapshot
            .networks
            .iter()
            .flat_map(|net| net.stations.iter())
            .map(|sta| sta.channels.len())
            .sum()
    }

    fn response_count(&self) -> usize {
        self.snapshot.responses.len()
    }

    fn networks(&self) -> Vec<ResponseNetwork> {
        self.snapshot.networks.clone()
    }

    fn stations(&self) -> Vec<ResponseStation> {
        self.snapshot
            .networks
            .iter()
            .flat_map(|net| net.stations.iter().cloned())
            .collect()
    }

    fn find_station(&self, network: &str, station: &str) -> Option<ResponseStation> {
        self.snapshot
            .networks
            .iter()
            .filter(|net| net.code == network)
            .flat_map(|net| net.stations.iter())
            .filter(|sta| sta.code == station)
            .max_by(|a, b| {
                (a.end.is_none(), a.start.as_deref(), a.end.as_deref()).cmp(&(
                    b.end.is_none(),
                    b.start.as_deref(),
                    b.end.as_deref(),
                ))
            })
            .cloned()
    }

    fn channels_for_station(&self, network: &str, station: &str) -> Vec<ResponseChannel> {
        self.find_station(network, station)
            .map(|sta| sta.channels)
            .unwrap_or_default()
    }

    fn channel_response(&self, response_id: u32) -> Option<ChannelResponse> {
        self.snapshot.responses.get(response_id as usize).cloned()
    }
}

/// Summary returned by [`sync_response_inventory`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseSyncReport {
    pub files_parsed: usize,
    pub networks: usize,
    pub stations: usize,
    pub channels: usize,
    pub unique_responses: usize,
    pub cache_path: PathBuf,
    pub bytes_written: usize,
}

/// Validate all files in `$CRUSTCOMP_ROOT/etc/inventory/` and atomically compile `var/cache/inventory-responses.rkyv`.
pub fn sync_response_inventory(root: &CrustRoot) -> Result<ResponseSyncReport, InventoryError> {
    let config = InventoryConfig::load_from_root(root)?;
    if config.source != InventorySourceConfig::Files {
        return Err(InventoryError::UnsupportedSource {
            source_kind: config.source.as_str(),
            reason:
                "local sync compiles from etc/inventory/ only when inventory.source = \"files\""
                    .to_string(),
        });
    }

    let (encoded, report) = compile_response_bytes(root, config.source.as_str())?;
    write_response_bytes(&report.cache_path, &encoded)?;
    Ok(report)
}

pub(crate) fn compile_response_bytes(
    root: &CrustRoot,
    source_label: &str,
) -> Result<(Vec<u8>, ResponseSyncReport), InventoryError> {
    let (snapshot, files_parsed) =
        compile_response_snapshot_from_dir(&root.inventory_dir(), source_label)?;

    let networks = snapshot.networks.len();
    let stations: usize = snapshot.networks.iter().map(|n| n.stations.len()).sum();
    let channels: usize = snapshot
        .networks
        .iter()
        .flat_map(|n| n.stations.iter())
        .map(|s| s.channels.len())
        .sum();
    let unique_responses = snapshot.responses.len();

    let encoded = rkyv::to_bytes::<RkyvError>(&snapshot)
        .map_err(|err| InventoryError::Serialize(err.to_string()))?;
    let cache_path = root.var_cache_dir().join(RESPONSE_CACHE_FILE_NAME);
    let report = ResponseSyncReport {
        files_parsed,
        networks,
        stations,
        channels,
        unique_responses,
        cache_path,
        bytes_written: encoded.len(),
    };
    Ok((encoded.into_vec(), report))
}

pub(crate) fn write_response_bytes(path: &Path, encoded: &[u8]) -> Result<(), InventoryError> {
    write_file_atomic(path, encoded).map_err(|err| match err {
        ConfigError::Io { path, source } => InventoryError::Io { path, source },
        other => InventoryError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::other(other.to_string()),
        },
    })
}

fn compile_response_snapshot_from_dir(
    dir: &Path,
    source_label: &str,
) -> Result<(ResponseInventorySnapshot, usize), InventoryError> {
    let canonical_root = match fs::canonicalize(dir) {
        Ok(path) => path,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Ok((ResponseInventorySnapshot::empty(source_label), 0));
        }
        Err(source) => {
            return Err(InventoryError::Io {
                path: dir.to_path_buf(),
                source,
            });
        }
    };

    let mut visited_dirs = HashSet::from([canonical_root]);
    let mut visited_files = HashSet::new();
    let mut files = Vec::new();
    collect_inventory_files(dir, &mut visited_dirs, &mut visited_files, &mut files)?;
    files.sort();

    let mut combined = ResponseInventorySnapshot::empty(source_label);
    let mut pool = ResponsePoolBuilder::new();
    for path in &files {
        let parsed = parse_response_inventory_file(path)?;
        combined.merge_from(parsed, &mut pool)?;
    }
    combined.responses = pool.into_responses();
    combined.normalize();

    Ok((combined, files.len()))
}

fn archived_restricted_status(status: &ArchivedRestrictedStatus) -> RestrictedStatus {
    match status {
        ArchivedRestrictedStatus::Open => RestrictedStatus::Open,
        ArchivedRestrictedStatus::Closed => RestrictedStatus::Closed,
        ArchivedRestrictedStatus::Partial => RestrictedStatus::Partial,
    }
}

fn archived_comment_to_owned(c: &ArchivedCommentEntry) -> CommentEntry {
    CommentEntry {
        id: c.id.as_ref().map(|v| v.to_native()),
        subject: c.subject.as_deref().map(str::to_string),
        value: c.value.as_str().to_string(),
        begin_effective: c.begin_effective.as_deref().map(str::to_string),
        end_effective: c.end_effective.as_deref().map(str::to_string),
        authors: c.authors.iter().map(|a| a.as_str().to_string()).collect(),
    }
}

fn archived_operator_to_owned(op: &ArchivedOperatorEntry) -> OperatorEntry {
    OperatorEntry {
        agency: op.agency.as_str().to_string(),
        contacts: op.contacts.iter().map(|c| c.as_str().to_string()).collect(),
        website: op.website.as_deref().map(str::to_string),
    }
}

fn archived_equipment_to_owned(eq: &ArchivedEquipmentEntry) -> EquipmentEntry {
    EquipmentEntry {
        resource_id: eq.resource_id.as_deref().map(str::to_string),
        eq_type: eq.eq_type.as_deref().map(str::to_string),
        description: eq.description.as_deref().map(str::to_string),
        manufacturer: eq.manufacturer.as_deref().map(str::to_string),
        vendor: eq.vendor.as_deref().map(str::to_string),
        model: eq.model.as_deref().map(str::to_string),
        serial_number: eq.serial_number.as_deref().map(str::to_string),
        installation_date: eq.installation_date.as_deref().map(str::to_string),
        removal_date: eq.removal_date.as_deref().map(str::to_string),
    }
}

fn archived_polynomial_to_owned(poly: &ArchivedInstrumentPolynomial) -> InstrumentPolynomial {
    InstrumentPolynomial {
        input_units: poly.input_units.as_str().to_string(),
        input_units_description: poly.input_units_description.as_deref().map(str::to_string),
        output_units: poly.output_units.as_str().to_string(),
        output_units_description: poly.output_units_description.as_deref().map(str::to_string),
        approximation_type: poly.approximation_type.as_str().to_string(),
        frequency_lower_bound: poly.frequency_lower_bound.to_native(),
        frequency_upper_bound: poly.frequency_upper_bound.to_native(),
        approximation_lower_bound: poly.approximation_lower_bound.to_native(),
        approximation_upper_bound: poly.approximation_upper_bound.to_native(),
        maximum_error: poly.maximum_error.to_native(),
        coefficients: poly.coefficients.iter().map(|v| v.to_native()).collect(),
    }
}

fn archived_filter_to_owned(filter: &ArchivedResponseFilter) -> ResponseFilter {
    match filter {
        ArchivedResponseFilter::PolesZeros {
            input_units,
            input_units_description,
            output_units,
            output_units_description,
            pz_transfer_function_type,
            normalization_factor,
            normalization_frequency,
            zeros,
            poles,
        } => ResponseFilter::PolesZeros {
            input_units: input_units.as_str().to_string(),
            input_units_description: input_units_description.as_deref().map(str::to_string),
            output_units: output_units.as_str().to_string(),
            output_units_description: output_units_description.as_deref().map(str::to_string),
            pz_transfer_function_type: pz_transfer_function_type.as_str().to_string(),
            normalization_factor: normalization_factor.to_native(),
            normalization_frequency: normalization_frequency.to_native(),
            zeros: zeros
                .iter()
                .map(|z| ComplexNumber {
                    real: z.real.to_native(),
                    imaginary: z.imaginary.to_native(),
                })
                .collect(),
            poles: poles
                .iter()
                .map(|p| ComplexNumber {
                    real: p.real.to_native(),
                    imaginary: p.imaginary.to_native(),
                })
                .collect(),
        },
        ArchivedResponseFilter::Coefficients {
            input_units,
            input_units_description,
            output_units,
            output_units_description,
            cf_transfer_function_type,
            numerators,
            denominators,
        } => ResponseFilter::Coefficients {
            input_units: input_units.as_str().to_string(),
            input_units_description: input_units_description.as_deref().map(str::to_string),
            output_units: output_units.as_str().to_string(),
            output_units_description: output_units_description.as_deref().map(str::to_string),
            cf_transfer_function_type: cf_transfer_function_type.as_str().to_string(),
            numerators: numerators.iter().map(|v| v.to_native()).collect(),
            denominators: denominators.iter().map(|v| v.to_native()).collect(),
        },
        ArchivedResponseFilter::Fir {
            input_units,
            input_units_description,
            output_units,
            output_units_description,
            symmetry,
            numerator_coefficients,
        } => ResponseFilter::Fir {
            input_units: input_units.as_str().to_string(),
            input_units_description: input_units_description.as_deref().map(str::to_string),
            output_units: output_units.as_str().to_string(),
            output_units_description: output_units_description.as_deref().map(str::to_string),
            symmetry: symmetry.as_str().to_string(),
            numerator_coefficients: numerator_coefficients
                .iter()
                .map(|v| v.to_native())
                .collect(),
        },
        ArchivedResponseFilter::ResponseList {
            input_units,
            input_units_description,
            output_units,
            output_units_description,
            elements,
        } => ResponseFilter::ResponseList {
            input_units: input_units.as_str().to_string(),
            input_units_description: input_units_description.as_deref().map(str::to_string),
            output_units: output_units.as_str().to_string(),
            output_units_description: output_units_description.as_deref().map(str::to_string),
            elements: elements
                .iter()
                .map(|el| ResponseListElement {
                    frequency: el.frequency.to_native(),
                    amplitude: el.amplitude.to_native(),
                    phase: el.phase.to_native(),
                })
                .collect(),
        },
        ArchivedResponseFilter::Polynomial(poly) => {
            ResponseFilter::Polynomial(archived_polynomial_to_owned(poly))
        }
    }
}

fn archived_channel_response_to_owned(resp: &ArchivedChannelResponse) -> ChannelResponse {
    ChannelResponse {
        sensitivity: resp.sensitivity.as_ref().map(|s| InstrumentSensitivity {
            value: s.value.to_native(),
            frequency: s.frequency.to_native(),
            input_units: s.input_units.as_str().to_string(),
            input_units_description: s.input_units_description.as_deref().map(str::to_string),
            output_units: s.output_units.as_str().to_string(),
            output_units_description: s.output_units_description.as_deref().map(str::to_string),
        }),
        polynomial: resp.polynomial.as_ref().map(archived_polynomial_to_owned),
        stages: resp
            .stages
            .iter()
            .map(|st| ResponseStage {
                number: st.number.to_native(),
                filter: st.filter.as_ref().map(archived_filter_to_owned),
                decimation: st.decimation.as_ref().map(|d| DecimationStage {
                    input_sample_rate: d.input_sample_rate.to_native(),
                    factor: d.factor.to_native(),
                    offset: d.offset.to_native(),
                    delay: d.delay.to_native(),
                    correction: d.correction.to_native(),
                }),
                stage_gain: st.stage_gain.as_ref().map(|v| v.to_native()),
                stage_gain_frequency: st.stage_gain_frequency.as_ref().map(|v| v.to_native()),
            })
            .collect(),
        response_xml: resp.response_xml.as_deref().map(str::to_string),
    }
}

fn archived_channel_to_owned(ch: &ArchivedResponseChannel) -> ResponseChannel {
    ResponseChannel {
        network: ch.network.as_str().to_string(),
        station: ch.station.as_str().to_string(),
        location: ch.location.as_str().to_string(),
        code: ch.code.as_str().to_string(),
        latitude: ch.latitude.to_native(),
        longitude: ch.longitude.to_native(),
        elevation: ch.elevation.to_native(),
        depth: ch.depth.to_native(),
        azimuth: ch.azimuth.to_native(),
        dip: ch.dip.to_native(),
        water_level: ch.water_level.as_ref().map(|v| v.to_native()),
        sample_rate: ch.sample_rate.to_native(),
        sample_rate_num: ch.sample_rate_num.as_ref().map(|v| v.to_native()),
        sample_rate_den: ch.sample_rate_den.as_ref().map(|v| v.to_native()),
        clock_drift: ch.clock_drift.as_ref().map(|v| v.to_native()),
        calibration_units: ch.calibration_units.as_ref().map(|pair| {
            (
                pair.0.as_str().to_string(),
                pair.1.as_deref().map(str::to_string),
            )
        }),
        sensor_description: ch.sensor_description.as_str().to_string(),
        sensor: ch.sensor.as_ref().map(archived_equipment_to_owned),
        pre_amplifier: ch.pre_amplifier.as_ref().map(archived_equipment_to_owned),
        data_logger: ch.data_logger.as_ref().map(archived_equipment_to_owned),
        equipment: ch
            .equipment
            .iter()
            .map(archived_equipment_to_owned)
            .collect(),
        types: ch.types.iter().map(|t| t.as_str().to_string()).collect(),
        stage_gain: ch.stage_gain.to_native(),
        gain_units: ch.gain_units.as_str().to_string(),
        gain_frequency: ch.gain_frequency.as_ref().map(|v| v.to_native()),
        start: ch.start.as_deref().map(str::to_string),
        end: ch.end.as_deref().map(str::to_string),
        updated: ch.updated.as_deref().map(str::to_string),
        restricted_status: archived_restricted_status(&ch.restricted_status),
        source_id: ch.source_id.as_str().to_string(),
        alternate_code: ch.alternate_code.as_deref().map(str::to_string),
        historical_code: ch.historical_code.as_deref().map(str::to_string),
        identifiers: ch
            .identifiers
            .iter()
            .map(|id| id.as_str().to_string())
            .collect(),
        comments: ch.comments.iter().map(archived_comment_to_owned).collect(),
        response_id: ch.response_id.as_ref().map(|v| v.to_native()),
    }
}

fn archived_station_to_owned(sta: &ArchivedResponseStation) -> ResponseStation {
    ResponseStation {
        network: sta.network.as_str().to_string(),
        code: sta.code.as_str().to_string(),
        latitude: sta.latitude.to_native(),
        longitude: sta.longitude.to_native(),
        elevation: sta.elevation.to_native(),
        site_name: sta.site_name.as_str().to_string(),
        site_country: sta.site_country.as_deref().map(str::to_string),
        vault: sta.vault.as_deref().map(str::to_string),
        geology: sta.geology.as_deref().map(str::to_string),
        water_level: sta.water_level.as_ref().map(|v| v.to_native()),
        start: sta.start.as_deref().map(str::to_string),
        end: sta.end.as_deref().map(str::to_string),
        creation_date: sta.creation_date.as_deref().map(str::to_string),
        termination_date: sta.termination_date.as_deref().map(str::to_string),
        updated: sta.updated.as_deref().map(str::to_string),
        restricted_status: archived_restricted_status(&sta.restricted_status),
        source_id: sta.source_id.as_deref().map(str::to_string),
        alternate_code: sta.alternate_code.as_deref().map(str::to_string),
        historical_code: sta.historical_code.as_deref().map(str::to_string),
        identifiers: sta
            .identifiers
            .iter()
            .map(|id| id.as_str().to_string())
            .collect(),
        comments: sta.comments.iter().map(archived_comment_to_owned).collect(),
        operators: sta
            .operators
            .iter()
            .map(archived_operator_to_owned)
            .collect(),
        equipment: sta
            .equipment
            .iter()
            .map(archived_equipment_to_owned)
            .collect(),
        channels: sta.channels.iter().map(archived_channel_to_owned).collect(),
    }
}

fn archived_network_to_owned(net: &ArchivedResponseNetwork) -> ResponseNetwork {
    ResponseNetwork {
        code: net.code.as_str().to_string(),
        description: net.description.as_deref().map(str::to_string),
        start: net.start.as_deref().map(str::to_string),
        end: net.end.as_deref().map(str::to_string),
        updated: net.updated.as_deref().map(str::to_string),
        restricted_status: archived_restricted_status(&net.restricted_status),
        source_id: net.source_id.as_deref().map(str::to_string),
        alternate_code: net.alternate_code.as_deref().map(str::to_string),
        historical_code: net.historical_code.as_deref().map(str::to_string),
        identifiers: net
            .identifiers
            .iter()
            .map(|id| id.as_str().to_string())
            .collect(),
        comments: net.comments.iter().map(archived_comment_to_owned).collect(),
        operators: net
            .operators
            .iter()
            .map(archived_operator_to_owned)
            .collect(),
        total_number_stations: net.total_number_stations.as_ref().map(|v| v.to_native()),
        stations: net.stations.iter().map(archived_station_to_owned).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restricted_status_parse_and_merge() {
        assert_eq!(RestrictedStatus::parse("open"), RestrictedStatus::Open);
        assert_eq!(
            RestrictedStatus::parse(" CLOSED "),
            RestrictedStatus::Closed
        );
        assert_eq!(
            RestrictedStatus::parse("Partial"),
            RestrictedStatus::Partial
        );
        assert_eq!(RestrictedStatus::parse("unknown"), RestrictedStatus::Open);
        assert!(!RestrictedStatus::Open.is_closed());
        assert!(RestrictedStatus::Closed.is_closed());
        assert_eq!(RestrictedStatus::Partial.as_str(), "partial");

        assert_eq!(
            RestrictedStatus::Open.merge(RestrictedStatus::Open),
            RestrictedStatus::Open
        );
        assert_eq!(
            RestrictedStatus::Closed.merge(RestrictedStatus::Closed),
            RestrictedStatus::Closed
        );
        assert_eq!(
            RestrictedStatus::Open.merge(RestrictedStatus::Closed),
            RestrictedStatus::Partial
        );
        assert_eq!(
            RestrictedStatus::Closed.merge(RestrictedStatus::Open),
            RestrictedStatus::Partial
        );
        assert_eq!(
            RestrictedStatus::Partial.merge(RestrictedStatus::Open),
            RestrictedStatus::Partial
        );
    }

    #[test]
    fn equipment_summary_and_pool_dedup() {
        let eq = EquipmentEntry {
            manufacturer: Some("Streckeisen".to_string()),
            model: Some("STS-2".to_string()),
            eq_type: Some("Broadband".to_string()),
            ..EquipmentEntry::default()
        };
        assert_eq!(eq.summary_description(), "Streckeisen STS-2 Broadband");

        let mut pool = ResponsePoolBuilder::new();
        let resp = ChannelResponse {
            sensitivity: Some(InstrumentSensitivity {
                value: 1.5e9,
                frequency: 1.0,
                input_units: "M/S".to_string(),
                output_units: "COUNTS".to_string(),
                ..InstrumentSensitivity::default()
            }),
            ..ChannelResponse::default()
        };
        let id1 = pool.intern(resp.clone()).expect("intern 1");
        let id2 = pool.intern(resp).expect("intern 2");
        assert_eq!(id1, 0);
        assert_eq!(id2, 0);
        assert_eq!(pool.len(), 1);
    }
}

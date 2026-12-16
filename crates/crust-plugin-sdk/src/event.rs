//! Canonical cross-plugin seismic event and catalog IPC contract (`TOPIC_EVENT = 4`).

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crust_config::CrustRoot;
use crust_ipc::{
    FLAG_ERROR, FLAG_JSON, Frame, FrameConn, Handshake, IpcError, TOPIC_EVENT, connect_uds,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::PluginSdkError;

/// Capability token declared in `plugin.toml` (`provides = ["event-store"]`).
pub const CAPABILITY_EVENT_STORE: &str = "event-store";

const DEFAULT_EVENT_RPC_TIMEOUT: Duration = Duration::from_secs(2);

/// Canonical QuakeML 1.2 `EventType` names plus `"unknown"` (unset/null event type).
pub const QUAKEML_EVENT_TYPES: &[&str] = &[
    "not existing",
    "not reported",
    "earthquake",
    "anthropogenic event",
    "collapse",
    "cavity collapse",
    "mine collapse",
    "building collapse",
    "explosion",
    "accidental explosion",
    "chemical explosion",
    "controlled explosion",
    "experimental explosion",
    "industrial explosion",
    "mining explosion",
    "quarry blast",
    "road cut",
    "blasting levee",
    "nuclear explosion",
    "induced or triggered event",
    "rock burst",
    "reservoir loading",
    "fluid injection",
    "fluid extraction",
    "crash",
    "plane crash",
    "train crash",
    "boat crash",
    "other event",
    "atmospheric event",
    "sonic boom",
    "sonic blast",
    "acoustic noise",
    "thunder",
    "avalanche",
    "snow avalanche",
    "debris avalanche",
    "hydroacoustic event",
    "ice quake",
    "slide",
    "landslide",
    "rockslide",
    "meteorite",
    "volcanic eruption",
    "unknown",
];

/// Return `true` when `raw` (case-insensitive) is a valid QuakeML 1.2 event type or `"unknown"`.
pub fn is_valid_quakeml_event_type(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    QUAKEML_EVENT_TYPES.contains(&lower.as_str())
}

/// Expand QuakeML event types with SeisComP `ExtraEventTypes` synonyms for filtering.
pub fn expand_event_types(requested: &[String]) -> (bool, Vec<String>) {
    let mut include_null = false;
    let mut names = Vec::new();
    for raw in requested {
        let lower = raw.trim().to_ascii_lowercase();
        if lower.is_empty() {
            continue;
        }
        if lower == "unknown" {
            include_null = true;
        }
        push_unique(&mut names, &lower);
        match lower.as_str() {
            "induced or triggered event" => {
                push_unique(&mut names, "induced earthquake");
            }
            "other event" => {
                push_unique(&mut names, "duplicate");
                push_unique(&mut names, "not locatable");
                push_unique(&mut names, "outside of network interest");
            }
            _ => {}
        }
    }
    (include_null, names)
}

fn push_unique(vec: &mut Vec<String>, val: &str) {
    if !vec.iter().any(|existing| existing == val) {
        vec.push(val.to_string());
    }
}

/// Discovered Plugin advertising the [`CAPABILITY_EVENT_STORE`] capability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventStoreProvider {
    /// Plugin identifier (`plugin.toml` `name`).
    pub plugin_name: String,
    /// Installed semver version string.
    pub version: String,
    /// Declared IPC protocol version (`major.minor`).
    pub ipc_proto: String,
    /// Capabilities provided by this Plugin.
    pub provides: Vec<String>,
    /// Whether the Plugin is listed in `$CRUSTCOMP_ROOT/etc/enabled.toml`.
    pub enabled: bool,
    /// Expected control/event UDS path (`$CRUSTCOMP_ROOT/var/run/<plugin>.sock`).
    pub socket_path: PathBuf,
    /// Whether `socket_path` currently exists on disk.
    pub socket_exists: bool,
}

// No `deny_unknown_fields`: plugin.toml carries many keys discovery does not care about.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ProviderManifestEntry {
    name: String,
    version: String,
    ipc_proto: String,
    provides: Vec<String>,
}

fn parse_enabled_plugins_toml(raw: &str) -> Result<BTreeSet<String>, String> {
    #[derive(Deserialize)]
    struct Enabled {
        #[serde(default)]
        plugins: Vec<String>,
    }
    let parsed: Enabled = toml::from_str(raw).map_err(|e| e.to_string())?;
    Ok(parsed.plugins.into_iter().collect())
}

fn parse_installed_registry_toml(raw: &str) -> Result<Vec<ProviderManifestEntry>, String> {
    #[derive(Deserialize)]
    struct Installed {
        #[serde(default)]
        plugins: Vec<ProviderManifestEntry>,
    }
    let parsed: Installed = toml::from_str(raw).map_err(|e| e.to_string())?;
    Ok(parsed.plugins)
}

fn parse_plugin_manifest_toml(raw: &str) -> Result<ProviderManifestEntry, String> {
    toml::from_str(raw).map_err(|e| e.to_string())
}

/// Discover installed Plugins providing [`CAPABILITY_EVENT_STORE`] under `root`.
///
/// Reads `$CRUSTCOMP_ROOT/plugins/installed.toml`, falls back to scanning non-hidden
/// `$CRUSTCOMP_ROOT/plugins/<name>/plugin.toml` directories, cross-references
/// `$CRUSTCOMP_ROOT/etc/enabled.toml`, and returns providers sorted by `enabled` desc,
/// `socket_exists` desc, then `plugin_name` asc.
pub fn discover_event_store_providers(
    root: &CrustRoot,
) -> Result<Vec<EventStoreProvider>, PluginSdkError> {
    let enabled_path = root.etc_dir().join("enabled.toml");
    let enabled_set: BTreeSet<String> = if enabled_path.is_file() {
        let raw = fs::read_to_string(&enabled_path)?;
        parse_enabled_plugins_toml(&raw).map_err(|err| {
            PluginSdkError::Protocol(format!("failed to parse {}: {err}", enabled_path.display()))
        })?
    } else {
        BTreeSet::new()
    };

    let plugins_dir = root.plugins_dir();
    if !plugins_dir.is_dir() {
        return Ok(Vec::new());
    }

    let mut entries = Vec::new();
    let mut seen_names = BTreeSet::new();

    let installed_path = plugins_dir.join("installed.toml");
    if installed_path.is_file() {
        let raw = fs::read_to_string(&installed_path)?;
        let parsed = parse_installed_registry_toml(&raw).map_err(|err| {
            PluginSdkError::Protocol(format!(
                "failed to parse {}: {err}",
                installed_path.display()
            ))
        })?;
        for entry in parsed {
            if !entry.name.is_empty() && seen_names.insert(entry.name.clone()) {
                entries.push(entry);
            }
        }
    }

    for dir_entry in fs::read_dir(&plugins_dir)? {
        let dir_entry = dir_entry?;
        let file_name = dir_entry.file_name();
        let Some(dir_name) = file_name.to_str() else {
            continue;
        };
        if dir_name.starts_with('.') || !dir_entry.file_type()?.is_dir() {
            continue;
        }
        let manifest_path = dir_entry.path().join("plugin.toml");
        if !manifest_path.is_file() {
            continue;
        }
        let raw = fs::read_to_string(&manifest_path)?;
        let mut manifest = parse_plugin_manifest_toml(&raw).map_err(|err| {
            PluginSdkError::Protocol(format!(
                "failed to parse {}: {err}",
                manifest_path.display()
            ))
        })?;
        if manifest.name.is_empty() {
            manifest.name = dir_name.to_string();
        }
        if seen_names.insert(manifest.name.clone()) {
            entries.push(manifest);
        }
    }

    let var_run_dir = root.var_run_dir();
    let mut providers: Vec<EventStoreProvider> = entries
        .into_iter()
        .filter(|entry| {
            entry
                .provides
                .iter()
                .any(|cap| cap == CAPABILITY_EVENT_STORE)
        })
        .map(|entry| {
            let enabled = enabled_set.contains(&entry.name);
            let socket_path = var_run_dir.join(format!("{}.sock", entry.name));
            let socket_exists = socket_path.exists();
            EventStoreProvider {
                plugin_name: entry.name,
                version: entry.version,
                ipc_proto: entry.ipc_proto,
                provides: entry.provides,
                enabled,
                socket_path,
                socket_exists,
            }
        })
        .collect();

    providers.sort_by(|a, b| {
        b.enabled
            .cmp(&a.enabled)
            .then_with(|| b.socket_exists.cmp(&a.socket_exists))
            .then_with(|| a.plugin_name.cmp(&b.plugin_name))
    });

    Ok(providers)
}

/// Structured error codes returned across `TOPIC_EVENT` IPC boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventErrorCode {
    /// Invalid query parameters, record fields, or malformed request frame.
    BadRequest,
    /// Query limit or result count exceeded configured maximums.
    LimitExceeded,
    /// Event store backend or subscription capability is temporarily unavailable.
    Unavailable,
    /// Unhandled server or storage error.
    Internal,
}

impl EventErrorCode {
    /// Lowercase wire identifier matching JSON serialization.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BadRequest => "bad_request",
            Self::LimitExceeded => "limit_exceeded",
            Self::Unavailable => "unavailable",
            Self::Internal => "internal",
        }
    }
}

/// Structured IPC error returned on `TOPIC_EVENT` (`FLAG_JSON | FLAG_ERROR`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
pub struct EventIpcError {
    /// Machine-readable error classification.
    pub code: EventErrorCode,
    /// Human-readable error diagnostic.
    pub message: String,
}

impl fmt::Display for EventIpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl EventIpcError {
    /// Construct an [`EventIpcError`] with explicit code and message.
    pub fn new(code: EventErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// Construct a [`EventErrorCode::BadRequest`] error.
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(EventErrorCode::BadRequest, message)
    }

    /// Construct a [`EventErrorCode::LimitExceeded`] error.
    pub fn limit_exceeded(message: impl Into<String>) -> Self {
        Self::new(EventErrorCode::LimitExceeded, message)
    }

    /// Construct an [`EventErrorCode::Unavailable`] error.
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::new(EventErrorCode::Unavailable, message)
    }

    /// Construct an [`EventErrorCode::Internal`] error.
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(EventErrorCode::Internal, message)
    }
}

fn validate_opt_finite(val: Option<f64>, name: &str) -> Result<(), EventIpcError> {
    if let Some(v) = val
        && !v.is_finite()
    {
        return Err(EventIpcError::bad_request(format!(
            "{name} must be a finite number"
        )));
    }
    Ok(())
}

fn validate_lat(val: f64, name: &str) -> Result<(), EventIpcError> {
    if !val.is_finite() || !(-90.0..=90.0).contains(&val) {
        return Err(EventIpcError::bad_request(format!(
            "{name} must be finite and within [-90, 90]"
        )));
    }
    Ok(())
}

fn validate_lon(val: f64, name: &str) -> Result<(), EventIpcError> {
    if !val.is_finite() || !(-180.0..=180.0).contains(&val) {
        return Err(EventIpcError::bad_request(format!(
            "{name} must be finite and within [-180, 180]"
        )));
    }
    Ok(())
}

/// Canonical seismic hypocenter / origin record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OriginRecord {
    /// QuakeML origin `publicID`.
    pub public_id: String,
    /// Origin UTC timestamp in nanoseconds since the Unix epoch.
    pub time_ns: i64,
    /// Decimal degrees latitude (`[-90, 90]`).
    pub latitude: f64,
    /// Decimal degrees longitude (`[-180, 180]`).
    pub longitude: f64,
    /// Depth in kilometers (positive downward; negative values above datum allowed).
    #[serde(default)]
    pub depth_km: Option<f64>,
    /// Origin author from creation info.
    #[serde(default)]
    pub author: Option<String>,
    /// Originating agency identifier.
    #[serde(default)]
    pub agency_id: Option<String>,
    /// QuakeML evaluation mode (`"manual"`, `"automatic"`).
    #[serde(default)]
    pub evaluation_mode: Option<String>,
    /// QuakeML evaluation status (`"preliminary"`, `"confirmed"`, `"reviewed"`, `"final"`).
    #[serde(default)]
    pub evaluation_status: Option<String>,
    /// Horizontal uncertainty in kilometers.
    #[serde(default)]
    pub horizontal_uncertainty_km: Option<f64>,
    /// Depth uncertainty in kilometers.
    #[serde(default)]
    pub depth_uncertainty_km: Option<f64>,
    /// Origin time uncertainty in seconds.
    #[serde(default)]
    pub time_uncertainty_s: Option<f64>,
    /// Number of phases used in location.
    #[serde(default)]
    pub used_phase_count: Option<u32>,
    /// Number of stations used in location.
    #[serde(default)]
    pub used_station_count: Option<u32>,
    /// Location RMS / standard error in seconds.
    #[serde(default)]
    pub standard_error: Option<f64>,
    /// Largest azimuthal gap in degrees.
    #[serde(default)]
    pub azimuthal_gap: Option<f64>,
    /// Minimum epicentral distance in degrees.
    #[serde(default)]
    pub minimum_distance_deg: Option<f64>,
    /// Whether this origin is preferred for its parent event.
    #[serde(default)]
    pub is_preferred: bool,
}

impl OriginRecord {
    /// Validate origin identifier, coordinates, and optional numeric fields.
    pub fn validate(&self) -> Result<(), EventIpcError> {
        if self.public_id.trim().is_empty() {
            return Err(EventIpcError::bad_request(
                "origin public_id must not be empty",
            ));
        }
        validate_lat(self.latitude, "origin.latitude")?;
        validate_lon(self.longitude, "origin.longitude")?;
        validate_opt_finite(self.depth_km, "origin.depth_km")?;
        validate_opt_finite(
            self.horizontal_uncertainty_km,
            "origin.horizontal_uncertainty_km",
        )?;
        validate_opt_finite(self.depth_uncertainty_km, "origin.depth_uncertainty_km")?;
        validate_opt_finite(self.time_uncertainty_s, "origin.time_uncertainty_s")?;
        validate_opt_finite(self.standard_error, "origin.standard_error")?;
        validate_opt_finite(self.azimuthal_gap, "origin.azimuthal_gap")?;
        validate_opt_finite(self.minimum_distance_deg, "origin.minimum_distance_deg")?;
        Ok(())
    }
}

/// Canonical seismic magnitude record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MagnitudeRecord {
    /// QuakeML magnitude `publicID`.
    pub public_id: String,
    /// Associated origin `publicID`, if known.
    #[serde(default)]
    pub origin_id: Option<String>,
    /// Magnitude type (`"Mw"`, `"ML"`, `"mb"`, etc.).
    pub mag_type: String,
    /// Magnitude scalar value.
    pub value: f64,
    /// Magnitude uncertainty.
    #[serde(default)]
    pub uncertainty: Option<f64>,
    /// Contributing station count.
    #[serde(default)]
    pub station_count: Option<u32>,
    /// Magnitude author.
    #[serde(default)]
    pub author: String,
    /// Whether this magnitude is preferred for its parent event.
    #[serde(default)]
    pub is_preferred: bool,
}

impl MagnitudeRecord {
    /// Validate magnitude identifier, type, and numeric fields.
    pub fn validate(&self) -> Result<(), EventIpcError> {
        if self.public_id.trim().is_empty() {
            return Err(EventIpcError::bad_request(
                "magnitude public_id must not be empty",
            ));
        }
        if self.mag_type.trim().is_empty() {
            return Err(EventIpcError::bad_request(
                "magnitude mag_type must not be empty",
            ));
        }
        if !self.value.is_finite() {
            return Err(EventIpcError::bad_request(
                "magnitude.value must be a finite number",
            ));
        }
        validate_opt_finite(self.uncertainty, "magnitude.uncertainty")?;
        Ok(())
    }
}

/// Canonical seismic phase arrival record linked to an origin.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArrivalRecord {
    /// QuakeML arrival `publicID`.
    pub public_id: String,
    /// Parent origin `publicID`.
    pub origin_id: String,
    /// Associated pick `publicID`, if present.
    #[serde(default)]
    pub pick_id: Option<String>,
    /// SEED network code.
    #[serde(default)]
    pub network: String,
    /// SEED station code.
    #[serde(default)]
    pub station: String,
    /// SEED location code.
    #[serde(default)]
    pub location: String,
    /// SEED channel code.
    #[serde(default)]
    pub channel: String,
    /// Seismic phase label (`"P"`, `"S"`, `"Pn"`, etc.).
    pub phase: String,
    /// Pick UTC timestamp in nanoseconds since the Unix epoch.
    #[serde(default)]
    pub time_ns: Option<i64>,
    /// Station-to-event azimuth in degrees.
    #[serde(default)]
    pub azimuth: Option<f64>,
    /// Epicentral distance in degrees.
    #[serde(default)]
    pub distance_deg: Option<f64>,
    /// Travel-time residual in seconds.
    #[serde(default)]
    pub time_residual_s: Option<f64>,
    /// Inversion time weight.
    #[serde(default)]
    pub time_weight: Option<f64>,
    /// Takeoff angle in degrees.
    #[serde(default)]
    pub takeoff_angle_deg: Option<f64>,
}

impl ArrivalRecord {
    /// Validate arrival identifiers, phase, and optional numeric fields.
    pub fn validate(&self) -> Result<(), EventIpcError> {
        if self.public_id.trim().is_empty() {
            return Err(EventIpcError::bad_request(
                "arrival public_id must not be empty",
            ));
        }
        if self.origin_id.trim().is_empty() {
            return Err(EventIpcError::bad_request(
                "arrival origin_id must not be empty",
            ));
        }
        if self.phase.trim().is_empty() {
            return Err(EventIpcError::bad_request(
                "arrival phase must not be empty",
            ));
        }
        validate_opt_finite(self.azimuth, "arrival.azimuth")?;
        validate_opt_finite(self.distance_deg, "arrival.distance_deg")?;
        validate_opt_finite(self.time_residual_s, "arrival.time_residual_s")?;
        validate_opt_finite(self.time_weight, "arrival.time_weight")?;
        validate_opt_finite(self.takeoff_angle_deg, "arrival.takeoff_angle_deg")?;
        Ok(())
    }
}

/// Canonical seismic event record shared over `TOPIC_EVENT`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventRecord {
    /// QuakeML event `publicID`.
    pub public_id: String,
    /// Preferred origin `publicID`.
    #[serde(default)]
    pub preferred_origin_id: Option<String>,
    /// Preferred magnitude `publicID`.
    #[serde(default)]
    pub preferred_magnitude_id: Option<String>,
    /// Preferred focal mechanism `publicID`.
    #[serde(default)]
    pub preferred_focal_mechanism_id: Option<String>,
    /// Catalog identifier.
    #[serde(default)]
    pub catalog: String,
    /// Contributor / agency identifier.
    #[serde(default)]
    pub contributor: String,
    /// QuakeML event type string.
    #[serde(default)]
    pub event_type: Option<String>,
    /// Event author from creation info.
    #[serde(default)]
    pub author: String,
    /// Flinn-Engdahl or regional description.
    #[serde(default)]
    pub region_name: String,
    /// Latest creation/modification timestamp in nanoseconds since the Unix epoch.
    #[serde(default)]
    pub updated_ns: i64,
    /// Origins associated with this event.
    #[serde(default)]
    pub origins: Vec<OriginRecord>,
    /// Magnitudes associated with this event.
    #[serde(default)]
    pub magnitudes: Vec<MagnitudeRecord>,
    /// Phase arrivals associated with this event.
    #[serde(default)]
    pub arrivals: Vec<ArrivalRecord>,
    /// Optional preserved QuakeML 1.2 `<event ...>...</event>` XML subtree.
    #[serde(default)]
    pub quakeml_event_xml: Option<String>,
}

impl EventRecord {
    /// Resolve the preferred origin by `preferred_origin_id`, `is_preferred`, or first entry.
    pub fn preferred_origin(&self) -> Option<&OriginRecord> {
        if let Some(pref_id) = &self.preferred_origin_id
            && let Some(origin) = self.origins.iter().find(|o| &o.public_id == pref_id)
        {
            return Some(origin);
        }
        self.origins
            .iter()
            .find(|o| o.is_preferred)
            .or_else(|| self.origins.first())
    }

    /// Resolve the preferred magnitude by `preferred_magnitude_id`, `is_preferred`, or first entry.
    pub fn preferred_magnitude(&self) -> Option<&MagnitudeRecord> {
        if let Some(pref_id) = &self.preferred_magnitude_id
            && let Some(mag) = self.magnitudes.iter().find(|m| &m.public_id == pref_id)
        {
            return Some(mag);
        }
        self.magnitudes
            .iter()
            .find(|m| m.is_preferred)
            .or_else(|| self.magnitudes.first())
    }

    /// Return the preferred origin's timestamp in nanoseconds, if any origin is present.
    pub fn primary_origin_time_ns(&self) -> Option<i64> {
        self.preferred_origin().map(|o| o.time_ns)
    }

    /// Return the preferred magnitude's scalar value, if any magnitude is present.
    pub fn primary_magnitude_value(&self) -> Option<f64> {
        self.preferred_magnitude().map(|m| m.value)
    }

    /// Validate event identifier and all nested origins, magnitudes, and arrivals.
    pub fn validate(&self) -> Result<(), EventIpcError> {
        if self.public_id.trim().is_empty() {
            return Err(EventIpcError::bad_request(
                "event public_id must not be empty",
            ));
        }
        for origin in &self.origins {
            origin.validate()?;
        }
        for magnitude in &self.magnitudes {
            magnitude.validate()?;
        }
        for arrival in &self.arrivals {
            arrival.validate()?;
        }
        Ok(())
    }
}

/// Spherical great-circle angular distance in degrees (`[0.0, 180.0]`), numerically stable
/// from coincident points through exact antipodes.
pub fn haversine_distance_deg(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    let phi1 = lat1.to_radians();
    let phi2 = lat2.to_radians();
    let dlam = (lon2 - lon1).to_radians();

    let (sin_p1, cos_p1) = phi1.sin_cos();
    let (sin_p2, cos_p2) = phi2.sin_cos();
    let (sin_dl, cos_dl) = dlam.sin_cos();

    let x = cos_p2 * sin_dl;
    let y = cos_p1 * sin_p2 - sin_p1 * cos_p2 * cos_dl;
    let num = x.hypot(y);
    let den = sin_p1 * sin_p2 + cos_p1 * cos_p2 * cos_dl;
    num.atan2(den).to_degrees()
}

/// Geographic selection filter supporting antimeridian bounding boxes and radial great-circle bounds.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum EventGeoFilter {
    /// Latitude/longitude bounding box; `min_lon > max_lon` crosses the +-180 deg antimeridian.
    #[serde(rename = "bbox")]
    BBox {
        #[serde(default)]
        min_lat: Option<f64>,
        #[serde(default)]
        max_lat: Option<f64>,
        #[serde(default)]
        min_lon: Option<f64>,
        #[serde(default)]
        max_lon: Option<f64>,
    },
    /// Radial annular distance selection around `(lat, lon)` in decimal degrees `[0, 180]`.
    Radial {
        lat: f64,
        lon: f64,
        #[serde(default)]
        min_radius: Option<f64>,
        #[serde(default)]
        max_radius: Option<f64>,
    },
}

impl EventGeoFilter {
    /// Return `true` when this filter is a `BBox` whose longitude range wraps the antimeridian.
    pub fn crosses_antimeridian(&self) -> bool {
        matches!(
            self,
            Self::BBox {
                min_lon: Some(min),
                max_lon: Some(max),
                ..
            } if min > max
        )
    }

    /// Return `true` if `(lat, lon)` falls inside this spatial filter.
    pub fn contains(&self, lat: f64, lon: f64) -> bool {
        if !lat.is_finite() || !lon.is_finite() {
            return false;
        }
        match *self {
            Self::BBox {
                min_lat,
                max_lat,
                min_lon,
                max_lon,
            } => {
                if let Some(min) = min_lat
                    && lat < min
                {
                    return false;
                }
                if let Some(max) = max_lat
                    && lat > max
                {
                    return false;
                }
                if let (Some(min), Some(max)) = (min_lon, max_lon)
                    && min > max
                {
                    return lon >= min || lon <= max;
                }
                if let Some(min) = min_lon
                    && lon < min
                {
                    return false;
                }
                if let Some(max) = max_lon
                    && lon > max
                {
                    return false;
                }
                true
            }
            Self::Radial {
                lat: center_lat,
                lon: center_lon,
                min_radius,
                max_radius,
            } => {
                let dist = haversine_distance_deg(center_lat, center_lon, lat, lon);
                // Bounds are inclusive; absorb haversine float error (e.g. 3.0000000000000004).
                const EPS: f64 = 1e-9;
                if let Some(min_r) = min_radius
                    && dist < min_r - EPS
                {
                    return false;
                }
                if let Some(max_r) = max_radius
                    && dist > max_r + EPS
                {
                    return false;
                }
                true
            }
        }
    }

    /// Compute a conservative enclosing `BBox` for SQL/index pre-filtering, or `None` if unbounded.
    pub fn outer_bbox(&self) -> Option<Self> {
        match *self {
            Self::BBox { .. } => Some(*self),
            Self::Radial {
                lat,
                lon,
                max_radius,
                ..
            } => {
                let max_rad = max_radius?;
                if max_rad >= 180.0 {
                    return None;
                }
                let raw_min_lat = lat - max_rad;
                let raw_max_lat = lat + max_rad;
                if raw_min_lat > -90.0 && raw_max_lat < 90.0 {
                    let ratio =
                        (max_rad.to_radians().sin() / lat.to_radians().cos()).clamp(-1.0, 1.0);
                    let d_lon = ratio.asin().to_degrees();
                    let mut min_lon = lon - d_lon;
                    if min_lon < -180.0 {
                        min_lon += 360.0;
                    }
                    let mut max_lon = lon + d_lon;
                    if max_lon > 180.0 {
                        max_lon -= 360.0;
                    }
                    Some(Self::BBox {
                        min_lat: Some(raw_min_lat),
                        max_lat: Some(raw_max_lat),
                        min_lon: Some(min_lon),
                        max_lon: Some(max_lon),
                    })
                } else {
                    let min_lat = (raw_min_lat > -90.0).then_some(raw_min_lat);
                    let max_lat = (raw_max_lat < 90.0).then_some(raw_max_lat);
                    if min_lat.is_none() && max_lat.is_none() {
                        None
                    } else {
                        Some(Self::BBox {
                            min_lat,
                            max_lat,
                            min_lon: None,
                            max_lon: None,
                        })
                    }
                }
            }
        }
    }

    /// Validate coordinate and radius invariants.
    pub fn validate(&self) -> Result<(), EventIpcError> {
        match *self {
            Self::BBox {
                min_lat,
                max_lat,
                min_lon,
                max_lon,
            } => {
                if min_lat.is_none() && max_lat.is_none() && min_lon.is_none() && max_lon.is_none()
                {
                    return Err(EventIpcError::bad_request(
                        "bounding box filter requires at least one coordinate bound",
                    ));
                }
                if let Some(v) = min_lat {
                    validate_lat(v, "geo.min_lat")?;
                }
                if let Some(v) = max_lat {
                    validate_lat(v, "geo.max_lat")?;
                }
                if let (Some(min), Some(max)) = (min_lat, max_lat)
                    && min > max
                {
                    return Err(EventIpcError::bad_request(
                        "geo.min_lat must be <= geo.max_lat",
                    ));
                }
                if let Some(v) = min_lon {
                    validate_lon(v, "geo.min_lon")?;
                }
                if let Some(v) = max_lon {
                    validate_lon(v, "geo.max_lon")?;
                }
                Ok(())
            }
            Self::Radial {
                lat,
                lon,
                min_radius,
                max_radius,
            } => {
                validate_lat(lat, "geo.lat")?;
                validate_lon(lon, "geo.lon")?;
                if min_radius.is_none() && max_radius.is_none() {
                    return Err(EventIpcError::bad_request(
                        "radial filter requires at least one of min_radius or max_radius",
                    ));
                }
                if let Some(r) = min_radius
                    && (!r.is_finite() || !(0.0..=180.0).contains(&r))
                {
                    return Err(EventIpcError::bad_request(
                        "geo.min_radius must be finite and within [0, 180]",
                    ));
                }
                if let Some(r) = max_radius
                    && (!r.is_finite() || !(0.0..=180.0).contains(&r))
                {
                    return Err(EventIpcError::bad_request(
                        "geo.max_radius must be finite and within [0, 180]",
                    ));
                }
                if let (Some(min_r), Some(max_r)) = (min_radius, max_radius)
                    && min_r > max_r
                {
                    return Err(EventIpcError::bad_request(
                        "geo.min_radius must be <= geo.max_radius",
                    ));
                }
                Ok(())
            }
        }
    }
}

/// Deterministic `fdsnws-event` v1.2 `orderby` sorting options.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventOrderBy {
    /// Descending preferred origin time (default).
    #[default]
    TimeDesc,
    /// Ascending preferred origin time.
    TimeAsc,
    /// Descending preferred magnitude (null/non-finite magnitudes sorted last).
    MagnitudeDesc,
    /// Ascending preferred magnitude (null/non-finite magnitudes sorted last).
    MagnitudeAsc,
}

impl EventOrderBy {
    /// Parse an FDSN `orderby` query value (`"time"`, `"time-asc"`, `"magnitude"`, `"magnitude-asc"`).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "time" => Some(Self::TimeDesc),
            "time-asc" => Some(Self::TimeAsc),
            "magnitude" => Some(Self::MagnitudeDesc),
            "magnitude-asc" => Some(Self::MagnitudeAsc),
            _ => None,
        }
    }

    /// Return the FDSN `orderby` string representation.
    pub fn as_fdsn_str(self) -> &'static str {
        match self {
            Self::TimeDesc => "time",
            Self::TimeAsc => "time-asc",
            Self::MagnitudeDesc => "magnitude",
            Self::MagnitudeAsc => "magnitude-asc",
        }
    }
}

/// Compare two events under `order_by` with deterministic tie-breakers
/// (`origin_time_ns DESC, public_id ASC`) and missing/non-finite magnitudes placed last.
pub fn compare_events(a: &EventRecord, b: &EventRecord, order_by: EventOrderBy) -> Ordering {
    let finite_mag = |e: &EventRecord| e.primary_magnitude_value().filter(|v| v.is_finite());
    let cmp_time_desc = || b.primary_origin_time_ns().cmp(&a.primary_origin_time_ns());

    match order_by {
        EventOrderBy::TimeDesc => cmp_time_desc().then_with(|| a.public_id.cmp(&b.public_id)),
        EventOrderBy::TimeAsc => {
            let time_ord = match (a.primary_origin_time_ns(), b.primary_origin_time_ns()) {
                (Some(ta), Some(tb)) => ta.cmp(&tb),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => Ordering::Equal,
            };
            time_ord.then_with(|| a.public_id.cmp(&b.public_id))
        }
        EventOrderBy::MagnitudeDesc => {
            let mag_ord = match (finite_mag(a), finite_mag(b)) {
                (Some(ma), Some(mb)) => mb.partial_cmp(&ma).unwrap_or(Ordering::Equal),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => Ordering::Equal,
            };
            mag_ord
                .then_with(cmp_time_desc)
                .then_with(|| a.public_id.cmp(&b.public_id))
        }
        EventOrderBy::MagnitudeAsc => {
            let mag_ord = match (finite_mag(a), finite_mag(b)) {
                (Some(ma), Some(mb)) => ma.partial_cmp(&mb).unwrap_or(Ordering::Equal),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => Ordering::Equal,
            };
            mag_ord
                .then_with(cmp_time_desc)
                .then_with(|| a.public_id.cmp(&b.public_id))
        }
    }
}

/// Sort `events` in place according to [`compare_events`].
pub fn sort_events(events: &mut [EventRecord], order_by: EventOrderBy) {
    events.sort_by(|a, b| compare_events(a, b, order_by));
}

/// Canonical seismic event query schema transported over `TOPIC_EVENT`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct EventQuery {
    /// Specific event `publicID`s (mutually exclusive with all selection/pagination/sort fields).
    pub event_ids: Vec<String>,
    /// Inclusive minimum preferred origin time (UTC nanoseconds).
    pub start_time_ns: Option<i64>,
    /// Inclusive maximum preferred origin time (UTC nanoseconds).
    pub end_time_ns: Option<i64>,
    /// Optional bounding-box or radial spatial filter.
    pub geo: Option<EventGeoFilter>,
    /// Inclusive minimum depth in kilometers.
    pub min_depth_km: Option<f64>,
    /// Inclusive maximum depth in kilometers.
    pub max_depth_km: Option<f64>,
    /// Inclusive minimum magnitude.
    pub min_magnitude: Option<f64>,
    /// Inclusive maximum magnitude.
    pub max_magnitude: Option<f64>,
    /// Specific magnitude type filter (`"Mw"`, `"ML"`, etc.).
    pub magnitude_type: Option<String>,
    /// QuakeML 1.2 event type filters.
    pub event_types: Vec<String>,
    /// Catalog name filters.
    pub catalogs: Vec<String>,
    /// Contributor name filters.
    pub contributors: Vec<String>,
    /// Return events updated strictly after this UTC nanosecond timestamp.
    pub updated_after_ns: Option<i64>,
    /// Deterministic result ordering.
    pub order_by: EventOrderBy,
    /// Maximum number of events to return (`>= 1`).
    pub limit: Option<u64>,
    /// Zero-based pagination offset.
    pub offset: u64,
    /// Optional server-side result cap (`>= 1`; `limit > max_results` yields `LimitExceeded`).
    pub max_results: Option<usize>,
    /// Include non-preferred origins in returned [`EventRecord`]s.
    pub include_all_origins: bool,
    /// Include non-preferred magnitudes in returned [`EventRecord`]s.
    pub include_all_magnitudes: bool,
    /// Include phase arrivals in returned [`EventRecord`]s.
    pub include_arrivals: bool,
}

impl EventQuery {
    /// Validate `event_ids` mutual exclusion, spatial bounds, numeric ranges, and caps.
    pub fn validate(&self) -> Result<(), EventIpcError> {
        if !self.event_ids.is_empty() {
            if self.event_ids.iter().any(|id| id.trim().is_empty()) {
                return Err(EventIpcError::bad_request(
                    "event_ids must not contain empty values",
                ));
            }
            let has_disallowed_filters = self.start_time_ns.is_some()
                || self.end_time_ns.is_some()
                || self.geo.is_some()
                || self.min_depth_km.is_some()
                || self.max_depth_km.is_some()
                || self.min_magnitude.is_some()
                || self.max_magnitude.is_some()
                || self.magnitude_type.is_some()
                || !self.event_types.is_empty()
                || !self.catalogs.is_empty()
                || !self.contributors.is_empty()
                || self.updated_after_ns.is_some()
                || self.limit.is_some()
                || self.offset > 0
                || self.order_by != EventOrderBy::TimeDesc;
            if has_disallowed_filters {
                return Err(EventIpcError::bad_request(
                    "event_ids cannot be combined with filter, pagination, or order_by parameters",
                ));
            }
        }

        if let (Some(start), Some(end)) = (self.start_time_ns, self.end_time_ns)
            && start > end
        {
            return Err(EventIpcError::bad_request(
                "start_time_ns must be <= end_time_ns",
            ));
        }

        if let Some(geo) = &self.geo {
            geo.validate()?;
        }

        validate_opt_finite(self.min_depth_km, "min_depth_km")?;
        validate_opt_finite(self.max_depth_km, "max_depth_km")?;
        if let (Some(min_d), Some(max_d)) = (self.min_depth_km, self.max_depth_km)
            && min_d > max_d
        {
            return Err(EventIpcError::bad_request(
                "min_depth_km must be <= max_depth_km",
            ));
        }

        validate_opt_finite(self.min_magnitude, "min_magnitude")?;
        validate_opt_finite(self.max_magnitude, "max_magnitude")?;
        if let (Some(min_m), Some(max_m)) = (self.min_magnitude, self.max_magnitude)
            && min_m > max_m
        {
            return Err(EventIpcError::bad_request(
                "min_magnitude must be <= max_magnitude",
            ));
        }

        if let Some(mag_type) = &self.magnitude_type
            && mag_type.trim().is_empty()
        {
            return Err(EventIpcError::bad_request(
                "magnitude_type must not be empty",
            ));
        }

        for event_type in &self.event_types {
            if !is_valid_quakeml_event_type(event_type) {
                return Err(EventIpcError::bad_request(format!(
                    "unsupported QuakeML event_type '{event_type}'"
                )));
            }
        }

        if self.limit == Some(0) {
            return Err(EventIpcError::bad_request("limit must be >= 1"));
        }
        if self.max_results == Some(0) {
            return Err(EventIpcError::bad_request("max_results must be >= 1"));
        }
        if let (Some(limit), Some(max_results)) = (self.limit, self.max_results)
            && limit > max_results as u64
        {
            return Err(EventIpcError::limit_exceeded(format!(
                "requested limit {limit} exceeds max_results {max_results}"
            )));
        }

        Ok(())
    }
}

/// Filter applied to live event notifications on a `Subscribe` stream.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct EventSubscriptionFilter {
    /// Catalog allowlist (empty matches all catalogs; case-insensitive).
    pub catalogs: Vec<String>,
    /// Contributor allowlist (empty matches all contributors; case-insensitive).
    pub contributors: Vec<String>,
    /// QuakeML event type allowlist (empty matches all event types).
    pub event_types: Vec<String>,
    /// Minimum preferred magnitude threshold.
    pub min_magnitude: Option<f64>,
    /// Optional geographic filter evaluated against the event's preferred origin.
    pub geo: Option<EventGeoFilter>,
    /// Whether subscribers want phase arrivals included in pushed notifications.
    pub include_arrivals: bool,
}

impl EventSubscriptionFilter {
    /// Validate subscription filter predicates.
    pub fn validate(&self) -> Result<(), EventIpcError> {
        validate_opt_finite(self.min_magnitude, "min_magnitude")?;
        if let Some(geo) = &self.geo {
            geo.validate()?;
        }
        for event_type in &self.event_types {
            if !is_valid_quakeml_event_type(event_type) {
                return Err(EventIpcError::bad_request(format!(
                    "unsupported QuakeML event_type '{event_type}'"
                )));
            }
        }
        Ok(())
    }

    /// Return `true` if `event` satisfies all active predicates in this subscription filter.
    pub fn matches(&self, event: &EventRecord) -> bool {
        if !self.catalogs.is_empty()
            && !self
                .catalogs
                .iter()
                .any(|c| c.eq_ignore_ascii_case(&event.catalog))
        {
            return false;
        }
        if !self.contributors.is_empty()
            && !self
                .contributors
                .iter()
                .any(|c| c.eq_ignore_ascii_case(&event.contributor))
        {
            return false;
        }
        if !self.event_types.is_empty() {
            let (include_null, expanded) = expand_event_types(&self.event_types);
            let event_type = event
                .event_type
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let matched = match event_type {
                None => include_null,
                Some(et) => expanded.iter().any(|name| name.eq_ignore_ascii_case(et)),
            };
            if !matched {
                return false;
            }
        }
        if let Some(min_mag) = self.min_magnitude {
            let Some(val) = event.primary_magnitude_value().filter(|v| v.is_finite()) else {
                return false;
            };
            if val < min_mag {
                return false;
            }
        }
        if let Some(geo) = &self.geo {
            let Some(origin) = event.preferred_origin() else {
                return false;
            };
            if !geo.contains(origin.latitude, origin.longitude) {
                return false;
            }
        }
        true
    }
}

/// RPC requests sent to an `event-store` provider over `TOPIC_EVENT`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum EventStoreRequest {
    /// Query stored events matching [`EventQuery`].
    Query(EventQuery),
    /// List distinct available catalog names.
    ListCatalogs,
    /// List distinct available contributor names.
    ListContributors,
    /// Idempotently upsert events keyed by `public_id`.
    UpsertEvents {
        /// Event records to store.
        events: Vec<EventRecord>,
    },
    /// Open a pub/sub stream subscription matching `filter`.
    Subscribe {
        /// Notification filter.
        filter: EventSubscriptionFilter,
    },
    /// Cancel a previously opened subscription.
    Unsubscribe {
        /// Subscription identifier returned by [`EventStoreResponse::Subscribed`].
        subscription_id: String,
    },
}

/// RPC responses returned by an `event-store` provider over `TOPIC_EVENT`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum EventStoreResponse {
    /// Matching events returned by [`EventStoreRequest::Query`].
    Events {
        /// Returned events.
        events: Vec<EventRecord>,
        /// Optional total matching count before pagination.
        #[serde(default)]
        total_count: Option<u64>,
        /// Whether results were capped before returning all matches.
        #[serde(default)]
        truncated: bool,
    },
    /// Distinct catalog names.
    Catalogs {
        /// Catalog identifiers.
        catalogs: Vec<String>,
    },
    /// Distinct contributor names.
    Contributors {
        /// Contributor identifiers.
        contributors: Vec<String>,
    },
    /// Confirmation for [`EventStoreRequest::UpsertEvents`].
    Upserted {
        /// Number of events upserted.
        count: usize,
    },
    /// Confirmation for [`EventStoreRequest::Subscribe`].
    Subscribed {
        /// Assigned subscription identifier.
        subscription_id: String,
    },
    /// Confirmation for [`EventStoreRequest::Unsubscribe`].
    Unsubscribed,
    /// Structured error response (also accompanied by `FLAG_ERROR` on the wire).
    Error(EventIpcError),
}

/// Asynchronous notifications pushed over a subscribed `TOPIC_EVENT` stream.
// Keep EventRecord unboxed to match the documented EventBusNotification contract.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum EventBusNotification {
    /// An event was created or updated.
    EventUpserted {
        /// Monotonic stream sequence number.
        seq: u64,
        /// Server emission timestamp in UTC nanoseconds.
        timestamp_ns: i64,
        /// Upserted event payload.
        event: EventRecord,
    },
    /// An event was deleted or retracted.
    EventDeleted {
        /// Monotonic stream sequence number.
        seq: u64,
        /// Server emission timestamp in UTC nanoseconds.
        timestamp_ns: i64,
        /// Deleted event `publicID`.
        public_id: String,
    },
    /// Stream keepalive notification.
    Heartbeat {
        /// Server emission timestamp in UTC nanoseconds.
        timestamp_ns: i64,
    },
}

/// Page of events returned by [`EventStoreHandler::query_events`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct EventQueryPage {
    /// Matching event records.
    pub events: Vec<EventRecord>,
    /// Optional total matching count before pagination.
    pub total_count: Option<u64>,
    /// Whether results were truncated by server limits.
    pub truncated: bool,
}

/// Synchronous server-side handler trait for `event-store` IPC providers.
pub trait EventStoreHandler: Send {
    /// Execute a validated [`EventQuery`].
    fn query_events(&mut self, query: EventQuery) -> Result<EventQueryPage, EventIpcError>;

    /// Return distinct catalog names.
    fn list_catalogs(&mut self) -> Result<Vec<String>, EventIpcError>;

    /// Return distinct contributor names.
    fn list_contributors(&mut self) -> Result<Vec<String>, EventIpcError>;

    /// Upsert validated event records and return the upserted count.
    fn upsert_events(&mut self, events: Vec<EventRecord>) -> Result<usize, EventIpcError>;

    /// Register a new event stream subscription.
    fn subscribe(&mut self, _filter: EventSubscriptionFilter) -> Result<String, EventIpcError> {
        Err(EventIpcError::unavailable(
            "event subscriptions are not supported",
        ))
    }

    /// Remove an existing event stream subscription.
    fn unsubscribe(&mut self, _subscription_id: &str) -> Result<(), EventIpcError> {
        Err(EventIpcError::unavailable(
            "event subscriptions are not supported",
        ))
    }
}

/// Validate `request`, invoke `handler`, and translate errors into [`EventStoreResponse::Error`].
pub fn dispatch_event_request<H: EventStoreHandler + ?Sized>(
    handler: &mut H,
    request: EventStoreRequest,
) -> EventStoreResponse {
    match dispatch_inner(handler, request) {
        Ok(resp) => resp,
        Err(err) => EventStoreResponse::Error(err),
    }
}

fn dispatch_inner<H: EventStoreHandler + ?Sized>(
    handler: &mut H,
    request: EventStoreRequest,
) -> Result<EventStoreResponse, EventIpcError> {
    match request {
        EventStoreRequest::Query(query) => {
            query.validate()?;
            let page = handler.query_events(query)?;
            Ok(EventStoreResponse::Events {
                events: page.events,
                total_count: page.total_count,
                truncated: page.truncated,
            })
        }
        EventStoreRequest::ListCatalogs => {
            let catalogs = handler.list_catalogs()?;
            Ok(EventStoreResponse::Catalogs { catalogs })
        }
        EventStoreRequest::ListContributors => {
            let contributors = handler.list_contributors()?;
            Ok(EventStoreResponse::Contributors { contributors })
        }
        EventStoreRequest::UpsertEvents { events } => {
            for event in &events {
                event.validate()?;
            }
            let count = handler.upsert_events(events)?;
            Ok(EventStoreResponse::Upserted { count })
        }
        EventStoreRequest::Subscribe { filter } => {
            filter.validate()?;
            let subscription_id = handler.subscribe(filter)?;
            Ok(EventStoreResponse::Subscribed { subscription_id })
        }
        EventStoreRequest::Unsubscribe { subscription_id } => {
            if subscription_id.trim().is_empty() {
                return Err(EventIpcError::bad_request(
                    "subscription_id must not be empty",
                ));
            }
            handler.unsubscribe(&subscription_id)?;
            Ok(EventStoreResponse::Unsubscribed)
        }
    }
}

fn decode_error_payload(payload: &[u8]) -> EventIpcError {
    if let Ok(EventStoreResponse::Error(err)) =
        serde_json::from_slice::<EventStoreResponse>(payload)
    {
        return err;
    }
    if let Ok(err) = serde_json::from_slice::<EventIpcError>(payload) {
        return err;
    }
    let text = String::from_utf8_lossy(payload).trim().to_string();
    if text.is_empty() {
        EventIpcError::internal("remote event error")
    } else {
        EventIpcError::internal(text)
    }
}

/// Send an [`EventIpcError`] over `TOPIC_EVENT` with `FLAG_JSON | FLAG_ERROR`.
pub fn send_event_error<S: Read + Write>(
    conn: &mut FrameConn<S>,
    err: &EventIpcError,
) -> Result<(), PluginSdkError> {
    let payload =
        serde_json::to_vec(&EventStoreResponse::Error(err.clone())).map_err(IpcError::from)?;
    conn.send_frame(&Frame {
        topic_id: TOPIC_EVENT,
        flags: FLAG_JSON | FLAG_ERROR,
        payload,
    })?;
    Ok(())
}

/// Send an [`EventStoreResponse`] over `TOPIC_EVENT`, setting `FLAG_ERROR` for `Error` variants.
pub fn send_event_response<S: Read + Write>(
    conn: &mut FrameConn<S>,
    response: &EventStoreResponse,
) -> Result<(), PluginSdkError> {
    match response {
        EventStoreResponse::Error(err) => send_event_error(conn, err),
        other => match conn.send_json(TOPIC_EVENT, other) {
            // Report instead of dying: the frame was never written, so the connection is intact.
            Err(IpcError::FrameTooLarge { size, .. }) => send_event_error(
                conn,
                &EventIpcError::limit_exceeded(format!(
                    "response of {size} bytes exceeds 16 MiB; add limit or narrow the query"
                )),
            ),
            other => Ok(other?),
        },
    }
}

fn decode_event_frame<T: serde::de::DeserializeOwned>(
    frame: Frame,
    kind: &str,
) -> Result<T, PluginSdkError> {
    if frame.topic_id != TOPIC_EVENT {
        return Err(PluginSdkError::Protocol(format!(
            "expected event topic {TOPIC_EVENT}, got {}",
            frame.topic_id
        )));
    }
    if (frame.flags & FLAG_ERROR) != 0 {
        return Err(PluginSdkError::Event(decode_error_payload(&frame.payload)));
    }
    if (frame.flags & FLAG_JSON) == 0 {
        return Err(PluginSdkError::Protocol(format!(
            "event {kind} frame missing FLAG_JSON"
        )));
    }
    Ok(serde_json::from_slice(&frame.payload).map_err(IpcError::from)?)
}

/// Send an [`EventStoreRequest`] over `conn` on `TOPIC_EVENT` and decode the response.
///
/// Remote `FLAG_ERROR` frames and `EventStoreResponse::Error` payloads are surfaced as
/// `Err(PluginSdkError::Event(_))`.
pub fn send_event_request<S: Read + Write>(
    conn: &mut FrameConn<S>,
    request: &EventStoreRequest,
) -> Result<EventStoreResponse, PluginSdkError> {
    conn.send_json(TOPIC_EVENT, request)?;
    let frame = conn.recv_frame()?;
    let response: EventStoreResponse = decode_event_frame(frame, "response")?;
    if let EventStoreResponse::Error(err) = response {
        return Err(PluginSdkError::Event(err));
    }
    Ok(response)
}

/// Connect to a UDS `event-store` socket, send one [`EventStoreRequest`], and return the response.
pub fn send_event_request_uds(
    socket_path: &Path,
    client_name: &str,
    request: &EventStoreRequest,
) -> Result<EventStoreResponse, PluginSdkError> {
    let (mut conn, _peer) = connect_uds(socket_path, &Handshake::new(client_name))?;
    let _ = conn
        .get_ref()
        .set_read_timeout(Some(DEFAULT_EVENT_RPC_TIMEOUT));
    let _ = conn
        .get_ref()
        .set_write_timeout(Some(DEFAULT_EVENT_RPC_TIMEOUT));
    send_event_request(&mut conn, request)
}

/// Send an [`EventBusNotification`] over `TOPIC_EVENT`.
pub fn send_event_notification<S: Read + Write>(
    conn: &mut FrameConn<S>,
    notification: &EventBusNotification,
) -> Result<(), PluginSdkError> {
    match conn.send_json(TOPIC_EVENT, notification) {
        Err(IpcError::FrameTooLarge { size, .. }) => {
            let err = EventIpcError::limit_exceeded(format!(
                "notification of {size} bytes exceeds 16 MiB and was not delivered"
            ));
            send_event_error(conn, &err)?;
            Err(PluginSdkError::Event(err))
        }
        other => Ok(other?),
    }
}

/// Receive the next [`EventBusNotification`] over `TOPIC_EVENT`, returning `Ok(None)` on clean EOF.
pub fn recv_event_notification<S: Read + Write>(
    conn: &mut FrameConn<S>,
) -> Result<Option<EventBusNotification>, PluginSdkError> {
    let Some(frame) = conn.try_recv_frame()? else {
        return Ok(None);
    };
    decode_event_frame(frame, "notification").map(Some)
}

pub(crate) fn handle_event_frame<S: Read + Write, H: EventStoreHandler + ?Sized>(
    conn: &mut FrameConn<S>,
    frame: Frame,
    handler: &mut H,
) -> Result<(), PluginSdkError> {
    if frame.topic_id != TOPIC_EVENT {
        send_event_error(
            conn,
            &EventIpcError::bad_request(format!(
                "expected event topic {TOPIC_EVENT}, got {}",
                frame.topic_id
            )),
        )?;
        return Ok(());
    }
    if (frame.flags & FLAG_JSON) == 0 {
        send_event_error(
            conn,
            &EventIpcError::bad_request("event request frame missing FLAG_JSON"),
        )?;
        return Ok(());
    }
    let request: EventStoreRequest = match serde_json::from_slice(&frame.payload) {
        Ok(req) => req,
        Err(err) => {
            send_event_error(
                conn,
                &EventIpcError::bad_request(format!("invalid event request JSON: {err}")),
            )?;
            return Ok(());
        }
    };
    let response = dispatch_event_request(handler, request);
    send_event_response(conn, &response)?;
    Ok(())
}

fn handle_one_event_frame<S: Read + Write, H: EventStoreHandler + ?Sized>(
    conn: &mut FrameConn<S>,
    handler: &mut H,
) -> Result<bool, PluginSdkError> {
    let Some(frame) = conn.try_recv_frame()? else {
        return Ok(false);
    };
    handle_event_frame(conn, frame, handler)?;
    Ok(true)
}

/// Serve a single `TOPIC_EVENT` request on `conn` (no-op on clean EOF).
pub fn handle_event_connection<S: Read + Write, H: EventStoreHandler + ?Sized>(
    conn: &mut FrameConn<S>,
    handler: &mut H,
) -> Result<(), PluginSdkError> {
    let _ = handle_one_event_frame(conn, handler)?;
    Ok(())
}

/// Serve `TOPIC_EVENT` requests on `conn` until the peer closes cleanly on a frame boundary.
pub fn serve_event_connection<S: Read + Write, H: EventStoreHandler + ?Sized>(
    conn: &mut FrameConn<S>,
    handler: &mut H,
) -> Result<(), PluginSdkError> {
    while handle_one_event_frame(conn, handler)? {}
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_origin(
        id: &str,
        time_ns: i64,
        lat: f64,
        lon: f64,
        is_preferred: bool,
    ) -> OriginRecord {
        OriginRecord {
            public_id: id.to_string(),
            time_ns,
            latitude: lat,
            longitude: lon,
            depth_km: Some(10.0),
            author: None,
            agency_id: None,
            evaluation_mode: None,
            evaluation_status: None,
            horizontal_uncertainty_km: None,
            depth_uncertainty_km: None,
            time_uncertainty_s: None,
            used_phase_count: None,
            used_station_count: None,
            standard_error: None,
            azimuthal_gap: None,
            minimum_distance_deg: None,
            is_preferred,
        }
    }

    fn sample_magnitude(id: &str, value: f64, is_preferred: bool) -> MagnitudeRecord {
        MagnitudeRecord {
            public_id: id.to_string(),
            origin_id: None,
            mag_type: "Mw".to_string(),
            value,
            uncertainty: None,
            station_count: None,
            author: String::new(),
            is_preferred,
        }
    }

    fn sample_event(id: &str, time_ns: i64, mag: Option<f64>) -> EventRecord {
        EventRecord {
            public_id: id.to_string(),
            preferred_origin_id: Some("orig-1".to_string()),
            preferred_magnitude_id: mag.map(|_| "mag-1".to_string()),
            preferred_focal_mechanism_id: None,
            catalog: "NEIC".to_string(),
            contributor: "USGS".to_string(),
            event_type: Some("earthquake".to_string()),
            author: "analyst".to_string(),
            region_name: "Pacific".to_string(),
            updated_ns: time_ns + 1_000,
            origins: vec![sample_origin("orig-1", time_ns, 10.0, 175.0, true)],
            magnitudes: mag
                .map(|v| vec![sample_magnitude("mag-1", v, true)])
                .unwrap_or_default(),
            arrivals: Vec::new(),
            quakeml_event_xml: None,
        }
    }

    #[test]
    fn query_validate_enforces_event_ids_exclusion_and_bounds() {
        let valid_by_id = EventQuery {
            event_ids: vec!["ev-1".to_string()],
            include_all_origins: true,
            include_all_magnitudes: true,
            include_arrivals: true,
            max_results: Some(10),
            ..Default::default()
        };
        assert!(valid_by_id.validate().is_ok());

        let empty_id = EventQuery {
            event_ids: vec!["  ".to_string()],
            ..Default::default()
        };
        assert_eq!(
            empty_id.validate().expect_err("empty event_id").code,
            EventErrorCode::BadRequest
        );

        let excluded_variants = [
            EventQuery {
                event_ids: vec!["ev-1".to_string()],
                start_time_ns: Some(1),
                ..Default::default()
            },
            EventQuery {
                event_ids: vec!["ev-1".to_string()],
                offset: 1,
                ..Default::default()
            },
            EventQuery {
                event_ids: vec!["ev-1".to_string()],
                order_by: EventOrderBy::MagnitudeDesc,
                ..Default::default()
            },
            EventQuery {
                event_ids: vec!["ev-1".to_string()],
                catalogs: vec!["NEIC".to_string()],
                ..Default::default()
            },
            EventQuery {
                event_ids: vec!["ev-1".to_string()],
                limit: Some(5),
                ..Default::default()
            },
        ];
        for q in excluded_variants {
            assert_eq!(
                q.validate().expect_err("event_ids exclusion").code,
                EventErrorCode::BadRequest
            );
        }

        // Negative depths and magnitudes are valid when ordered.
        let neg_depth_mag = EventQuery {
            min_depth_km: Some(-2.5),
            max_depth_km: Some(10.0),
            min_magnitude: Some(-1.5),
            max_magnitude: Some(4.0),
            ..Default::default()
        };
        assert!(neg_depth_mag.validate().is_ok());

        let inverted_depth = EventQuery {
            min_depth_km: Some(20.0),
            max_depth_km: Some(10.0),
            ..Default::default()
        };
        assert_eq!(
            inverted_depth.validate().expect_err("inverted depth").code,
            EventErrorCode::BadRequest
        );

        let nan_mag = EventQuery {
            min_magnitude: Some(f64::NAN),
            ..Default::default()
        };
        assert_eq!(
            nan_mag.validate().expect_err("NaN magnitude").code,
            EventErrorCode::BadRequest
        );

        let zero_limit = EventQuery {
            limit: Some(0),
            ..Default::default()
        };
        assert_eq!(
            zero_limit.validate().expect_err("zero limit").code,
            EventErrorCode::BadRequest
        );

        let over_cap = EventQuery {
            limit: Some(501),
            max_results: Some(500),
            ..Default::default()
        };
        assert_eq!(
            over_cap.validate().expect_err("limit > max_results").code,
            EventErrorCode::LimitExceeded
        );

        let bad_event_type = EventQuery {
            event_types: vec!["bogus type".to_string()],
            ..Default::default()
        };
        assert_eq!(
            bad_event_type.validate().expect_err("bad event type").code,
            EventErrorCode::BadRequest
        );

        let blank_mag_type = EventQuery {
            magnitude_type: Some("  ".to_string()),
            ..Default::default()
        };
        assert_eq!(
            blank_mag_type
                .validate()
                .expect_err("whitespace-only magnitude_type")
                .code,
            EventErrorCode::BadRequest
        );
    }

    #[test]
    fn geo_filters_handle_antimeridian_haversine_and_validation() {
        let wrap_box = EventGeoFilter::BBox {
            min_lat: Some(-30.0),
            max_lat: Some(30.0),
            min_lon: Some(170.0),
            max_lon: Some(-170.0),
        };
        assert!(wrap_box.validate().is_ok());
        assert!(wrap_box.crosses_antimeridian());
        assert!(wrap_box.contains(0.0, 175.0));
        assert!(wrap_box.contains(0.0, -175.0));
        assert!(!wrap_box.contains(0.0, 0.0));
        assert!(!wrap_box.contains(45.0, 175.0));

        let empty_box = EventGeoFilter::BBox {
            min_lat: None,
            max_lat: None,
            min_lon: None,
            max_lon: None,
        };
        assert_eq!(
            empty_box.validate().expect_err("all-None bbox").code,
            EventErrorCode::BadRequest
        );

        assert!((haversine_distance_deg(0.0, 0.0, 0.0, 0.0) - 0.0).abs() < 1e-12);
        assert!((haversine_distance_deg(0.0, 0.0, 0.0, 180.0) - 180.0).abs() < 1e-9);
        assert!((haversine_distance_deg(90.0, 0.0, -90.0, 0.0) - 180.0).abs() < 1e-9);

        let radial = EventGeoFilter::Radial {
            lat: 0.0,
            lon: 179.0,
            min_radius: Some(1.0),
            max_radius: Some(5.0),
        };
        assert!(radial.validate().is_ok());
        assert!(radial.contains(0.0, -179.0));
        assert!(!radial.contains(0.0, 179.5));
        assert!(radial.outer_bbox().is_some());

        let missing_radii = EventGeoFilter::Radial {
            lat: 0.0,
            lon: 0.0,
            min_radius: None,
            max_radius: None,
        };
        assert_eq!(
            missing_radii.validate().expect_err("no radius").code,
            EventErrorCode::BadRequest
        );
    }

    #[test]
    fn sort_events_places_null_and_nan_magnitudes_last_with_ns_tie_break() {
        let mut events = vec![
            sample_event("ev-null", 300, None),
            sample_event("ev-nan", 400, Some(f64::NAN)),
            sample_event("ev-b", 100, Some(5.2)),
            sample_event("ev-a", 200, Some(5.2)),
            sample_event("ev-c", 200, Some(5.2)),
        ];

        sort_events(&mut events, EventOrderBy::MagnitudeDesc);
        let ids: Vec<&str> = events.iter().map(|e| e.public_id.as_str()).collect();
        assert_eq!(ids, vec!["ev-a", "ev-c", "ev-b", "ev-nan", "ev-null"]);

        sort_events(&mut events, EventOrderBy::TimeAsc);
        let time_asc_ids: Vec<&str> = events.iter().map(|e| e.public_id.as_str()).collect();
        assert_eq!(
            time_asc_ids,
            vec!["ev-b", "ev-a", "ev-c", "ev-null", "ev-nan"]
        );
    }

    #[test]
    fn subscription_filter_and_json_tags_roundtrip() {
        let filter = EventSubscriptionFilter {
            catalogs: vec!["neic".to_string()],
            contributors: vec!["usgs".to_string()],
            event_types: vec!["earthquake".to_string()],
            min_magnitude: Some(4.5),
            geo: Some(EventGeoFilter::BBox {
                min_lat: Some(0.0),
                max_lat: Some(20.0),
                min_lon: Some(170.0),
                max_lon: Some(-170.0),
            }),
            include_arrivals: false,
        };
        assert!(filter.validate().is_ok());

        let ev_match = sample_event("ev-1", 100, Some(5.0));
        assert!(filter.matches(&ev_match));
        let ev_small = sample_event("ev-2", 100, Some(4.0));
        assert!(!filter.matches(&ev_small));

        let bbox_json = serde_json::to_value(EventGeoFilter::BBox {
            min_lat: Some(1.0),
            max_lat: Some(2.0),
            min_lon: None,
            max_lon: None,
        })
        .expect("serialize bbox");
        assert_eq!(bbox_json["op"], "bbox");

        let req = EventStoreRequest::Query(EventQuery {
            event_ids: vec!["ev-1".to_string()],
            ..Default::default()
        });
        let req_json = serde_json::to_value(&req).expect("serialize query");
        assert_eq!(req_json["op"], "query");

        let err_resp = EventStoreResponse::Error(EventIpcError::limit_exceeded("too many"));
        let err_json = serde_json::to_value(&err_resp).expect("serialize error");
        assert_eq!(err_json["op"], "error");
        assert_eq!(err_json["code"], "limit_exceeded");

        let unknown_filter = EventSubscriptionFilter {
            event_types: vec!["unknown".to_string()],
            ..Default::default()
        };
        let mut ev_literal_unknown = sample_event("ev-u1", 100, Some(3.0));
        ev_literal_unknown.event_type = Some("unknown".to_string());
        assert!(unknown_filter.matches(&ev_literal_unknown));

        let mut ev_upper_unknown = sample_event("ev-u2", 100, Some(3.0));
        ev_upper_unknown.event_type = Some("Unknown".to_string());
        assert!(unknown_filter.matches(&ev_upper_unknown));

        let mut ev_null_type = sample_event("ev-u3", 100, Some(3.0));
        ev_null_type.event_type = None;
        assert!(unknown_filter.matches(&ev_null_type));

        let mut ev_blank_type = sample_event("ev-u4", 100, Some(3.0));
        ev_blank_type.event_type = Some("  ".to_string());
        assert!(unknown_filter.matches(&ev_blank_type));

        assert!(!unknown_filter.matches(&ev_match));
    }

    #[test]
    fn toml_discovery_parsers_handle_multiline_comments_inline_tables_and_errors() {
        let enabled = parse_enabled_plugins_toml(
            r#"
            # enabled plugins list
            [other_section]
            plugins = ["ignored"]
            "#,
        )
        .expect("empty top-level enabled");
        assert!(enabled.is_empty());

        let enabled_multi = parse_enabled_plugins_toml(
            r#"
            # leading comment
            plugins = [
                # inline comment
                "bus-a", # trailing comment
                'bus#b',
            ]
            "#,
        )
        .expect("multiline enabled");
        assert_eq!(
            enabled_multi,
            BTreeSet::from(["bus-a".to_string(), "bus#b".to_string()])
        );

        let installed = parse_installed_registry_toml(
            r#"
            # inline table array variant
            plugins = [
                { name = "bus-inline", version = "1.0.0", ipc_proto = "1.0", provides = ["event-store", "broker"] },
                { name = "other", provides = ["fdsnws"] }
            ]
            "#,
        )
        .expect("inline table installed");
        assert_eq!(installed.len(), 2);
        assert_eq!(installed[0].name, "bus-inline");
        assert_eq!(
            installed[0].provides,
            vec!["event-store".to_string(), "broker".to_string()]
        );

        let installed_sections = parse_installed_registry_toml(
            r#"
            [[plugins]]
            name = "bus-sec" # comment
            version = "0.3.0"
            ipc_proto = "1.0"
            provides = [
                "event-store",
            ]
            extra_list = [1, 2, 3]

            [metadata]
            name = "must-not-overwrite"
            "#,
        )
        .expect("section installed");
        assert_eq!(installed_sections.len(), 1);
        assert_eq!(installed_sections[0].name, "bus-sec");
        assert_eq!(
            installed_sections[0].provides,
            vec!["event-store".to_string()]
        );

        let manifest = parse_plugin_manifest_toml(
            r#"
            name = "bus-manifest"
            version = "0.5.0"
            ipc_proto = "1.0"
            provides = [
                "waveform-shm", # keep comment handling accurate
                "event-store",
            ]
            [dependencies]
            name = "ignored-in-subsection"
            "#,
        )
        .expect("plugin manifest");
        assert_eq!(manifest.name, "bus-manifest");
        assert_eq!(
            manifest.provides,
            vec!["waveform-shm".to_string(), "event-store".to_string()]
        );

        assert!(parse_enabled_plugins_toml("plugins = [\"unclosed\"").is_err());
        assert!(parse_installed_registry_toml("[[plugins]\nname = \"bad\"").is_err());
        assert!(parse_plugin_manifest_toml("name \"missing-equals\"").is_err());
        assert!(parse_plugin_manifest_toml("provides = \"not-an-array\"").is_err());
    }

    #[test]
    fn discovery_parses_seedcrust_real_plugin_manifests() {
        // Verbatim copies of seedcrust's shipped plugin.toml files.
        let cases = [
            (
                include_str!("../tests/fixtures/seedcrust/seedcrust/plugin.toml"),
                "seedcrust",
                vec!["seedlink-server", "waveform-shm"],
            ),
            (
                include_str!("../tests/fixtures/seedcrust/crustarc/plugin.toml"),
                "crustarc",
                vec![],
            ),
            (
                include_str!("../tests/fixtures/seedcrust/crust-fdsnws/plugin.toml"),
                "crust-fdsnws",
                vec!["fdsnws"],
            ),
            (
                include_str!("../tests/fixtures/seedcrust/crust-watcher/plugin.toml"),
                "crust-watcher",
                vec![],
            ),
        ];
        for (raw, name, provides) in cases {
            let m = parse_plugin_manifest_toml(raw).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(m.name, name);
            assert_eq!(m.version, "0.1.2");
            assert_eq!(m.ipc_proto, "1.0");
            assert_eq!(m.provides, provides, "{name}");
        }
    }

    #[test]
    fn discovery_rejects_wrong_value_types() {
        assert!(parse_enabled_plugins_toml("plugins = \"str\"").is_err());
        assert!(parse_enabled_plugins_toml("plugins = [1]").is_err());
        assert!(parse_plugin_manifest_toml("name = 42").is_err());
        assert!(parse_plugin_manifest_toml("provides = \"x\"").is_err());
        assert!(parse_installed_registry_toml("plugins = [{ name = 1 }]").is_err());
        // The old scanner kept the last duplicate key; TOML says it is an error.
        assert!(parse_plugin_manifest_toml("name = \"a\"\nname = \"b\"").is_err());
    }

    #[test]
    fn toml_discovery_supports_multiline_strings_unicode_escapes_and_quoted_headers() {
        let manifest = parse_plugin_manifest_toml(
            "name = \"bus\\u002d1\"\n\
             version = \"0.1.0\\U000003A9\"\n\
             ipc_proto = \"1.0\"\n\
             description = \"\"\"\n\
             line1\n\
             line2 \"quoted\" and \"\"double\"\"\n\
             trimmed \\\n\
                 joined\n\
             trailing quotes \"\"\"\"\"\n\
             notes = '''\r\n\
             raw \\n \\u002d ''apostrophe''\r\n\
             keep''''\n\
             provides = [\"event-store\"]\n\
             [\"weird]section\"]\n\
             name = \"ignored-subtable\"\n\
             [plugins.\"nested]key\"]\n\
             a.\"b]c\" = '''inline\nliteral'''\n",
        )
        .expect("multiline and quoted headers");
        assert_eq!(manifest.name, "bus-1");
        assert_eq!(manifest.version, "0.1.0\u{03A9}");
        assert_eq!(manifest.provides, vec!["event-store".to_string()]);

        let installed_quoted = parse_installed_registry_toml(
            r#"
            [["plugins"]]
            name = "bus\u002dquoted"
            provides = ['''event-store''']
            [['other]array']]
            name = "ignored"
            "#,
        )
        .expect("quoted [[plugins]] header");
        assert_eq!(installed_quoted.len(), 1);
        assert_eq!(installed_quoted[0].name, "bus-quoted");
        assert_eq!(
            installed_quoted[0].provides,
            vec!["event-store".to_string()]
        );

        assert!(parse_plugin_manifest_toml("name = \"bad\\uD800\"").is_err());
        assert!(parse_plugin_manifest_toml("name = \"bad\\uZZZZ\"").is_err());
        assert!(parse_plugin_manifest_toml("name = \"bad\\q\"").is_err());
        assert!(parse_plugin_manifest_toml("description = \"\"\"too many\"\"\"\"\"\"").is_err());
        assert!(parse_plugin_manifest_toml("description = '''too many''''''").is_err());
        assert!(parse_plugin_manifest_toml("\"\"\"multiline\"\"\" = \"bad\"").is_err());

        let bom_manifest = parse_plugin_manifest_toml(
            "\u{feff}name = \"bom-plugin\"\nprovides = [\"event-store\"]\n",
        )
        .expect("UTF-8 BOM manifest");
        assert_eq!(bom_manifest.name, "bom-plugin");
        assert_eq!(bom_manifest.provides, vec!["event-store".to_string()]);
    }
}

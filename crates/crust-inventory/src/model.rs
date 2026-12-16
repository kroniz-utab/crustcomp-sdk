use std::collections::{BTreeMap, HashMap};

use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use serde::{Deserialize, Serialize};

/// Current binary schema version stored in `var/cache/inventory.rkyv`.
pub const INVENTORY_SCHEMA_VERSION: u32 = 1;

/// Canonical compiled Inventory snapshot across all configured networks and stations.
#[derive(
    Debug, Clone, PartialEq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct InventorySnapshot {
    /// Cache schema version for compatibility verification on mmap open.
    pub schema_version: u32,
    /// Inventory source identifier (e.g. `"files"`).
    pub source: String,
    /// Networks included in this snapshot.
    pub networks: Vec<Network>,
}

impl InventorySnapshot {
    /// Create an empty snapshot with the current schema version.
    pub fn empty(source: impl Into<String>) -> Self {
        Self {
            schema_version: INVENTORY_SCHEMA_VERSION,
            source: source.into(),
            networks: Vec::new(),
        }
    }

    /// Merge another snapshot's networks, stations, and channels into `self`.
    ///
    /// Builds a throwaway lookup index per call; the directory merge reuses one across files.
    pub fn merge_from(&mut self, other: InventorySnapshot) {
        MergeIndex::build(self).merge(self, other);
    }

    /// Deterministically sort networks, stations, and channels for reproducible builds and parity.
    pub fn normalize(&mut self) {
        let mut by_code: BTreeMap<String, Network> = BTreeMap::new();
        for net in self.networks.drain(..) {
            match by_code.get_mut(&net.code) {
                Some(existing) => {
                    if existing.description.is_none() {
                        existing.description = net.description;
                    }
                    if existing.start.is_none() {
                        existing.start = net.start;
                    }
                    if existing.end.is_none() {
                        existing.end = net.end;
                    }
                    merge_stations(&mut existing.stations, net.stations);
                }
                None => {
                    by_code.insert(net.code.clone(), net);
                }
            }
        }

        let mut networks: Vec<Network> = by_code.into_values().collect();
        for net in &mut networks {
            net.stations.sort_by(|a, b| {
                (&a.network, &a.code, &a.start).cmp(&(&b.network, &b.code, &b.start))
            });
            for sta in &mut net.stations {
                sta.channels.sort_by(|a, b| {
                    (&a.location, &a.code, &a.start).cmp(&(&b.location, &b.code, &b.start))
                });
            }
        }
        self.networks = networks;
    }
}

fn merge_station_into(existing: &mut Station, sta: Station) {
    if existing.site_name.is_empty() && !sta.site_name.is_empty() {
        existing.site_name = sta.site_name;
    }
    if existing.end.is_none() {
        existing.end = sta.end;
    }
    // shortcut: linear channel dedup, fine while a station has few channel epochs.
    for ch in sta.channels {
        if !existing
            .channels
            .iter()
            .any(|c| c.location == ch.location && c.code == ch.code && c.start == ch.start)
        {
            existing.channels.push(ch);
        }
    }
}

fn merge_stations(target: &mut Vec<Station>, incoming: Vec<Station>) {
    for sta in incoming {
        if let Some(existing) = target
            .iter_mut()
            .find(|s| s.network == sta.network && s.code == sta.code && s.start == sta.start)
        {
            merge_station_into(existing, sta);
        } else {
            target.push(sta);
        }
    }
}

type StationKey = (usize, String, String, Option<String>);

/// Position index over one snapshot so repeated merges avoid a linear scan per network/station.
/// First-seen wins on duplicate keys, matching the linear `find` it replaces. Only valid while the
/// snapshot is mutated through [`MergeIndex::merge`].
#[derive(Default)]
pub(crate) struct MergeIndex {
    nets: HashMap<String, usize>,
    stas: HashMap<StationKey, usize>,
}

impl MergeIndex {
    pub(crate) fn build(snapshot: &InventorySnapshot) -> Self {
        let mut index = Self::default();
        for (i, net) in snapshot.networks.iter().enumerate() {
            index.add_network(i, net);
        }
        index
    }

    fn add_network(&mut self, i: usize, net: &Network) {
        self.nets.entry(net.code.clone()).or_insert(i);
        for (j, sta) in net.stations.iter().enumerate() {
            self.stas
                .entry((i, sta.network.clone(), sta.code.clone(), sta.start.clone()))
                .or_insert(j);
        }
    }

    pub(crate) fn merge(&mut self, into: &mut InventorySnapshot, other: InventorySnapshot) {
        for incoming_net in other.networks {
            let Some(&i) = self.nets.get(&incoming_net.code) else {
                self.add_network(into.networks.len(), &incoming_net);
                into.networks.push(incoming_net);
                continue;
            };
            let existing_net = &mut into.networks[i];
            if existing_net.description.is_none() {
                existing_net.description = incoming_net.description;
            }
            if existing_net.start.is_none() {
                existing_net.start = incoming_net.start;
            }
            if existing_net.end.is_none() {
                existing_net.end = incoming_net.end;
            }
            for sta in incoming_net.stations {
                let key = (i, sta.network.clone(), sta.code.clone(), sta.start.clone());
                match self.stas.get(&key) {
                    Some(&j) => merge_station_into(&mut existing_net.stations[j], sta),
                    None => {
                        self.stas.insert(key, existing_net.stations.len());
                        existing_net.stations.push(sta);
                    }
                }
            }
        }
    }
}

/// Canonical seismic network metadata.
#[derive(
    Debug, Clone, PartialEq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct Network {
    /// FDSN/SEED network code (e.g. `"IU"`).
    pub code: String,
    /// Optional human-readable network description.
    pub description: Option<String>,
    /// Optional ISO-8601 epoch start timestamp.
    pub start: Option<String>,
    /// Optional ISO-8601 epoch end timestamp.
    pub end: Option<String>,
    /// Stations belonging to this network.
    pub stations: Vec<Station>,
}

/// Canonical seismic station metadata.
#[derive(
    Debug, Clone, PartialEq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct Station {
    /// Parent network code (e.g. `"IU"`).
    pub network: String,
    /// Station code (e.g. `"ANMO"`).
    pub code: String,
    /// Station latitude in decimal degrees.
    pub latitude: f64,
    /// Station longitude in decimal degrees.
    pub longitude: f64,
    /// Station elevation in meters.
    pub elevation: f64,
    /// Station site name or geographic description.
    pub site_name: String,
    /// Optional ISO-8601 epoch start timestamp.
    pub start: Option<String>,
    /// Optional ISO-8601 epoch end timestamp.
    pub end: Option<String>,
    /// Channels belonging to this station.
    pub channels: Vec<Channel>,
}

/// Canonical seismic channel metadata.
#[derive(
    Debug, Clone, PartialEq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct Channel {
    /// SEED location code (e.g. `"00"`, or `""`).
    pub location: String,
    /// SEED channel code (e.g. `"BHZ"`).
    pub code: String,
    /// Channel latitude in decimal degrees.
    pub latitude: f64,
    /// Channel longitude in decimal degrees.
    pub longitude: f64,
    /// Channel elevation in meters.
    pub elevation: f64,
    /// Local burial depth in meters.
    pub depth: f64,
    /// Sensor orientation azimuth in degrees clockwise from North.
    pub azimuth: f64,
    /// Sensor dip in degrees from horizontal (-90.0 = vertical up).
    pub dip: f64,
    /// Nominal sample rate in Hz.
    pub sample_rate: f64,
    /// Sensor model/description text.
    pub sensor_description: String,
    /// Overall sensitivity or primary stage gain.
    pub stage_gain: f64,
    /// Physical units of the input signal (e.g. `"M/S"`).
    pub gain_units: String,
    /// Optional ISO-8601 epoch start timestamp.
    pub start: Option<String>,
    /// Optional ISO-8601 epoch end timestamp.
    pub end: Option<String>,
}

/// Zero-copy borrowed view of a [`Network`] backed by either `MmapInventory` or `DirectInventory`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct NetworkView<'a> {
    pub code: &'a str,
    pub description: Option<&'a str>,
    pub start: Option<&'a str>,
    pub end: Option<&'a str>,
    pub stations: Vec<StationView<'a>>,
}

/// Zero-copy borrowed view of a [`Station`] backed by either `MmapInventory` or `DirectInventory`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct StationView<'a> {
    pub network: &'a str,
    pub code: &'a str,
    pub latitude: f64,
    pub longitude: f64,
    pub elevation: f64,
    pub site_name: &'a str,
    pub start: Option<&'a str>,
    pub end: Option<&'a str>,
    pub channels: Vec<ChannelView<'a>>,
}

/// Zero-copy borrowed view of a [`Channel`] backed by either `MmapInventory` or `DirectInventory`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ChannelView<'a> {
    pub location: &'a str,
    pub code: &'a str,
    pub latitude: f64,
    pub longitude: f64,
    pub elevation: f64,
    pub depth: f64,
    pub azimuth: f64,
    pub dip: f64,
    pub sample_rate: f64,
    pub sensor_description: &'a str,
    pub stage_gain: f64,
    pub gain_units: &'a str,
    pub start: Option<&'a str>,
    pub end: Option<&'a str>,
}

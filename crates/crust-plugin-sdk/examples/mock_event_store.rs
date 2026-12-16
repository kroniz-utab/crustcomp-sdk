use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use crust_plugin_sdk::{
    ArrivalRecord, EventErrorCode, EventIpcError, EventQuery, EventQueryPage, EventRecord,
    EventStoreHandler, EventSubscriptionFilter, MagnitudeRecord, OriginRecord, PluginContext,
    PluginHooks, PluginRuntime, ResponseInventoryReader, expand_event_types, log_structured,
    sort_events,
};

struct MockHooks;

impl PluginHooks for MockHooks {
    fn on_reload(&mut self, ctx: &PluginContext) -> Result<(), String> {
        let resp_count = match ctx.open_response_inventory() {
            Ok(Some(inv)) => inv.station_count().to_string(),
            Ok(None) => "absent".to_string(),
            Err(err) => return Err(err.to_string()),
        };
        log_structured(
            "INFO",
            ctx.plugin_name(),
            &format!("reloaded mock-event-store (responses={resp_count})"),
        );
        Ok(())
    }
}

struct MockEventStore {
    events: BTreeMap<String, EventRecord>,
    subscriptions: BTreeMap<String, EventSubscriptionFilter>,
    next_sub_id: u64,
}

impl MockEventStore {
    fn seeded() -> Self {
        let mut store = Self {
            events: BTreeMap::new(),
            subscriptions: BTreeMap::new(),
            next_sub_id: 1,
        };
        for ev in canonical_seed_events() {
            store.events.insert(ev.public_id.clone(), ev);
        }
        store
    }
}

fn origin(
    id: &str,
    time_ns: i64,
    lat: f64,
    lon: f64,
    depth_km: Option<f64>,
    is_preferred: bool,
) -> OriginRecord {
    OriginRecord {
        public_id: id.to_string(),
        time_ns,
        latitude: lat,
        longitude: lon,
        depth_km,
        author: Some("CrustComP".to_string()),
        agency_id: Some("NEIC".to_string()),
        evaluation_mode: Some("manual".to_string()),
        evaluation_status: Some("reviewed".to_string()),
        horizontal_uncertainty_km: Some(1.2),
        depth_uncertainty_km: Some(2.0),
        time_uncertainty_s: Some(0.25),
        used_phase_count: Some(16),
        used_station_count: Some(12),
        standard_error: Some(0.15),
        azimuthal_gap: Some(62.0),
        minimum_distance_deg: Some(0.4),
        is_preferred,
    }
}

fn mag(
    id: &str,
    origin_id: &str,
    mag_type: &str,
    value: f64,
    is_preferred: bool,
) -> MagnitudeRecord {
    MagnitudeRecord {
        public_id: id.to_string(),
        origin_id: Some(origin_id.to_string()),
        mag_type: mag_type.to_string(),
        value,
        uncertainty: Some(0.1),
        station_count: Some(10),
        author: "NEIC".to_string(),
        is_preferred,
    }
}

fn arrival(id: &str, origin_id: &str, phase: &str, time_ns: i64) -> ArrivalRecord {
    ArrivalRecord {
        public_id: id.to_string(),
        origin_id: origin_id.to_string(),
        pick_id: Some(format!("{id}-pick")),
        network: "IU".to_string(),
        station: "ANMO".to_string(),
        location: "00".to_string(),
        channel: "BHZ".to_string(),
        phase: phase.to_string(),
        time_ns: Some(time_ns),
        azimuth: Some(45.0),
        distance_deg: Some(3.2),
        time_residual_s: Some(-0.08),
        time_weight: Some(1.0),
        takeoff_angle_deg: Some(52.0),
    }
}

fn canonical_seed_events() -> Vec<EventRecord> {
    vec![
        EventRecord {
            public_id: "ev-pref".to_string(),
            preferred_origin_id: Some("ev-pref-org-1".to_string()),
            preferred_magnitude_id: Some("ev-pref-mag-1".to_string()),
            preferred_focal_mechanism_id: None,
            catalog: "NEIC".to_string(),
            contributor: "US".to_string(),
            event_type: Some("earthquake".to_string()),
            author: "USGS".to_string(),
            region_name: "New Mexico".to_string(),
            updated_ns: 1_700_000_500_000_000_000,
            origins: vec![
                origin(
                    "ev-pref-org-2",
                    1_700_000_499_000_000_000,
                    34.90,
                    -106.40,
                    Some(10.0),
                    false,
                ),
                origin(
                    "ev-pref-org-1",
                    1_700_000_500_000_000_000,
                    34.95,
                    -106.46,
                    Some(12.345),
                    true,
                ),
            ],
            magnitudes: vec![
                mag("ev-pref-mag-1", "ev-pref-org-1", "ML", 4.1, true),
                mag("ev-pref-mag-2", "ev-pref-org-1", "Mw", 5.6, false),
            ],
            arrivals: vec![
                arrival(
                    "ev-pref-arr-1",
                    "ev-pref-org-1",
                    "Pn",
                    1_700_000_510_000_000_000,
                ),
                arrival(
                    "ev-pref-arr-2",
                    "ev-pref-org-1",
                    "Sn",
                    1_700_000_520_000_000_000,
                ),
                arrival(
                    "ev-pref-arr-3",
                    "ev-pref-org-1",
                    "Pg",
                    1_700_000_512_000_000_000,
                ),
                arrival(
                    "ev-pref-arr-4",
                    "ev-pref-org-1",
                    "Sg",
                    1_700_000_524_000_000_000,
                ),
            ],
            quakeml_event_xml: Some("<event publicID=\"smi:org/ev/ev-pref\"/>".to_string()),
        },
        EventRecord {
            public_id: "ev-antimeridian-e".to_string(),
            preferred_origin_id: Some("ev-ae-org-1".to_string()),
            preferred_magnitude_id: Some("ev-ae-mag-1".to_string()),
            preferred_focal_mechanism_id: None,
            catalog: "ISC".to_string(),
            contributor: "ISC".to_string(),
            event_type: Some("earthquake".to_string()),
            author: "ISC".to_string(),
            region_name: "Fiji Region".to_string(),
            updated_ns: 1_700_000_000_000_000_000,
            origins: vec![origin(
                "ev-ae-org-1",
                1_700_000_000_000_000_000,
                -18.5,
                179.8,
                Some(35.0),
                true,
            )],
            magnitudes: vec![mag("ev-ae-mag-1", "ev-ae-org-1", "Mw", 6.1, true)],
            arrivals: Vec::new(),
            quakeml_event_xml: None,
        },
        EventRecord {
            public_id: "ev-antimeridian-w".to_string(),
            preferred_origin_id: Some("ev-aw-org-1".to_string()),
            preferred_magnitude_id: Some("ev-aw-mag-1".to_string()),
            preferred_focal_mechanism_id: None,
            catalog: "ISC".to_string(),
            contributor: "ISC".to_string(),
            event_type: Some("earthquake".to_string()),
            author: "ISC".to_string(),
            region_name: "Tonga".to_string(),
            updated_ns: 1_700_000_100_000_000_000,
            origins: vec![origin(
                "ev-aw-org-1",
                1_700_000_100_000_000_000,
                -18.2,
                -179.7,
                Some(10.0),
                true,
            )],
            magnitudes: vec![mag("ev-aw-mag-1", "ev-aw-org-1", "Mb", 4.9, true)],
            arrivals: Vec::new(),
            quakeml_event_xml: None,
        },
        EventRecord {
            public_id: "ev-polar".to_string(),
            preferred_origin_id: Some("ev-pol-org-1".to_string()),
            preferred_magnitude_id: Some("ev-pol-mag-1".to_string()),
            preferred_focal_mechanism_id: None,
            catalog: "NEIC".to_string(),
            contributor: "US".to_string(),
            event_type: Some("earthquake".to_string()),
            author: "USGS".to_string(),
            region_name: "Arctic".to_string(),
            updated_ns: 1_700_000_200_000_000_000,
            origins: vec![origin(
                "ev-pol-org-1",
                1_700_000_200_000_000_000,
                89.5,
                -45.0,
                Some(5.0),
                true,
            )],
            magnitudes: vec![mag("ev-pol-mag-1", "ev-pol-org-1", "ML", 4.2, true)],
            arrivals: Vec::new(),
            quakeml_event_xml: None,
        },
        EventRecord {
            public_id: "ev-null-mag".to_string(),
            preferred_origin_id: Some("ev-nm-org-1".to_string()),
            preferred_magnitude_id: None,
            preferred_focal_mechanism_id: None,
            catalog: "NEIC".to_string(),
            contributor: "US".to_string(),
            event_type: Some("unknown".to_string()),
            author: "USGS".to_string(),
            region_name: "Atlantic".to_string(),
            updated_ns: 1_700_000_999_000_000_000,
            origins: vec![origin(
                "ev-nm-org-1",
                1_700_000_999_000_000_000,
                0.0,
                0.0,
                None,
                true,
            )],
            magnitudes: Vec::new(),
            arrivals: Vec::new(),
            quakeml_event_xml: None,
        },
        EventRecord {
            public_id: "ev-tie-a".to_string(),
            preferred_origin_id: Some("ev-ta-org-1".to_string()),
            preferred_magnitude_id: Some("ev-ta-mag-1".to_string()),
            preferred_focal_mechanism_id: None,
            catalog: "NEIC".to_string(),
            contributor: "US".to_string(),
            event_type: Some("earthquake".to_string()),
            author: "USGS".to_string(),
            region_name: "Tie A".to_string(),
            updated_ns: 1_700_000_200_000_000_000,
            origins: vec![origin(
                "ev-ta-org-1",
                1_700_000_200_000_000_000,
                10.0,
                20.0,
                Some(10.0),
                true,
            )],
            magnitudes: vec![mag("ev-ta-mag-1", "ev-ta-org-1", "ML", 5.0, true)],
            arrivals: Vec::new(),
            quakeml_event_xml: None,
        },
        EventRecord {
            public_id: "ev-tie-b".to_string(),
            preferred_origin_id: Some("ev-tb-org-1".to_string()),
            preferred_magnitude_id: Some("ev-tb-mag-1".to_string()),
            preferred_focal_mechanism_id: None,
            catalog: "NEIC".to_string(),
            contributor: "US".to_string(),
            event_type: Some("earthquake".to_string()),
            author: "USGS".to_string(),
            region_name: "Tie B".to_string(),
            updated_ns: 1_700_000_200_000_000_000,
            origins: vec![origin(
                "ev-tb-org-1",
                1_700_000_200_000_000_000,
                10.0,
                20.0,
                Some(10.0),
                true,
            )],
            magnitudes: vec![mag("ev-tb-mag-1", "ev-tb-org-1", "ML", 5.0, true)],
            arrivals: Vec::new(),
            quakeml_event_xml: None,
        },
        EventRecord {
            public_id: "ev-quarry".to_string(),
            preferred_origin_id: Some("ev-q-org-1".to_string()),
            preferred_magnitude_id: Some("ev-q-mag-1".to_string()),
            preferred_focal_mechanism_id: None,
            catalog: "LOCAL".to_string(),
            contributor: "LAB".to_string(),
            event_type: Some("quarry blast".to_string()),
            author: "LAB".to_string(),
            region_name: "Utah Quarry".to_string(),
            updated_ns: 1_700_000_300_000_000_000,
            origins: vec![origin(
                "ev-q-org-1",
                1_700_000_300_000_000_000,
                40.1,
                -111.5,
                Some(0.0),
                true,
            )],
            magnitudes: vec![mag("ev-q-mag-1", "ev-q-org-1", "ML", 2.3, true)],
            arrivals: Vec::new(),
            quakeml_event_xml: None,
        },
    ]
}

fn trim_record_for_query(ev: &mut EventRecord, query: &EventQuery) {
    if !query.include_all_origins && ev.origins.len() > 1 {
        if let Some(pos) = ev.origins.iter().position(|o| {
            o.is_preferred || ev.preferred_origin_id.as_deref() == Some(o.public_id.as_str())
        }) {
            let pref = ev.origins.remove(pos);
            ev.origins = vec![pref];
        } else {
            ev.origins.truncate(1);
        }
    }
    if !query.include_all_magnitudes && ev.magnitudes.len() > 1 {
        if let Some(pos) = ev.magnitudes.iter().position(|m| {
            m.is_preferred || ev.preferred_magnitude_id.as_deref() == Some(m.public_id.as_str())
        }) {
            let pref = ev.magnitudes.remove(pos);
            ev.magnitudes = vec![pref];
        } else {
            ev.magnitudes.truncate(1);
        }
    }
    if !query.include_arrivals {
        ev.arrivals.clear();
    }
}

fn matches_query(ev: &EventRecord, query: &EventQuery) -> bool {
    if !query.catalogs.is_empty()
        && !query
            .catalogs
            .iter()
            .any(|c| c.eq_ignore_ascii_case(&ev.catalog))
    {
        return false;
    }
    if !query.contributors.is_empty()
        && !query
            .contributors
            .iter()
            .any(|c| c.eq_ignore_ascii_case(&ev.contributor))
    {
        return false;
    }
    if let Some(ua) = query.updated_after_ns
        && ev.updated_ns <= ua
    {
        return false;
    }
    if !query.event_types.is_empty() {
        let (include_null, expanded) = expand_event_types(&query.event_types);
        let et = ev
            .event_type
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let ok = match et {
            None => include_null,
            Some(v) => expanded.iter().any(|name| name.eq_ignore_ascii_case(v)),
        };
        if !ok {
            return false;
        }
    }
    let pref_origin = ev.preferred_origin();
    if query.start_time_ns.is_some()
        || query.end_time_ns.is_some()
        || query.geo.is_some()
        || query.min_depth_km.is_some()
        || query.max_depth_km.is_some()
    {
        let Some(org) = pref_origin else {
            return false;
        };
        if let Some(start) = query.start_time_ns
            && org.time_ns < start
        {
            return false;
        }
        if let Some(end) = query.end_time_ns
            && org.time_ns > end
        {
            return false;
        }
        if let Some(geo) = &query.geo
            && !geo.contains(org.latitude, org.longitude)
        {
            return false;
        }
        if query.min_depth_km.is_some() || query.max_depth_km.is_some() {
            let Some(d) = org.depth_km else {
                return false;
            };
            if let Some(min_d) = query.min_depth_km
                && d < min_d
            {
                return false;
            }
            if let Some(max_d) = query.max_depth_km
                && d > max_d
            {
                return false;
            }
        }
    }
    if let Some(mag_type) = &query.magnitude_type {
        let target = mag_type.trim();
        let matched = ev.magnitudes.iter().any(|m| {
            m.mag_type.eq_ignore_ascii_case(target)
                && query.min_magnitude.is_none_or(|min_m| m.value >= min_m)
                && query.max_magnitude.is_none_or(|max_m| m.value <= max_m)
        });
        if !matched {
            return false;
        }
    } else if query.min_magnitude.is_some() || query.max_magnitude.is_some() {
        let Some(val) = ev.primary_magnitude_value().filter(|v| v.is_finite()) else {
            return false;
        };
        if let Some(min_m) = query.min_magnitude
            && val < min_m
        {
            return false;
        }
        if let Some(max_m) = query.max_magnitude
            && val > max_m
        {
            return false;
        }
    }
    true
}

impl EventStoreHandler for MockEventStore {
    fn query_events(&mut self, query: EventQuery) -> Result<EventQueryPage, EventIpcError> {
        let mut matched: Vec<EventRecord> = if !query.event_ids.is_empty() {
            query
                .event_ids
                .iter()
                .filter_map(|id| self.events.get(id).cloned())
                .collect()
        } else {
            self.events
                .values()
                .filter(|ev| matches_query(ev, &query))
                .cloned()
                .collect()
        };

        sort_events(&mut matched, query.order_by);
        let total = matched.len();
        let start = usize::try_from(query.offset).unwrap_or(usize::MAX);
        let mut page = if start >= total {
            Vec::new()
        } else {
            matched.split_off(start)
        };

        let cap = match (query.limit, query.max_results) {
            (Some(lim), Some(max_r)) => {
                if lim > max_r as u64 {
                    return Err(EventIpcError::new(
                        EventErrorCode::LimitExceeded,
                        format!("limit {lim} exceeds max_results {max_r}"),
                    ));
                }
                Some(usize::try_from(lim).unwrap_or(usize::MAX).min(max_r))
            }
            (Some(lim), None) => Some(usize::try_from(lim).unwrap_or(usize::MAX)),
            (None, Some(max_r)) => Some(max_r),
            (None, None) => None,
        };

        let mut truncated = false;
        if let Some(cap) = cap
            && page.len() > cap
        {
            page.truncate(cap);
            truncated = true;
        }

        for ev in &mut page {
            trim_record_for_query(ev, &query);
        }

        Ok(EventQueryPage {
            events: page,
            total_count: Some(total as u64),
            truncated,
        })
    }

    fn list_catalogs(&mut self) -> Result<Vec<String>, EventIpcError> {
        let set: BTreeSet<String> = self
            .events
            .values()
            .map(|e| e.catalog.trim().to_string())
            .filter(|c| !c.is_empty())
            .collect();
        Ok(set.into_iter().collect())
    }

    fn list_contributors(&mut self) -> Result<Vec<String>, EventIpcError> {
        let set: BTreeSet<String> = self
            .events
            .values()
            .map(|e| e.contributor.trim().to_string())
            .filter(|c| !c.is_empty())
            .collect();
        Ok(set.into_iter().collect())
    }

    fn upsert_events(&mut self, events: Vec<EventRecord>) -> Result<usize, EventIpcError> {
        let count = events.len();
        for ev in events {
            self.events.insert(ev.public_id.clone(), ev);
        }
        Ok(count)
    }

    fn subscribe(&mut self, filter: EventSubscriptionFilter) -> Result<String, EventIpcError> {
        let id = format!("sub-{}", self.next_sub_id);
        self.next_sub_id += 1;
        self.subscriptions.insert(id.clone(), filter);
        Ok(id)
    }

    fn unsubscribe(&mut self, subscription_id: &str) -> Result<(), EventIpcError> {
        self.subscriptions.remove(subscription_id);
        Ok(())
    }
}

fn infer_plugin_name() -> Option<String> {
    if let Ok(name) = std::env::var("CRUSTCOMP_PLUGIN_NAME")
        && !name.is_empty()
    {
        return Some(name);
    }
    if let Some(arg) = std::env::args().nth(1)
        && !arg.is_empty()
    {
        return Some(arg);
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| p.file_stem().map(|s| s.to_string_lossy().into_owned()))
}

fn run() -> Result<(), String> {
    let plugin_name =
        infer_plugin_name().ok_or_else(|| "cannot determine plugin name".to_string())?;
    let ctx = PluginContext::load(&plugin_name).map_err(|e| e.to_string())?;

    if let Some(marker) = ctx
        .config()
        .as_value()
        .get("crash_once_marker")
        .and_then(|v| v.as_str())
    {
        let marker_path = Path::new(marker);
        if marker_path.exists() {
            let _ = fs::remove_file(marker_path);
            log_structured("ERROR", &plugin_name, "simulated crash marker triggered");
            std::process::exit(1);
        }
    }

    if let Some(startup_log) = ctx
        .config()
        .as_value()
        .get("startup_log")
        .and_then(|v| v.as_str())
        && let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(startup_log)
    {
        let _ = writeln!(file, "{plugin_name}");
    }

    let mut runtime = PluginRuntime::with_hooks(ctx, Box::new(MockHooks))
        .map_err(|e| e.to_string())?
        .with_event_handler(Box::new(MockEventStore::seeded()));
    runtime.run().map_err(|e| e.to_string())?;
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

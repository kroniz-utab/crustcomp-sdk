use std::fs;
use std::io::Read;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use crust_config::{CrustRoot, init_root};
use crust_inventory::{
    InventoryError, RESPONSE_CACHE_FILE_NAME, RESPONSE_INVENTORY_SCHEMA_VERSION, ResponseFilter,
    RestrictedStatus, sync_inventory, sync_response_inventory,
};
use crust_plugin_sdk::{
    ControlRequest, MmapResponseInventory, PluginContext, PluginHooks, PluginRuntime,
    PluginSdkError, PluginShutdownHandle, ResponseInventoryReader, ScopeFilter, ScopeProvider,
    ScopedStation, send_control_request,
};
use tempfile::TempDir;

#[derive(Default)]
struct HookRecorder {
    reloads: Vec<(String, usize)>,
    fail_reload: Option<String>,
    fail_assign: Option<String>,
    fail_unassign: Option<String>,
    fail_scope: Option<String>,
    assigned_calls: Vec<(u64, Vec<String>)>,
    unassigned_calls: Vec<(u64, Vec<String>)>,
    scope_calls: Vec<Vec<String>>,
}

struct RecordingHooks {
    state: Arc<Mutex<HookRecorder>>,
}

impl PluginHooks for RecordingHooks {
    fn on_reload(&mut self, ctx: &PluginContext) -> Result<(), String> {
        let mut guard = self.state.lock().map_err(|e| e.to_string())?;
        if let Some(err) = &guard.fail_reload {
            return Err(err.clone());
        }
        let setting = ctx
            .config()
            .as_value()
            .get("setting")
            .and_then(|v| v.as_str())
            .unwrap_or("unset")
            .to_string();
        guard
            .reloads
            .push((setting, ctx.inventory_stats().stations));
        Ok(())
    }

    fn on_assign_stations(&mut self, generation: u64, stations: &[String]) -> Result<(), String> {
        let mut guard = self.state.lock().map_err(|e| e.to_string())?;
        if let Some(err) = &guard.fail_assign {
            return Err(err.clone());
        }
        guard.assigned_calls.push((generation, stations.to_vec()));
        Ok(())
    }

    fn on_unassign_stations(&mut self, generation: u64, stations: &[String]) -> Result<(), String> {
        let mut guard = self.state.lock().map_err(|e| e.to_string())?;
        if let Some(err) = &guard.fail_unassign {
            return Err(err.clone());
        }
        guard.unassigned_calls.push((generation, stations.to_vec()));
        Ok(())
    }

    fn on_scope_filter(&mut self, rules: &[String]) -> Result<(), String> {
        let mut guard = self.state.lock().map_err(|e| e.to_string())?;
        if let Some(err) = &guard.fail_scope {
            return Err(err.clone());
        }
        guard.scope_calls.push(rules.to_vec());
        Ok(())
    }
}

struct CustomGeOnlyScopeProvider;

impl ScopeProvider for CustomGeOnlyScopeProvider {
    fn validate_rules(&self, rules: &[String]) -> Result<(), String> {
        for rule in rules {
            if rule == "custom:ge-only" {
                continue;
            }
            ScopeFilter.validate_rules(std::slice::from_ref(rule))?;
        }
        Ok(())
    }

    fn allows(&self, rules: &[String], station: &ScopedStation<'_>) -> bool {
        if rules.is_empty() {
            return true;
        }
        rules.iter().any(|rule| {
            if rule == "custom:ge-only" {
                station.network == "GE"
            } else {
                ScopeFilter.allows(std::slice::from_ref(rule), station)
            }
        })
    }
}

fn write_station_xml(root: &CrustRoot, filename: &str, net: &str, sta: &str) {
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<FDSNStationXML xmlns="http://www.fdsn.org/xml/station/1" schemaVersion="1.1">
  <Source>TEST</Source>
  <Created>2026-01-01T00:00:00Z</Created>
  <Network code="{net}">
    <Station code="{sta}">
      <Latitude>10.0</Latitude>
      <Longitude>20.0</Longitude>
      <Elevation>100.0</Elevation>
    </Station>
  </Network>
</FDSNStationXML>"#
    );
    fs::write(root.inventory_dir().join(filename), xml).expect("write stationxml");
}

#[test]
fn reload_remaps_inventory_reloads_config_and_preserves_state_and_pid() {
    let dir = TempDir::new().expect("tempdir");
    let root = CrustRoot::from_path(dir.path()).expect("root");
    init_root(&root).expect("init root");
    fs::write(root.plugin_override_path("demo"), "setting = \"v1\"\n").expect("write v1 config");
    write_station_xml(&root, "anmo.xml", "IU", "ANMO");
    sync_inventory(&root).expect("initial sync");

    let ctx = PluginContext::load_with_root(root.clone(), "demo").expect("load ctx");
    let sock_path = ctx.socket_path();
    let recorder = Arc::new(Mutex::new(HookRecorder::default()));
    let mut runtime = PluginRuntime::with_hooks(
        ctx,
        Box::new(RecordingHooks {
            state: Arc::clone(&recorder),
        }),
    )
    .expect("runtime");
    runtime.bind().expect("bind");

    let root_for_client = root.clone();
    let rec_for_client = Arc::clone(&recorder);
    let client = thread::spawn(move || {
        let initial =
            send_control_request(&sock_path, "cli", &ControlRequest::Status).expect("status");
        assert!(initial.ok);
        assert_eq!(initial.inventory.stations, 1);

        let assign = send_control_request(
            &sock_path,
            "cli",
            &ControlRequest::AssignStations {
                generation: 4,
                stations: vec!["IU.ANMO".to_string()],
            },
        )
        .expect("assign");
        assert!(assign.ok);

        let scope = send_control_request(
            &sock_path,
            "cli",
            &ControlRequest::SetScope {
                rules: vec!["net:IU".to_string(), "tag:mediterranean".to_string()],
            },
        )
        .expect("scope");
        assert!(scope.ok);

        fs::write(
            root_for_client.plugin_override_path("demo"),
            "setting = \"v2\"\n",
        )
        .expect("write v2 config");
        fs::write(
            root_for_client.stations_dir().join("GE_APE.toml"),
            "tags = [\"mediterranean\"]\n",
        )
        .expect("write station binding");
        write_station_xml(&root_for_client, "ape.xml", "GE", "APE");
        sync_inventory(&root_for_client).expect("second sync");

        let reloaded =
            send_control_request(&sock_path, "cli", &ControlRequest::Reload).expect("reload");
        assert!(reloaded.ok);
        assert_eq!(reloaded.status, "reloaded");
        assert_eq!(reloaded.pid, initial.pid);
        assert_eq!(reloaded.inventory.stations, 2);
        assert_eq!(reloaded.fencing_generation, 4);
        assert_eq!(reloaded.assigned_stations, vec!["IU.ANMO".to_string()]);
        assert_eq!(
            reloaded.scope_rules,
            vec!["net:IU".to_string(), "tag:mediterranean".to_string()]
        );
        assert_eq!(reloaded.visible_stations, vec!["IU.ANMO".to_string()]);

        {
            let mut g = rec_for_client.lock().expect("lock");
            assert_eq!(g.reloads, vec![("v2".to_string(), 2)]);
            g.fail_reload = Some("bad config semantics".to_string());
        }

        // Write v3 config, a new station binding, and a 3rd station before failing reload.
        fs::write(
            root_for_client.plugin_override_path("demo"),
            "setting = \"v3\"\n",
        )
        .expect("write v3 config");
        fs::write(
            root_for_client.stations_dir().join("II_ALE.toml"),
            "tags = [\"mediterranean\"]\n",
        )
        .expect("write II.ALE binding");
        write_station_xml(&root_for_client, "ale.xml", "II", "ALE");
        sync_inventory(&root_for_client).expect("third sync");

        let failed_reload = send_control_request(&sock_path, "cli", &ControlRequest::Reload)
            .expect("failed reload");
        assert!(!failed_reload.ok);
        assert_eq!(failed_reload.status, "reload_failed");
        assert!(
            failed_reload
                .message
                .as_deref()
                .unwrap_or("")
                .contains("bad config semantics")
        );
        // Prior active inventory, tags, and visible stations must remain intact on failed on_reload.
        assert_eq!(failed_reload.inventory.stations, 2);
        assert_eq!(failed_reload.visible_stations, vec!["IU.ANMO".to_string()]);

        let status_after_fail =
            send_control_request(&sock_path, "cli", &ControlRequest::Status).expect("status");
        assert!(status_after_fail.ok);
        assert_eq!(status_after_fail.inventory.stations, 2);
        assert_eq!(
            status_after_fail.visible_stations,
            vec!["IU.ANMO".to_string()]
        );

        let _ = send_control_request(&sock_path, "cli", &ControlRequest::Shutdown);
    });

    while runtime.step_once().expect("step") {}
    client.join().expect("client");
    // Prior active context config and tags were never mutated by failed reload.
    assert_eq!(
        runtime
            .context()
            .config()
            .as_value()
            .get("setting")
            .and_then(|v| v.as_str()),
        Some("v2")
    );
    assert_eq!(runtime.context().inventory_stats().stations, 2);
    assert!(
        runtime
            .context()
            .cached_station_tags("II", "ALE")
            .is_empty()
    );
}

#[test]
fn fenced_assign_and_unassign_enforce_strict_monotonic_generation_and_atomicity() {
    let dir = TempDir::new().expect("tempdir");
    let root = CrustRoot::from_path(dir.path()).expect("root");
    init_root(&root).expect("init root");
    write_station_xml(&root, "anmo.xml", "IU", "ANMO");
    write_station_xml(&root, "ape.xml", "GE", "APE");
    write_station_xml(&root, "ale.xml", "II", "ALE");
    sync_inventory(&root).expect("sync");

    let ctx = PluginContext::load_with_root(root, "demo").expect("load ctx");
    let sock_path = ctx.socket_path();
    let recorder = Arc::new(Mutex::new(HookRecorder::default()));
    let mut runtime = PluginRuntime::with_hooks(
        ctx,
        Box::new(RecordingHooks {
            state: Arc::clone(&recorder),
        }),
    )
    .expect("runtime");
    runtime.bind().expect("bind");

    let rec_for_client = Arc::clone(&recorder);
    let client = thread::spawn(move || {
        // Generation 0 is rejected (strictly > current 0 required)
        let gen0 = send_control_request(
            &sock_path,
            "coord",
            &ControlRequest::AssignStations {
                generation: 0,
                stations: vec!["IU.ANMO".to_string()],
            },
        )
        .expect("gen0");
        assert!(!gen0.ok);
        assert_eq!(gen0.status, "stale_generation");
        assert_eq!(gen0.fencing_generation, 0);
        assert!(gen0.assigned_stations.is_empty());

        // Invalid NET.STA is rejected atomically
        let invalid = send_control_request(
            &sock_path,
            "coord",
            &ControlRequest::AssignStations {
                generation: 1,
                stations: vec!["IUANMO".to_string()],
            },
        )
        .expect("invalid");
        assert!(!invalid.ok);
        assert_eq!(invalid.fencing_generation, 0);
        assert!(invalid.assigned_stations.is_empty());

        // Generation 2 succeeds (canonical BTreeSet order, deduplicated)
        let gen2 = send_control_request(
            &sock_path,
            "coord",
            &ControlRequest::AssignStations {
                generation: 2,
                stations: vec![
                    "IU.ANMO".to_string(),
                    "GE.APE".to_string(),
                    "IU.ANMO".to_string(),
                ],
            },
        )
        .expect("gen2");
        assert!(gen2.ok);
        assert_eq!(gen2.fencing_generation, 2);
        assert_eq!(
            gen2.assigned_stations,
            vec!["GE.APE".to_string(), "IU.ANMO".to_string()]
        );

        // Duplicate generation 2 is rejected
        let dup = send_control_request(
            &sock_path,
            "coord",
            &ControlRequest::AssignStations {
                generation: 2,
                stations: vec!["II.ALE".to_string()],
            },
        )
        .expect("dup");
        assert!(!dup.ok);
        assert_eq!(dup.status, "stale_generation");
        assert_eq!(dup.fencing_generation, 2);
        assert_eq!(
            dup.assigned_stations,
            vec!["GE.APE".to_string(), "IU.ANMO".to_string()]
        );

        // Stale and duplicate UnassignStations are rejected
        let stale_unassign = send_control_request(
            &sock_path,
            "coord",
            &ControlRequest::UnassignStations {
                generation: 1,
                stations: vec!["IU.ANMO".to_string()],
            },
        )
        .expect("stale unassign");
        assert!(!stale_unassign.ok);
        assert_eq!(stale_unassign.status, "stale_generation");
        assert_eq!(stale_unassign.fencing_generation, 2);

        let dup_unassign = send_control_request(
            &sock_path,
            "coord",
            &ControlRequest::UnassignStations {
                generation: 2,
                stations: vec!["IU.ANMO".to_string()],
            },
        )
        .expect("dup unassign");
        assert!(!dup_unassign.ok);
        assert_eq!(dup_unassign.status, "stale_generation");

        // Hook failure must not advance fencing_generation or mutate assigned_stations
        {
            let mut g = rec_for_client.lock().expect("lock");
            g.fail_unassign = Some("driver busy".to_string());
        }
        let hook_err = send_control_request(
            &sock_path,
            "coord",
            &ControlRequest::UnassignStations {
                generation: 3,
                stations: vec!["IU.ANMO".to_string()],
            },
        )
        .expect("hook err");
        assert!(!hook_err.ok);
        assert_eq!(hook_err.fencing_generation, 2);
        assert_eq!(
            hook_err.assigned_stations,
            vec!["GE.APE".to_string(), "IU.ANMO".to_string()]
        );

        {
            let mut g = rec_for_client.lock().expect("lock");
            g.fail_unassign = None;
        }
        let ok_unassign = send_control_request(
            &sock_path,
            "coord",
            &ControlRequest::UnassignStations {
                generation: 3,
                stations: vec!["IU.ANMO".to_string()],
            },
        )
        .expect("ok unassign");
        assert!(ok_unassign.ok);
        assert_eq!(ok_unassign.status, "unassigned");
        assert_eq!(ok_unassign.fencing_generation, 3);
        assert_eq!(ok_unassign.assigned_stations, vec!["GE.APE".to_string()]);

        let _ = send_control_request(&sock_path, "coord", &ControlRequest::Shutdown);
    });

    while runtime.step_once().expect("step") {}
    client.join().expect("client");
}

#[test]
fn scope_filter_and_custom_provider_compute_visible_stations() {
    let dir = TempDir::new().expect("tempdir");
    let root = CrustRoot::from_path(dir.path()).expect("root");
    init_root(&root).expect("init root");
    write_station_xml(&root, "01_anmo.xml", "IU", "ANMO");
    write_station_xml(&root, "02_cola.xml", "IU", "COLA");
    write_station_xml(&root, "03_ape.xml", "GE", "APE");
    write_station_xml(&root, "04_ale.xml", "II", "ALE");
    sync_inventory(&root).expect("sync");

    fs::write(root.profile_path("island_profile"), "tags = [\"island\"]\n").expect("write profile");
    fs::write(
        root.stations_dir().join("GE_APE.toml"),
        "tags = [\"mediterranean\", \"island\"]\n",
    )
    .expect("write GE.APE binding");
    fs::write(
        root.stations_dir().join("IU_ANMO.toml"),
        "tags = [\"americas\"]\n",
    )
    .expect("write IU.ANMO binding");
    fs::write(
        root.stations_dir().join("II_ALE.toml"),
        "profiles = [\"island_profile\"]\n",
    )
    .expect("write II.ALE binding");

    let ctx = PluginContext::load_with_root(root.clone(), "demo").expect("load ctx");
    let sock_path = ctx.socket_path();
    let mut runtime = PluginRuntime::new(ctx).expect("runtime");
    assert_eq!(
        runtime.visible_stations(),
        vec!["GE.APE", "II.ALE", "IU.ANMO", "IU.COLA"]
    );
    runtime.bind().expect("bind");

    let client = thread::spawn(move || {
        let all = send_control_request(&sock_path, "cli", &ControlRequest::VisibleStations)
            .expect("visible all");
        assert!(all.ok);
        assert_eq!(
            all.visible_stations,
            vec!["GE.APE", "II.ALE", "IU.ANMO", "IU.COLA"]
        );

        let by_tag = send_control_request(
            &sock_path,
            "cli",
            &ControlRequest::SetScope {
                rules: vec!["tag:island".to_string()],
            },
        )
        .expect("tag scope");
        assert!(by_tag.ok);
        assert_eq!(by_tag.visible_stations, vec!["GE.APE", "II.ALE"]);

        let by_net = send_control_request(
            &sock_path,
            "cli",
            &ControlRequest::SetScope {
                rules: vec!["net:IU".to_string()],
            },
        )
        .expect("net scope");
        assert!(by_net.ok);
        assert_eq!(by_net.visible_stations, vec!["IU.ANMO", "IU.COLA"]);

        let by_pattern = send_control_request(
            &sock_path,
            "cli",
            &ControlRequest::SetScope {
                rules: vec!["station:GE.APE".to_string(), "II.*".to_string()],
            },
        )
        .expect("pattern scope");
        assert!(by_pattern.ok);
        assert_eq!(by_pattern.visible_stations, vec!["GE.APE", "II.ALE"]);

        let bad_rule = send_control_request(
            &sock_path,
            "cli",
            &ControlRequest::SetScope {
                rules: vec!["tag:".to_string()],
            },
        )
        .expect("bad scope");
        assert!(!bad_rule.ok);
        assert_eq!(
            bad_rule.scope_rules,
            vec!["station:GE.APE".to_string(), "II.*".to_string()]
        );

        // Intersect with assigned_stations
        let assigned = send_control_request(
            &sock_path,
            "cli",
            &ControlRequest::AssignStations {
                generation: 1,
                stations: vec!["IU.ANMO".to_string(), "GE.APE".to_string()],
            },
        )
        .expect("assign");
        assert!(assigned.ok);
        assert_eq!(assigned.visible_stations, vec!["GE.APE"]);

        let cleared = send_control_request(
            &sock_path,
            "cli",
            &ControlRequest::SetScope { rules: Vec::new() },
        )
        .expect("clear scope");
        assert!(cleared.ok);
        assert_eq!(cleared.visible_stations, vec!["GE.APE", "IU.ANMO"]);

        let _ = send_control_request(&sock_path, "cli", &ControlRequest::Shutdown);
    });

    while runtime.step_once().expect("step") {}
    client.join().expect("client");

    // Verify custom ScopeProvider override
    let ctx2 = PluginContext::load_with_root(root, "demo2").expect("load ctx2");
    let sock2 = ctx2.socket_path();
    let mut runtime2 = PluginRuntime::new(ctx2)
        .expect("runtime2")
        .with_scope_provider(Box::new(CustomGeOnlyScopeProvider));
    runtime2.bind().expect("bind2");

    let client2 = thread::spawn(move || {
        let resp = send_control_request(
            &sock2,
            "cli",
            &ControlRequest::SetScope {
                rules: vec!["custom:ge-only".to_string()],
            },
        )
        .expect("custom scope");
        assert!(resp.ok);
        assert_eq!(resp.visible_stations, vec!["GE.APE"]);
        let _ = send_control_request(&sock2, "cli", &ControlRequest::Shutdown);
    });

    while runtime2.step_once().expect("step2") {}
    client2.join().expect("client2");
}

#[test]
fn draining_worker_to_zero_stations_yields_empty_visible_stations() {
    let dir = TempDir::new().expect("tempdir");
    let root = CrustRoot::from_path(dir.path()).expect("root");
    init_root(&root).expect("init root");
    write_station_xml(&root, "01_anmo.xml", "IU", "ANMO");
    write_station_xml(&root, "02_ape.xml", "GE", "APE");
    sync_inventory(&root).expect("sync");

    let ctx = PluginContext::load_with_root(root.clone(), "drain").expect("load ctx");
    let sock_path = ctx.socket_path();
    let mut runtime = PluginRuntime::new(ctx).expect("runtime");
    assert!(runtime.assigned_stations().is_none());
    assert_eq!(runtime.visible_stations(), vec!["GE.APE", "IU.ANMO"]);
    runtime.bind().expect("bind");

    let client = thread::spawn(move || {
        // Standalone mode exposes full inventory
        let initial = send_control_request(&sock_path, "coord", &ControlRequest::VisibleStations)
            .expect("initial");
        assert_eq!(initial.visible_stations, vec!["GE.APE", "IU.ANMO"]);

        // Draining via AssignStations([]) moves to Some(empty) -> zero visible stations
        let drained_assign = send_control_request(
            &sock_path,
            "coord",
            &ControlRequest::AssignStations {
                generation: 1,
                stations: Vec::new(),
            },
        )
        .expect("drain assign");
        assert!(drained_assign.ok);
        assert!(drained_assign.assigned_stations.is_empty());
        assert!(drained_assign.visible_stations.is_empty());

        // Assign one station, then drain via UnassignStations -> zero visible stations
        let assigned = send_control_request(
            &sock_path,
            "coord",
            &ControlRequest::AssignStations {
                generation: 2,
                stations: vec!["IU.ANMO".to_string()],
            },
        )
        .expect("assign");
        assert_eq!(assigned.visible_stations, vec!["IU.ANMO"]);

        let drained_unassign = send_control_request(
            &sock_path,
            "coord",
            &ControlRequest::UnassignStations {
                generation: 3,
                stations: vec!["IU.ANMO".to_string()],
            },
        )
        .expect("drain unassign");
        assert!(drained_unassign.ok);
        assert!(drained_unassign.assigned_stations.is_empty());
        assert!(drained_unassign.visible_stations.is_empty());

        let vis = send_control_request(&sock_path, "coord", &ControlRequest::VisibleStations)
            .expect("visible after drain");
        assert!(vis.visible_stations.is_empty());

        let _ = send_control_request(&sock_path, "coord", &ControlRequest::Shutdown);
    });

    while runtime.step_once().expect("step") {}
    client.join().expect("client");
    assert!(runtime.assigned_stations().is_some_and(|s| s.is_empty()));

    // Unassigning directly from standalone mode transitions None -> Some(empty), yielding 0 visible stations
    let ctx2 = PluginContext::load_with_root(root, "drain2").expect("load ctx2");
    let sock2 = ctx2.socket_path();
    let mut runtime2 = PluginRuntime::new(ctx2).expect("runtime2");
    assert!(runtime2.assigned_stations().is_none());
    runtime2.bind().expect("bind2");

    let client2 = thread::spawn(move || {
        let resp = send_control_request(
            &sock2,
            "coord",
            &ControlRequest::UnassignStations {
                generation: 1,
                stations: vec!["IU.ANMO".to_string()],
            },
        )
        .expect("unassign from standalone");
        assert!(resp.ok);
        assert!(resp.assigned_stations.is_empty());
        assert!(resp.visible_stations.is_empty());
        let _ = send_control_request(&sock2, "coord", &ControlRequest::Shutdown);
    });

    while runtime2.step_once().expect("step2") {}
    client2.join().expect("client2");
    assert!(runtime2.assigned_stations().is_some_and(|s| s.is_empty()));
}

#[test]
fn multi_epoch_stations_are_deduplicated_and_2000_station_reload_scales() {
    let dir = TempDir::new().expect("tempdir");
    let root = CrustRoot::from_path(dir.path()).expect("root");
    init_root(&root).expect("init root");

    // Multi-epoch StationXML for IU.ANMO + 2,000 total unique stations across 20 networks.
    let multi_epoch_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<FDSNStationXML xmlns="http://www.fdsn.org/xml/station/1" schemaVersion="1.1">
  <Source>TEST</Source>
  <Created>2026-01-01T00:00:00Z</Created>
  <Network code="IU">
    <Station code="ANMO" startDate="2010-01-01T00:00:00Z" endDate="2020-01-01T00:00:00Z">
      <Latitude>34.9</Latitude>
      <Longitude>-106.4</Longitude>
      <Elevation>1820.0</Elevation>
    </Station>
    <Station code="ANMO" startDate="2020-01-01T00:00:00Z">
      <Latitude>34.9</Latitude>
      <Longitude>-106.4</Longitude>
      <Elevation>1820.0</Elevation>
    </Station>
  </Network>
</FDSNStationXML>"#;
    fs::write(root.inventory_dir().join("00_multi.xml"), multi_epoch_xml).expect("write multi");

    let mut bulk_xml = String::from(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<FDSNStationXML xmlns="http://www.fdsn.org/xml/station/1" schemaVersion="1.1">
  <Source>TEST</Source>
  <Created>2026-01-01T00:00:00Z</Created>
"#,
    );
    for net_idx in 0..20 {
        let net_code = if net_idx < 10 {
            format!("N{net_idx}")
        } else {
            format!("M{}", net_idx - 10)
        };
        bulk_xml.push_str(&format!("  <Network code=\"{net_code}\">\n"));
        for sta_idx in 0..100 {
            bulk_xml.push_str(&format!(
                "    <Station code=\"S{sta_idx:03}\"><Latitude>10.0</Latitude><Longitude>20.0</Longitude><Elevation>100.0</Elevation></Station>\n"
            ));
        }
        bulk_xml.push_str("  </Network>\n");
    }
    bulk_xml.push_str("</FDSNStationXML>\n");
    fs::write(root.inventory_dir().join("01_bulk.xml"), bulk_xml).expect("write bulk");
    sync_inventory(&root).expect("sync 2k inventory");

    fs::write(
        root.profile_path("shared_coastal"),
        "tags = [\"coastal\"]\n",
    )
    .expect("write profile");
    // Bind 200 stations to the shared profile + IU.ANMO directly
    fs::write(
        root.stations_dir().join("IU_ANMO.toml"),
        "tags = [\"coastal\", \"reference\"]\n",
    )
    .expect("write IU_ANMO");
    for sta_idx in 0..100 {
        fs::write(
            root.stations_dir().join(format!("N0_S{sta_idx:03}.toml")),
            "profiles = [\"shared_coastal\"]\n",
        )
        .expect("write N0 binding");
    }

    let start = std::time::Instant::now();
    let ctx = PluginContext::load_with_root(root, "scale").expect("load 2k ctx");
    let load_elapsed = start.elapsed();
    assert_eq!(ctx.inventory_stats().stations, 2002); // 2000 bulk + 2 IU.ANMO epochs
    assert!(
        load_elapsed < std::time::Duration::from_secs(2),
        "2000-station context load took too long: {load_elapsed:?}"
    );

    let sock_path = ctx.socket_path();
    let mut runtime = PluginRuntime::new(ctx).expect("runtime");
    // Visible stations deduplicate IU.ANMO across its 2 epochs (2001 unique stations total)
    let initial_visible = runtime.visible_stations();
    assert_eq!(initial_visible.len(), 2001);
    assert_eq!(
        initial_visible
            .iter()
            .filter(|s| s.as_str() == "IU.ANMO")
            .count(),
        1
    );
    runtime.bind().expect("bind");

    let client = thread::spawn(move || {
        let reload_start = std::time::Instant::now();
        let reloaded =
            send_control_request(&sock_path, "cli", &ControlRequest::Reload).expect("reload");
        assert!(reloaded.ok);
        assert_eq!(reloaded.visible_stations.len(), 2001);
        assert!(
            reload_start.elapsed() < std::time::Duration::from_secs(2),
            "2000-station reload RPC took too long: {:?}",
            reload_start.elapsed()
        );

        let scoped = send_control_request(
            &sock_path,
            "cli",
            &ControlRequest::SetScope {
                rules: vec!["tag:coastal".to_string()],
            },
        )
        .expect("scope");
        assert!(scoped.ok);
        assert_eq!(scoped.visible_stations.len(), 101); // IU.ANMO (deduped) + 100 N0.Sxxx

        let _ = send_control_request(&sock_path, "cli", &ControlRequest::Shutdown);
    });

    while runtime.step_once().expect("step") {}
    client.join().expect("client");
}

fn write_station_xml_with_response(root: &CrustRoot, filename: &str, net: &str, sta: &str) {
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<FDSNStationXML xmlns="http://www.fdsn.org/xml/station/1" schemaVersion="1.1">
  <Source>TEST</Source>
  <Created>2026-01-01T00:00:00Z</Created>
  <Network code="{net}">
    <Station code="{sta}" restrictedStatus="closed" sourceID="FDSN:{net}_{sta}">
      <Latitude>34.94591</Latitude>
      <Longitude>-106.4572</Longitude>
      <Elevation>1820.0</Elevation>
      <Channel code="BHZ" locationCode="00" restrictedStatus="closed" sourceID="FDSN:{net}_{sta}_00_B_H_Z">
        <Latitude>34.94591</Latitude>
        <Longitude>-106.4572</Longitude>
        <Elevation>1820.0</Elevation>
        <Depth>100.0</Depth>
        <Azimuth>0.0</Azimuth>
        <Dip>-90.0</Dip>
        <SampleRate>20.0</SampleRate>
        <Response>
          <InstrumentSensitivity>
            <Value>3.31283e9</Value>
            <Frequency>0.02</Frequency>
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
              <Pole number="0"><Real>-0.01234</Real><Imaginary>0.01234</Imaginary></Pole>
            </PolesZeros>
            <StageGain><Value>1500.0</Value><Frequency>0.02</Frequency></StageGain>
          </Stage>
        </Response>
      </Channel>
    </Station>
  </Network>
</FDSNStationXML>"#
    );
    fs::write(root.inventory_dir().join(filename), xml).expect("write stationxml with response");
}

#[test]
fn open_response_inventory_returns_none_when_absent() {
    let dir = TempDir::new().expect("tempdir");
    let root = CrustRoot::from_path(dir.path()).expect("root");
    init_root(&root).expect("init root");
    write_station_xml(&root, "anmo.xml", "IU", "ANMO");
    sync_inventory(&root).expect("sync primary inventory");

    let ctx = PluginContext::load_with_root(root, "fdsnws").expect("load ctx");
    assert!(ctx.inventory().is_some());
    assert!(ctx.inventory_stats().mapped);
    assert!(
        ctx.open_response_inventory()
            .expect("open_response_inventory should succeed when absent")
            .is_none()
    );
}

#[test]
fn open_response_inventory_returns_some_with_cascades_and_refreshes_across_reload() {
    let dir = TempDir::new().expect("tempdir");
    let root = CrustRoot::from_path(dir.path()).expect("root");
    init_root(&root).expect("init root");
    write_station_xml_with_response(&root, "01_anmo.xml", "IU", "ANMO");
    sync_inventory(&root).expect("sync primary");
    sync_response_inventory(&root).expect("sync responses");

    let mut ctx = PluginContext::load_with_root(root.clone(), "fdsnws").expect("load ctx");
    let resp_inv: MmapResponseInventory = ctx
        .open_response_inventory()
        .expect("open_response_inventory")
        .expect("secondary cache present");
    assert_eq!(resp_inv.schema_version(), RESPONSE_INVENTORY_SCHEMA_VERSION);
    assert_eq!(resp_inv.station_count(), 1);

    let sta = resp_inv
        .find_station("IU", "ANMO")
        .expect("IU.ANMO present");
    assert_eq!(sta.restricted_status, RestrictedStatus::Closed);
    assert_eq!(sta.source_id.as_deref(), Some("FDSN:IU_ANMO"));
    assert_eq!(sta.channels.len(), 1);
    let ch = &sta.channels[0];
    assert_eq!(ch.restricted_status, RestrictedStatus::Closed);
    assert_eq!(ch.source_id, "FDSN:IU_ANMO_00_B_H_Z");
    let response = resp_inv
        .channel_response(ch.response_id.expect("response_id"))
        .expect("channel response");
    assert_eq!(
        response.sensitivity.as_ref().map(|s| s.frequency),
        Some(0.02)
    );
    assert_eq!(response.stages.len(), 1);
    assert!(matches!(
        response.stages[0].filter,
        Some(ResponseFilter::PolesZeros { .. })
    ));

    // Sync a new station into both caches and verify reload() surfaces it via open_response_inventory().
    write_station_xml_with_response(&root, "02_ape.xml", "GE", "APE");
    sync_inventory(&root).expect("resync primary");
    sync_response_inventory(&root).expect("resync responses");

    ctx.reload().expect("reload ctx");
    let reloaded_resp = ctx
        .open_response_inventory()
        .expect("open_response_inventory after reload")
        .expect("secondary cache present after reload");
    assert_eq!(reloaded_resp.station_count(), 2);
    assert!(reloaded_resp.find_station("GE", "APE").is_some());
}

#[test]
fn open_response_inventory_propagates_cache_validation_on_corrupt_archive() {
    let dir = TempDir::new().expect("tempdir");
    let root = CrustRoot::from_path(dir.path()).expect("root");
    init_root(&root).expect("init root");
    write_station_xml(&root, "anmo.xml", "IU", "ANMO");
    sync_inventory(&root).expect("sync primary");
    fs::write(
        root.var_cache_dir().join(RESPONSE_CACHE_FILE_NAME),
        b"corrupt-rkyv-payload",
    )
    .expect("write corrupt response cache");

    // Primary context load remains unaffected because Tier 2 is strictly opt-in.
    let ctx = PluginContext::load_with_root(root, "fdsnws").expect("load_with_root must succeed");
    assert!(ctx.inventory().is_some());

    let err = match ctx.open_response_inventory() {
        Ok(_) => panic!("corrupt response cache must fail"),
        Err(err) => err,
    };
    assert!(
        matches!(
            err,
            PluginSdkError::Inventory(InventoryError::CacheValidation { .. })
        ),
        "expected Inventory(CacheValidation), got {err:?}"
    );
}

struct ShutdownCountingHooks {
    calls: Arc<AtomicUsize>,
}

impl PluginHooks for ShutdownCountingHooks {
    fn on_shutdown(&mut self) {
        self.calls.fetch_add(1, Ordering::SeqCst);
    }
}

fn assert_shutdown_handle_traits<T: Clone + Send + Sync + std::fmt::Debug>() {}

#[test]
fn shutdown_handle_stops_background_run_and_cleans_up_socket() {
    assert_shutdown_handle_traits::<PluginShutdownHandle>();

    let dir = TempDir::new().expect("tempdir");
    let root = CrustRoot::from_path(dir.path()).expect("root");
    init_root(&root).expect("init root");

    let calls = Arc::new(AtomicUsize::new(0));
    let ctx = PluginContext::load_with_root(root, "arc").expect("load ctx");
    let sock_path = ctx.socket_path();
    let mut runtime = PluginRuntime::with_hooks(
        ctx,
        Box::new(ShutdownCountingHooks {
            calls: Arc::clone(&calls),
        }),
    )
    .expect("runtime");
    runtime.bind().expect("bind");

    let handle = runtime.shutdown_handle();
    let handle_clone = handle.clone();
    assert!(!handle.is_shutdown());
    assert!(!handle_clone.is_shutdown());

    let (done_tx, done_rx) = mpsc::channel();
    let control_handle = thread::spawn(move || {
        let res = runtime.run();
        let _ = done_tx.send(res);
    });

    assert!(sock_path.exists());
    let health = send_control_request(&sock_path, "health-probe", &ControlRequest::Health)
        .expect("health probe while running");
    assert!(health.ok);
    assert_eq!(health.status, "healthy");

    // Simulate independent worker exit without SIGTERM or UDS ControlRequest::Shutdown.
    handle.request_shutdown();
    handle_clone.request_shutdown();
    assert!(handle.is_shutdown());
    assert!(handle_clone.is_shutdown());

    let run_res = done_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("PluginRuntime::run() must exit promptly after handle.request_shutdown()");
    assert!(run_res.is_ok(), "expected Ok(()), got {run_res:?}");
    control_handle.join().expect("control thread join");

    assert!(!sock_path.exists(), "UDS socket should be removed on exit");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let after = send_control_request(&sock_path, "health-probe", &ControlRequest::Health);
    assert!(
        after.is_err(),
        "health probe must fail after runtime exits: {after:?}"
    );
}

#[test]
fn shutdown_handle_before_run_and_step_once_is_idempotent() {
    let dir = TempDir::new().expect("tempdir");
    let root = CrustRoot::from_path(dir.path()).expect("root");
    init_root(&root).expect("init root");

    // Subcase A: bind() called, then handle.request_shutdown(), then run().
    let calls_a = Arc::new(AtomicUsize::new(0));
    let ctx_a = PluginContext::load_with_root(root.clone(), "pre-a").expect("ctx a");
    let sock_a = ctx_a.socket_path();
    let mut rt_a = PluginRuntime::with_hooks(
        ctx_a,
        Box::new(ShutdownCountingHooks {
            calls: Arc::clone(&calls_a),
        }),
    )
    .expect("rt a");
    rt_a.bind().expect("bind a");
    assert!(sock_a.exists());
    let handle_a = rt_a.shutdown_handle();
    handle_a.request_shutdown();
    handle_a.request_shutdown();
    assert!(handle_a.is_shutdown());
    rt_a.run().expect("run a should return Ok(()) immediately");
    assert!(!sock_a.exists());
    assert_eq!(calls_a.load(Ordering::SeqCst), 1);
    drop(rt_a);
    assert_eq!(calls_a.load(Ordering::SeqCst), 1);

    // Subcase B: bind() NOT called, handle.request_shutdown(), then run().
    let calls_b = Arc::new(AtomicUsize::new(0));
    let ctx_b = PluginContext::load_with_root(root.clone(), "pre-b").expect("ctx b");
    let sock_b = ctx_b.socket_path();
    let mut rt_b = PluginRuntime::with_hooks(
        ctx_b,
        Box::new(ShutdownCountingHooks {
            calls: Arc::clone(&calls_b),
        }),
    )
    .expect("rt b");
    let handle_b = rt_b.shutdown_handle();
    handle_b.request_shutdown();
    assert!(handle_b.is_shutdown());
    rt_b.run().expect("run b should return Ok(()) immediately");
    assert!(!sock_b.exists());
    assert_eq!(calls_b.load(Ordering::SeqCst), 1);
    drop(rt_b);
    assert_eq!(calls_b.load(Ordering::SeqCst), 1);

    // Subcase C: bind() called, handle.request_shutdown(), then step_once().
    let calls_c = Arc::new(AtomicUsize::new(0));
    let ctx_c = PluginContext::load_with_root(root, "pre-c").expect("ctx c");
    let sock_c = ctx_c.socket_path();
    let mut rt_c = PluginRuntime::with_hooks(
        ctx_c,
        Box::new(ShutdownCountingHooks {
            calls: Arc::clone(&calls_c),
        }),
    )
    .expect("rt c");
    rt_c.bind().expect("bind c");
    assert!(sock_c.exists());
    let handle_c = rt_c.shutdown_handle();
    handle_c.request_shutdown();
    assert!(!rt_c.step_once().expect("step_once returns Ok(false)"));
    assert!(!sock_c.exists());
    assert_eq!(calls_c.load(Ordering::SeqCst), 1);
    drop(rt_c);
    assert_eq!(calls_c.load(Ordering::SeqCst), 1);
}

#[test]
fn shutdown_handle_observes_runtime_request_shutdown_and_rpc_shutdown() {
    let dir = TempDir::new().expect("tempdir");
    let root = CrustRoot::from_path(dir.path()).expect("root");
    init_root(&root).expect("init root");

    // 1) PluginRuntime::request_shutdown() flips handle.is_shutdown() and stops step_once().
    let calls_direct = Arc::new(AtomicUsize::new(0));
    let ctx_direct = PluginContext::load_with_root(root.clone(), "direct").expect("ctx direct");
    let sock_direct = ctx_direct.socket_path();
    let mut rt_direct = PluginRuntime::with_hooks(
        ctx_direct,
        Box::new(ShutdownCountingHooks {
            calls: Arc::clone(&calls_direct),
        }),
    )
    .expect("rt direct");
    rt_direct.bind().expect("bind direct");
    let handle_direct = rt_direct.shutdown_handle();
    assert!(!handle_direct.is_shutdown());
    rt_direct.request_shutdown();
    assert!(handle_direct.is_shutdown());
    assert!(!rt_direct.step_once().expect("step_once direct"));
    assert!(!sock_direct.exists());
    assert_eq!(calls_direct.load(Ordering::SeqCst), 1);

    // 2) ControlRequest::Shutdown over UDS flips handle.is_shutdown() and stops run().
    let calls_rpc = Arc::new(AtomicUsize::new(0));
    let ctx_rpc = PluginContext::load_with_root(root, "rpc").expect("ctx rpc");
    let sock_rpc = ctx_rpc.socket_path();
    let mut rt_rpc = PluginRuntime::with_hooks(
        ctx_rpc,
        Box::new(ShutdownCountingHooks {
            calls: Arc::clone(&calls_rpc),
        }),
    )
    .expect("rt rpc");
    rt_rpc.bind().expect("bind rpc");
    let handle_rpc = rt_rpc.shutdown_handle();
    assert!(!handle_rpc.is_shutdown());

    let (done_tx, done_rx) = mpsc::channel();
    let control_handle = thread::spawn(move || {
        let res = rt_rpc.run();
        let _ = done_tx.send(res);
    });

    let shut = send_control_request(&sock_rpc, "test-cli", &ControlRequest::Shutdown)
        .expect("rpc shutdown");
    assert!(shut.ok);
    assert_eq!(shut.status, "stopping");
    assert!(handle_rpc.is_shutdown());

    let run_res = done_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("run must exit after ControlRequest::Shutdown");
    assert!(run_res.is_ok(), "expected Ok(()), got {run_res:?}");
    control_handle.join().expect("control join");
    assert!(!sock_rpc.exists());
    assert_eq!(calls_rpc.load(Ordering::SeqCst), 1);
}

#[test]
fn shutdown_handle_concurrent_clones_stop_run_cleanly() {
    let dir = TempDir::new().expect("tempdir");
    let root = CrustRoot::from_path(dir.path()).expect("root");
    init_root(&root).expect("init root");

    let calls = Arc::new(AtomicUsize::new(0));
    let ctx = PluginContext::load_with_root(root, "clones").expect("ctx");
    let sock_path = ctx.socket_path();
    let mut runtime = PluginRuntime::with_hooks(
        ctx,
        Box::new(ShutdownCountingHooks {
            calls: Arc::clone(&calls),
        }),
    )
    .expect("runtime");
    runtime.bind().expect("bind");
    let handle = runtime.shutdown_handle();

    let (done_tx, done_rx) = mpsc::channel();
    let control_handle = thread::spawn(move || {
        let res = runtime.run();
        let _ = done_tx.send(res);
    });

    let health = send_control_request(&sock_path, "probe", &ControlRequest::Health)
        .expect("health before concurrent shutdown");
    assert!(health.ok);

    let mut signallers = Vec::new();
    for _ in 0..4 {
        let h = handle.clone();
        signallers.push(thread::spawn(move || {
            for _ in 0..10 {
                h.request_shutdown();
            }
        }));
    }
    for s in signallers {
        s.join().expect("signaller join");
    }

    assert!(handle.is_shutdown());
    let run_res = done_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("run must exit promptly after concurrent handle shutdown");
    assert!(run_res.is_ok(), "expected Ok(()), got {run_res:?}");
    control_handle.join().expect("control join");
    assert!(!sock_path.exists());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn shutdown_handle_marks_cleanup_on_run_bind_error() {
    let dir = TempDir::new().expect("tempdir");
    let root = CrustRoot::from_path(dir.path()).expect("root");
    init_root(&root).expect("init root");

    let calls = Arc::new(AtomicUsize::new(0));
    let ctx = PluginContext::load_with_root(root, "binderr").expect("ctx");
    let sock_path = ctx.socket_path();
    fs::create_dir_all(&sock_path).expect("create blocking directory at socket path");

    let mut runtime = PluginRuntime::with_hooks(
        ctx,
        Box::new(ShutdownCountingHooks {
            calls: Arc::clone(&calls),
        }),
    )
    .expect("runtime");
    let handle = runtime.shutdown_handle();
    assert!(!handle.is_shutdown());

    let err = runtime
        .run()
        .expect_err("bind on directory socket path must return Err");
    assert!(
        matches!(err, PluginSdkError::Ipc(_)),
        "expected IPC error, got {err:?}"
    );
    assert!(handle.is_shutdown());
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    drop(runtime);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

const SIGTERM_CHILD_ROOT_ENV: &str = "CRUST_SDK_SIGTERM_CHILD_ROOT";
const SIGTERM_CHILD_REPORT_ENV: &str = "CRUST_SDK_SIGTERM_CHILD_REPORT";

struct SigtermHooks {
    calls: Arc<AtomicUsize>,
    seen_shutdown_in_hook: Arc<AtomicBool>,
    handle_slot: Arc<OnceLock<PluginShutdownHandle>>,
}

impl PluginHooks for SigtermHooks {
    fn on_shutdown(&mut self) {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let seen = self
            .handle_slot
            .get()
            .is_some_and(PluginShutdownHandle::is_shutdown);
        self.seen_shutdown_in_hook.store(seen, Ordering::SeqCst);
    }
}

struct ChildKillGuard(Option<Child>);

impl ChildKillGuard {
    fn pid(&self) -> libc::pid_t {
        self.0.as_ref().expect("child still owned").id() as libc::pid_t
    }

    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        self.0.as_mut().expect("child still owned").try_wait()
    }

    fn take_reaped(&mut self) -> Child {
        self.0.take().expect("child still owned")
    }
}

impl Drop for ChildKillGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let pid = child.id() as libc::pid_t;
            // SAFETY: `pid` belongs to the live `Child` owned by this guard and not yet reaped.
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
            let _ = child.wait();
        }
    }
}

fn read_child_streams(child: &mut Child) -> (String, String) {
    let mut stdout = String::new();
    if let Some(mut out) = child.stdout.take() {
        let _ = out.read_to_string(&mut stdout);
    }
    let mut stderr = String::new();
    if let Some(mut err) = child.stderr.take() {
        let _ = err.read_to_string(&mut stderr);
    }
    (stdout, stderr)
}

#[test]
fn sigterm_stops_background_run_updates_shutdown_handle_and_cleans_up_socket() {
    if let Ok(root_dir) = std::env::var(SIGTERM_CHILD_ROOT_ENV) {
        let report_path = PathBuf::from(
            std::env::var(SIGTERM_CHILD_REPORT_ENV).expect("SIGTERM report env var must be set"),
        );
        let root = CrustRoot::from_path(root_dir).expect("child root");
        let ctx = PluginContext::load_with_root(root, "sigterm").expect("child ctx");

        let calls = Arc::new(AtomicUsize::new(0));
        let seen_shutdown_in_hook = Arc::new(AtomicBool::new(false));
        let handle_slot = Arc::new(OnceLock::new());

        let mut runtime = PluginRuntime::with_hooks(
            ctx,
            Box::new(SigtermHooks {
                calls: Arc::clone(&calls),
                seen_shutdown_in_hook: Arc::clone(&seen_shutdown_in_hook),
                handle_slot: Arc::clone(&handle_slot),
            }),
        )
        .expect("runtime");
        let handle = runtime.shutdown_handle();
        handle_slot
            .set(handle.clone())
            .expect("shutdown handle slot must be unset");
        assert!(!handle.is_shutdown());

        let control_handle = thread::spawn(move || {
            let run_res = runtime.run();
            let calls_after_run = calls.load(Ordering::SeqCst);
            drop(runtime);
            let calls_after_drop = calls.load(Ordering::SeqCst);
            (run_res, calls_after_run, calls_after_drop)
        });

        let (run_res, calls_after_run, calls_after_drop) =
            control_handle.join().expect("control thread join");
        assert!(run_res.is_ok(), "expected Ok(()), got {run_res:?}");
        assert!(handle.is_shutdown());
        assert!(seen_shutdown_in_hook.load(Ordering::SeqCst));
        assert_eq!(calls_after_run, 1);
        assert_eq!(calls_after_drop, 1);

        let report = format!(
            "run_ok={}\nshutdown_in_hook={}\nhandle_shutdown_after_run={}\non_shutdown_calls_after_run={}\non_shutdown_calls_after_drop={}\n",
            run_res.is_ok(),
            seen_shutdown_in_hook.load(Ordering::SeqCst),
            handle.is_shutdown(),
            calls_after_run,
            calls_after_drop,
        );
        fs::write(&report_path, report).expect("write child report");
        return;
    }

    let dir = TempDir::new().expect("tempdir");
    let root = CrustRoot::from_path(dir.path()).expect("root");
    init_root(&root).expect("init root");

    let sock_path = root.var_run_dir().join("sigterm.sock");
    let report_path = dir.path().join("sigterm_report.txt");

    let exe = std::env::current_exe().expect("current_exe");
    let child = Command::new(exe)
        .arg("--exact")
        .arg("sigterm_stops_background_run_updates_shutdown_handle_and_cleans_up_socket")
        .arg("--nocapture")
        .env(SIGTERM_CHILD_ROOT_ENV, root.path())
        .env(SIGTERM_CHILD_REPORT_ENV, &report_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sigterm child");
    let mut child_guard = ChildKillGuard(Some(child));

    let ready_deadline = Instant::now() + Duration::from_secs(5);
    let mut ready = false;
    while Instant::now() < ready_deadline {
        if let Some(status) = child_guard.try_wait().expect("try_wait during startup") {
            let mut reaped = child_guard.take_reaped();
            let (stdout, stderr) = read_child_streams(&mut reaped);
            panic!(
                "child exited prematurely before health readiness ({status}):\nstdout:\n{stdout}\nstderr:\n{stderr}"
            );
        }
        if let Ok(resp) = send_control_request(&sock_path, "sigterm-probe", &ControlRequest::Health)
            && resp.ok
            && resp.status == "healthy"
        {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    assert!(
        ready,
        "timed out waiting for child PluginRuntime health readiness on {}",
        sock_path.display()
    );
    assert!(sock_path.exists());

    let child_pid = child_guard.pid();
    // SAFETY: `child_pid` is the live subprocess spawned above and not yet reaped.
    let rc = unsafe { libc::kill(child_pid, libc::SIGTERM) };
    assert_eq!(
        rc,
        0,
        "kill(SIGTERM) failed: {}",
        std::io::Error::last_os_error()
    );

    let exit_deadline = Instant::now() + Duration::from_secs(3);
    let mut exit_status = None;
    while Instant::now() < exit_deadline {
        if let Some(status) = child_guard.try_wait().expect("try_wait after SIGTERM") {
            exit_status = Some(status);
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    let status = exit_status.expect("child process must exit promptly after SIGTERM");
    let mut reaped = child_guard.take_reaped();
    let (stdout, stderr) = read_child_streams(&mut reaped);

    assert!(
        status.signal().is_none(),
        "child should exit cleanly rather than die by signal ({status}):\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert_eq!(
        status.code(),
        Some(0),
        "child should exit with status 0 ({status}):\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        report_path.exists(),
        "child must write report file at {}:\nstdout:\n{stdout}\nstderr:\n{stderr}",
        report_path.display()
    );
    let report = fs::read_to_string(&report_path).expect("read child report");
    assert_eq!(
        report,
        "run_ok=true\nshutdown_in_hook=true\nhandle_shutdown_after_run=true\non_shutdown_calls_after_run=1\non_shutdown_calls_after_drop=1\n"
    );
    assert!(
        !sock_path.exists(),
        "UDS socket should be removed after SIGTERM exit"
    );
    let after = send_control_request(&sock_path, "sigterm-probe", &ControlRequest::Health);
    assert!(
        after.is_err(),
        "health probe must fail after SIGTERM exit: {after:?}"
    );
}

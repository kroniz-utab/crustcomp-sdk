#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Plugin runtime SDK for out-of-process CrustComP Plugins.

pub mod event;
pub mod scope;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{ErrorKind, Read, Write};
#[cfg(test)]
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crust_config::{
    CrustRoot, ResolveRequest, ResolvedConfig, StationId, resolve_config,
    resolve_station_tags_batch,
};
use crust_inventory::{InventoryError, InventoryReader, MmapInventory};
pub use crust_inventory::{MmapResponseInventory, ResponseInventoryReader};
use crust_ipc::{
    FLAG_ERROR, FLAG_JSON, Frame, FrameConn, Handshake, IpcError, TOPIC_CONTROL_REQ,
    TOPIC_CONTROL_RESP, TOPIC_EVENT, connect_uds_with_timeout,
};
pub use event::{
    ArrivalRecord, CAPABILITY_EVENT_STORE, EventBusNotification, EventErrorCode, EventGeoFilter,
    EventIpcError, EventOrderBy, EventQuery, EventQueryPage, EventRecord, EventStoreHandler,
    EventStoreProvider, EventStoreRequest, EventStoreResponse, EventSubscriptionFilter,
    MagnitudeRecord, OriginRecord, QUAKEML_EVENT_TYPES, compare_events,
    discover_event_store_providers, dispatch_event_request, expand_event_types,
    handle_event_connection, haversine_distance_deg, is_valid_quakeml_event_type,
    recv_event_notification, send_event_error, send_event_notification, send_event_request,
    send_event_request_uds, send_event_response, serve_event_connection, sort_events,
};
pub use scope::{ScopeFilter, ScopeProvider, ScopeRule, ScopedStation};
use serde::{Deserialize, Serialize};
use thiserror::Error;

static SIGNAL_SHUTDOWN: AtomicBool = AtomicBool::new(false);

/// Total wall-clock budget for one control connection's handshake plus first request frame.
/// The loop is single-threaded and probed every 250 ms, so a silent or trickling client must be
/// dropped quickly; response work after the frame is read is not bounded by this.
const CONTROL_CONN_BUDGET: Duration = Duration::from_millis(150);
/// Per-I/O timeout applied once the budget phase is over (response writes).
const CONTROL_RESPONSE_IO_TIMEOUT: Duration = Duration::from_secs(2);

/// Stream wrapper enforcing a wall-clock deadline (and stop requests) across many reads/writes by
/// re-arming the socket timeouts to the remaining time before every operation.
struct BudgetedStream {
    stream: UnixStream,
    deadline: Option<Instant>,
    shutdown: Arc<AtomicBool>,
}

impl BudgetedStream {
    fn arm(&self) -> std::io::Result<()> {
        // After the budget phase the response must still go out (a `Shutdown` request sets the
        // stop flag before replying), so neither the deadline nor stop requests apply.
        let Some(deadline) = self.deadline else {
            return Ok(());
        };
        if self.shutdown.load(Ordering::Acquire) || SIGNAL_SHUTDOWN.load(Ordering::Relaxed) {
            // Not `Interrupted`: `read_exact` and `FrameConn` retry that kind, which would spin.
            return Err(std::io::Error::new(
                ErrorKind::TimedOut,
                "plugin shutdown requested",
            ));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(std::io::Error::new(
                ErrorKind::TimedOut,
                "control connection budget exceeded",
            ));
        }
        self.stream.set_read_timeout(Some(remaining))?;
        self.stream.set_write_timeout(Some(remaining))
    }

    /// End the budget phase: later I/O (the response) gets a plain per-operation timeout.
    fn release_budget(&mut self) -> std::io::Result<()> {
        self.deadline = None;
        self.stream
            .set_read_timeout(Some(CONTROL_RESPONSE_IO_TIMEOUT))?;
        self.stream
            .set_write_timeout(Some(CONTROL_RESPONSE_IO_TIMEOUT))
    }
}

impl Read for BudgetedStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.arm()?;
        self.stream.read(buf)
    }
}

impl Write for BudgetedStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.arm()?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

extern "C" fn handle_signal(_sig: libc::c_int) {
    SIGNAL_SHUTDOWN.store(true, Ordering::Relaxed);
}

fn install_signal_handlers() -> Result<(), PluginSdkError> {
    SIGNAL_SHUTDOWN.store(false, Ordering::Relaxed);
    // SAFETY: `sigaction` is initialized zeroed with a plain async-signal-safe handler
    // that only stores to an `AtomicBool`.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = handle_signal as *const () as usize;
        libc::sigemptyset(&mut action.sa_mask);
        action.sa_flags = 0;
        if libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut()) != 0 {
            return Err(PluginSdkError::Io(std::io::Error::last_os_error()));
        }
        if libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut()) != 0 {
            return Err(PluginSdkError::Io(std::io::Error::last_os_error()));
        }
    }
    Ok(())
}

/// Errors returned by `crust-plugin-sdk`.
#[derive(Debug, Error)]
pub enum PluginSdkError {
    /// Configuration resolution failed.
    #[error("configuration error: {0}")]
    Config(#[from] crust_config::ConfigError),
    /// Inventory mmap cache error.
    #[error("inventory error: {0}")]
    Inventory(#[from] crust_inventory::InventoryError),
    /// IPC transport or framing error.
    #[error("IPC error: {0}")]
    Ipc(#[from] crust_ipc::IpcError),
    /// Unexpected control response payload.
    #[error("unexpected control response: {0}")]
    Protocol(String),
    /// Event/catalog IPC error returned by a provider or local validation.
    #[error("event IPC error: {0}")]
    Event(#[from] event::EventIpcError),
    /// I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Summary of the read-only `var/cache/inventory.rkyv` mapping inside a Plugin.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryStats {
    /// Whether `var/cache/inventory.rkyv` is currently mapped.
    pub mapped: bool,
    /// Number of networks in the mapped snapshot.
    pub networks: usize,
    /// Number of stations in the mapped snapshot.
    pub stations: usize,
    /// Number of channels in the mapped snapshot.
    pub channels: usize,
    /// Binary schema version of the mapped snapshot.
    pub schema_version: Option<u32>,
    /// Source identifier recorded in the mapped snapshot.
    pub source: Option<String>,
}

/// Control-plane RPC requests sent over `var/run/<plugin>.sock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ControlRequest {
    /// Liveness check.
    Ping,
    /// Health check (used by `crustcompd` dependency readiness polling).
    Health,
    /// Full runtime status including inventory and station assignment state.
    Status,
    /// Query mapped `inventory.rkyv` counts.
    InventoryStats,
    /// Reload layered configuration and remap `var/cache/inventory.rkyv`.
    Reload,
    /// Update station Assignments at a fencing generation (Issue #7 / `crust-coord`).
    ///
    /// Generations start at 1 and must strictly increase: the runtime's initial generation is 0,
    /// so `generation: 0` (or any value `<=` the current one) is rejected as `stale_generation`.
    /// An empty `stations` list is a valid assignment that drains every station.
    AssignStations {
        /// Monotonic fencing generation (`>= 1`, strictly greater than the current one).
        generation: u64,
        /// Assigned `NET.STA` identifiers.
        stations: Vec<String>,
    },
    /// Remove station Assignments at a fencing generation (Issue #7 / `crust-coord`).
    UnassignStations {
        /// Monotonic fencing generation.
        generation: u64,
        /// `NET.STA` identifiers to unassign.
        stations: Vec<String>,
    },
    /// Update active `Scope` visibility filter rules (Issue #7 / `crust-scope`).
    SetScope {
        /// Scope filter rules.
        rules: Vec<String>,
    },
    /// Query visible stations after intersecting Inventory, Assignments, and Scope rules.
    VisibleStations,
    /// Request graceful shutdown.
    Shutdown,
}

/// Control-plane RPC response returned by [`PluginRuntime`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlResponse {
    /// Whether the operation succeeded.
    pub ok: bool,
    /// Plugin name.
    pub plugin: String,
    /// Human-readable status string (`"healthy"`, `"reloaded"`, etc.).
    pub status: String,
    /// OS process ID of the running Plugin.
    pub pid: u32,
    /// Process uptime in seconds.
    pub uptime_secs: u64,
    /// Mapped inventory statistics.
    pub inventory: InventoryStats,
    /// Currently assigned stations (when managed by an Orchestrator).
    pub assigned_stations: Vec<String>,
    /// Current fencing generation.
    pub fencing_generation: u64,
    /// Active `Scope` rules.
    pub scope_rules: Vec<String>,
    /// Visible stations computed from Inventory, active Assignments, and active `Scope` rules.
    #[serde(default)]
    pub visible_stations: Vec<String>,
    /// Optional diagnostic or error detail.
    pub message: Option<String>,
}

/// Extensibility hooks implemented by individual Plugins (e.g., Issue #7 reload, assignments, scope).
pub trait PluginHooks: Send {
    /// Invoked with a candidate [`PluginContext`] during a `Reload` RPC before committing it.
    fn on_reload(&mut self, _ctx: &PluginContext) -> Result<(), String> {
        Ok(())
    }

    /// Invoked when an Orchestrator updates station `Assignments` at `generation`.
    fn on_assign_stations(&mut self, _generation: u64, _stations: &[String]) -> Result<(), String> {
        Ok(())
    }

    /// Invoked when an Orchestrator removes station `Assignments` at `generation`.
    fn on_unassign_stations(
        &mut self,
        _generation: u64,
        _stations: &[String],
    ) -> Result<(), String> {
        Ok(())
    }

    /// Invoked when `Scope` visibility rules are updated.
    fn on_scope_filter(&mut self, _rules: &[String]) -> Result<(), String> {
        Ok(())
    }

    /// Optional per-station visibility check evaluated alongside the active [`ScopeProvider`].
    fn allows_station(
        &self,
        _rules: &[String],
        _network: &str,
        _station: &str,
        _tags: &[String],
    ) -> bool {
        true
    }

    /// Invoked right before socket cleanup on shutdown.
    fn on_shutdown(&mut self) {}

    /// Why the running Plugin is degraded, or `None` when it is healthy. Reported by `Health`
    /// and `Status` as status `"degraded"` with this message.
    ///
    /// It is called on the control loop: return at once and only read state that is already
    /// known. The reply stays `ok: true`, because the Supervisor uses `ok` as its health flag.
    fn degraded(&self) -> Option<String> {
        None
    }
}

/// Default no-op [`PluginHooks`] implementation.
pub struct DefaultPluginHooks;
impl PluginHooks for DefaultPluginHooks {}

/// Emit a structured JSON log line to stdout (captured by `crustcompd` into `var/log/<plugin>.log`).
pub fn log_structured(level: &str, plugin: &str, msg: &str) {
    let ts_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let line = serde_json::json!({
        "ts_unix": ts_unix,
        "level": level,
        "plugin": plugin,
        "pid": std::process::id(),
        "msg": msg,
    });
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UniqueStation {
    id: String,
    station_id: StationId,
}

/// Loaded Plugin environment: `$CRUSTCOMP_ROOT`, resolved 6-layer config, and optional `MmapInventory`.
pub struct PluginContext {
    root: CrustRoot,
    plugin_name: String,
    config: ResolvedConfig,
    inventory: Option<MmapInventory>,
    unique_stations: Vec<UniqueStation>,
    station_tags: BTreeMap<String, Vec<String>>,
}

impl PluginContext {
    /// Load context by resolving `$CRUSTCOMP_ROOT` from environment or `$HOME/.crustcomp`.
    pub fn load(plugin_name: impl Into<String>) -> Result<Self, PluginSdkError> {
        let root = CrustRoot::resolve(None)?;
        Self::load_with_root(root, plugin_name)
    }

    /// Load context against an explicit [`CrustRoot`].
    pub fn load_with_root(
        root: CrustRoot,
        plugin_name: impl Into<String>,
    ) -> Result<Self, PluginSdkError> {
        let plugin_name = plugin_name.into();
        let config = resolve_config(&root, &ResolveRequest::new(&plugin_name))?;
        let inventory = open_optional_inventory(&root)?;
        let unique_stations = collect_unique_stations(inventory.as_ref());
        let station_tags = collect_station_tags(&root, &plugin_name, &config, &unique_stations)?;
        Ok(Self {
            root,
            plugin_name,
            config,
            inventory,
            unique_stations,
            station_tags,
        })
    }

    fn candidate_reload(&self) -> Result<Self, PluginSdkError> {
        Self::load_with_root(self.root.clone(), self.plugin_name.clone())
    }

    /// Re-resolve configuration and remap `var/cache/inventory.rkyv` if present.
    pub fn reload(&mut self) -> Result<(), PluginSdkError> {
        *self = self.candidate_reload()?;
        Ok(())
    }

    /// Resolved `$CRUSTCOMP_ROOT`.
    pub fn root(&self) -> &CrustRoot {
        &self.root
    }

    /// Plugin name.
    pub fn plugin_name(&self) -> &str {
        &self.plugin_name
    }

    /// Resolved 6-layer TOML configuration.
    pub fn config(&self) -> &ResolvedConfig {
        &self.config
    }

    /// Optional read-only `MmapInventory` (`var/cache/inventory.rkyv`).
    pub fn inventory(&self) -> Option<&MmapInventory> {
        self.inventory.as_ref()
    }

    /// Open the opt-in Tier 2 response cache (`var/cache/inventory-responses.rkyv`) on demand.
    pub fn open_response_inventory(&self) -> Result<Option<MmapResponseInventory>, PluginSdkError> {
        Ok(MmapResponseInventory::open_optional_root(&self.root)?)
    }

    /// Cached `Station Binding` / `Binding Profile` `tags` for `NET.STA`.
    pub fn cached_station_tags(&self, network: &str, station: &str) -> &[String] {
        let key = format!("{network}.{station}");
        self.cached_station_tags_by_id(&key)
    }

    fn cached_station_tags_by_id(&self, id: &str) -> &[String] {
        self.station_tags
            .get(id)
            .map(Vec::as_slice)
            .unwrap_or_else(|| self.config.tags())
    }

    /// Resolve `Station Binding` `tags` for a specific [`StationId`] on demand.
    pub fn station_tags(&self, station: &StationId) -> Result<Vec<String>, PluginSdkError> {
        let key = station.to_string();
        if let Some(cached) = self.station_tags.get(&key) {
            return Ok(cached.clone());
        }
        if self
            .unique_stations
            .binary_search_by(|u| u.id.as_str().cmp(key.as_str()))
            .is_ok()
        {
            return Ok(self.config.tags().to_vec());
        }
        let resolved = resolve_config(
            &self.root,
            &ResolveRequest::new(&self.plugin_name).with_station(Some(station.clone())),
        )?;
        Ok(resolved.tags().to_vec())
    }

    /// Summary metrics for the mapped inventory cache.
    pub fn inventory_stats(&self) -> InventoryStats {
        match &self.inventory {
            Some(inv) => InventoryStats {
                mapped: true,
                networks: inv.network_count(),
                stations: inv.station_count(),
                channels: inv.channel_count(),
                schema_version: Some(inv.schema_version()),
                source: Some(inv.source().to_string()),
            },
            None => InventoryStats::default(),
        }
    }

    /// Control Unix Domain Socket path (`$CRUSTCOMP_ROOT/var/run/<plugin>.sock`).
    pub fn socket_path(&self) -> PathBuf {
        self.root
            .var_run_dir()
            .join(format!("{}.sock", self.plugin_name))
    }
}

fn collect_unique_stations(inventory: Option<&MmapInventory>) -> Vec<UniqueStation> {
    let Some(inv) = inventory else {
        return Vec::new();
    };
    let mut unique = BTreeMap::new();
    for (network, code) in inv.station_codes() {
        let raw_id = format!("{network}.{code}");
        if unique.contains_key(&raw_id) {
            continue;
        }
        if let Ok(station_id) = StationId::parse(&raw_id) {
            unique.insert(
                raw_id.clone(),
                UniqueStation {
                    id: raw_id,
                    station_id,
                },
            );
        }
    }
    unique.into_values().collect()
}

fn collect_station_tags(
    root: &CrustRoot,
    plugin_name: &str,
    base_config: &ResolvedConfig,
    unique_stations: &[UniqueStation],
) -> Result<BTreeMap<String, Vec<String>>, PluginSdkError> {
    Ok(resolve_station_tags_batch(
        root,
        plugin_name,
        base_config,
        unique_stations.iter().map(|entry| &entry.station_id),
    )?)
}

fn open_optional_inventory(root: &CrustRoot) -> Result<Option<MmapInventory>, PluginSdkError> {
    match MmapInventory::open_root(root) {
        Ok(inv) => Ok(Some(inv)),
        Err(InventoryError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(PluginSdkError::Inventory(err)),
    }
}

enum ScopeBackend {
    Builtin(Vec<ScopeRule>),
    Custom(Box<dyn ScopeProvider>),
}

/// Cloneable, thread-safe handle for requesting a clean shutdown of a [`PluginRuntime`].
#[derive(Clone, Debug)]
pub struct PluginShutdownHandle {
    shutdown: Arc<AtomicBool>,
}

impl PluginShutdownHandle {
    /// Signal the associated [`PluginRuntime`] to stop cleanly.
    ///
    /// Idempotent and safe to call before [`PluginRuntime::run`] starts or from multiple clones.
    pub fn request_shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
    }

    /// Return `true` if shutdown has been requested or completed for this runtime.
    pub fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::Acquire)
    }
}

/// Out-of-process Plugin runtime binding `var/run/<plugin>.sock` and handling control RPCs & signals.
pub struct PluginRuntime {
    ctx: PluginContext,
    hooks: Box<dyn PluginHooks>,
    scope_backend: ScopeBackend,
    event_handler: Option<Box<dyn EventStoreHandler>>,
    socket_path: PathBuf,
    listener: Option<UnixListener>,
    /// `(dev, ino)` of the socket file we bound, so cleanup never unlinks a successor's socket.
    socket_id: Option<(u64, u64)>,
    started_at: Instant,
    assigned_stations: Option<BTreeSet<String>>,
    fencing_generation: u64,
    scope_rules: Vec<String>,
    cached_visible_stations: Vec<String>,
    shutdown: Arc<AtomicBool>,
    cleaned_up: bool,
}

impl PluginRuntime {
    /// Construct a runtime with default no-op hooks.
    pub fn new(ctx: PluginContext) -> Result<Self, PluginSdkError> {
        Self::with_hooks(ctx, Box::new(DefaultPluginHooks))
    }

    /// Construct a runtime with custom [`PluginHooks`].
    pub fn with_hooks(
        ctx: PluginContext,
        hooks: Box<dyn PluginHooks>,
    ) -> Result<Self, PluginSdkError> {
        let socket_path = ctx.socket_path();
        let mut runtime = Self {
            ctx,
            hooks,
            scope_backend: ScopeBackend::Builtin(Vec::new()),
            event_handler: None,
            socket_path,
            listener: None,
            socket_id: None,
            started_at: Instant::now(),
            assigned_stations: None,
            fencing_generation: 0,
            scope_rules: Vec::new(),
            cached_visible_stations: Vec::new(),
            shutdown: Arc::new(AtomicBool::new(false)),
            cleaned_up: false,
        };
        runtime.recompute_visible_stations();
        Ok(runtime)
    }

    /// Attach a custom [`ScopeProvider`] implementation (replacing the built-in [`ScopeFilter`]).
    pub fn with_scope_provider(mut self, provider: Box<dyn ScopeProvider>) -> Self {
        self.set_scope_provider(provider);
        self
    }

    /// Replace the active [`ScopeProvider`] implementation.
    pub fn set_scope_provider(&mut self, provider: Box<dyn ScopeProvider>) {
        self.scope_backend = ScopeBackend::Custom(provider);
        self.recompute_visible_stations();
    }

    /// Attach an [`EventStoreHandler`] to service `TOPIC_EVENT` requests on `var/run/<plugin>.sock`.
    pub fn with_event_handler(mut self, handler: Box<dyn EventStoreHandler>) -> Self {
        self.set_event_handler(handler);
        self
    }

    /// Set or replace the [`EventStoreHandler`] servicing `TOPIC_EVENT` requests.
    pub fn set_event_handler(&mut self, handler: Box<dyn EventStoreHandler>) {
        self.event_handler = Some(handler);
    }

    /// Borrow the loaded [`PluginContext`].
    pub fn context(&self) -> &PluginContext {
        &self.ctx
    }

    /// Currently assigned stations when managed by an Orchestrator (`None` in standalone mode).
    pub fn assigned_stations(&self) -> Option<&BTreeSet<String>> {
        self.assigned_stations.as_ref()
    }

    /// Current monotonic fencing generation.
    pub fn fencing_generation(&self) -> u64 {
        self.fencing_generation
    }

    /// Active `Scope` visibility rules.
    pub fn scope_rules(&self) -> &[String] {
        &self.scope_rules
    }

    /// Return cached visible `NET.STA` identifiers computed from `Inventory`, active `Scope`
    /// rules, and active Orchestrator `assigned_stations`.
    pub fn visible_stations(&self) -> Vec<String> {
        self.cached_visible_stations.clone()
    }

    fn recompute_visible_stations(&mut self) {
        self.cached_visible_stations = self.compute_visible_stations();
    }

    fn compute_visible_stations(&self) -> Vec<String> {
        if self.ctx.unique_stations.is_empty() {
            return Vec::new();
        }
        if matches!(&self.assigned_stations, Some(set) if set.is_empty()) {
            return Vec::new();
        }

        let mut visible = Vec::new();
        for entry in &self.ctx.unique_stations {
            if let Some(assigned) = &self.assigned_stations
                && !assigned.contains(&entry.id)
            {
                continue;
            }
            let network = entry.station_id.network();
            let station = entry.station_id.station();
            let tags = self.ctx.cached_station_tags_by_id(&entry.id);
            let scoped = ScopedStation {
                network,
                station,
                tags,
            };
            let scope_ok = match &self.scope_backend {
                ScopeBackend::Builtin(parsed) => ScopeFilter::matches_parsed(parsed, &scoped),
                ScopeBackend::Custom(provider) => provider.allows(&self.scope_rules, &scoped),
            };
            if scope_ok
                && self
                    .hooks
                    .allows_station(&self.scope_rules, network, station, tags)
            {
                visible.push(entry.id.clone());
            }
        }
        visible
    }

    /// Bind `var/run/<plugin>.sock` (cleaning up any stale socket file first).
    pub fn bind(&mut self) -> Result<(), PluginSdkError> {
        if self.listener.is_some() {
            return Ok(());
        }
        let listener = crust_ipc::bind_uds_listener(&self.socket_path)?;
        self.listener = Some(listener);
        self.socket_id = socket_identity(&self.socket_path);
        log_structured(
            "INFO",
            self.ctx.plugin_name(),
            &format!("bound control socket {}", self.socket_path.display()),
        );
        Ok(())
    }

    /// Process pending control connections once. Returns `false` once shutdown is requested.
    pub fn step_once(&mut self) -> Result<bool, PluginSdkError> {
        if self.should_stop() {
            self.cleanup();
            return Ok(false);
        }
        if self.listener.is_none() {
            self.bind()?;
        }

        loop {
            if self.should_stop() {
                self.cleanup();
                return Ok(false);
            }
            let accept_res = match self.listener.as_ref() {
                Some(listener) => listener.accept(),
                None => return Ok(false),
            };
            match accept_res {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    self.handle_connection(stream);
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    break;
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => {
                    continue;
                }
                Err(err) => return Err(PluginSdkError::Io(err)),
            }
        }

        if self.should_stop() {
            self.cleanup();
            return Ok(false);
        }
        Ok(true)
    }

    /// Run the Plugin control loop until `SIGTERM`, `SIGINT`, `ControlRequest::Shutdown`,
    /// or [`PluginShutdownHandle::request_shutdown`].
    pub fn run(&mut self) -> Result<(), PluginSdkError> {
        if self.shutdown.load(Ordering::Acquire) {
            self.cleanup();
            log_structured("INFO", self.ctx.plugin_name(), "plugin runtime stopped");
            return Ok(());
        }
        install_signal_handlers()?;
        if self.should_stop() {
            self.cleanup();
            log_structured("INFO", self.ctx.plugin_name(), "plugin runtime stopped");
            return Ok(());
        }
        if let Err(err) = self.bind() {
            self.cleanup();
            return Err(err);
        }
        log_structured("INFO", self.ctx.plugin_name(), "plugin runtime started");
        loop {
            match self.step_once() {
                Ok(true) => std::thread::sleep(Duration::from_millis(25)),
                Ok(false) => break,
                Err(err) => {
                    self.cleanup();
                    return Err(err);
                }
            }
        }
        log_structured("INFO", self.ctx.plugin_name(), "plugin runtime stopped");
        Ok(())
    }

    /// Return a cloneable, thread-safe handle to request shutdown from another thread.
    pub fn shutdown_handle(&self) -> PluginShutdownHandle {
        PluginShutdownHandle {
            shutdown: Arc::clone(&self.shutdown),
        }
    }

    /// Signal the runtime loop to stop cleanly.
    pub fn request_shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
    }

    /// Path to the bound control socket.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    fn should_stop(&self) -> bool {
        self.shutdown.load(Ordering::Acquire) || SIGNAL_SHUTDOWN.load(Ordering::Relaxed)
    }

    fn handle_connection(&mut self, stream: UnixStream) {
        let local = Handshake::new(self.ctx.plugin_name());
        let mut conn = FrameConn::new(BudgetedStream {
            stream,
            deadline: Some(Instant::now() + CONTROL_CONN_BUDGET),
            shutdown: Arc::clone(&self.shutdown),
        });
        let handshake = crust_ipc::verify_uds_peer_cred(&conn.get_ref().stream)
            .and_then(|()| conn.exchange_handshake(&local));
        if let Err(err) = handshake {
            log_structured(
                "WARN",
                self.ctx.plugin_name(),
                &format!("control handshake failed: {err}"),
            );
            return;
        }

        let frame = match conn.recv_frame() {
            Ok(frame) => frame,
            // Budget exceeded or shutdown requested: drop the client without a reply.
            Err(IpcError::Io(err))
                if matches!(
                    err.kind(),
                    ErrorKind::TimedOut | ErrorKind::WouldBlock | ErrorKind::Interrupted
                ) =>
            {
                return;
            }
            Err(err) => {
                let _ = conn.get_mut().release_budget();
                self.send_control_error(&mut conn, err.to_string());
                return;
            }
        };
        let _ = conn.get_mut().release_budget();

        if frame.topic_id == TOPIC_EVENT {
            if let Some(handler) = self.event_handler.as_mut() {
                let _ = event::handle_event_frame(&mut conn, frame, handler.as_mut());
            } else {
                let _ = event::send_event_error(
                    &mut conn,
                    &EventIpcError::unavailable("plugin does not provide event-store"),
                );
            }
            return;
        }

        if frame.topic_id != TOPIC_CONTROL_REQ {
            self.send_control_error(
                &mut conn,
                format!("unexpected control topic {}", frame.topic_id),
            );
            return;
        }

        if (frame.flags & FLAG_JSON) == 0 {
            self.send_control_error(&mut conn, "expected JSON flag on control request frame");
            return;
        }

        let req: ControlRequest = match serde_json::from_slice(&frame.payload) {
            Ok(req) => req,
            Err(err) => {
                self.send_control_error(&mut conn, err.to_string());
                return;
            }
        };

        let resp = self.dispatch(req);
        let _ = conn.send_json(TOPIC_CONTROL_RESP, &resp);
    }

    fn send_control_error<S: std::io::Read + std::io::Write>(
        &self,
        conn: &mut crust_ipc::FrameConn<S>,
        message: impl Into<String>,
    ) {
        let err_resp = self.build_response(false, "error", Some(message.into()));
        let _ = conn.send_frame(&Frame {
            topic_id: TOPIC_CONTROL_RESP,
            flags: FLAG_JSON | FLAG_ERROR,
            payload: serde_json::to_vec(&err_resp).unwrap_or_default(),
        });
    }

    fn dispatch(&mut self, req: ControlRequest) -> ControlResponse {
        match req {
            ControlRequest::Ping => self.build_lightweight_response(true, "pong", None),
            ControlRequest::Health => {
                let (status, message) = self.health_status();
                self.build_lightweight_response(true, status, message)
            }
            ControlRequest::Status => {
                let (status, message) = self.health_status();
                self.build_response(true, status, message)
            }
            ControlRequest::InventoryStats | ControlRequest::VisibleStations => {
                self.build_response(true, "healthy", None)
            }
            ControlRequest::Reload => match self.ctx.candidate_reload() {
                Ok(candidate) => match self.hooks.on_reload(&candidate) {
                    Ok(()) => {
                        self.ctx = candidate;
                        self.recompute_visible_stations();
                        log_structured(
                            "INFO",
                            self.ctx.plugin_name(),
                            "reloaded config and inventory",
                        );
                        self.build_response(true, "reloaded", None)
                    }
                    Err(msg) => self.build_response(false, "reload_failed", Some(msg)),
                },
                Err(err) => self.build_response(false, "reload_failed", Some(err.to_string())),
            },
            ControlRequest::AssignStations {
                generation,
                stations,
            } => {
                if generation <= self.fencing_generation {
                    return self.build_response(
                        false,
                        "stale_generation",
                        Some(format!(
                            "fencing generation {generation} <= current {}",
                            self.fencing_generation
                        )),
                    );
                }
                let validated = match validate_and_dedup_stations(&stations) {
                    Ok(set) => set,
                    Err(msg) => return self.build_response(false, "invalid_station", Some(msg)),
                };
                let hook_stations: Vec<String> = validated.iter().cloned().collect();
                match self.hooks.on_assign_stations(generation, &hook_stations) {
                    Ok(()) => {
                        self.fencing_generation = generation;
                        self.assigned_stations = Some(validated);
                        self.recompute_visible_stations();
                        self.build_response(true, "assigned", None)
                    }
                    Err(msg) => self.build_response(false, "assign_failed", Some(msg)),
                }
            }
            ControlRequest::UnassignStations {
                generation,
                stations,
            } => {
                if generation <= self.fencing_generation {
                    return self.build_response(
                        false,
                        "stale_generation",
                        Some(format!(
                            "fencing generation {generation} <= current {}",
                            self.fencing_generation
                        )),
                    );
                }
                let to_remove = match validate_and_dedup_stations(&stations) {
                    Ok(set) => set,
                    Err(msg) => return self.build_response(false, "invalid_station", Some(msg)),
                };
                let hook_stations: Vec<String> = to_remove.iter().cloned().collect();
                match self.hooks.on_unassign_stations(generation, &hook_stations) {
                    Ok(()) => {
                        self.fencing_generation = generation;
                        let assigned = self.assigned_stations.get_or_insert_with(BTreeSet::new);
                        for station in &to_remove {
                            assigned.remove(station);
                        }
                        self.recompute_visible_stations();
                        self.build_response(true, "unassigned", None)
                    }
                    Err(msg) => self.build_response(false, "unassign_failed", Some(msg)),
                }
            }
            ControlRequest::SetScope { rules } => {
                let parsed_builtin = match &self.scope_backend {
                    ScopeBackend::Builtin(_) => match ScopeFilter::parse_rules(&rules) {
                        Ok(parsed) => Some(parsed),
                        Err(msg) => return self.build_response(false, "scope_failed", Some(msg)),
                    },
                    ScopeBackend::Custom(provider) => {
                        if let Err(msg) = provider.validate_rules(&rules) {
                            return self.build_response(false, "scope_failed", Some(msg));
                        }
                        None
                    }
                };
                match self.hooks.on_scope_filter(&rules) {
                    Ok(()) => {
                        self.scope_rules = rules;
                        if let (ScopeBackend::Builtin(slot), Some(parsed)) =
                            (&mut self.scope_backend, parsed_builtin)
                        {
                            *slot = parsed;
                        }
                        self.recompute_visible_stations();
                        self.build_response(true, "scoped", None)
                    }
                    Err(msg) => self.build_response(false, "scope_failed", Some(msg)),
                }
            }
            ControlRequest::Shutdown => {
                self.request_shutdown();
                self.build_response(true, "stopping", None)
            }
        }
    }

    fn health_status(&self) -> (&'static str, Option<String>) {
        match self.hooks.degraded() {
            Some(reason) => ("degraded", Some(reason)),
            None => ("healthy", None),
        }
    }

    fn build_lightweight_response(
        &self,
        ok: bool,
        status: &str,
        message: Option<String>,
    ) -> ControlResponse {
        ControlResponse {
            ok,
            plugin: self.ctx.plugin_name().to_string(),
            status: status.to_string(),
            pid: std::process::id(),
            uptime_secs: self.started_at.elapsed().as_secs(),
            inventory: self.ctx.inventory_stats(),
            assigned_stations: Vec::new(),
            fencing_generation: self.fencing_generation,
            scope_rules: Vec::new(),
            visible_stations: Vec::new(),
            message,
        }
    }

    fn build_response(&self, ok: bool, status: &str, message: Option<String>) -> ControlResponse {
        ControlResponse {
            ok,
            plugin: self.ctx.plugin_name().to_string(),
            status: status.to_string(),
            pid: std::process::id(),
            uptime_secs: self.started_at.elapsed().as_secs(),
            inventory: self.ctx.inventory_stats(),
            assigned_stations: self
                .assigned_stations
                .as_ref()
                .map(|set| set.iter().cloned().collect())
                .unwrap_or_default(),
            fencing_generation: self.fencing_generation,
            scope_rules: self.scope_rules.clone(),
            visible_stations: self.cached_visible_stations.clone(),
            message,
        }
    }

    fn cleanup(&mut self) {
        if self.cleaned_up {
            return;
        }
        self.cleaned_up = true;
        self.shutdown.store(true, Ordering::Release);
        self.hooks.on_shutdown();
        if self.listener.take().is_some()
            && self
                .socket_id
                .is_some_and(|id| socket_identity(&self.socket_path) == Some(id))
        {
            let _ = fs::remove_file(&self.socket_path);
        }
    }
}

fn socket_identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    fs::symlink_metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

fn validate_and_dedup_stations(stations: &[String]) -> Result<BTreeSet<String>, String> {
    let mut out = BTreeSet::new();
    for raw in stations {
        let parsed = StationId::parse(raw).map_err(|e| e.to_string())?;
        out.insert(parsed.to_string());
    }
    Ok(out)
}

impl Drop for PluginRuntime {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// Send one [`ControlRequest`] over `var/run/<plugin>.sock` and decode the [`ControlResponse`].
pub fn send_control_request(
    socket_path: &Path,
    client_name: &str,
    request: &ControlRequest,
) -> Result<ControlResponse, PluginSdkError> {
    send_control_request_with_timeout(socket_path, client_name, request, Duration::from_secs(2))
}

/// [`send_control_request`] with `timeout` bounding the handshake, request write, and response read.
pub fn send_control_request_with_timeout(
    socket_path: &Path,
    client_name: &str,
    request: &ControlRequest,
    timeout: Duration,
) -> Result<ControlResponse, PluginSdkError> {
    let (mut conn, _peer) =
        connect_uds_with_timeout(socket_path, &Handshake::new(client_name), timeout)?;
    conn.send_json(TOPIC_CONTROL_REQ, request)?;
    let (topic, _flags, resp): (u16, u8, ControlResponse) = conn.recv_json()?;
    if topic != TOPIC_CONTROL_RESP {
        return Err(PluginSdkError::Protocol(format!(
            "expected control response topic {TOPIC_CONTROL_RESP}, got {topic}"
        )));
    }
    if resp.status == "error" && !resp.ok {
        return Err(PluginSdkError::Ipc(IpcError::MalformedFrame(
            resp.message.unwrap_or_else(|| "control error".to_string()),
        )));
    }
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crust_config::init_root;
    use crust_inventory::sync_inventory;
    use std::fs;
    use std::thread;
    use tempfile::TempDir;

    #[test]
    fn runtime_maps_inventory_and_handles_control_and_shutdown() {
        let dir = TempDir::new().expect("tempdir");
        let root = CrustRoot::from_path(dir.path()).expect("root");
        init_root(&root).expect("init root");

        let stationxml = r#"<?xml version="1.0" encoding="UTF-8"?>
<FDSNStationXML xmlns="http://www.fdsn.org/xml/station/1" schemaVersion="1.1">
  <Source>TEST</Source>
  <Created>2026-01-01T00:00:00Z</Created>
  <Network code="IU">
    <Station code="ANMO">
      <Latitude>34.9</Latitude>
      <Longitude>-106.4</Longitude>
      <Elevation>1820.0</Elevation>
    </Station>
  </Network>
</FDSNStationXML>"#;
        fs::write(root.inventory_dir().join("anmo.xml"), stationxml).expect("write xml");
        sync_inventory(&root).expect("sync inventory");

        let ctx = PluginContext::load_with_root(root.clone(), "demo").expect("load ctx");
        assert!(ctx.inventory().is_some());
        assert_eq!(ctx.inventory_stats().stations, 1);

        let sock_path = ctx.socket_path();
        let mut runtime = PluginRuntime::new(ctx).expect("new runtime");
        runtime.bind().expect("bind uds");

        let client = thread::spawn(move || {
            let resp =
                send_control_request(&sock_path, "test-cli", &ControlRequest::InventoryStats)
                    .expect("query inventory stats");
            assert!(resp.ok);
            assert!(resp.inventory.mapped);
            assert_eq!(resp.inventory.stations, 1);

            let assign = send_control_request(
                &sock_path,
                "test-cli",
                &ControlRequest::AssignStations {
                    generation: 7,
                    stations: vec!["IU.ANMO".to_string()],
                },
            )
            .expect("assign stations");
            assert_eq!(assign.fencing_generation, 7);
            assert_eq!(assign.assigned_stations, vec!["IU.ANMO".to_string()]);

            let scope = send_control_request(
                &sock_path,
                "test-cli",
                &ControlRequest::SetScope {
                    rules: vec!["net:IU".to_string()],
                },
            )
            .expect("set scope");
            assert_eq!(scope.scope_rules, vec!["net:IU".to_string()]);

            let reload = send_control_request(&sock_path, "test-cli", &ControlRequest::Reload)
                .expect("reload");
            assert_eq!(reload.status, "reloaded");

            let health = send_control_request(&sock_path, "test-cli", &ControlRequest::Health)
                .expect("health");
            assert!(health.ok);
            assert_eq!(health.status, "healthy");
            assert_eq!(health.inventory.stations, 1);
            assert_eq!(health.fencing_generation, 7);
            assert!(health.assigned_stations.is_empty());
            assert!(health.scope_rules.is_empty());
            assert!(health.visible_stations.is_empty());

            let shut = send_control_request(&sock_path, "test-cli", &ControlRequest::Shutdown)
                .expect("shutdown");
            assert!(shut.ok);
        });

        while runtime.step_once().expect("step") {}
        client.join().expect("client join");
        assert!(!root.var_run_dir().join("demo.sock").exists());
    }

    /// `Health`, `Status` and `InventoryStats` replies of a runtime with `hooks`.
    fn health_replies(hooks: Box<dyn PluginHooks>) -> Vec<ControlResponse> {
        let dir = TempDir::new().expect("tempdir");
        let root = CrustRoot::from_path(dir.path()).expect("root");
        init_root(&root).expect("init root");
        let ctx = PluginContext::load_with_root(root, "demo").expect("load ctx");
        let sock_path = ctx.socket_path();
        let mut runtime = PluginRuntime::with_hooks(ctx, hooks).expect("runtime");
        runtime.bind().expect("bind");

        let client = thread::spawn(move || {
            let replies = [
                ControlRequest::Health,
                ControlRequest::Status,
                ControlRequest::InventoryStats,
            ]
            .map(|req| send_control_request(&sock_path, "cli", &req).expect("request"));
            send_control_request(&sock_path, "cli", &ControlRequest::Shutdown).expect("shutdown");
            replies.to_vec()
        });
        while runtime.step_once().expect("step") {}
        client.join().expect("client")
    }

    #[test]
    fn a_plugin_without_the_degraded_hook_is_healthy() {
        for reply in health_replies(Box::new(DefaultPluginHooks)) {
            assert!(reply.ok);
            assert_eq!(reply.status, "healthy");
            assert_eq!(reply.message, None);
        }
    }

    #[test]
    fn a_degraded_plugin_says_so_in_health_and_status_and_stays_ok() {
        struct Degraded;
        impl PluginHooks for Degraded {
            fn degraded(&self) -> Option<String> {
                Some("upstream is quiet".into())
            }
        }

        let replies = health_replies(Box::new(Degraded));
        for reply in &replies[..2] {
            assert!(reply.ok);
            assert_eq!(reply.status, "degraded");
            assert_eq!(reply.message.as_deref(), Some("upstream is quiet"));
        }
        assert_eq!(replies[2].status, "healthy");
        assert_eq!(replies[2].message, None);
    }

    #[test]
    fn on_shutdown_runs_once_across_shutdown_and_drop() {
        use std::sync::atomic::AtomicUsize;

        struct CountingShutdownHooks {
            calls: Arc<AtomicUsize>,
        }

        impl PluginHooks for CountingShutdownHooks {
            fn on_shutdown(&mut self) {
                self.calls.fetch_add(1, Ordering::SeqCst);
            }
        }

        let dir = TempDir::new().expect("tempdir");
        let root = CrustRoot::from_path(dir.path()).expect("root");
        init_root(&root).expect("init root");

        // 1) Normal RPC ControlRequest::Shutdown exit + Drop
        let calls = Arc::new(AtomicUsize::new(0));
        let ctx = PluginContext::load_with_root(root.clone(), "once-rpc").expect("load ctx");
        let sock_path = ctx.socket_path();
        let mut runtime = PluginRuntime::with_hooks(
            ctx,
            Box::new(CountingShutdownHooks {
                calls: Arc::clone(&calls),
            }),
        )
        .expect("runtime");
        runtime.bind().expect("bind");

        let client = thread::spawn(move || {
            let shut = send_control_request(&sock_path, "cli", &ControlRequest::Shutdown)
                .expect("shutdown");
            assert!(shut.ok);
        });

        while runtime.step_once().expect("step") {}
        client.join().expect("client");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        drop(runtime);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // 2) Signal/request_shutdown exit + Drop
        let calls2 = Arc::new(AtomicUsize::new(0));
        let ctx2 = PluginContext::load_with_root(root, "once-sig").expect("load ctx2");
        let mut runtime2 = PluginRuntime::with_hooks(
            ctx2,
            Box::new(CountingShutdownHooks {
                calls: Arc::clone(&calls2),
            }),
        )
        .expect("runtime2");
        runtime2.bind().expect("bind2");
        runtime2.request_shutdown();
        assert!(!runtime2.step_once().expect("step2"));
        assert_eq!(calls2.load(Ordering::SeqCst), 1);
        drop(runtime2);
        assert_eq!(calls2.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn bind_sets_restricted_permissions_on_var_run_and_socket() {
        let dir = TempDir::new().expect("tempdir");
        let root = CrustRoot::from_path(dir.path()).expect("root");
        init_root(&root).expect("init root");
        fs::set_permissions(root.var_run_dir(), fs::Permissions::from_mode(0o755))
            .expect("set initial permissive var/run mode");

        let ctx = PluginContext::load_with_root(root.clone(), "perms").expect("load ctx");
        let sock_path = ctx.socket_path();
        let mut runtime = PluginRuntime::new(ctx).expect("runtime");
        runtime.bind().expect("bind");

        let dir_mode = fs::metadata(root.var_run_dir())
            .expect("var/run metadata")
            .permissions()
            .mode()
            & 0o777;
        let sock_mode = fs::metadata(&sock_path)
            .expect("socket metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(sock_mode, 0o600);
    }

    #[test]
    fn station_tags_skips_disk_fallback_for_unbound_stations_in_inventory() {
        let dir = TempDir::new().expect("tempdir");
        let root = CrustRoot::from_path(dir.path()).expect("root");
        init_root(&root).expect("init root");
        fs::write(root.plugin_override_path("demo"), "tags = [\"base-tag\"]\n")
            .expect("write plugin config");

        let stationxml = r#"<?xml version="1.0" encoding="UTF-8"?>
<FDSNStationXML xmlns="http://www.fdsn.org/xml/station/1" schemaVersion="1.1">
  <Source>TEST</Source>
  <Created>2026-01-01T00:00:00Z</Created>
  <Network code="IU">
    <Station code="COLA">
      <Latitude>64.87</Latitude>
      <Longitude>-147.86</Longitude>
      <Elevation>84.0</Elevation>
    </Station>
  </Network>
</FDSNStationXML>"#;
        fs::write(root.inventory_dir().join("cola.xml"), stationxml).expect("write xml");
        sync_inventory(&root).expect("sync inventory");

        let ctx = PluginContext::load_with_root(root.clone(), "demo").expect("load ctx");

        // Write binding files AFTER context load to detect any unexpected disk fallback.
        let cola = StationId::parse("IU.COLA").expect("IU.COLA");
        let ale = StationId::parse("II.ALE").expect("II.ALE");
        fs::write(
            root.station_binding_path(&cola),
            "tags = [\"late-disk-tag\"]\n",
        )
        .expect("write late IU_COLA");
        fs::write(
            root.station_binding_path(&ale),
            "tags = [\"unmapped-disk-tag\"]\n",
        )
        .expect("write II_ALE");

        // Present in loaded inventory without a binding at load time -> returns base tags directly.
        assert_eq!(
            ctx.station_tags(&cola).expect("cola tags"),
            vec!["base-tag".to_string()]
        );
        // Not in loaded inventory -> still falls back to on-demand resolve_config.
        assert_eq!(
            ctx.station_tags(&ale).expect("ale tags"),
            vec!["unmapped-disk-tag".to_string()]
        );
    }
}

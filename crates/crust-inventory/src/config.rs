use std::fs;
use std::io::ErrorKind;

use crust_config::CrustRoot;
use serde::{Deserialize, Serialize};

use crate::error::InventoryError;
use crate::model::{InventorySnapshot, Station};

/// Pluggable Inventory source of truth configured in `etc/global.toml` (`[inventory].source`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InventorySourceConfig {
    /// Local StationXML, SC3ML, and Dataless SEED files under `$CRUSTCOMP_ROOT/etc/inventory/`.
    #[default]
    Files,
    /// Synchronized snapshots pulled from `crust-coord` Orchestrator.
    Orchestrator,
    /// SQLite database source.
    Sqlite,
    /// PostgreSQL database source.
    Postgres,
}

impl InventorySourceConfig {
    /// Return the canonical configuration string for this source kind.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Files => "files",
            Self::Orchestrator => "orchestrator",
            Self::Sqlite => "sqlite",
            Self::Postgres => "postgres",
        }
    }
}

/// Local read path mode configured in `etc/global.toml` (`[inventory].read_mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReadMode {
    /// Zero-copy `rkyv` memory-mapped cache (`var/cache/inventory.rkyv`).
    #[default]
    Rkyv,
    /// Direct SQL query path when backed by `sqlite` or `postgres`.
    Sql,
}

/// Parsed `[inventory]` configuration section from `etc/global.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct InventoryConfig {
    /// Source of truth (`files`, `orchestrator`, `sqlite`, `postgres`).
    #[serde(default)]
    pub source: InventorySourceConfig,
    /// Read path (`rkyv` default vs `sql` direct query).
    #[serde(default)]
    pub read_mode: ReadMode,
    /// Optional Orchestrator HTTP/IPC endpoint.
    #[serde(default)]
    pub endpoint: Option<String>,
    /// Optional SQLite path or PostgreSQL connection DSN.
    #[serde(default)]
    pub dsn: Option<String>,
    /// Opt-in flag to also compile `var/cache/inventory-responses.rkyv` during `sync_inventory`.
    #[serde(default)]
    pub sync_responses: bool,
}

#[derive(Debug, Default, Deserialize)]
struct GlobalConfigPartial {
    #[serde(default)]
    inventory: InventoryConfig,
}

impl InventoryConfig {
    /// Load `[inventory]` settings from `$CRUSTCOMP_ROOT/etc/global.toml`, returning defaults when absent.
    pub fn load_from_root(root: &CrustRoot) -> Result<Self, InventoryError> {
        let path = root.global_config_path();
        let contents = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Self::default()),
            Err(source) => return Err(InventoryError::Io { path, source }),
        };
        let parsed: GlobalConfigPartial = toml::from_str(&contents)
            .map_err(|source| InventoryError::ConfigParse { path, source })?;
        Ok(parsed.inventory)
    }
}

/// Direct-query trait for SQL-backed Inventory sources when `read_mode = "sql"`.
pub trait SqlInventoryQuery {
    /// Query the full snapshot directly from the SQL backend.
    fn query_snapshot(&self) -> Result<InventorySnapshot, InventoryError>;

    /// Query a single station by `NET` and `STA` directly from the SQL backend.
    fn query_station(
        &self,
        network: &str,
        station: &str,
    ) -> Result<Option<Station>, InventoryError>;
}

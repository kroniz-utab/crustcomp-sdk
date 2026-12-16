use std::path::PathBuf;

use thiserror::Error;

/// Errors returned while configuring, parsing, compiling, or reading Inventory metadata.
#[derive(Debug, Error)]
pub enum InventoryError {
    /// Filesystem I/O failure at a specific path.
    #[error("I/O error at {}: {source}", path.display())]
    Io {
        /// Target filesystem path.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Failed to parse TOML configuration from `etc/global.toml`.
    #[error("failed to parse inventory config in {}: {source}", path.display())]
    ConfigParse {
        /// Config file path.
        path: PathBuf,
        /// Underlying TOML parse error.
        #[source]
        source: toml::de::Error,
    },

    /// Unknown or unsupported Inventory file format.
    #[error("unrecognized inventory format in {}: {reason}", path.display())]
    UnknownFormat {
        /// Input file path.
        path: PathBuf,
        /// Detection failure detail.
        reason: String,
    },

    /// XML/SEED syntax or semantic parse error.
    #[error("failed to parse {format} inventory in {}: {reason}", path.display())]
    Parse {
        /// Format identifier (`"StationXML"`, `"SC3ML"`, `"Dataless SEED"`).
        format: &'static str,
        /// Input file path.
        path: PathBuf,
        /// Parse failure detail.
        reason: String,
    },

    /// Failed to serialize an `InventorySnapshot` to `rkyv`.
    #[error("failed to serialize inventory snapshot: {0}")]
    Serialize(String),

    /// Failed to validate or map a compiled inventory cache (`var/cache/inventory.rkyv` or
    /// `var/cache/inventory-responses.rkyv`).
    #[error("invalid inventory cache at {}: {reason}", path.display())]
    CacheValidation {
        /// Cache file path.
        path: PathBuf,
        /// Validation failure detail.
        reason: String,
    },

    /// Selected `inventory.source` backend is not supported by local file sync.
    #[error("unsupported inventory source '{source_kind}' for this operation: {reason}")]
    UnsupportedSource {
        /// Configured source name.
        source_kind: &'static str,
        /// Explanation.
        reason: String,
    },
}

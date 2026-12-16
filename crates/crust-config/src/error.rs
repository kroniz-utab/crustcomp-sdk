use std::path::PathBuf;

use thiserror::Error;

/// Errors returned while resolving `$CRUSTCOMP_ROOT` or merging layered TOML config.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Neither `--root`, `CRUSTCOMP_ROOT`, nor `HOME` is available.
    #[error("cannot resolve default $CRUSTCOMP_ROOT: HOME environment variable is unset")]
    MissingHomeDir,

    /// An explicit `--root` path was empty.
    #[error("root path cannot be empty")]
    InvalidRootPath,

    /// A plugin, profile, or station segment contains unsafe or empty characters.
    #[error("invalid {kind} identifier '{value}'")]
    InvalidIdentifier {
        /// Identifier category (`"plugin"`, `"profile"`, etc.).
        kind: &'static str,
        /// Offending value.
        value: String,
    },

    /// Station identifier did not match `NET.STA`.
    #[error("invalid station identifier '{0}': expected NET.STA")]
    InvalidStationId(String),

    /// CLI `--set` flag did not match `key=value`.
    #[error("invalid --set override '{0}': expected key=value with non-empty segments")]
    InvalidCliOverride(String),

    /// A `Binding Profile` listed in a `Station Binding` does not exist on disk.
    #[error("referenced Binding Profile '{profile}' not found at {}", path.display())]
    MissingProfile {
        /// Profile name.
        profile: String,
        /// Expected file path.
        path: PathBuf,
    },

    /// A reserved binding field (`profiles`, `tags`, `plugins`) had an unexpected TOML type.
    #[error("invalid '{field}' field in {}: {reason}", path.display())]
    InvalidBindingField {
        /// Config file path.
        path: PathBuf,
        /// Field name.
        field: &'static str,
        /// Validation failure reason.
        reason: String,
    },

    /// Filesystem error associated with a specific path.
    #[error("I/O error at {}: {source}", path.display())]
    Io {
        /// Target path.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Failed to parse a TOML file.
    #[error("TOML parse error in {}: {source}", path.display())]
    TomlParse {
        /// Config file path.
        path: PathBuf,
        /// Underlying TOML error.
        #[source]
        source: toml::de::Error,
    },

    /// Failed to deserialize the resolved TOML table into a typed Rust struct.
    #[error("failed to deserialize resolved configuration: {0}")]
    TomlDeserialize(#[from] toml::de::Error),

    /// Failed to serialize the resolved configuration to TOML.
    #[error("failed to serialize resolved configuration to TOML: {0}")]
    TomlSerialize(#[from] toml::ser::Error),

    /// Failed to serialize the resolved configuration to JSON.
    #[error("failed to serialize resolved configuration to JSON: {0}")]
    JsonSerialize(#[from] serde_json::Error),
}

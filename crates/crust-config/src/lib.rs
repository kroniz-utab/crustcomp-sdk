//! Layered TOML configuration and `$CRUSTCOMP_ROOT` management for CrustComP.

mod error;
pub mod import;
mod merge;
mod resolve;
mod root;

pub use error::ConfigError;
pub use merge::CliOverride;
pub use resolve::{ResolveRequest, ResolvedConfig, resolve_config, resolve_station_tags_batch};
pub use root::{CrustRoot, InitReport, StationId, init_root, write_file_atomic};

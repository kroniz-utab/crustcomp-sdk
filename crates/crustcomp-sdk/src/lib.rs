//! Facade for the CrustComP plugin SDK.
//!
//! Add one dependency and reach every SDK crate through a stable module path:
//!
//! ```toml
//! [dependencies]
//! crustcomp-sdk = "0.1"
//! ```
//!
//! Individual crates can still be added on their own (`crust-mseed`,
//! `crust-ipc`, ...) when only one piece is needed.

pub use crust_auth as auth;
pub use crust_config as config;
pub use crust_inventory as inventory;
pub use crust_ipc as ipc;
pub use crust_logging as logging;
pub use crust_marketplace as marketplace;
pub use crust_plugin_sdk as plugin;
pub use crust_recordstream as recordstream;

/// The CrustComP API version this SDK targets.
pub const CRUSTCOMP_API_VERSION: &str = "0.1.0";

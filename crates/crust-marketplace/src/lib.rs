//! Marketplace catalog management and selective Plugin installer with compatibility gating.

mod archive;
mod error;
mod gate;
mod manifest;
mod source;
mod store;

pub use archive::{
    MAX_ARCHIVE_ENTRIES, MAX_ARCHIVE_EXTRACTED_BYTES, PluginArchiveInput,
    build_plugin_archive_bytes, build_plugin_archive_bytes_with_files, extract_plugin_archive,
    extract_plugin_archive_with_limits, sha256_hex, sign_ed25519_hex, verify_ed25519_hex,
};
pub use error::MarketplaceError;
pub use gate::{
    CORE_API_VERSION, SUPPORTED_IPC_MAJOR, TARGET_ARCH, TARGET_OS,
    verify_catalog_archive_integrity, verify_catalog_matches_manifest,
    verify_manifest_compatibility,
};
pub use manifest::{
    CatalogPluginEntry, InstalledPluginRecord, InstalledRegistry, MarketplaceCatalog,
    MarketplaceKind, MarketplaceMeta, PluginManifest, RegisteredMarketplace,
    RegisteredMarketplaces, escape_control, validate_identifier, validate_plugin_name,
    validate_plugin_version, validate_relative_path,
};
pub use store::{
    InstallOptions, InstalledPluginSummary, PluginSearchHit, add_marketplace, add_marketplace_with,
    install_target, install_target_with, installed_registry_path, list_installed_plugins,
    list_marketplaces, load_installed_registry, load_marketplaces, marketplaces_registry_path,
    remove_marketplace, remove_plugin, search_plugins, update_marketplaces,
    update_marketplaces_with, upgrade_target, upgrade_target_with,
};

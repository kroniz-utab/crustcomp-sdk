use std::path::PathBuf;

use thiserror::Error;

/// Errors produced by Marketplace catalog operations, compatibility gating, and Plugin installation.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum MarketplaceError {
    /// An identifier (Marketplace, Plugin, Bundle, or path segment) failed validation.
    #[error("invalid {kind} identifier '{}'", crate::manifest::escape_control(.value))]
    InvalidIdentifier {
        /// Identifier category.
        kind: &'static str,
        /// Offending value.
        value: String,
    },

    /// Install or upgrade target syntax was invalid.
    #[error("invalid target '{0}': expected <plugin>@<marketplace> or a .tar.zst archive path")]
    InvalidTarget(String),

    /// A Marketplace with the given name is already registered.
    #[error("marketplace '{0}' is already registered")]
    MarketplaceAlreadyExists(String),

    /// Requested Marketplace is not registered in `etc/marketplaces.toml`.
    #[error("marketplace '{0}' is not registered")]
    MarketplaceNotFound(String),

    /// Requested Plugin was not found in the Marketplace catalog.
    #[error("plugin '{plugin}' not found in marketplace '{marketplace}'")]
    PluginNotFoundInMarketplace {
        /// Plugin name.
        plugin: String,
        /// Marketplace name.
        marketplace: String,
    },

    /// Requested Bundle was not found in the Marketplace catalog.
    #[error("bundle '{bundle}' not found in marketplace '{marketplace}'")]
    BundleNotFound {
        /// Bundle name.
        bundle: String,
        /// Marketplace name.
        marketplace: String,
    },

    /// Plugin is already installed and command was `install` without `--force`.
    #[error("plugin '{0}' is already installed (use 'plugin upgrade' or --force)")]
    PluginAlreadyInstalled(String),

    /// Plugin is not installed (for `upgrade` or `remove`).
    #[error("plugin '{0}' is not installed")]
    PluginNotInstalled(String),

    /// Other installed Plugins declare a dependency on the Plugin being removed.
    #[error("cannot remove plugin '{plugin}': required by installed plugin(s) {}", .dependents.join(", "))]
    PluginHasDependents {
        /// Plugin that was asked to be removed.
        plugin: String,
        /// Installed Plugins that depend on it.
        dependents: Vec<String>,
    },

    /// Cyclic dependency detected within a Bundle install plan.
    #[error("dependency cycle detected in install plan: {}", .0.join(" -> "))]
    DependencyCycle(Vec<String>),

    /// Plugin `crustcomp_api` semver requirement does not match the running core API.
    #[error(
        "compatibility gate rejected '{plugin}': crustcomp_api '{required}' does not match core API '{core}'"
    )]
    IncompatibleApi {
        /// Plugin name.
        plugin: String,
        /// Required semver range.
        required: String,
        /// Core API version.
        core: String,
    },

    /// Plugin `ipc_proto` major version is not supported by the core platform.
    #[error(
        "compatibility gate rejected '{plugin}': ipc_proto '{required}' is incompatible with supported IPC major {supported_major}.x"
    )]
    IncompatibleIpc {
        /// Plugin name.
        plugin: String,
        /// Declared IPC protocol version.
        required: String,
        /// Supported IPC major version.
        supported_major: u64,
    },

    /// Plugin OS or architecture does not match this platform (`linux` / `x86_64`).
    #[error(
        "compatibility gate rejected '{plugin}': target {found_os}/{found_arch} does not match {expected_os}/{expected_arch}"
    )]
    IncompatiblePlatform {
        /// Plugin name.
        plugin: String,
        /// Declared OS.
        found_os: String,
        /// Declared architecture.
        found_arch: String,
        /// Expected OS.
        expected_os: &'static str,
        /// Expected architecture.
        expected_arch: &'static str,
    },

    /// A required dependency Plugin is neither installed nor part of the active install plan.
    #[error("compatibility gate rejected '{plugin}': missing required dependency '{dependency}'")]
    MissingDependency {
        /// Plugin name.
        plugin: String,
        /// Missing dependency Plugin name.
        dependency: String,
    },

    /// Archive SHA-256 digest did not match the Marketplace catalog entry.
    #[error(
        "integrity gate rejected '{plugin}': SHA-256 mismatch (expected {expected}, got {actual})"
    )]
    ChecksumMismatch {
        /// Plugin name.
        plugin: String,
        /// Expected hex digest.
        expected: String,
        /// Actual hex digest.
        actual: String,
    },

    /// Marketplace defines a `public_key` but the catalog entry has no `signature`.
    #[error("integrity gate rejected '{plugin}': marketplace requires an Ed25519 signature")]
    SignatureMissing {
        /// Plugin name.
        plugin: String,
    },

    /// Catalog entry provides a `signature` but the Marketplace has no `public_key`.
    #[error(
        "integrity gate rejected '{plugin}': entry provides a signature but marketplace has no public_key"
    )]
    PublicKeyMissing {
        /// Plugin name.
        plugin: String,
    },

    /// A catalog's `public_key` is not 64 hex characters (32 bytes).
    #[error(
        "marketplace '{marketplace}' has an invalid public_key '{found}': expected 64 hex characters"
    )]
    InvalidPublicKey {
        /// Marketplace alias name.
        marketplace: String,
        /// Offending value.
        found: String,
    },

    /// A synced catalog's `public_key` differs from (or drops) the key pinned when the
    /// Marketplace was added.
    #[error(
        "marketplace '{marketplace}' public_key changed (pinned {pinned}, catalog has {found}); \
         if the publisher really rotated keys, run `crustcomp marketplace remove {marketplace}` \
         and add it again"
    )]
    PublicKeyChanged {
        /// Marketplace alias name.
        marketplace: String,
        /// Key pinned at `marketplace add` time.
        pinned: String,
        /// Key in the newly fetched catalog (`none` when dropped).
        found: String,
    },

    /// Ed25519 signature verification failed or was malformed.
    #[error("integrity gate rejected '{plugin}': invalid Ed25519 signature ({reason})")]
    InvalidSignature {
        /// Plugin name.
        plugin: String,
        /// Failure detail.
        reason: String,
    },

    /// Catalog metadata did not match `plugin.toml` extracted from the archive.
    #[error(
        "catalog/manifest mismatch for '{field}': catalog='{}', archive='{}'",
        crate::manifest::escape_control(.catalog),
        crate::manifest::escape_control(.archive)
    )]
    ManifestMismatch {
        /// Mismatched field name.
        field: &'static str,
        /// Value in `marketplace.toml`.
        catalog: String,
        /// Value in `plugin.toml`.
        archive: String,
    },

    /// Archive structure, compression, or entry paths were invalid or unsafe.
    #[error("invalid plugin archive: {reason}")]
    InvalidArchive {
        /// Failure reason.
        reason: String,
    },

    /// Declared `entrypoint` executable was not present in the extracted archive.
    #[error("plugin '{plugin}' archive missing declared entrypoint '{entrypoint}'")]
    MissingEntrypoint {
        /// Plugin name.
        plugin: String,
        /// Relative entrypoint path.
        entrypoint: String,
    },

    /// Source or archive URL is not encrypted, and no exception applies.
    #[error(
        "'{}' is not encrypted; use https:// or ssh:// (for a registered marketplace: remove it \
         and add it again). A signed marketplace may be used with --allow-insecure",
        crate::manifest::escape_control(.origin)
    )]
    InsecureSource {
        /// Offending source or archive URL.
        origin: String,
    },

    /// Offered version is lower than the installed one, or the two cannot be compared.
    #[error(
        "refusing to replace '{plugin}' {} with {}: not a newer version; \
         pass --allow-downgrade to do it anyway",
        crate::manifest::escape_control(.installed),
        crate::manifest::escape_control(.offered)
    )]
    DowngradeRefused {
        /// Plugin name.
        plugin: String,
        /// Installed version.
        installed: String,
        /// Version in the Marketplace catalog.
        offered: String,
    },

    /// Failed to fetch catalog or archive from local path, HTTP(S), or Git source.
    #[error("failed to fetch from '{origin}': {reason}")]
    FetchFailed {
        /// Source location.
        origin: String,
        /// Failure detail.
        reason: String,
    },

    /// Atomic activation failed and was rolled back.
    #[error("failed to activate plugin '{plugin}': {reason}")]
    ActivationFailed {
        /// Plugin name.
        plugin: String,
        /// Failure detail.
        reason: String,
    },

    /// Filesystem I/O error bound to a path.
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
        /// File path.
        path: PathBuf,
        /// Underlying TOML error.
        #[source]
        source: toml::de::Error,
    },

    /// Failed to serialize a TOML structure.
    #[error("TOML serialization error: {0}")]
    TomlSerialize(#[from] toml::ser::Error),

    /// Failed to serialize a JSON structure.
    #[error("JSON serialization error: {0}")]
    JsonSerialize(#[from] serde_json::Error),
}

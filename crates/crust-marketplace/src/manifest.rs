use std::borrow::Cow;
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::MarketplaceError;

/// Render control characters (ESC, BEL, C1, ...) as `\u{..}` text so untrusted catalog strings
/// cannot drive the terminal; printable Unicode is left untouched.
pub fn escape_control(s: &str) -> Cow<'_, str> {
    if !s.chars().any(char::is_control) {
        return Cow::Borrowed(s);
    }
    s.chars()
        .flat_map(|c| {
            if c.is_control() {
                c.escape_default().collect::<Vec<_>>()
            } else {
                vec![c]
            }
        })
        .collect::<String>()
        .into()
}

/// Validate a safe single-segment identifier (Marketplace, Plugin, or Bundle name).
pub fn validate_identifier(kind: &'static str, value: &str) -> Result<(), MarketplaceError> {
    if value.is_empty()
        || value == "."
        || value == ".."
        || value.contains('/')
        || value.contains('\\')
        || value.contains('\0')
        || value.contains('@')
        || value.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(MarketplaceError::InvalidIdentifier {
            kind,
            value: value.to_string(),
        });
    }
    Ok(())
}

/// Validate a Plugin name for install/enable/spawn: an identifier that is not the supervisor's own
/// name (`crustcompd` owns `var/run/crustcompd.sock` and `var/log/crustcompd.log`).
///
/// Remove/disable/logs keep using [`validate_identifier`] so a pre-existing entry stays removable.
pub fn validate_plugin_name(value: &str) -> Result<(), MarketplaceError> {
    validate_identifier("plugin", value)?;
    if value == "crustcompd" {
        return Err(MarketplaceError::InvalidIdentifier {
            kind: "plugin (reserved name)",
            value: value.to_string(),
        });
    }
    Ok(())
}

/// Validate that a Plugin version is SemVer, so an upgrade can be told from a downgrade.
pub fn validate_plugin_version(value: &str) -> Result<(), MarketplaceError> {
    semver::Version::parse(value)
        .map(|_| ())
        .map_err(|_| MarketplaceError::InvalidIdentifier {
            kind: "plugin version (expected SemVer such as 0.1.4 or 0.1.4-nightly.2)",
            value: value.to_string(),
        })
}

/// Validate a relative path inside an archive or Marketplace directory without traversal.
pub fn validate_relative_path(kind: &'static str, raw: &str) -> Result<PathBuf, MarketplaceError> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') {
        return Err(MarketplaceError::InvalidIdentifier {
            kind,
            value: raw.to_string(),
        });
    }
    let path = Path::new(raw);
    if path.is_absolute() {
        return Err(MarketplaceError::InvalidIdentifier {
            kind,
            value: raw.to_string(),
        });
    }
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(seg) => normalized.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(MarketplaceError::InvalidIdentifier {
                    kind,
                    value: raw.to_string(),
                });
            }
        }
    }
    if normalized.as_os_str().is_empty() {
        return Err(MarketplaceError::InvalidIdentifier {
            kind,
            value: raw.to_string(),
        });
    }
    Ok(normalized)
}

/// `[marketplace]` header metadata inside `marketplace.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarketplaceMeta {
    /// Human/canonical Marketplace name.
    pub name: String,
    /// Optional Marketplace description.
    #[serde(default)]
    pub description: Option<String>,
    /// Optional Ed25519 verifying key encoded as 64 lowercase/uppercase hex characters.
    #[serde(default)]
    pub public_key: Option<String>,
}

/// Single `[[plugins]]` catalog entry inside `marketplace.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogPluginEntry {
    /// Plugin name.
    pub name: String,
    /// Semver version string.
    pub version: String,
    /// Optional short description.
    #[serde(default)]
    pub description: Option<String>,
    /// Relative path (to Marketplace root) or HTTP(S)/file URL to the `.tar.zst` archive.
    pub archive: String,
    /// Expected SHA-256 hex digest of the `.tar.zst` archive bytes.
    pub sha256: String,
    /// Optional Ed25519 signature hex over the `.tar.zst` archive bytes.
    #[serde(default)]
    pub signature: Option<String>,
    /// Required `crustcomp` core API semver requirement (e.g. `"^0.1.0"`).
    pub crustcomp_api: String,
    /// Declared IPC protocol version (e.g. `"1.0"`).
    pub ipc_proto: String,
    /// Target operating system (e.g. `"linux"`).
    pub os: String,
    /// Target CPU architecture (e.g. `"x86_64"`).
    pub arch: String,
    /// Required dependency Plugin names.
    #[serde(default)]
    pub dependencies: Vec<String>,
}

impl CatalogPluginEntry {
    /// Construct a catalog entry from a [`PluginManifest`] and its archive coordinates/digests.
    pub fn from_manifest(
        manifest: &PluginManifest,
        archive: String,
        sha256: String,
        signature: Option<String>,
    ) -> Self {
        Self {
            name: manifest.name.clone(),
            version: manifest.version.clone(),
            description: manifest.description.clone(),
            archive,
            sha256,
            signature,
            crustcomp_api: manifest.crustcomp_api.clone(),
            ipc_proto: manifest.ipc_proto.clone(),
            os: manifest.os.clone(),
            arch: manifest.arch.clone(),
            dependencies: manifest.dependencies.clone(),
        }
    }
}

/// Parsed `marketplace.toml` catalog document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarketplaceCatalog {
    /// `[marketplace]` section.
    pub marketplace: MarketplaceMeta,
    /// `[[plugins]]` catalog entries.
    #[serde(default)]
    pub plugins: Vec<CatalogPluginEntry>,
    /// `[bundles]` map of bundle name to list of Plugin names.
    #[serde(default)]
    pub bundles: BTreeMap<String, Vec<String>>,
}

impl MarketplaceCatalog {
    /// Parse a `marketplace.toml` catalog from a TOML string.
    pub fn from_toml_str(path: &Path, raw: &str) -> Result<Self, MarketplaceError> {
        toml::from_str(raw).map_err(|source| MarketplaceError::TomlParse {
            path: path.to_path_buf(),
            source,
        })
    }

    /// Serialize the catalog to pretty TOML.
    pub fn to_toml_string(&self) -> Result<String, MarketplaceError> {
        Ok(toml::to_string_pretty(self)?)
    }

    /// Find a Plugin entry by name.
    pub fn find_plugin(&self, name: &str) -> Option<&CatalogPluginEntry> {
        self.plugins.iter().find(|entry| entry.name == name)
    }
}

/// `plugin.toml` manifest embedded inside each `.tar.zst` Plugin archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginManifest {
    /// Plugin name.
    pub name: String,
    /// Semver version string.
    pub version: String,
    /// Optional short description.
    #[serde(default)]
    pub description: Option<String>,
    /// Relative path inside the Plugin directory to the executable binary.
    pub entrypoint: String,
    /// Required core API semver requirement (e.g. `"^0.1.0"`).
    pub crustcomp_api: String,
    /// Supported IPC protocol version (`major.minor`, e.g. `"1.0"`).
    pub ipc_proto: String,
    /// Target OS (e.g. `"linux"`).
    pub os: String,
    /// Target architecture (e.g. `"x86_64"`).
    pub arch: String,
    /// Required dependency Plugin names.
    #[serde(default)]
    pub dependencies: Vec<String>,
    /// Capability tokens provided by this Plugin.
    #[serde(default)]
    pub provides: Vec<String>,
    /// Capability tokens consumed by this Plugin.
    #[serde(default)]
    pub consumes: Vec<String>,
}

impl PluginManifest {
    /// Parse `plugin.toml` from a TOML string.
    pub fn from_toml_str(path: &Path, raw: &str) -> Result<Self, MarketplaceError> {
        toml::from_str(raw).map_err(|source| MarketplaceError::TomlParse {
            path: path.to_path_buf(),
            source,
        })
    }

    /// Serialize `plugin.toml` to pretty TOML.
    pub fn to_toml_string(&self) -> Result<String, MarketplaceError> {
        Ok(toml::to_string_pretty(self)?)
    }

    /// Serialize `plugin.toml` to pretty JSON.
    pub fn to_json_string(&self) -> Result<String, MarketplaceError> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}

/// Transport kind of a registered Marketplace source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MarketplaceKind {
    /// Local filesystem directory or `file://` directory.
    Directory,
    /// HTTP or HTTPS index serving `marketplace.toml` and archives.
    Http,
    /// Git repository cloned/pulled locally.
    Git,
}

impl MarketplaceKind {
    /// Lowercase label for CLI display.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Directory => "directory",
            Self::Http => "http",
            Self::Git => "git",
        }
    }
}

/// Entry persisted in `$CRUSTCOMP_ROOT/etc/marketplaces.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisteredMarketplace {
    /// Local alias name for the Marketplace.
    pub name: String,
    /// Source path or URL as registered by the user.
    pub source: String,
    /// Detected transport kind.
    pub kind: MarketplaceKind,
    /// Ed25519 key pinned from the catalog at `marketplace add` (lowercase hex); later
    /// syncs must present the same key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// Whether the trust decision (signed key or explicitly unsigned) was recorded at add/update
    /// time; `false` only on legacy registries written before key pinning existed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub key_pinned: bool,
}

/// Persisted list of registered Marketplaces in `$CRUSTCOMP_ROOT/etc/marketplaces.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisteredMarketplaces {
    /// Registered Marketplace entries.
    #[serde(default)]
    pub marketplaces: Vec<RegisteredMarketplace>,
}

/// Persisted record for an installed Plugin in `$CRUSTCOMP_ROOT/plugins/installed.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledPluginRecord {
    /// Plugin name.
    pub name: String,
    /// Installed semver version.
    pub version: String,
    /// Marketplace name if installed from a Marketplace, or `None` for local tarballs.
    #[serde(default)]
    pub marketplace: Option<String>,
    /// Archive source path or URL.
    pub source_archive: String,
    /// Verified SHA-256 hex digest of the installed archive.
    pub sha256: String,
    /// Relative entrypoint binary path inside `$CRUSTCOMP_ROOT/plugins/<name>/`.
    pub entrypoint: String,
    /// Declared `crustcomp_api` requirement.
    pub crustcomp_api: String,
    /// Declared `ipc_proto` version.
    pub ipc_proto: String,
    /// Target OS.
    pub os: String,
    /// Target architecture.
    pub arch: String,
    /// Required dependency Plugin names.
    #[serde(default)]
    pub dependencies: Vec<String>,
    /// Provided capabilities.
    #[serde(default)]
    pub provides: Vec<String>,
    /// Consumed capabilities.
    #[serde(default)]
    pub consumes: Vec<String>,
}

/// Persisted registry at `$CRUSTCOMP_ROOT/plugins/installed.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledRegistry {
    /// Installed Plugin records.
    #[serde(default)]
    pub plugins: Vec<InstalledPluginRecord>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_identifier_rejects_control_characters() {
        for bad in ["ev\x1bil", "a\x07b", "a\u{9b}b", "a\x7fb"] {
            assert!(validate_identifier("plugin", bad).is_err(), "{bad:?}");
        }
        assert!(validate_identifier("plugin", "ünï-地震").is_ok());
    }

    #[test]
    fn validate_plugin_name_rejects_crustcompd() {
        assert!(validate_plugin_name("crustcompd").is_err());
        assert!(validate_plugin_name("seedcrust").is_ok());
    }

    #[test]
    fn validate_identifier_still_accepts_crustcompd() {
        // remove/disable/logs of an already-present entry must keep working.
        assert!(validate_identifier("plugin", "crustcompd").is_ok());
    }

    #[test]
    fn invalid_identifier_message_escapes_control_characters() {
        let msg = validate_identifier("plugin", "ev\x1b[2Jil")
            .unwrap_err()
            .to_string();
        assert!(msg.contains("\\u{1b}[2Jil"), "{msg}");
        assert!(!msg.contains('\x1b'), "{msg:?}");
    }

    #[test]
    fn escape_control_keeps_printable_unicode() {
        assert_eq!(escape_control("Gempa ü 地震"), "Gempa ü 地震");
        assert_eq!(escape_control("a\x1b\x07b"), "a\\u{1b}\\u{7}b");
    }
}

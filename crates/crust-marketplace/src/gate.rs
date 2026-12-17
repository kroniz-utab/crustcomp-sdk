use std::collections::BTreeSet;

use semver::{Version, VersionReq};

use crate::archive::{sha256_hex, verify_ed25519_hex};
use crate::error::MarketplaceError;
use crate::manifest::{CatalogPluginEntry, MarketplaceCatalog, PluginManifest};

/// Current `crustcomp` core API version enforced by the compatibility gate.
pub const CORE_API_VERSION: &str = "0.1.0";

/// Supported IPC protocol major version enforced by the compatibility gate.
pub const SUPPORTED_IPC_MAJOR: u64 = 1;

/// Supported target OS (`ADR-0005`).
pub const TARGET_OS: &str = "linux";

/// Supported target architecture (`ADR-0005`).
pub const TARGET_ARCH: &str = "x86_64";

/// Verify SHA-256 digest and optional Ed25519 signature for an archive fetched from a Marketplace.
///
/// Setting `force` to `true` skips SHA-256 and Ed25519 signature verification; never pass
/// `force = true` for archives or Marketplaces from an untrusted or possibly compromised source.
pub fn verify_catalog_archive_integrity(
    catalog: &MarketplaceCatalog,
    entry: &CatalogPluginEntry,
    archive_bytes: &[u8],
    force: bool,
) -> Result<String, MarketplaceError> {
    let actual_sha = sha256_hex(archive_bytes);
    if !actual_sha.eq_ignore_ascii_case(&entry.sha256) && !force {
        return Err(MarketplaceError::ChecksumMismatch {
            plugin: entry.name.clone(),
            expected: entry.sha256.clone(),
            actual: actual_sha,
        });
    }

    match (&catalog.marketplace.public_key, &entry.signature) {
        (Some(pub_hex), Some(sig_hex)) => {
            if !force {
                verify_ed25519_hex(&entry.name, pub_hex, archive_bytes, sig_hex)?;
            }
        }
        (Some(_), None) => {
            if !force {
                return Err(MarketplaceError::SignatureMissing {
                    plugin: entry.name.clone(),
                });
            }
        }
        (None, Some(_)) => {
            if !force {
                return Err(MarketplaceError::PublicKeyMissing {
                    plugin: entry.name.clone(),
                });
            }
        }
        (None, None) => {}
    }

    Ok(actual_sha)
}

/// Verify that a catalog entry matches the `plugin.toml` extracted from its archive.
///
/// Setting `force` to `true` skips catalog-to-manifest name and version verification; never pass
/// `force = true` for untrusted or possibly compromised sources.
pub fn verify_catalog_matches_manifest(
    entry: &CatalogPluginEntry,
    manifest: &PluginManifest,
    force: bool,
) -> Result<(), MarketplaceError> {
    if force {
        return Ok(());
    }
    if entry.name != manifest.name {
        return Err(MarketplaceError::ManifestMismatch {
            field: "name",
            catalog: entry.name.clone(),
            archive: manifest.name.clone(),
        });
    }
    if entry.version != manifest.version {
        return Err(MarketplaceError::ManifestMismatch {
            field: "version",
            catalog: entry.version.clone(),
            archive: manifest.version.clone(),
        });
    }
    Ok(())
}

/// Enforce the pre-install compatibility gate against `plugin.toml` before activation.
///
/// Setting `force` to `true` skips platform, Core API, IPC protocol, and dependency compatibility
/// checks; never pass `force = true` for untrusted or possibly compromised sources.
pub fn verify_manifest_compatibility(
    manifest: &PluginManifest,
    installed_plugins: &BTreeSet<String>,
    planned_plugins: &BTreeSet<String>,
    force: bool,
) -> Result<(), MarketplaceError> {
    if force {
        return Ok(());
    }

    if manifest.os != TARGET_OS || manifest.arch != TARGET_ARCH {
        return Err(MarketplaceError::IncompatiblePlatform {
            plugin: manifest.name.clone(),
            found_os: manifest.os.clone(),
            found_arch: manifest.arch.clone(),
            expected_os: TARGET_OS,
            expected_arch: TARGET_ARCH,
        });
    }

    let core_version =
        Version::parse(CORE_API_VERSION).map_err(|err| MarketplaceError::ActivationFailed {
            plugin: manifest.name.clone(),
            reason: format!("invalid internal core API version: {err}"),
        })?;
    let api_req = VersionReq::parse(&manifest.crustcomp_api).map_err(|_| {
        MarketplaceError::IncompatibleApi {
            plugin: manifest.name.clone(),
            required: manifest.crustcomp_api.clone(),
            core: CORE_API_VERSION.to_string(),
        }
    })?;
    if !api_req.matches(&core_version) {
        return Err(MarketplaceError::IncompatibleApi {
            plugin: manifest.name.clone(),
            required: manifest.crustcomp_api.clone(),
            core: CORE_API_VERSION.to_string(),
        });
    }

    let ipc_major =
        parse_ipc_major(&manifest.ipc_proto).ok_or_else(|| MarketplaceError::IncompatibleIpc {
            plugin: manifest.name.clone(),
            required: manifest.ipc_proto.clone(),
            supported_major: SUPPORTED_IPC_MAJOR,
        })?;
    if ipc_major != SUPPORTED_IPC_MAJOR {
        return Err(MarketplaceError::IncompatibleIpc {
            plugin: manifest.name.clone(),
            required: manifest.ipc_proto.clone(),
            supported_major: SUPPORTED_IPC_MAJOR,
        });
    }

    for dep in &manifest.dependencies {
        if !installed_plugins.contains(dep) && !planned_plugins.contains(dep) {
            return Err(MarketplaceError::MissingDependency {
                plugin: manifest.name.clone(),
                dependency: dep.clone(),
            });
        }
    }

    Ok(())
}

fn parse_ipc_major(raw: &str) -> Option<u64> {
    let (major_str, minor_str) = raw.split_once('.')?;
    let major = major_str.parse::<u64>().ok()?;
    let _minor = minor_str.parse::<u64>().ok()?;
    Some(major)
}

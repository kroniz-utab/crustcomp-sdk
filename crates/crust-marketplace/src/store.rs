use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use crust_config::CrustRoot;
use semver::Version;
use tempfile::TempDir;

use crate::archive::{extract_plugin_archive, sha256_hex};
use crate::error::MarketplaceError;
use crate::gate::{
    verify_catalog_archive_integrity, verify_catalog_matches_manifest,
    verify_manifest_compatibility,
};
use crate::manifest::{
    CatalogPluginEntry, InstalledPluginRecord, InstalledRegistry, MarketplaceCatalog,
    PluginManifest, RegisteredMarketplace, RegisteredMarketplaces, validate_identifier,
    validate_plugin_name,
};
use crate::source::{
    classify_source, ensure_encrypted, fetch_archive_bytes, load_cached_catalog,
    marketplace_cache_dir, sync_marketplace_catalog, write_file_atomic,
};

/// Search result entry returned by [`search_plugins`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginSearchHit {
    /// Marketplace alias name.
    pub marketplace: String,
    /// Catalog entry.
    pub entry: CatalogPluginEntry,
}

/// Summary of an installed or upgraded Plugin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledPluginSummary {
    /// Installed record.
    pub record: InstalledPluginRecord,
    /// `true` if an existing installation was upgraded; `false` for fresh install.
    pub upgraded: bool,
}

/// Operator opt-ins for [`install_target_with`] and [`upgrade_target_with`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InstallOptions {
    /// Overwrite an existing install and skip platform, API, IPC and dependency checks. Archives
    /// from a Marketplace are still checked against its catalog (SHA-256, signature, name, version).
    pub force: bool,
    /// Accept a Marketplace version that is lower than, or not comparable with, the installed one.
    pub allow_downgrade: bool,
    /// Accept an unencrypted source or archive URL from a signed Marketplace.
    pub allow_insecure: bool,
}

/// Path to `$CRUSTCOMP_ROOT/etc/marketplaces.toml`.
pub fn marketplaces_registry_path(root: &CrustRoot) -> PathBuf {
    root.etc_dir().join("marketplaces.toml")
}

/// Path to `$CRUSTCOMP_ROOT/plugins/installed.toml`.
pub fn installed_registry_path(root: &CrustRoot) -> PathBuf {
    root.plugins_dir().join("installed.toml")
}

/// Load registered Marketplaces from `$CRUSTCOMP_ROOT/etc/marketplaces.toml` (empty if absent).
pub fn load_marketplaces(root: &CrustRoot) -> Result<RegisteredMarketplaces, MarketplaceError> {
    let path = marketplaces_registry_path(root);
    if !path.is_file() {
        return Ok(RegisteredMarketplaces::default());
    }
    let raw = fs::read_to_string(&path).map_err(|source| MarketplaceError::Io {
        path: path.clone(),
        source,
    })?;
    toml::from_str(&raw).map_err(|source| MarketplaceError::TomlParse { path, source })
}

/// Persist `$CRUSTCOMP_ROOT/etc/marketplaces.toml` atomically.
fn save_marketplaces(
    root: &CrustRoot,
    reg: &RegisteredMarketplaces,
) -> Result<(), MarketplaceError> {
    let path = marketplaces_registry_path(root);
    let rendered = toml::to_string_pretty(reg)?;
    write_file_atomic(&path, rendered.as_bytes())
}

/// Load installed Plugin records from `$CRUSTCOMP_ROOT/plugins/installed.toml` (empty if absent).
pub fn load_installed_registry(root: &CrustRoot) -> Result<InstalledRegistry, MarketplaceError> {
    let path = installed_registry_path(root);
    if !path.is_file() {
        return Ok(InstalledRegistry::default());
    }
    let raw = fs::read_to_string(&path).map_err(|source| MarketplaceError::Io {
        path: path.clone(),
        source,
    })?;
    toml::from_str(&raw).map_err(|source| MarketplaceError::TomlParse { path, source })
}

/// Persist `$CRUSTCOMP_ROOT/plugins/installed.toml` atomically.
fn save_installed_registry(
    root: &CrustRoot,
    reg: &InstalledRegistry,
) -> Result<(), MarketplaceError> {
    let path = installed_registry_path(root);
    let rendered = toml::to_string_pretty(reg)?;
    write_file_atomic(&path, rendered.as_bytes())
}

/// [`add_marketplace_with`] without `allow_insecure`.
pub fn add_marketplace(
    root: &CrustRoot,
    name: &str,
    source: &str,
) -> Result<RegisteredMarketplace, MarketplaceError> {
    add_marketplace_with(root, name, source, false)
}

/// Register a new Marketplace under `name` pointing at `source`, syncing its `marketplace.toml`.
///
/// An unencrypted `source` is refused unless it is a loopback address, or `allow_insecure` is set
/// and the catalog publishes a `public_key`.
pub fn add_marketplace_with(
    root: &CrustRoot,
    name: &str,
    source: &str,
    allow_insecure: bool,
) -> Result<RegisteredMarketplace, MarketplaceError> {
    validate_identifier("marketplace", name)?;
    let mut reg = load_marketplaces(root)?;
    if reg.marketplaces.iter().any(|m| m.name == name) {
        return Err(MarketplaceError::MarketplaceAlreadyExists(name.to_string()));
    }

    let kind = classify_source(source)?;
    // A failed add may have left a clone of another source behind.
    remove_marketplace_cache(root, name)?;
    let catalog = sync_marketplace_catalog(root, name, source, kind, None, allow_insecure)?;
    let entry = RegisteredMarketplace {
        name: name.to_string(),
        source: source.to_string(),
        kind,
        public_key: catalog
            .marketplace
            .public_key
            .map(|key| key.to_ascii_lowercase()),
        key_pinned: true,
    };
    reg.marketplaces.push(entry.clone());
    save_marketplaces(root, &reg)?;
    Ok(entry)
}

/// List all registered Marketplaces.
pub fn list_marketplaces(root: &CrustRoot) -> Result<Vec<RegisteredMarketplace>, MarketplaceError> {
    Ok(load_marketplaces(root)?.marketplaces)
}

/// [`update_marketplaces_with`] without `allow_insecure`.
pub fn update_marketplaces(
    root: &CrustRoot,
    name: Option<&str>,
) -> Result<Vec<String>, MarketplaceError> {
    update_marketplaces_with(root, name, false)
}

/// Refresh cached `marketplace.toml` for one Marketplace, or all registered Marketplaces when `name` is `None`.
pub fn update_marketplaces_with(
    root: &CrustRoot,
    name: Option<&str>,
    allow_insecure: bool,
) -> Result<Vec<String>, MarketplaceError> {
    let mut reg = load_marketplaces(root)?;
    if let Some(target) = name {
        validate_identifier("marketplace", target)?;
        if !reg.marketplaces.iter().any(|m| m.name == target) {
            return Err(MarketplaceError::MarketplaceNotFound(target.to_string()));
        }
    }
    let mut updated = Vec::new();
    let mut newly_pinned = false;
    // One bad Marketplace must not block refreshing the others: sync all, then report the first error.
    let mut first_err = None;
    for mkt in reg
        .marketplaces
        .iter_mut()
        .filter(|m| name.is_none_or(|target| m.name == target))
    {
        match sync_pinned(root, mkt, allow_insecure) {
            Ok(pinned_now) => {
                newly_pinned |= pinned_now;
                updated.push(mkt.name.clone());
            }
            Err(err) => {
                first_err.get_or_insert(err);
            }
        }
    }
    if newly_pinned {
        save_marketplaces(root, &reg)?;
    }
    first_err.map_or(Ok(updated), Err)
}

/// Sync one Marketplace against its pinned key; returns `true` when the registry entry changed.
fn sync_pinned(
    root: &CrustRoot,
    mkt: &mut RegisteredMarketplace,
    allow_insecure: bool,
) -> Result<bool, MarketplaceError> {
    // Registries written before key pinning (`key_pinned == false`, `public_key == None`) fall
    // back to the last synced catalog's key. With neither a recorded decision nor a readable cache
    // there is nothing to anchor trust to, so fail closed instead of trusting whatever key the
    // source presents now.
    let pinned = match (&mkt.public_key, mkt.key_pinned) {
        (Some(key), _) => Some(key.clone()),
        (None, true) => None,
        (None, false) => load_cached_catalog(root, &mkt.name)
            .map_err(|_| MarketplaceError::FetchFailed {
                origin: mkt.source.clone(),
                reason: format!(
                    "marketplace '{0}' has no pinned public_key and no cached catalog to derive one from; \
                     run `crustcomp marketplace remove {0}` and add it again",
                    mkt.name
                ),
            })?
            .marketplace
            .public_key,
    };
    let catalog = sync_marketplace_catalog(
        root,
        &mkt.name,
        &mkt.source,
        mkt.kind,
        pinned.as_deref(),
        allow_insecure,
    )?;
    let mut changed = !mkt.key_pinned;
    mkt.key_pinned = true;
    if mkt.public_key.is_none()
        && let Some(key) = catalog.marketplace.public_key
    {
        mkt.public_key = Some(key.to_ascii_lowercase());
        changed = true;
    }
    Ok(changed)
}

/// Unregister a Marketplace and remove its local catalog cache.
pub fn remove_marketplace(root: &CrustRoot, name: &str) -> Result<(), MarketplaceError> {
    validate_identifier("marketplace", name)?;
    let mut reg = load_marketplaces(root)?;
    let before = reg.marketplaces.len();
    reg.marketplaces.retain(|m| m.name != name);
    if reg.marketplaces.len() == before {
        return Err(MarketplaceError::MarketplaceNotFound(name.to_string()));
    }
    save_marketplaces(root, &reg)?;
    remove_marketplace_cache(root, name)
}

fn remove_marketplace_cache(root: &CrustRoot, name: &str) -> Result<(), MarketplaceError> {
    let cache_dir = marketplace_cache_dir(root, name);
    if cache_dir.exists() {
        fs::remove_dir_all(&cache_dir).map_err(|source| MarketplaceError::Io {
            path: cache_dir,
            source,
        })?;
    }
    Ok(())
}

/// Search available Plugins across all registered Marketplaces (case-insensitive substring match).
pub fn search_plugins(
    root: &CrustRoot,
    query: Option<&str>,
) -> Result<Vec<PluginSearchHit>, MarketplaceError> {
    let reg = load_marketplaces(root)?;
    let needle = query.map(|q| q.to_ascii_lowercase());
    let mut hits = Vec::new();

    for mkt in &reg.marketplaces {
        let catalog = load_cached_catalog(root, &mkt.name)?;
        for entry in catalog.plugins {
            // A hostile catalog must not break (or inject into) the whole search.
            if validate_identifier("plugin", &entry.name).is_err() {
                continue;
            }
            let matched = match &needle {
                None => true,
                Some(q) => {
                    entry.name.to_ascii_lowercase().contains(q)
                        || entry
                            .description
                            .as_deref()
                            .unwrap_or("")
                            .to_ascii_lowercase()
                            .contains(q)
                }
            };
            if matched {
                hits.push(PluginSearchHit {
                    marketplace: mkt.name.clone(),
                    entry,
                });
            }
        }
    }

    Ok(hits)
}

/// [`install_target_with`] with only [`InstallOptions::force`] chosen.
pub fn install_target(
    root: &CrustRoot,
    target: &str,
    bundle: bool,
    force: bool,
) -> Result<Vec<InstalledPluginSummary>, MarketplaceError> {
    let opts = InstallOptions {
        force,
        ..InstallOptions::default()
    };
    install_target_with(root, target, bundle, &opts)
}

/// Install a Plugin (`<plugin>@<marketplace>` or `<path.tar.zst>`) or a Bundle (`--bundle <bundle>@<marketplace>`).
pub fn install_target_with(
    root: &CrustRoot,
    target: &str,
    bundle: bool,
    opts: &InstallOptions,
) -> Result<Vec<InstalledPluginSummary>, MarketplaceError> {
    if bundle {
        let (bundle_name, mkt_name) = parse_at_target(target)?;
        return install_bundle(root, bundle_name, mkt_name, opts);
    }

    let tarball_path = Path::new(target);
    if is_local_archive_target(target) {
        let summary = install_from_local_tarball(root, tarball_path, false, opts.force)?;
        return Ok(vec![summary]);
    }

    if let Some((plugin_name, mkt_name)) = try_parse_at_target(target)? {
        let summary = install_from_marketplace(root, plugin_name, mkt_name, false, opts)?;
        return Ok(vec![summary]);
    }

    Err(MarketplaceError::InvalidTarget(target.to_string()))
}

/// Decided by the string alone, never the filesystem: a stray file named `x@y` in the cwd must
/// not hijack a `<plugin>@<marketplace>` target. Use `./x@y` for an extensionless local archive.
fn is_local_archive_target(target: &str) -> bool {
    target.ends_with(".tar.zst") || target.contains('/')
}

/// [`upgrade_target_with`] with only [`InstallOptions::force`] chosen.
pub fn upgrade_target(
    root: &CrustRoot,
    target: &str,
    force: bool,
) -> Result<InstalledPluginSummary, MarketplaceError> {
    let opts = InstallOptions {
        force,
        ..InstallOptions::default()
    };
    upgrade_target_with(root, target, &opts)
}

/// Upgrade an already-installed Plugin (`<name>@<marketplace>` or local `<path.tar.zst>`).
pub fn upgrade_target_with(
    root: &CrustRoot,
    target: &str,
    opts: &InstallOptions,
) -> Result<InstalledPluginSummary, MarketplaceError> {
    let tarball_path = Path::new(target);
    if is_local_archive_target(target) {
        return install_from_local_tarball(root, tarball_path, true, opts.force);
    }

    if let Some((plugin_name, mkt_name)) = try_parse_at_target(target)? {
        return install_from_marketplace(root, plugin_name, mkt_name, true, opts);
    }

    Err(MarketplaceError::InvalidTarget(target.to_string()))
}

/// Remove an installed Plugin from `$CRUSTCOMP_ROOT/plugins/<name>/` and `installed.toml`.
///
/// User configuration overrides in `$CRUSTCOMP_ROOT/etc/plugins/<name>.toml` are preserved.
pub fn remove_plugin(root: &CrustRoot, name: &str) -> Result<(), MarketplaceError> {
    validate_identifier("plugin", name)?;
    let mut reg = load_installed_registry(root)?;
    let dependents: Vec<String> = reg
        .plugins
        .iter()
        .filter(|p| p.name != name && p.dependencies.iter().any(|d| d == name))
        .map(|p| p.name.clone())
        .collect();
    if !dependents.is_empty() {
        return Err(MarketplaceError::PluginHasDependents {
            plugin: name.to_string(),
            dependents,
        });
    }
    let before = reg.plugins.len();
    reg.plugins.retain(|p| p.name != name);

    let plugin_dir = root.plugins_dir().join(name);
    if reg.plugins.len() == before && !plugin_dir.exists() {
        return Err(MarketplaceError::PluginNotInstalled(name.to_string()));
    }

    if plugin_dir.exists() {
        fs::remove_dir_all(&plugin_dir).map_err(|source| MarketplaceError::Io {
            path: plugin_dir,
            source,
        })?;
    }
    save_installed_registry(root, &reg)?;
    Ok(())
}

/// List all installed Plugins recorded in `$CRUSTCOMP_ROOT/plugins/installed.toml`.
pub fn list_installed_plugins(
    root: &CrustRoot,
) -> Result<Vec<InstalledPluginRecord>, MarketplaceError> {
    Ok(load_installed_registry(root)?.plugins)
}

fn try_parse_at_target(target: &str) -> Result<Option<(&str, &str)>, MarketplaceError> {
    if !target.contains('@') {
        return Ok(None);
    }
    parse_at_target(target).map(Some)
}

fn parse_at_target(target: &str) -> Result<(&str, &str), MarketplaceError> {
    let Some((lhs, rhs)) = target.split_once('@') else {
        return Err(MarketplaceError::InvalidTarget(target.to_string()));
    };
    if lhs.is_empty() || rhs.is_empty() || rhs.contains('@') {
        return Err(MarketplaceError::InvalidTarget(target.to_string()));
    }
    validate_identifier("target", lhs)?;
    validate_identifier("marketplace", rhs)?;
    Ok((lhs, rhs))
}

fn lookup_marketplace(
    root: &CrustRoot,
    mkt_name: &str,
) -> Result<(RegisteredMarketplace, MarketplaceCatalog), MarketplaceError> {
    let reg = load_marketplaces(root)?;
    let mkt = reg
        .marketplaces
        .into_iter()
        .find(|m| m.name == mkt_name)
        .ok_or_else(|| MarketplaceError::MarketplaceNotFound(mkt_name.to_string()))?;
    let catalog = load_cached_catalog(root, &mkt.name)?;
    Ok((mkt, catalog))
}

struct StagedPlugin {
    staged_dir: TempDir,
    record: InstalledPluginRecord,
}

fn stage_marketplace_plugin(
    root: &CrustRoot,
    mkt: &RegisteredMarketplace,
    catalog: &MarketplaceCatalog,
    entry: &CatalogPluginEntry,
    installed_names: &BTreeSet<String>,
    planned_names: &BTreeSet<String>,
    opts: &InstallOptions,
) -> Result<StagedPlugin, MarketplaceError> {
    validate_plugin_name(&entry.name)?;
    // `entry.archive` may be an absolute URL that bypasses the Marketplace source.
    let signed = mkt.public_key.is_some();
    ensure_encrypted(&mkt.source, opts.allow_insecure, signed)?;
    ensure_encrypted(&entry.archive, opts.allow_insecure, signed)?;
    let archive_bytes = fetch_archive_bytes(root, mkt, &entry.archive)?;
    let verified_sha = verify_catalog_archive_integrity(catalog, entry, &archive_bytes)?;

    let plugins_dir = root.plugins_dir();
    fs::create_dir_all(&plugins_dir).map_err(|source| MarketplaceError::Io {
        path: plugins_dir.clone(),
        source,
    })?;
    let staged_dir = tempfile::Builder::new()
        .prefix(&format!(".staging-{}-", entry.name))
        .tempdir_in(&plugins_dir)
        .map_err(|source| MarketplaceError::Io {
            path: plugins_dir,
            source,
        })?;

    let manifest = extract_plugin_archive(&archive_bytes, staged_dir.path())?;
    verify_catalog_matches_manifest(entry, &manifest)?;
    verify_manifest_compatibility(&manifest, installed_names, planned_names, opts.force)?;

    let record = InstalledPluginRecord {
        name: manifest.name.clone(),
        version: manifest.version.clone(),
        marketplace: Some(mkt.name.clone()),
        source_archive: entry.archive.clone(),
        sha256: verified_sha,
        entrypoint: manifest.entrypoint.clone(),
        crustcomp_api: manifest.crustcomp_api.clone(),
        ipc_proto: manifest.ipc_proto.clone(),
        os: manifest.os.clone(),
        arch: manifest.arch.clone(),
        dependencies: manifest.dependencies.clone(),
        provides: manifest.provides.clone(),
        consumes: manifest.consumes.clone(),
    };

    Ok(StagedPlugin { staged_dir, record })
}

/// Refuse a version that is lower than, or not comparable with, the installed one. The same
/// version string always passes, so a reinstall works whatever its format.
fn refuse_downgrade(
    installed: &InstalledRegistry,
    entry: &CatalogPluginEntry,
    allow_downgrade: bool,
) -> Result<(), MarketplaceError> {
    let Some(current) = installed.plugins.iter().find(|p| p.name == entry.name) else {
        return Ok(());
    };
    if allow_downgrade || current.version == entry.version {
        return Ok(());
    }
    if let (Ok(have), Ok(offered)) = (
        Version::parse(&current.version),
        Version::parse(&entry.version),
    ) && offered.cmp_precedence(&have).is_ge()
    {
        return Ok(());
    }
    Err(MarketplaceError::DowngradeRefused {
        plugin: entry.name.clone(),
        installed: current.version.clone(),
        offered: entry.version.clone(),
    })
}

fn install_from_marketplace(
    root: &CrustRoot,
    plugin_name: &str,
    mkt_name: &str,
    expect_upgrade: bool,
    opts: &InstallOptions,
) -> Result<InstalledPluginSummary, MarketplaceError> {
    validate_plugin_name(plugin_name)?;
    let (mkt, catalog) = lookup_marketplace(root, mkt_name)?;
    let entry = catalog
        .find_plugin(plugin_name)
        .ok_or_else(|| MarketplaceError::PluginNotFoundInMarketplace {
            plugin: plugin_name.to_string(),
            marketplace: mkt_name.to_string(),
        })?
        .clone();

    let installed = load_installed_registry(root)?;
    let is_installed = installed.plugins.iter().any(|p| p.name == plugin_name)
        || root.plugins_dir().join(plugin_name).exists();

    if expect_upgrade && !is_installed {
        return Err(MarketplaceError::PluginNotInstalled(
            plugin_name.to_string(),
        ));
    }
    if !expect_upgrade && is_installed && !opts.force {
        return Err(MarketplaceError::PluginAlreadyInstalled(
            plugin_name.to_string(),
        ));
    }
    refuse_downgrade(&installed, &entry, opts.allow_downgrade)?;

    let installed_names: BTreeSet<String> =
        installed.plugins.iter().map(|p| p.name.clone()).collect();
    let planned_names = BTreeSet::new();

    let staged = stage_marketplace_plugin(
        root,
        &mkt,
        &catalog,
        &entry,
        &installed_names,
        &planned_names,
        opts,
    )?;

    activate_staged_plugin(root, staged, is_installed, None)
}

fn install_from_local_tarball(
    root: &CrustRoot,
    tarball_path: &Path,
    expect_upgrade: bool,
    force: bool,
) -> Result<InstalledPluginSummary, MarketplaceError> {
    let archive_bytes = fs::read(tarball_path).map_err(|err| MarketplaceError::FetchFailed {
        origin: tarball_path.display().to_string(),
        reason: err.to_string(),
    })?;
    let actual_sha = sha256_hex(&archive_bytes);

    let plugins_dir = root.plugins_dir();
    fs::create_dir_all(&plugins_dir).map_err(|source| MarketplaceError::Io {
        path: plugins_dir.clone(),
        source,
    })?;
    let staged_dir = tempfile::Builder::new()
        .prefix(".staging-local-")
        .tempdir_in(&plugins_dir)
        .map_err(|source| MarketplaceError::Io {
            path: plugins_dir,
            source,
        })?;

    let manifest = extract_plugin_archive(&archive_bytes, staged_dir.path())?;
    let installed = load_installed_registry(root)?;
    let is_installed = installed.plugins.iter().any(|p| p.name == manifest.name)
        || root.plugins_dir().join(&manifest.name).exists();

    if expect_upgrade && !is_installed {
        return Err(MarketplaceError::PluginNotInstalled(manifest.name));
    }
    if !expect_upgrade && is_installed && !force {
        return Err(MarketplaceError::PluginAlreadyInstalled(manifest.name));
    }

    let installed_names: BTreeSet<String> =
        installed.plugins.iter().map(|p| p.name.clone()).collect();
    let planned_names = BTreeSet::new();
    verify_manifest_compatibility(&manifest, &installed_names, &planned_names, force)?;

    let record = InstalledPluginRecord {
        name: manifest.name,
        version: manifest.version,
        marketplace: None,
        source_archive: tarball_path.display().to_string(),
        sha256: actual_sha,
        entrypoint: manifest.entrypoint,
        crustcomp_api: manifest.crustcomp_api,
        ipc_proto: manifest.ipc_proto,
        os: manifest.os,
        arch: manifest.arch,
        dependencies: manifest.dependencies,
        provides: manifest.provides,
        consumes: manifest.consumes,
    };

    activate_staged_plugin(
        root,
        StagedPlugin { staged_dir, record },
        is_installed,
        None,
    )
}

fn install_bundle(
    root: &CrustRoot,
    bundle_name: &str,
    mkt_name: &str,
    opts: &InstallOptions,
) -> Result<Vec<InstalledPluginSummary>, MarketplaceError> {
    let (mkt, catalog) = lookup_marketplace(root, mkt_name)?;
    let members =
        catalog
            .bundles
            .get(bundle_name)
            .ok_or_else(|| MarketplaceError::BundleNotFound {
                bundle: bundle_name.to_string(),
                marketplace: mkt_name.to_string(),
            })?;

    let mut seen_members = BTreeSet::new();
    let mut entries = Vec::with_capacity(members.len());
    for member in members {
        if !seen_members.insert(member.as_str()) {
            continue;
        }
        let entry = catalog
            .find_plugin(member)
            .ok_or_else(|| MarketplaceError::PluginNotFoundInMarketplace {
                plugin: member.clone(),
                marketplace: mkt_name.to_string(),
            })?
            .clone();
        entries.push(entry);
    }

    let ordered = order_bundle_entries(&entries)?;
    let installed = load_installed_registry(root)?;
    let installed_names: BTreeSet<String> =
        installed.plugins.iter().map(|p| p.name.clone()).collect();
    // Pre-populate all bundle member names before staging so manifest-only
    // dependencies within the bundle resolve regardless of staging order.
    let planned_names: BTreeSet<String> = ordered.iter().map(|e| e.name.clone()).collect();

    // Stage and gate ALL bundle members before activating any of them.
    let mut staged_all = Vec::with_capacity(ordered.len());
    let mut staged_names = BTreeSet::new();
    for entry in &ordered {
        let is_installed =
            installed_names.contains(&entry.name) || root.plugins_dir().join(&entry.name).exists();
        if is_installed && !opts.force {
            return Err(MarketplaceError::PluginAlreadyInstalled(entry.name.clone()));
        }
        refuse_downgrade(&installed, entry, opts.allow_downgrade)?;
        let staged = stage_marketplace_plugin(
            root,
            &mkt,
            &catalog,
            entry,
            &installed_names,
            &planned_names,
            opts,
        )?;
        if !staged_names.insert(staged.record.name.clone()) {
            return Err(MarketplaceError::ActivationFailed {
                plugin: staged.record.name,
                reason: "duplicate plugin name in bundle".to_string(),
            });
        }
        staged_all.push((staged, is_installed));
    }

    activate_staged_batch(root, staged_all, None)
}

/// Topologically order bundle entries so dependencies appear before dependents.
fn order_bundle_entries(
    entries: &[CatalogPluginEntry],
) -> Result<Vec<CatalogPluginEntry>, MarketplaceError> {
    let by_name: BTreeMap<&str, &CatalogPluginEntry> =
        entries.iter().map(|e| (e.name.as_str(), e)).collect();

    let mut in_degree: BTreeMap<&str, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();

    for e in entries {
        in_degree.entry(e.name.as_str()).or_insert(0);
        for dep in &e.dependencies {
            if by_name.contains_key(dep.as_str()) {
                *in_degree.entry(e.name.as_str()).or_insert(0) += 1;
                dependents
                    .entry(dep.as_str())
                    .or_default()
                    .push(e.name.as_str());
            }
        }
    }

    let mut queue: VecDeque<&str> = in_degree
        .iter()
        .filter(|&(_, deg)| *deg == 0)
        .map(|(&name, _)| name)
        .collect();

    let mut ordered = Vec::with_capacity(entries.len());
    while let Some(name) = queue.pop_front() {
        if let Some(entry) = by_name.get(name) {
            ordered.push((*entry).clone());
        }
        if let Some(children) = dependents.get(name) {
            for &child in children {
                if let Some(deg) = in_degree.get_mut(child) {
                    *deg -= 1;
                    if *deg == 0 {
                        queue.push_back(child);
                    }
                }
            }
        }
    }

    if ordered.len() != entries.len() {
        let cycle_nodes: Vec<String> = in_degree
            .into_iter()
            .filter(|(_, deg)| *deg > 0)
            .map(|(n, _)| n.to_string())
            .collect();
        return Err(MarketplaceError::DependencyCycle(cycle_nodes));
    }

    Ok(ordered)
}

type ActivationHook<'a> = Option<&'a dyn Fn(&Path) -> Result<(), MarketplaceError>>;
type BatchActivationHook<'a> = Option<&'a dyn Fn(&str, &Path) -> Result<(), MarketplaceError>>;

struct ActivatedPluginRollback {
    target_dir: PathBuf,
    backup_dir: Option<PathBuf>,
}

impl ActivatedPluginRollback {
    fn rollback(self) {
        let _ = fs::remove_dir_all(&self.target_dir);
        if let Some(backup) = self.backup_dir {
            let _ = fs::rename(backup, &self.target_dir);
        }
    }

    fn commit(self) {
        if let Some(backup) = self.backup_dir {
            let _ = fs::remove_dir_all(backup);
        }
    }
}

/// Atomically swap a staged Plugin into `$CRUSTCOMP_ROOT/plugins/<name>/` and update `installed.toml`,
/// rolling back cleanly if activation or registry persistence fails.
fn activate_staged_plugin(
    root: &CrustRoot,
    staged: StagedPlugin,
    replace_existing: bool,
    post_swap_hook: ActivationHook<'_>,
) -> Result<InstalledPluginSummary, MarketplaceError> {
    let hook_adapter = |_: &str, path: &Path| -> Result<(), MarketplaceError> {
        if let Some(hook) = post_swap_hook {
            hook(path)?;
        }
        Ok(())
    };
    let hook_ref: BatchActivationHook<'_> = post_swap_hook.map(|_| &hook_adapter as _);
    let mut summaries = activate_staged_batch(root, vec![(staged, replace_existing)], hook_ref)?;
    Ok(summaries.remove(0))
}

/// Atomically activate a batch of staged Plugins, rolling back all previously activated
/// Plugins in the batch if any activation or persistence step fails.
fn activate_staged_batch(
    root: &CrustRoot,
    staged_plugins: Vec<(StagedPlugin, bool)>,
    post_swap_hook: BatchActivationHook<'_>,
) -> Result<Vec<InstalledPluginSummary>, MarketplaceError> {
    if staged_plugins.is_empty() {
        return Ok(Vec::new());
    }

    let plugins_dir = root.plugins_dir();
    let mut updated_reg = load_installed_registry(root)?;
    let mut rollbacks: Vec<ActivatedPluginRollback> = Vec::with_capacity(staged_plugins.len());
    let mut summaries: Vec<InstalledPluginSummary> = Vec::with_capacity(staged_plugins.len());

    let batch_res: Result<(), MarketplaceError> = (|| {
        for (staged, replace_existing) in staged_plugins {
            let plugin_name = staged.record.name.clone();
            let target_dir = plugins_dir.join(&plugin_name);

            let backup_dir = if target_dir.exists() {
                if !replace_existing {
                    return Err(MarketplaceError::PluginAlreadyInstalled(plugin_name));
                }
                let backup_tmp = tempfile::Builder::new()
                    .prefix(&format!(".backup-{plugin_name}-"))
                    .tempdir_in(&plugins_dir)
                    .map_err(|source| MarketplaceError::Io {
                        path: plugins_dir.clone(),
                        source,
                    })?;
                let backup_path = backup_tmp.keep();
                // Remove the empty placeholder dir so rename() can atomically move target_dir here.
                fs::remove_dir(&backup_path).map_err(|source| MarketplaceError::Io {
                    path: backup_path.clone(),
                    source,
                })?;
                fs::rename(&target_dir, &backup_path).map_err(|source| MarketplaceError::Io {
                    path: target_dir.clone(),
                    source,
                })?;
                Some(backup_path)
            } else {
                None
            };

            let staged_path = staged.staged_dir.keep();
            if let Err(err) = fs::rename(&staged_path, &target_dir) {
                let _ = fs::remove_dir_all(&staged_path);
                if let Some(backup) = backup_dir {
                    let _ = fs::rename(backup, &target_dir);
                }
                return Err(MarketplaceError::Io {
                    path: target_dir,
                    source: err,
                });
            }

            // Register rollback immediately after swap so verification, hook, or later
            // member failures roll back this plugin alongside earlier members.
            rollbacks.push(ActivatedPluginRollback {
                target_dir: target_dir.clone(),
                backup_dir,
            });

            verify_activated_plugin_dir(&target_dir, &staged.record)?;
            if let Some(hook) = post_swap_hook {
                hook(&plugin_name, &target_dir)?;
            }

            updated_reg.plugins.retain(|p| p.name != plugin_name);
            updated_reg.plugins.push(staged.record.clone());
            summaries.push(InstalledPluginSummary {
                record: staged.record,
                upgraded: replace_existing,
            });
        }

        save_installed_registry(root, &updated_reg)?;
        Ok(())
    })();

    if let Err(err) = batch_res {
        while let Some(entry) = rollbacks.pop() {
            entry.rollback();
        }
        return Err(err);
    }

    for entry in rollbacks {
        entry.commit();
    }

    Ok(summaries)
}

fn verify_activated_plugin_dir(
    target_dir: &Path,
    record: &InstalledPluginRecord,
) -> Result<(), MarketplaceError> {
    let manifest_path = target_dir.join("plugin.toml");
    if !manifest_path.is_file() {
        return Err(MarketplaceError::ActivationFailed {
            plugin: record.name.clone(),
            reason: "activated directory missing plugin.toml".to_string(),
        });
    }
    let raw = fs::read_to_string(&manifest_path).map_err(|source| MarketplaceError::Io {
        path: manifest_path.clone(),
        source,
    })?;
    let _parsed = PluginManifest::from_toml_str(&manifest_path, &raw)?;

    let entrypoint_path = target_dir.join(&record.entrypoint);
    if !entrypoint_path.is_file() {
        return Err(MarketplaceError::ActivationFailed {
            plugin: record.name.clone(),
            reason: format!(
                "activated directory missing entrypoint '{}'",
                record.entrypoint
            ),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::{
        PluginArchiveInput, build_plugin_archive_bytes, build_plugin_archive_bytes_with_files,
    };

    fn sample_manifest(name: &str, version: &str) -> PluginManifest {
        PluginManifest {
            name: name.to_string(),
            version: version.to_string(),
            description: Some("test plugin".to_string()),
            entrypoint: name.to_string(),
            crustcomp_api: "^0.1.0".to_string(),
            ipc_proto: "1.0".to_string(),
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            dependencies: Vec::new(),
            provides: Vec::new(),
            consumes: Vec::new(),
        }
    }

    #[test]
    fn upgrade_rollback_restores_previous_plugin_and_preserves_overrides() {
        let temp = TempDir::new().expect("tempdir");
        let root = CrustRoot::from_path(temp.path()).expect("root");
        crust_config::init_root(&root).expect("init root");

        let v1_manifest = sample_manifest("seedcrust", "0.1.0");
        let v1_bytes = build_plugin_archive_bytes(&PluginArchiveInput {
            manifest: &v1_manifest,
            defaults_toml: Some("port = 18000\n"),
            binary_bytes: b"v1-bin",
        })
        .expect("v1 archive");
        let v1_path = temp.path().join("v1.tar.zst");
        fs::write(&v1_path, &v1_bytes).expect("write v1");

        install_target(&root, v1_path.to_str().expect("utf8"), false, false).expect("install v1");
        let override_path = root.plugin_override_path("seedcrust");
        fs::write(&override_path, "port = 19999\n").expect("write override");

        // Stage v2 and inject a post-swap activation failure to test rollback.
        let v2_manifest = sample_manifest("seedcrust", "0.2.0");
        let v2_bytes = build_plugin_archive_bytes(&PluginArchiveInput {
            manifest: &v2_manifest,
            defaults_toml: Some("port = 18000\n"),
            binary_bytes: b"v2-bin",
        })
        .expect("v2 archive");

        let staged_dir = tempfile::Builder::new()
            .prefix(".staging-test-")
            .tempdir_in(root.plugins_dir())
            .expect("staged dir");
        extract_plugin_archive(&v2_bytes, staged_dir.path()).expect("extract v2");
        let v2_record = InstalledPluginRecord {
            name: "seedcrust".to_string(),
            version: "0.2.0".to_string(),
            marketplace: None,
            source_archive: "v2.tar.zst".to_string(),
            sha256: sha256_hex(&v2_bytes),
            entrypoint: "seedcrust".to_string(),
            crustcomp_api: "^0.1.0".to_string(),
            ipc_proto: "1.0".to_string(),
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            dependencies: Vec::new(),
            provides: Vec::new(),
            consumes: Vec::new(),
        };

        let failing_hook = |_: &Path| -> Result<(), MarketplaceError> {
            Err(MarketplaceError::ActivationFailed {
                plugin: "seedcrust".to_string(),
                reason: "simulated activation failure".to_string(),
            })
        };

        let res = activate_staged_plugin(
            &root,
            StagedPlugin {
                staged_dir,
                record: v2_record,
            },
            true,
            Some(&failing_hook),
        );
        assert!(res.is_err());

        // Verify v1 binary, installed.toml, and etc/plugins/seedcrust.toml are all preserved.
        assert_eq!(
            fs::read(root.plugins_dir().join("seedcrust/seedcrust")).expect("read v1 bin"),
            b"v1-bin"
        );
        let reg = load_installed_registry(&root).expect("load installed");
        assert_eq!(reg.plugins.len(), 1);
        assert_eq!(reg.plugins[0].version, "0.1.0");
        assert_eq!(
            fs::read_to_string(&override_path).expect("read override"),
            "port = 19999\n"
        );
    }

    #[test]
    fn extra_files_are_installed_and_replaced_on_upgrade() {
        let temp = TempDir::new().expect("tempdir");
        let root = init_root(&temp);
        let write = |version: &str, files: &[(&str, &[u8])]| {
            let manifest = sample_manifest("seedcrust", version);
            let input = PluginArchiveInput {
                manifest: &manifest,
                defaults_toml: None,
                binary_bytes: b"bin",
            };
            let bytes = build_plugin_archive_bytes_with_files(&input, files).expect("archive");
            let path = temp.path().join(format!("{version}.tar.zst"));
            fs::write(&path, bytes).expect("write archive");
            path.to_str().expect("utf8").to_string()
        };
        let dir = root.plugins_dir().join("seedcrust");
        let read = |name: &str| fs::read_to_string(dir.join(name)).expect(name);
        let present = |name: &str| dir.join(name).try_exists().expect(name);

        // An archive without extra files, as every older one, still installs.
        install_target(&root, &write("0.1.0", &[]), false, false).expect("install old");
        assert!(!present("LICENSE"));

        let v2 = write(
            "0.2.0",
            &[("LICENSE", b"v2 licence"), ("NOTICE", b"v2 notice")],
        );
        upgrade_target(&root, &v2, false).expect("upgrade to v2");
        assert_eq!(read("LICENSE"), "v2 licence");
        assert_eq!(read("NOTICE"), "v2 notice");

        let v3 = write("0.3.0", &[("LICENSE", b"v3 licence")]);
        upgrade_target(&root, &v3, false).expect("upgrade to v3");
        assert_eq!(read("LICENSE"), "v3 licence");
        assert!(!present("NOTICE"));
    }

    #[test]
    fn bundle_topological_order_detects_cycles() {
        let mut a = sample_manifest("a", "0.1.0");
        a.dependencies = vec!["b".to_string()];
        let mut b = sample_manifest("b", "0.1.0");
        b.dependencies = vec!["a".to_string()];

        let entries = vec![
            CatalogPluginEntry::from_manifest(&a, "a.tar.zst".into(), "0".repeat(64), None),
            CatalogPluginEntry::from_manifest(&b, "b.tar.zst".into(), "0".repeat(64), None),
        ];
        let err = order_bundle_entries(&entries).expect_err("expected cycle error");
        assert!(matches!(err, MarketplaceError::DependencyCycle(_)));
    }

    #[test]
    fn bundle_deduplicates_members_and_resolves_manifest_only_dependencies() {
        let temp = TempDir::new().expect("tempdir");
        let root = CrustRoot::from_path(temp.path().join("root")).expect("root");
        crust_config::init_root(&root).expect("init root");

        let mkt_dir = temp.path().join("mkt");
        fs::create_dir_all(mkt_dir.join("archives")).expect("archives");

        let seed_manifest = sample_manifest("seedcrust", "0.1.0");
        let seed_bytes = build_plugin_archive_bytes(&PluginArchiveInput {
            manifest: &seed_manifest,
            defaults_toml: None,
            binary_bytes: b"seed-bin",
        })
        .expect("seed arc");
        fs::write(mkt_dir.join("archives/seed.tar.zst"), &seed_bytes).expect("write seed");

        // Manifest declares dependency on seedcrust, while catalog entry omits it.
        let mut arc_manifest = sample_manifest("crustarc", "0.1.0");
        arc_manifest.dependencies = vec!["seedcrust".to_string()];
        let arc_bytes = build_plugin_archive_bytes(&PluginArchiveInput {
            manifest: &arc_manifest,
            defaults_toml: None,
            binary_bytes: b"arc-bin",
        })
        .expect("arc arc");
        fs::write(mkt_dir.join("archives/arc.tar.zst"), &arc_bytes).expect("write arc");

        let mut arc_catalog_entry = CatalogPluginEntry::from_manifest(
            &arc_manifest,
            "archives/arc.tar.zst".to_string(),
            sha256_hex(&arc_bytes),
            None,
        );
        arc_catalog_entry.dependencies.clear();

        let mut bundles = BTreeMap::new();
        bundles.insert(
            "acq".to_string(),
            vec![
                "crustarc".to_string(),
                "seedcrust".to_string(),
                "crustarc".to_string(),
            ],
        );

        let catalog = MarketplaceCatalog {
            marketplace: crate::manifest::MarketplaceMeta {
                name: "local".to_string(),
                description: None,
                public_key: None,
            },
            plugins: vec![
                arc_catalog_entry,
                CatalogPluginEntry::from_manifest(
                    &seed_manifest,
                    "archives/seed.tar.zst".to_string(),
                    sha256_hex(&seed_bytes),
                    None,
                ),
            ],
            bundles,
        };
        fs::write(
            mkt_dir.join("marketplace.toml"),
            catalog.to_toml_string().expect("toml"),
        )
        .expect("write catalog");

        add_marketplace(&root, "local", mkt_dir.to_str().expect("utf8")).expect("add mkt");
        let installed = install_target(&root, "acq@local", true, false).expect("install bundle");
        assert_eq!(installed.len(), 2);
        assert!(root.plugins_dir().join("seedcrust/plugin.toml").is_file());
        assert!(root.plugins_dir().join("crustarc/plugin.toml").is_file());
    }

    #[test]
    fn update_rejects_changed_or_dropped_public_key_so_resigned_archives_cannot_install() {
        let temp = TempDir::new().expect("tempdir");
        let root = CrustRoot::from_path(temp.path().join("root")).expect("root");
        crust_config::init_root(&root).expect("init root");
        let mkt_dir = temp.path().join("mkt");
        fs::create_dir_all(mkt_dir.join("archives")).expect("archives");

        // Publish `bin` as seedcrust, signed with `secret` (or unsigned when `None`).
        let publish = |secret: Option<[u8; 32]>, bin: &[u8]| {
            let manifest = sample_manifest("seedcrust", "0.1.0");
            let bytes = build_plugin_archive_bytes(&PluginArchiveInput {
                manifest: &manifest,
                defaults_toml: None,
                binary_bytes: bin,
            })
            .expect("archive");
            fs::write(mkt_dir.join("archives/seed.tar.zst"), &bytes).expect("write archive");
            let (public_key, signature) = match secret {
                Some(sk) => {
                    let (pk, sig) = crate::archive::sign_ed25519_hex(&sk, &bytes);
                    (Some(pk), Some(sig))
                }
                None => (None, None),
            };
            let catalog = MarketplaceCatalog {
                marketplace: crate::manifest::MarketplaceMeta {
                    name: "local".to_string(),
                    description: None,
                    public_key,
                },
                plugins: vec![CatalogPluginEntry::from_manifest(
                    &manifest,
                    "archives/seed.tar.zst".to_string(),
                    sha256_hex(&bytes),
                    signature,
                )],
                bundles: BTreeMap::new(),
            };
            fs::write(
                mkt_dir.join("marketplace.toml"),
                catalog.to_toml_string().expect("toml"),
            )
            .expect("write catalog");
        };
        let assert_update_rejected = |context: &str| {
            let err = update_marketplaces(&root, Some("local"))
                .expect_err(&format!("{context}: update must be rejected"));
            assert!(
                matches!(err, MarketplaceError::PublicKeyChanged { .. }),
                "{context}: unexpected error {err:?}"
            );
            assert!(
                install_target(&root, "seedcrust@local", false, false).is_err(),
                "{context}: attacker archive must not install"
            );
            assert!(!root.plugins_dir().join("seedcrust").exists());
        };

        publish(Some([1; 32]), b"good-bin");
        add_marketplace(&root, "local", mkt_dir.to_str().expect("utf8")).expect("add mkt");

        // Attacker with write access to the Marketplace re-signs a new archive with their own key.
        publish(Some([2; 32]), b"evil-bin");
        assert_update_rejected("rotated key");

        // Attacker drops signing entirely.
        publish(None, b"evil-bin");
        assert_update_rejected("dropped key");

        // Registries written before key pinning existed fall back to the cached catalog's key.
        write_legacy_registry_without_pins(&root);
        publish(Some([2; 32]), b"evil-bin");
        assert_update_rejected("legacy registry");

        // The legitimate publisher can still ship new releases under the pinned key.
        publish(Some([1; 32]), b"good-bin-v2");
        update_marketplaces(&root, Some("local")).expect("same key updates");
        install_target(&root, "seedcrust@local", false, false).expect("install signed");
        assert_eq!(
            fs::read(root.plugins_dir().join("seedcrust/seedcrust")).expect("installed bin"),
            b"good-bin-v2"
        );
    }

    fn stage_test_plugin(root: &CrustRoot, manifest: &PluginManifest, bin: &[u8]) -> StagedPlugin {
        let bytes = build_plugin_archive_bytes(&PluginArchiveInput {
            manifest,
            defaults_toml: None,
            binary_bytes: bin,
        })
        .expect("build arc");
        let staged_dir = tempfile::Builder::new()
            .prefix(".staging-test-")
            .tempdir_in(root.plugins_dir())
            .expect("staged dir");
        extract_plugin_archive(&bytes, staged_dir.path()).expect("extract");
        let record = InstalledPluginRecord {
            name: manifest.name.clone(),
            version: manifest.version.clone(),
            marketplace: None,
            source_archive: "test.tar.zst".to_string(),
            sha256: sha256_hex(&bytes),
            entrypoint: manifest.entrypoint.clone(),
            crustcomp_api: manifest.crustcomp_api.clone(),
            ipc_proto: manifest.ipc_proto.clone(),
            os: manifest.os.clone(),
            arch: manifest.arch.clone(),
            dependencies: manifest.dependencies.clone(),
            provides: manifest.provides.clone(),
            consumes: manifest.consumes.clone(),
        };
        StagedPlugin { staged_dir, record }
    }

    #[test]
    fn bundle_activation_rolls_back_earlier_members_on_later_failure() {
        let temp = TempDir::new().expect("tempdir");
        let root = CrustRoot::from_path(temp.path().join("root")).expect("root");
        crust_config::init_root(&root).expect("init root");

        // Pre-install seedcrust v0.1.0 so we test both restoring an upgraded earlier member
        // and removing a freshly installed earlier member.
        let seed_v1 = sample_manifest("seedcrust", "0.1.0");
        let seed_v1_bytes = build_plugin_archive_bytes(&PluginArchiveInput {
            manifest: &seed_v1,
            defaults_toml: None,
            binary_bytes: b"seed-v1",
        })
        .expect("seed v1");
        let v1_path = temp.path().join("seed-v1.tar.zst");
        fs::write(&v1_path, &seed_v1_bytes).expect("write v1");
        install_target(&root, v1_path.to_str().expect("utf8"), false, false).expect("install v1");

        let seed_v2 = stage_test_plugin(&root, &sample_manifest("seedcrust", "0.2.0"), b"seed-v2");
        let fresh_mid = stage_test_plugin(&root, &sample_manifest("midplugin", "0.1.0"), b"mid-v1");
        let failing_last =
            stage_test_plugin(&root, &sample_manifest("crustarc", "0.1.0"), b"arc-v1");

        let hook = |name: &str, _dir: &Path| -> Result<(), MarketplaceError> {
            if name == "crustarc" {
                return Err(MarketplaceError::ActivationFailed {
                    plugin: name.to_string(),
                    reason: "simulated mid-bundle failure".to_string(),
                });
            }
            Ok(())
        };

        let err = activate_staged_batch(
            &root,
            vec![(seed_v2, true), (fresh_mid, false), (failing_last, false)],
            Some(&hook),
        )
        .expect_err("expected mid-bundle rollback");
        assert!(matches!(err, MarketplaceError::ActivationFailed { .. }));

        // Earlier upgraded plugin must be restored to v0.1.0; fresh earlier & failed plugins removed.
        assert_eq!(
            fs::read(root.plugins_dir().join("seedcrust/seedcrust")).expect("read seed v1"),
            b"seed-v1"
        );
        assert!(!root.plugins_dir().join("midplugin").exists());
        assert!(!root.plugins_dir().join("crustarc").exists());
        let reg = load_installed_registry(&root).expect("load installed");
        assert_eq!(reg.plugins.len(), 1);
        assert_eq!(reg.plugins[0].name, "seedcrust");
        assert_eq!(reg.plugins[0].version, "0.1.0");
    }

    #[test]
    fn failed_mid_bundle_activation_on_fresh_root_does_not_create_installed_toml() {
        let temp = TempDir::new().expect("tempdir");
        let root = CrustRoot::from_path(temp.path().join("root")).expect("root");
        crust_config::init_root(&root).expect("init root");
        assert!(!installed_registry_path(&root).exists());

        let first = stage_test_plugin(&root, &sample_manifest("seedcrust", "0.1.0"), b"seed-v1");
        let second = stage_test_plugin(&root, &sample_manifest("crustarc", "0.1.0"), b"arc-v1");

        let hook = |name: &str, _dir: &Path| -> Result<(), MarketplaceError> {
            if name == "crustarc" {
                return Err(MarketplaceError::ActivationFailed {
                    plugin: name.to_string(),
                    reason: "simulated mid-bundle failure".to_string(),
                });
            }
            Ok(())
        };

        let err = activate_staged_batch(&root, vec![(first, false), (second, false)], Some(&hook))
            .expect_err("expected mid-bundle failure");
        assert!(matches!(err, MarketplaceError::ActivationFailed { .. }));
        assert!(!root.plugins_dir().join("seedcrust").exists());
        assert!(!root.plugins_dir().join("crustarc").exists());
        assert!(
            !installed_registry_path(&root).exists(),
            "failed activation on fresh root must not create installed.toml"
        );
    }

    #[test]
    fn failed_install_does_not_overwrite_concurrently_updated_installed_toml() {
        let temp = TempDir::new().expect("tempdir");
        let root = CrustRoot::from_path(temp.path().join("root")).expect("root");
        crust_config::init_root(&root).expect("init root");

        let staged = stage_test_plugin(&root, &sample_manifest("failing", "0.1.0"), b"fail-bin");

        let hook = |_name: &str, _dir: &Path| -> Result<(), MarketplaceError> {
            let mut concurrent = InstalledRegistry::default();
            let mut rec = stage_test_plugin(
                &root,
                &sample_manifest("concurrent-plugin", "1.0.0"),
                b"concurrent-bin",
            )
            .record;
            rec.source_archive = "concurrent.tar.zst".to_string();
            concurrent.plugins.push(rec);
            save_installed_registry(&root, &concurrent)?;

            Err(MarketplaceError::ActivationFailed {
                plugin: "failing".to_string(),
                reason: "simulated post-swap failure after concurrent registry update".to_string(),
            })
        };

        let err = activate_staged_batch(&root, vec![(staged, false)], Some(&hook))
            .expect_err("expected activation failure");
        assert!(matches!(err, MarketplaceError::ActivationFailed { .. }));

        let reg = load_installed_registry(&root).expect("load installed");
        assert_eq!(reg.plugins.len(), 1);
        assert_eq!(reg.plugins[0].name, "concurrent-plugin");
        assert_eq!(reg.plugins[0].version, "1.0.0");
    }

    fn init_root(temp: &TempDir) -> CrustRoot {
        let root = CrustRoot::from_path(temp.path().join("root")).expect("root");
        crust_config::init_root(&root).expect("init root");
        root
    }

    /// Publish `plugins` (all with binary `bin`) into `mkt_dir`, signed with `secret` when set.
    /// Also declares a bundle `all` containing every plugin.
    fn publish_mkt(mkt_dir: &Path, plugins: &[&str], secret: Option<[u8; 32]>, bin: &[u8]) {
        publish_mkt_version(mkt_dir, plugins, secret, bin, "0.1.0");
    }

    fn publish_mkt_version(
        mkt_dir: &Path,
        plugins: &[&str],
        secret: Option<[u8; 32]>,
        bin: &[u8],
        version: &str,
    ) {
        fs::create_dir_all(mkt_dir.join("archives")).expect("archives");
        let mut entries = Vec::new();
        let mut public_key = None;
        for name in plugins {
            let manifest = sample_manifest(name, version);
            let bytes = build_plugin_archive_bytes(&PluginArchiveInput {
                manifest: &manifest,
                defaults_toml: None,
                binary_bytes: bin,
            })
            .expect("archive");
            let rel = format!("archives/{name}.tar.zst");
            fs::write(mkt_dir.join(&rel), &bytes).expect("write archive");
            let signature = secret.map(|sk| {
                let (pk, sig) = crate::archive::sign_ed25519_hex(&sk, &bytes);
                public_key = Some(pk);
                sig
            });
            entries.push(CatalogPluginEntry::from_manifest(
                &manifest,
                rel,
                sha256_hex(&bytes),
                signature,
            ));
        }
        let catalog = MarketplaceCatalog {
            marketplace: crate::manifest::MarketplaceMeta {
                name: "local".to_string(),
                description: None,
                public_key,
            },
            plugins: entries,
            bundles: BTreeMap::from([(
                "all".to_string(),
                plugins.iter().map(|p| p.to_string()).collect(),
            )]),
        };
        fs::write(
            mkt_dir.join("marketplace.toml"),
            catalog.to_toml_string().expect("toml"),
        )
        .expect("write catalog");
    }

    /// Rewrite the `public_key` value of a published catalog (e.g. to change its case).
    fn map_catalog_key(mkt_dir: &Path, f: impl Fn(&str) -> String) {
        let path = mkt_dir.join("marketplace.toml");
        let raw = fs::read_to_string(&path).expect("read catalog");
        let out: String = raw
            .lines()
            .map(|line| match line.strip_prefix("public_key = ") {
                Some(v) => format!("public_key = \"{}\"\n", f(v.trim_matches('"'))),
                None => format!("{line}\n"),
            })
            .collect();
        fs::write(&path, out).expect("write catalog");
    }

    fn pinned_key(root: &CrustRoot, name: &str) -> Option<String> {
        load_marketplaces(root)
            .expect("registry")
            .marketplaces
            .into_iter()
            .find(|m| m.name == name)
            .expect("registered")
            .public_key
    }

    fn edit_catalog(mkt_dir: &Path, f: impl Fn(&mut MarketplaceCatalog)) {
        let path = mkt_dir.join("marketplace.toml");
        let raw = fs::read_to_string(&path).expect("read catalog");
        let mut catalog = MarketplaceCatalog::from_toml_str(&path, &raw).expect("parse catalog");
        f(&mut catalog);
        fs::write(&path, catalog.to_toml_string().expect("toml")).expect("write catalog");
    }

    #[test]
    fn force_never_skips_checksum_or_signature() {
        let temp = TempDir::new().expect("tempdir");
        let mkt = temp.path().join("mkt");
        let root = init_root(&temp);
        publish_mkt(&mkt, &["seedcrust"], Some([1; 32]), b"bin");
        add_mkt(&root, "local", &mkt);

        let archive = mkt.join("archives/seedcrust.tar.zst");
        let good = fs::read(&archive).expect("read archive");
        fs::write(&archive, [good.as_slice(), b"x"].concat()).expect("tamper");
        for bundle in [None, Some("all@local")] {
            let target = bundle.unwrap_or("seedcrust@local");
            let err = install_target(&root, target, bundle.is_some(), true).expect_err("sha");
            assert!(matches!(err, MarketplaceError::ChecksumMismatch { .. }));
        }

        fs::write(&archive, good).expect("restore");
        edit_catalog(&mkt, |c| c.plugins[0].signature = Some("0".repeat(128)));
        update_marketplaces(&root, None).expect("update");
        let err = install_target(&root, "seedcrust@local", false, true).expect_err("signature");
        assert!(matches!(err, MarketplaceError::InvalidSignature { .. }));
        assert_nothing_installed(&root, &["seedcrust"]);
    }

    #[test]
    fn downgrade_needs_its_own_flag() {
        let temp = TempDir::new().expect("tempdir");
        let mkt = temp.path().join("mkt");
        let root = init_root(&temp);
        let publish = |version: &str| {
            publish_mkt_version(&mkt, &["seedcrust"], None, b"bin", version);
            update_marketplaces(&root, None).expect("update");
        };
        publish("0.1.0-nightly");
        add_mkt(&root, "local", &mkt);
        install_target(&root, "seedcrust@local", false, false).expect("install");
        for newer in ["0.1.0-nightly.2", "0.1.0", "0.1.0", "0.2.0"] {
            publish(newer);
            upgrade_target(&root, "seedcrust@local", false).expect(newer);
        }

        // Lower, then not comparable: `force` alone never replaces the flag, bundles included.
        let allow = InstallOptions {
            force: true,
            allow_downgrade: true,
            allow_insecure: false,
        };
        for refused in ["0.2.0-nightly.9", "0.1.4b-nightly", "0.3.0"] {
            publish(refused);
            for err in [
                upgrade_target(&root, "seedcrust@local", true).expect_err(refused),
                install_target(&root, "seedcrust@local", false, true).expect_err(refused),
                install_target(&root, "all@local", true, true).expect_err(refused),
            ] {
                assert!(matches!(err, MarketplaceError::DowngradeRefused { .. }));
                assert!(err.to_string().contains("--allow-downgrade"));
            }
            upgrade_target_with(&root, "seedcrust@local", &allow).expect(refused);
            // The same version can be reinstalled whatever its format.
            install_target(&root, "seedcrust@local", false, true).expect("reinstall");
        }

        // A local archive is the operator's explicit choice: a manual rollback stays simple.
        publish("0.0.1");
        let archive = mkt.join("archives/seedcrust.tar.zst");
        upgrade_target(&root, archive.to_str().expect("utf8"), false).expect("local rollback");
    }

    #[test]
    fn add_discards_the_cache_of_an_earlier_failed_add() {
        let temp = TempDir::new().expect("tempdir");
        let root = CrustRoot::from_path(temp.path().join("root")).expect("root");
        crust_config::init_root(&root).expect("init root");
        let source = temp.path().join("mkt");
        fs::create_dir(&source).expect("mkdir");
        fs::write(
            source.join("marketplace.toml"),
            "[marketplace]\nname = \"lab\"\n",
        )
        .expect("catalog");
        let leftover = marketplace_cache_dir(&root, "lab").join("repo/.git");
        fs::create_dir_all(&leftover).expect("leftover");

        add_marketplace(&root, "lab", &source.to_string_lossy()).expect("add");
        assert!(!leftover.exists());
    }

    #[test]
    fn unencrypted_sources_and_archives_are_refused() {
        let temp = TempDir::new().expect("tempdir");
        let mkt = temp.path().join("mkt");
        let root = init_root(&temp);
        let err = add_marketplace(&root, "plain", "http://example.invalid/mkt").expect_err("add");
        assert!(matches!(err, MarketplaceError::InsecureSource { .. }));

        // An encrypted (here: local) catalog must not point at an unencrypted archive.
        publish_mkt(&mkt, &["seedcrust"], None, b"bin");
        edit_catalog(&mkt, |c| {
            c.plugins[0].archive = "http://example.invalid/seedcrust.tar.zst".to_string();
        });
        add_mkt(&root, "local", &mkt);
        let insecure = InstallOptions {
            allow_insecure: true,
            ..InstallOptions::default()
        };
        for opts in [InstallOptions::default(), insecure] {
            let err = install_target_with(&root, "seedcrust@local", false, &opts)
                .expect_err("unsigned plain archive");
            assert!(matches!(err, MarketplaceError::InsecureSource { .. }));
        }

        // Registered before this rule existed: neither update nor install may use it.
        let mut reg = load_marketplaces(&root).expect("registry");
        reg.marketplaces[0].source = "http://example.invalid/mkt".to_string();
        save_marketplaces(&root, &reg).expect("save");
        for err in [
            update_marketplaces(&root, None).expect_err("update"),
            install_target(&root, "seedcrust@local", false, true).expect_err("install"),
        ] {
            assert!(matches!(err, MarketplaceError::InsecureSource { .. }));
            assert!(err.to_string().contains("remove it and add it again"));
        }
        assert_nothing_installed(&root, &["seedcrust"]);
    }

    #[test]
    fn pinned_key_comparison_ignores_hex_case() {
        let temp = TempDir::new().expect("tempdir");
        let root = init_root(&temp);
        let mkt = temp.path().join("mkt");
        publish_mkt(&mkt, &["seedcrust"], Some([1; 32]), b"bin");
        let (lower, _) = crate::archive::sign_ed25519_hex(&[1; 32], b"");

        // Publisher writes the key uppercase at add time, lowercase later (and vice versa).
        map_catalog_key(&mkt, |k| k.to_ascii_uppercase());
        add_marketplace(&root, "local", mkt.to_str().expect("utf8")).expect("add");
        assert_eq!(pinned_key(&root, "local").as_deref(), Some(lower.as_str()));
        update_marketplaces(&root, Some("local")).expect("uppercase catalog key accepted");
        map_catalog_key(&mkt, |k| k.to_ascii_lowercase());
        update_marketplaces(&root, Some("local")).expect("lowercase catalog key accepted");
        install_target(&root, "seedcrust@local", false, false).expect("install");
    }

    #[test]
    fn add_rejects_malformed_public_key() {
        let temp = TempDir::new().expect("tempdir");
        let root = init_root(&temp);
        let mkt = temp.path().join("mkt");
        publish_mkt(&mkt, &["seedcrust"], Some([1; 32]), b"bin");
        map_catalog_key(&mkt, |_| "not-hex".to_string());

        add_marketplace(&root, "local", mkt.to_str().expect("utf8"))
            .expect_err("a key that is not 64 hex chars must not be pinned");
        assert!(
            load_marketplaces(&root)
                .expect("registry")
                .marketplaces
                .is_empty()
        );
    }

    fn add_mkt(root: &CrustRoot, name: &str, dir: &Path) {
        add_marketplace(root, name, dir.to_str().expect("utf8")).expect("add mkt");
    }

    fn write_legacy_registry_without_pins(root: &CrustRoot) {
        let reg_path = marketplaces_registry_path(root);
        let legacy: String = fs::read_to_string(&reg_path)
            .expect("read registry")
            .lines()
            .filter(|line| {
                let trimmed = line.trim_start();
                !trimmed.starts_with("public_key") && !trimmed.starts_with("key_pinned")
            })
            .map(|line| format!("{line}\n"))
            .collect();
        fs::write(&reg_path, legacy).expect("write legacy registry");
    }

    fn assert_nothing_installed(root: &CrustRoot, names: &[&str]) {
        for name in names {
            assert!(!root.plugins_dir().join(name).exists(), "{name} installed");
        }
        assert!(
            load_installed_registry(root)
                .expect("installed registry")
                .plugins
                .is_empty()
        );
    }

    #[test]
    fn update_all_still_refreshes_other_marketplaces_when_one_has_a_rotated_key() {
        let temp = TempDir::new().expect("tempdir");
        let root = init_root(&temp);
        let (mkt_a, mkt_b) = (temp.path().join("a"), temp.path().join("b"));
        publish_mkt(&mkt_a, &["pa"], Some([1; 32]), b"bin");
        publish_mkt(&mkt_b, &["pb"], Some([1; 32]), b"bin");
        add_mkt(&root, "a", &mkt_a);
        add_mkt(&root, "b", &mkt_b);

        // `a` (registered first) is hijacked; `b` legitimately ships a new release.
        publish_mkt(&mkt_a, &["pa"], Some([2; 32]), b"evil");
        publish_mkt(&mkt_b, &["pb"], Some([1; 32]), b"bin-v2");

        let err = update_marketplaces(&root, None).expect_err("rotated key must be reported");
        assert!(
            matches!(err, MarketplaceError::PublicKeyChanged { .. }),
            "{err:?}"
        );
        install_target(&root, "pb@b", false, false).expect("b was refreshed despite a failing");
        install_target(&root, "pa@a", false, false).expect_err("hijacked a must not install");
        assert!(!root.plugins_dir().join("pa").exists());
    }

    #[test]
    fn remove_and_re_add_is_the_only_way_to_rotate_and_pins_the_new_key() {
        let temp = TempDir::new().expect("tempdir");
        let root = init_root(&temp);
        let mkt = temp.path().join("mkt");
        publish_mkt(&mkt, &["seedcrust"], Some([1; 32]), b"bin");
        add_mkt(&root, "local", &mkt);

        publish_mkt(&mkt, &["seedcrust"], Some([2; 32]), b"bin-v2");
        update_marketplaces(&root, Some("local")).expect_err("rotation rejected by update");

        remove_marketplace(&root, "local").expect("remove");
        add_mkt(&root, "local", &mkt);
        let (new_key, _) = crate::archive::sign_ed25519_hex(&[2; 32], b"");
        assert_eq!(pinned_key(&root, "local"), Some(new_key));
        install_target(&root, "seedcrust@local", false, false).expect("new key installs");
    }

    #[test]
    fn bundle_install_from_hijacked_source_installs_nothing() {
        let temp = TempDir::new().expect("tempdir");
        let root = init_root(&temp);
        let mkt = temp.path().join("mkt");
        publish_mkt(&mkt, &["pa", "pb"], Some([1; 32]), b"bin");
        add_mkt(&root, "local", &mkt);

        // Attacker swaps the archives and re-signs everything with their own key.
        publish_mkt(&mkt, &["pa", "pb"], Some([2; 32]), b"evil");
        update_marketplaces(&root, Some("local")).expect_err("rotation rejected");
        install_target(&root, "all@local", true, false).expect_err("bundle must not install");
        assert_nothing_installed(&root, &["pa", "pb"]);

        // Attacker only replaces the second archive on the source, leaving the synced catalog alone.
        let other = temp.path().join("other");
        publish_mkt(&mkt, &["pa", "pb"], Some([1; 32]), b"bin");
        publish_mkt(&other, &["pb"], Some([1; 32]), b"evil");
        fs::copy(
            other.join("archives/pb.tar.zst"),
            mkt.join("archives/pb.tar.zst"),
        )
        .expect("swap");
        install_target(&root, "all@local", true, false).expect_err("tampered member rejected");
        assert_nothing_installed(&root, &["pa", "pb"]);
    }

    #[test]
    fn force_install_never_rewrites_the_pinned_key() {
        let temp = TempDir::new().expect("tempdir");
        let root = init_root(&temp);
        let mkt = temp.path().join("mkt");
        publish_mkt(&mkt, &["seedcrust"], Some([1; 32]), b"bin");
        add_mkt(&root, "local", &mkt);
        let pinned = pinned_key(&root, "local");
        assert!(pinned.is_some());

        publish_mkt(&mkt, &["seedcrust"], Some([2; 32]), b"evil");
        let _ = install_target(&root, "seedcrust@local", false, true);
        let _ = install_target(&root, "all@local", true, true);
        assert_eq!(pinned_key(&root, "local"), pinned);
        update_marketplaces(&root, Some("local")).expect_err("still rejected after force");
    }

    #[test]
    fn legacy_registry_without_pin_or_cached_catalog_fails_closed() {
        let temp = TempDir::new().expect("tempdir");
        let root = init_root(&temp);
        let mkt = temp.path().join("mkt");
        publish_mkt(&mkt, &["seedcrust"], Some([1; 32]), b"bin");
        add_mkt(&root, "local", &mkt);

        // Legacy registry (no pin) whose cache has been deleted: nothing to anchor trust to.
        write_legacy_registry_without_pins(&root);
        fs::remove_dir_all(marketplace_cache_dir(&root, "local")).expect("drop cache");
        publish_mkt(&mkt, &["seedcrust"], Some([2; 32]), b"evil");

        update_marketplaces(&root, Some("local")).expect_err("must not trust the new key");
        assert_eq!(pinned_key(&root, "local"), None);
        install_target(&root, "seedcrust@local", false, false).expect_err("no install");
        assert_nothing_installed(&root, &["seedcrust"]);
    }

    #[test]
    fn unsigned_marketplace_updates_and_recreates_cache_after_cache_wipe() {
        let temp = TempDir::new().expect("tempdir");
        let root = init_root(&temp);
        let mkt = temp.path().join("mkt");
        publish_mkt(&mkt, &["seedcrust"], None, b"bin-v1");
        add_mkt(&root, "local", &mkt);
        assert_eq!(pinned_key(&root, "local"), None);

        fs::remove_dir_all(marketplace_cache_dir(&root, "local")).expect("drop cache");
        publish_mkt(&mkt, &["seedcrust"], None, b"bin-v2");

        let updated = update_marketplaces(&root, Some("local")).expect("update unsigned");
        assert_eq!(updated, vec!["local"]);
        assert!(crate::source::cached_catalog_path(&root, "local").is_file());
        install_target(&root, "seedcrust@local", false, false).expect("install after cache wipe");
        assert_eq!(
            fs::read(root.plugins_dir().join("seedcrust/seedcrust")).expect("installed bin"),
            b"bin-v2"
        );
    }

    #[test]
    fn signed_marketplace_rejects_rotated_key_even_after_cache_wipe() {
        let temp = TempDir::new().expect("tempdir");
        let root = init_root(&temp);
        let mkt = temp.path().join("mkt");
        publish_mkt(&mkt, &["seedcrust"], Some([1; 32]), b"good-bin");
        add_mkt(&root, "local", &mkt);
        let pinned = pinned_key(&root, "local");
        assert!(pinned.is_some());

        fs::remove_dir_all(marketplace_cache_dir(&root, "local")).expect("drop cache");
        publish_mkt(&mkt, &["seedcrust"], Some([2; 32]), b"evil-bin");

        let err = update_marketplaces(&root, Some("local")).expect_err("rotated key must fail");
        assert!(
            matches!(err, MarketplaceError::PublicKeyChanged { .. }),
            "{err:?}"
        );
        assert_eq!(pinned_key(&root, "local"), pinned);
        assert!(!crate::source::cached_catalog_path(&root, "local").is_file());
        install_target(&root, "seedcrust@local", false, false).expect_err("no install");
        assert_nothing_installed(&root, &["seedcrust"]);
    }

    #[test]
    fn unsigned_marketplace_pins_key_when_later_added_and_rejects_subsequent_rotation() {
        let temp = TempDir::new().expect("tempdir");
        let root = init_root(&temp);
        let mkt = temp.path().join("mkt");
        publish_mkt(&mkt, &["seedcrust"], None, b"bin-v1");
        add_mkt(&root, "local", &mkt);
        assert_eq!(pinned_key(&root, "local"), None);

        // Catalog later introduces a signing key: update pins it.
        publish_mkt(&mkt, &["seedcrust"], Some([1; 32]), b"bin-v2");
        update_marketplaces(&root, Some("local")).expect("initial key adoption succeeds");
        let (expected_key, _) = crate::archive::sign_ed25519_hex(&[1; 32], b"");
        assert_eq!(pinned_key(&root, "local"), Some(expected_key.clone()));

        // A subsequent update with a different key is rejected.
        publish_mkt(&mkt, &["seedcrust"], Some([2; 32]), b"evil-bin");
        let err = update_marketplaces(&root, Some("local"))
            .expect_err("subsequent key rotation must be rejected");
        assert!(
            matches!(err, MarketplaceError::PublicKeyChanged { .. }),
            "{err:?}"
        );
        assert_eq!(pinned_key(&root, "local"), Some(expected_key));
    }
}

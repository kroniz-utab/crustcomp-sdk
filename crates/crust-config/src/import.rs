//! Legacy SeisComP `.cfg`, `etc/key/`, and `etc/inventory/` importer.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use thiserror::Error;

use crate::error::ConfigError;
use crate::merge::deep_merge;
use crate::root::{CrustRoot, StationId, canonicalize_lenient, init_root, validate_segment};

/// Supported inventory file extensions copied from `<seiscomp>/etc/inventory/`.
const INVENTORY_EXTENSIONS: &[&str] = &[
    "xml",
    "sc3ml",
    "scml",
    "stationxml",
    "dataless",
    "seed",
    "dlsv",
];

/// Non-fatal diagnostic emitted during SeisComP import when manual review is needed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportWarning {
    /// Source SeisComP file path where the condition was observed.
    pub source: PathBuf,
    /// Optional 1-based line number inside `source`.
    pub line: Option<usize>,
    /// Optional configuration key associated with the warning.
    pub key: Option<String>,
    /// Human-readable description of what needs review or was skipped.
    pub message: String,
}

impl fmt::Display for ImportWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.source.display())?;
        if let Some(line) = self.line {
            write!(f, ":{line}")?;
        }
        if let Some(key) = &self.key {
            write!(f, " [{key}]")?;
        }
        write!(f, ": {}", self.message)
    }
}

/// Summary returned by [`import_seiscomp`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ImportReport {
    /// `true` if `<seiscomp>/etc/global.cfg` was present and merged into `etc/global.toml`.
    pub global_config_imported: bool,
    /// Module/Plugin names imported from `<seiscomp>/etc/<module>.cfg` into `etc/plugins/<module>.toml`.
    pub plugin_configs: Vec<String>,
    /// CrustComP Binding Profile names written to `etc/bindings/profiles/<name>.toml`.
    pub profiles: Vec<String>,
    /// Stations written to `etc/bindings/stations/<NET>_<STA>.toml`.
    pub stations: Vec<StationId>,
    /// Relative paths (under `etc/inventory/`) of copied inventory files.
    pub inventory_files: Vec<PathBuf>,
    /// Non-fatal warnings collected instead of silent data loss.
    pub warnings: Vec<ImportWarning>,
}

/// Errors returned by [`import_seiscomp`].
#[derive(Debug, Error)]
pub enum ImportError {
    /// Source `$SEISCOMP_ROOT` directory does not exist or is not a directory.
    #[error("SeisComP root directory not found or not a directory: {}", .0.display())]
    MissingSourceRoot(PathBuf),

    /// The CrustComP root equals, contains, or is contained in the SeisComP root.
    #[error(
        "CrustComP root {} and SeisComP root {} overlap; importing would overwrite the source",
        crust.display(),
        seiscomp.display()
    )]
    OverlappingRoots {
        /// Canonical SeisComP root.
        seiscomp: PathBuf,
        /// Canonical CrustComP root.
        crust: PathBuf,
    },

    /// Wrapped `crust-config` root or serialization error.
    #[error(transparent)]
    Config(#[from] ConfigError),

    /// Filesystem I/O error with associated path.
    #[error("I/O error at {}: {source}", path.display())]
    Io {
        /// Path where I/O failed.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// Syntax error while parsing a SeisComP `.cfg` or binding parameter file.
    #[error("parse error in {}:{line}: {message}", path.display())]
    CfgParse {
        /// Source file path.
        path: PathBuf,
        /// 1-based line number.
        line: usize,
        /// Failure detail.
        message: String,
    },
}

/// Import a legacy SeisComP v7 tree (`etc/global.cfg`, `etc/<module>.cfg`, `etc/key/`, `etc/inventory/`)
/// into a CrustComP `$CRUSTCOMP_ROOT` directory without mutating `seiscomp_root`.
///
/// Existing plugin overrides, binding profiles and station bindings are left untouched (with a
/// warning); use [`import_seiscomp_with_force`] to overwrite them.
pub fn import_seiscomp(
    seiscomp_root: &Path,
    crust_root: &CrustRoot,
) -> Result<ImportReport, ImportError> {
    import_seiscomp_with_force(seiscomp_root, crust_root, false)
}

/// Like [`import_seiscomp`], but `force` overwrites existing plugin overrides, profiles and
/// station bindings instead of skipping them.
pub fn import_seiscomp_with_force(
    seiscomp_root: &Path,
    crust_root: &CrustRoot,
    force: bool,
) -> Result<ImportReport, ImportError> {
    if !seiscomp_root.is_dir() {
        return Err(ImportError::MissingSourceRoot(seiscomp_root.to_path_buf()));
    }
    let canonical_root = fs::canonicalize(seiscomp_root).map_err(|source| ImportError::Io {
        path: seiscomp_root.to_path_buf(),
        source,
    })?;

    let canonical_crust = canonicalize_lenient(crust_root.path());
    if canonical_crust.starts_with(&canonical_root) || canonical_root.starts_with(&canonical_crust)
    {
        return Err(ImportError::OverlappingRoots {
            seiscomp: canonical_root,
            crust: canonical_crust,
        });
    }

    init_root(crust_root)?;
    let mut report = ImportReport::default();

    let sc_etc = canonical_root.join("etc");
    if check_non_symlink_dir(&sc_etc, &mut report.warnings)? {
        import_etc_configs(&sc_etc, &canonical_root, crust_root, force, &mut report)?;

        let sc_key = sc_etc.join("key");
        if check_non_symlink_dir(&sc_key, &mut report.warnings)? {
            import_key_bindings(&sc_key, &canonical_root, crust_root, force, &mut report)?;
        }

        let sc_inventory = sc_etc.join("inventory");
        if check_non_symlink_dir(&sc_inventory, &mut report.warnings)? {
            import_inventory(&sc_inventory, crust_root, force, &mut report)?;
        }
    }

    Ok(report)
}

fn check_non_symlink_dir(
    dir: &Path,
    warnings: &mut Vec<ImportWarning>,
) -> Result<bool, ImportError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                warnings.push(ImportWarning {
                    source: dir.to_path_buf(),
                    line: None,
                    key: None,
                    message: "skipped symlink directory during import".to_string(),
                });
                return Ok(false);
            }
            Ok(meta.file_type().is_dir())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(source) => Err(ImportError::Io {
            path: dir.to_path_buf(),
            source,
        }),
    }
}

/// `true` (after recording a warning) when `dest` exists and must be kept because `force` is off.
fn keep_existing(
    dest: &Path,
    source: &Path,
    force: bool,
    warnings: &mut Vec<ImportWarning>,
) -> bool {
    if force || !dest.exists() {
        return false;
    }
    warnings.push(ImportWarning {
        source: source.to_path_buf(),
        line: None,
        key: None,
        message: format!("{} exists, not overwritten; use --force", dest.display()),
    });
    true
}

fn import_etc_configs(
    sc_etc: &Path,
    canonical_root: &Path,
    crust_root: &CrustRoot,
    force: bool,
    report: &mut ImportReport,
) -> Result<(), ImportError> {
    let mut cfg_files = Vec::new();
    let entries = fs::read_dir(sc_etc).map_err(|source| ImportError::Io {
        path: sc_etc.to_path_buf(),
        source,
    })?;

    for entry in entries {
        let entry = entry.map_err(|source| ImportError::Io {
            path: sc_etc.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        let file_type = entry.file_type().map_err(|source| ImportError::Io {
            path: path.clone(),
            source,
        })?;
        if file_type.is_symlink() {
            report.warnings.push(ImportWarning {
                source: path,
                line: None,
                key: None,
                message: "skipped symlink in etc/ during import".to_string(),
            });
            continue;
        }
        if file_type.is_file() && path.extension().and_then(|e| e.to_str()) == Some("cfg") {
            cfg_files.push(path);
        }
    }
    cfg_files.sort();

    for cfg_path in cfg_files {
        let Some(stem) = cfg_path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let parsed =
            parse_cfg_file_with_root(&cfg_path, Some(canonical_root), &mut report.warnings)?;

        if stem == "global" {
            let global_path = crust_root.global_config_path();
            let mut existing = read_optional_toml_table(&global_path)?;
            deep_merge(&mut existing, parsed);
            write_toml_table(&global_path, &existing, &[&cfg_path])?;
            report.global_config_imported = true;
        } else {
            validate_segment("plugin", stem)?;
            let plugin_path = crust_root.plugin_override_path(stem);
            if keep_existing(&plugin_path, &cfg_path, force, &mut report.warnings) {
                continue;
            }
            write_toml_table(&plugin_path, &parsed, &[&cfg_path])?;
            report.plugin_configs.push(stem.to_string());
        }
    }

    Ok(())
}

fn import_key_bindings(
    sc_key: &Path,
    canonical_root: &Path,
    crust_root: &CrustRoot,
    force: bool,
    report: &mut ImportReport,
) -> Result<(), ImportError> {
    let mut station_index_files = Vec::new();
    let mut module_dirs = Vec::new();

    let entries = fs::read_dir(sc_key).map_err(|source| ImportError::Io {
        path: sc_key.to_path_buf(),
        source,
    })?;

    for entry in entries {
        let entry = entry.map_err(|source| ImportError::Io {
            path: sc_key.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        let file_type = entry.file_type().map_err(|source| ImportError::Io {
            path: path.clone(),
            source,
        })?;
        if file_type.is_symlink() {
            report.warnings.push(ImportWarning {
                source: path,
                line: None,
                key: None,
                message: "skipped symlink in etc/key/ during import".to_string(),
            });
            continue;
        }
        if file_type.is_dir() {
            module_dirs.push(path);
        } else if file_type.is_file() {
            station_index_files.push(path);
        }
    }
    station_index_files.sort();
    module_dirs.sort();

    // 1. Convert all Binding Profiles (`etc/key/<module>/profile_<name>` -> `etc/bindings/profiles/<module>_<name>.toml`)
    let mut known_profiles: BTreeSet<String> = BTreeSet::new();
    let mut station_module_files: BTreeMap<(String, String), PathBuf> = BTreeMap::new();

    for module_dir in &module_dirs {
        let Some(module_name) = module_dir.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if validate_segment("plugin", module_name).is_err() {
            report.warnings.push(ImportWarning {
                source: module_dir.clone(),
                line: None,
                key: None,
                message: format!("skipped invalid module directory name '{module_name}'"),
            });
            continue;
        }

        let mut mod_entries = Vec::new();
        let dir_iter = fs::read_dir(module_dir).map_err(|source| ImportError::Io {
            path: module_dir.clone(),
            source,
        })?;
        for entry in dir_iter {
            let entry = entry.map_err(|source| ImportError::Io {
                path: module_dir.clone(),
                source,
            })?;
            let path = entry.path();
            let file_type = entry.file_type().map_err(|source| ImportError::Io {
                path: path.clone(),
                source,
            })?;
            if file_type.is_symlink() {
                report.warnings.push(ImportWarning {
                    source: path,
                    line: None,
                    key: None,
                    message: format!("skipped symlink in etc/key/{module_name}/ during import"),
                });
                continue;
            }
            if file_type.is_file() {
                mod_entries.push(path);
            }
        }
        mod_entries.sort();

        for path in mod_entries {
            let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if let Some(prof_name) = file_name.strip_prefix("profile_") {
                if validate_segment("profile", prof_name).is_err() {
                    report.warnings.push(ImportWarning {
                        source: path.clone(),
                        line: None,
                        key: None,
                        message: format!("skipped invalid profile name '{prof_name}'"),
                    });
                    continue;
                }
                let crust_profile = format!("{module_name}_{prof_name}");
                let parsed =
                    parse_cfg_file_with_root(&path, Some(canonical_root), &mut report.warnings)?;
                let wrapped = wrap_binding_table(module_name, parsed, &path, &mut report.warnings);
                let profile_path = crust_root.profile_path(&crust_profile);
                known_profiles.insert(crust_profile.clone());
                if keep_existing(&profile_path, &path, force, &mut report.warnings) {
                    continue;
                }
                write_toml_table(&profile_path, &wrapped, &[&path])?;
                report.profiles.push(crust_profile);
            } else if let Some(sta_key) = file_name.strip_prefix("station_") {
                if parse_station_stem(sta_key).is_ok() {
                    station_module_files
                        .insert((module_name.to_string(), sta_key.to_string()), path);
                } else {
                    report.warnings.push(ImportWarning {
                        source: path.clone(),
                        line: None,
                        key: None,
                        message: format!("skipped malformed station binding file '{file_name}'"),
                    });
                }
            } else {
                report.warnings.push(ImportWarning {
                    source: path.clone(),
                    line: None,
                    key: None,
                    message: format!(
                        "ignored unrecognized file '{file_name}' in etc/key/{module_name}/"
                    ),
                });
            }
        }
    }

    // 2. Convert station index files (`etc/key/station_<NET>_<STA>` -> `etc/bindings/stations/<NET>_<STA>.toml`)
    let mut referenced_station_files: BTreeSet<(String, String)> = BTreeSet::new();

    for index_path in station_index_files {
        let Some(file_name) = index_path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some(sta_key) = file_name.strip_prefix("station_") else {
            report.warnings.push(ImportWarning {
                source: index_path.clone(),
                line: None,
                key: None,
                message: format!("ignored unrecognized key file '{file_name}' in etc/key/"),
            });
            continue;
        };

        let Ok(station_id) = parse_station_stem(sta_key) else {
            report.warnings.push(ImportWarning {
                source: index_path.clone(),
                line: None,
                key: None,
                message: format!(
                    "skipped malformed station key filename '{file_name}' (expected station_<NET>_<STA>)"
                ),
            });
            continue;
        };

        let refs = parse_station_index_file(&index_path, &mut report.warnings)?;
        let mut global_profiles = Vec::new();
        let mut module_profiles = Vec::new();
        let mut station_table = toml::Table::new();
        let mut station_sources: Vec<&Path> = vec![&index_path];

        for binding_ref in refs {
            match binding_ref {
                BindingRef::Profile { module, profile } => {
                    let crust_profile = format!("{module}_{profile}");
                    if !known_profiles.contains(&crust_profile) {
                        report.warnings.push(ImportWarning {
                            source: index_path.clone(),
                            line: None,
                            key: None,
                            message: format!(
                                "station {station_id} references missing profile '{module}:{profile}'; skipped profile reference"
                            ),
                        });
                        continue;
                    }
                    if module == "global" {
                        if !global_profiles.contains(&crust_profile) {
                            global_profiles.push(crust_profile);
                        }
                    } else if !module_profiles.contains(&crust_profile) {
                        module_profiles.push(crust_profile);
                    }
                }
                BindingRef::Station { module } => {
                    let lookup = (module.clone(), sta_key.to_string());
                    let Some(mod_station_path) = station_module_files.get(&lookup) else {
                        report.warnings.push(ImportWarning {
                            source: index_path.clone(),
                            line: None,
                            key: None,
                            message: format!(
                                "station {station_id} binds module '{module}', but etc/key/{module}/station_{sta_key} was not found"
                            ),
                        });
                        continue;
                    };
                    referenced_station_files.insert(lookup);
                    station_sources.push(mod_station_path);
                    let parsed = parse_cfg_file_with_root(
                        mod_station_path,
                        Some(canonical_root),
                        &mut report.warnings,
                    )?;
                    let wrapped =
                        wrap_binding_table(&module, parsed, mod_station_path, &mut report.warnings);
                    deep_merge(&mut station_table, wrapped);
                }
            }
        }

        // SeisComP evaluates `global` bindings before module-specific bindings.
        let mut ordered_profiles = global_profiles;
        ordered_profiles.extend(module_profiles);

        if !ordered_profiles.is_empty() {
            station_table.insert(
                "profiles".to_string(),
                toml::Value::Array(
                    ordered_profiles
                        .into_iter()
                        .map(toml::Value::String)
                        .collect(),
                ),
            );
        }

        let station_path = crust_root.station_binding_path(&station_id);
        if keep_existing(&station_path, &index_path, force, &mut report.warnings) {
            continue;
        }
        write_toml_table(&station_path, &station_table, &station_sources)?;
        report.stations.push(station_id);
    }

    for ((module, sta_key), orphan_path) in station_module_files {
        if !referenced_station_files.contains(&(module.clone(), sta_key.clone())) {
            report.warnings.push(ImportWarning {
                source: orphan_path,
                line: None,
                key: None,
                message: format!(
                    "module station binding for '{module}' ({sta_key}) is not referenced by etc/key/station_{sta_key}"
                ),
            });
        }
    }

    Ok(())
}

fn import_inventory(
    sc_inventory: &Path,
    crust_root: &CrustRoot,
    force: bool,
    report: &mut ImportReport,
) -> Result<(), ImportError> {
    copy_inventory_dir(
        sc_inventory,
        sc_inventory,
        &crust_root.inventory_dir(),
        force,
        report,
    )
}

fn copy_inventory_dir(
    base_src: &Path,
    current_src: &Path,
    dst_root: &Path,
    force: bool,
    report: &mut ImportReport,
) -> Result<(), ImportError> {
    let mut entries = Vec::new();
    let dir_iter = fs::read_dir(current_src).map_err(|source| ImportError::Io {
        path: current_src.to_path_buf(),
        source,
    })?;
    for entry in dir_iter {
        let entry = entry.map_err(|source| ImportError::Io {
            path: current_src.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        let file_type = entry.file_type().map_err(|source| ImportError::Io {
            path: path.clone(),
            source,
        })?;
        entries.push((path, file_type));
    }
    entries.sort_by(|(a, _), (b, _)| a.cmp(b));

    for (path, file_type) in entries {
        if file_type.is_symlink() {
            report.warnings.push(ImportWarning {
                source: path,
                line: None,
                key: None,
                message: "skipped symlink in etc/inventory/".to_string(),
            });
            continue;
        }
        if file_type.is_dir() {
            copy_inventory_dir(base_src, &path, dst_root, force, report)?;
            continue;
        }
        if !file_type.is_file() {
            report.warnings.push(ImportWarning {
                source: path,
                line: None,
                key: None,
                message: "skipped non-regular file in etc/inventory/".to_string(),
            });
            continue;
        }

        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .map(str::to_ascii_lowercase);
        let is_supported = ext
            .as_deref()
            .is_some_and(|e| INVENTORY_EXTENSIONS.contains(&e));

        if !is_supported {
            report.warnings.push(ImportWarning {
                source: path,
                line: None,
                key: None,
                message: "skipped non-inventory file in etc/inventory/".to_string(),
            });
            continue;
        }

        let Ok(rel) = path.strip_prefix(base_src) else {
            continue;
        };
        let dst = dst_root.join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(|source| ImportError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        // A symlinked destination can alias the source; copying would truncate it.
        if let (Ok(src_canon), Ok(dst_canon)) = (fs::canonicalize(&path), fs::canonicalize(&dst))
            && src_canon == dst_canon
        {
            report.warnings.push(ImportWarning {
                source: path,
                line: None,
                key: None,
                message: "skipped inventory file: destination is the same file as the source"
                    .to_string(),
            });
            continue;
        }
        if keep_existing(&dst, &path, force, &mut report.warnings) {
            continue;
        }
        // Copy to a sibling temp file and rename over the target: never opens the existing
        // destination for writing, so read-only (0444) leftovers from an earlier import are replaced.
        let io_err = |source| ImportError::Io {
            path: dst.clone(),
            source,
        };
        let mut tmp =
            tempfile::NamedTempFile::new_in(dst.parent().unwrap_or(dst_root)).map_err(io_err)?;
        let src_err = |source| ImportError::Io {
            path: path.clone(),
            source,
        };
        let Some(mut src) = open_regular_nofollow(&path).map_err(src_err)? else {
            report.warnings.push(ImportWarning {
                source: path,
                line: None,
                key: None,
                message: "skipped inventory file: not a regular file when opened".to_string(),
            });
            continue;
        };
        std::io::copy(&mut src, tmp.as_file_mut()).map_err(io_err)?;
        tmp.persist(&dst).map_err(|e| io_err(e.error))?;
        report.inventory_files.push(rel.to_path_buf());
    }

    Ok(())
}

/// Open `path` read-only without following a symlink or blocking on a FIFO. `Ok(None)` means the
/// path is a symlink (ELOOP) or not a regular file when opened; every other error is returned.
fn open_regular_nofollow(path: &Path) -> std::io::Result<Option<fs::File>> {
    match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(f) => Ok(f.metadata()?.is_file().then_some(f)),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Wrap parsed binding parameters into a CrustComP Binding layer table.
///
/// `global` bindings stay at top level so every Plugin inherits them; module-specific
/// bindings are nested under `[plugins.<module>]` so Plugins remain isolated.
fn wrap_binding_table(
    module: &str,
    mut parsed: toml::Table,
    source: &Path,
    warnings: &mut Vec<ImportWarning>,
) -> toml::Table {
    if module == "global" {
        if parsed.remove("plugins").is_some() {
            warnings.push(ImportWarning {
                source: source.to_path_buf(),
                line: None,
                key: Some("plugins".to_string()),
                message: "stripped reserved 'plugins' key from global binding (CrustComP reserves 'plugins' for plugin-scoped binding tables)".to_string(),
            });
        }
        if parsed.remove("profiles").is_some() {
            warnings.push(ImportWarning {
                source: source.to_path_buf(),
                line: None,
                key: Some("profiles".to_string()),
                message: "stripped reserved 'profiles' key from global binding".to_string(),
            });
        }
        return parsed;
    }

    let mut plugins_map = toml::Table::new();
    plugins_map.insert(module.to_string(), toml::Value::Table(parsed));
    let mut out = toml::Table::new();
    out.insert("plugins".to_string(), toml::Value::Table(plugins_map));
    out
}

enum BindingRef {
    Profile { module: String, profile: String },
    Station { module: String },
}

fn parse_station_stem(stem: &str) -> Result<StationId, ConfigError> {
    let Some((net, sta)) = stem.split_once('_') else {
        return Err(ConfigError::InvalidStationId(stem.to_string()));
    };
    StationId::parse(&format!("{net}.{sta}"))
}

/// Read a legacy file as UTF-8, replacing invalid bytes (e.g. Latin-1 comments) and warning.
fn read_lossy(path: &Path, warnings: &mut Vec<ImportWarning>) -> Result<String, ImportError> {
    let bytes = fs::read(path).map_err(|source| ImportError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let text = String::from_utf8_lossy(&bytes);
    if matches!(text, std::borrow::Cow::Owned(_)) {
        warnings.push(ImportWarning {
            source: path.to_path_buf(),
            line: None,
            key: None,
            message: "file is not valid UTF-8; invalid bytes were replaced with U+FFFD".to_string(),
        });
    }
    Ok(text.into_owned())
}

fn parse_station_index_file(
    path: &Path,
    warnings: &mut Vec<ImportWarning>,
) -> Result<Vec<BindingRef>, ImportError> {
    let content = read_lossy(path, warnings)?;

    let mut refs = Vec::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let without_comment = match raw_line.split_once('#') {
            Some((head, _)) => head,
            None => raw_line,
        };
        let entry = without_comment.trim();
        if entry.is_empty() {
            continue;
        }

        if let Some((module, profile)) = entry.split_once(':') {
            let module = module.trim();
            let profile = profile.trim();
            if validate_segment("plugin", module).is_err()
                || validate_segment("profile", profile).is_err()
            {
                warnings.push(ImportWarning {
                    source: path.to_path_buf(),
                    line: Some(line_no),
                    key: None,
                    message: format!("ignored malformed binding entry '{entry}'"),
                });
                continue;
            }
            refs.push(BindingRef::Profile {
                module: module.to_string(),
                profile: profile.to_string(),
            });
        } else {
            if validate_segment("plugin", entry).is_err() {
                warnings.push(ImportWarning {
                    source: path.to_path_buf(),
                    line: Some(line_no),
                    key: None,
                    message: format!("ignored malformed binding entry '{entry}'"),
                });
                continue;
            }
            refs.push(BindingRef::Station {
                module: entry.to_string(),
            });
        }
    }

    Ok(refs)
}

fn read_optional_toml_table(path: &Path) -> Result<toml::Table, ConfigError> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(toml::Table::new()),
        Err(source) => {
            return Err(ConfigError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    toml::from_str::<toml::Table>(&text).map_err(|source| ConfigError::TomlParse {
        path: path.to_path_buf(),
        source,
    })
}

/// Write `table` to `path` with the strictest of the `sources` file modes (masked to `0o666`)
/// and, when `path` already exists, its current mode, so credentials are never widened.
fn write_toml_table(
    path: &Path,
    table: &toml::Table,
    sources: &[&Path],
) -> Result<(), ConfigError> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    let io_err = |source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    };
    let parent = path.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(parent).map_err(|source| ConfigError::Io {
        path: parent.to_path_buf(),
        source,
    })?;
    let mut mode = 0o666;
    for src in sources.iter().copied().chain(path.exists().then_some(path)) {
        mode &= fs::metadata(src).map_err(io_err)?.permissions().mode();
    }
    let serialized = toml::to_string_pretty(table)?;
    // The temp file is created 0600, so content is never readable wider than the final mode.
    let mut tmp = tempfile::NamedTempFile::new_in(parent).map_err(io_err)?;
    tmp.write_all(serialized.as_bytes()).map_err(io_err)?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))
        .map_err(io_err)?;
    tmp.persist(path).map_err(|e| io_err(e.error))?;
    Ok(())
}

/// Parse a SeisComP `.cfg` file (supporting `include` relative to its directory) into a TOML table.
pub fn parse_cfg_file(
    path: &Path,
    warnings: &mut Vec<ImportWarning>,
) -> Result<toml::Table, ImportError> {
    let canonical = fs::canonicalize(path).map_err(|source| ImportError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let root = canonical.parent().map(Path::to_path_buf);
    parse_cfg_file_with_root(path, root.as_deref(), warnings)
}

const MAX_INCLUDE_DEPTH: usize = 32;
const MAX_KEY_SEGMENTS: usize = 64;
const MAX_KEY_BYTES: usize = 4096;

struct CfgParseCtx<'a> {
    containment_root: Option<&'a Path>,
    visited: &'a mut BTreeSet<PathBuf>,
    include_depth: usize,
    symbols: &'a mut Vec<(String, toml::Value, usize)>,
    warnings: &'a mut Vec<ImportWarning>,
}

fn parse_cfg_file_with_root(
    path: &Path,
    containment_root: Option<&Path>,
    warnings: &mut Vec<ImportWarning>,
) -> Result<toml::Table, ImportError> {
    let mut symbols: Vec<(String, toml::Value, usize)> = Vec::new();
    let mut visited = BTreeSet::new();
    let mut ctx = CfgParseCtx {
        containment_root,
        visited: &mut visited,
        include_depth: 0,
        symbols: &mut symbols,
        warnings,
    };
    parse_cfg_recursive(path, &[], &mut ctx)?;
    Ok(symbols_to_toml_table(path, symbols, warnings))
}

/// Parse an in-memory SeisComP `.cfg` snippet into a TOML table and warnings.
pub fn parse_cfg_str(
    content: &str,
    source_path: &Path,
) -> Result<(toml::Table, Vec<ImportWarning>), ImportError> {
    let mut warnings = Vec::new();
    let mut symbols = Vec::new();
    let mut visited = BTreeSet::new();
    let containment_root = source_path.parent().map(|parent| {
        let dir = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf())
    });
    let mut ctx = CfgParseCtx {
        containment_root: containment_root.as_deref(),
        visited: &mut visited,
        include_depth: 0,
        symbols: &mut symbols,
        warnings: &mut warnings,
    };
    parse_cfg_content(content, source_path, &[], &mut ctx)?;
    let table = symbols_to_toml_table(source_path, symbols, &mut warnings);
    Ok((table, warnings))
}

/// Parse one file under `initial_ns`; a canonical path already read in this parse is ignored.
fn parse_cfg_recursive(
    path: &Path,
    initial_ns: &[String],
    ctx: &mut CfgParseCtx<'_>,
) -> Result<(), ImportError> {
    let canonical = fs::canonicalize(path).map_err(|source| ImportError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    load_cfg(canonical, path, 1, initial_ns, ctx)
}

fn load_cfg(
    canonical: PathBuf,
    source: &Path,
    line: usize,
    namespace: &[String],
    ctx: &mut CfgParseCtx<'_>,
) -> Result<(), ImportError> {
    if ctx
        .containment_root
        .is_some_and(|root| !canonical.starts_with(root))
    {
        return Err(ImportError::CfgParse {
            path: source.to_owned(),
            line,
            message: format!("config path '{}' escapes root", canonical.display()),
        });
    }
    if !ctx.visited.insert(canonical.clone()) {
        return Ok(());
    }
    if ctx.include_depth > MAX_INCLUDE_DEPTH {
        return Err(ImportError::CfgParse {
            path: source.to_owned(),
            line,
            message: format!("includes nest more than {MAX_INCLUDE_DEPTH} deep"),
        });
    }
    let content = read_lossy(&canonical, ctx.warnings)?;
    parse_cfg_content(&content, &canonical, namespace, ctx)
}

fn include_file(
    target: &str,
    path: &Path,
    line_no: usize,
    namespace: &[String],
    ctx: &mut CfgParseCtx<'_>,
) -> Result<(), ImportError> {
    let resolved = path.parent().unwrap_or(Path::new("")).join(target);
    match fs::canonicalize(&resolved) {
        Ok(file)
            if file.is_file()
                || ctx
                    .containment_root
                    .is_some_and(|root| !file.starts_with(root)) =>
        {
            ctx.include_depth += 1;
            let loaded = load_cfg(file, path, line_no, namespace, ctx);
            ctx.include_depth -= 1;
            return loaded;
        }
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if let Some(root) = ctx.containment_root
                && is_nonexistent_path_outside_root(&resolved, root)?
            {
                return Err(ImportError::CfgParse {
                    path: path.to_owned(),
                    line: line_no,
                    message: format!("include path '{}' escapes root", resolved.display()),
                });
            }
        }
        Err(source) => {
            return Err(ImportError::Io {
                path: resolved,
                source,
            });
        }
    }
    ctx.warnings.push(ImportWarning {
        source: path.to_owned(),
        line: Some(line_no),
        key: None,
        message: format!("included file '{}' not found; skipped", resolved.display()),
    });
    Ok(())
}

fn parse_cfg_content(
    content: &str,
    path: &Path,
    initial_ns: &[String],
    ctx: &mut CfgParseCtx<'_>,
) -> Result<(), ImportError> {
    let content = content.replace("\r\n", "\n");
    let mut cursor = Cursor {
        rest: &content,
        line: 1,
    };
    let mut ns = Key {
        text: initial_ns.join("."),
        segments: initial_ns.len(),
    };
    // Namespaces to return to, one per block opened in this file.
    let mut outer: Vec<Key> = Vec::new();
    let fail = |line: usize, message: &str| ImportError::CfgParse {
        path: path.to_path_buf(),
        line,
        message: message.to_string(),
    };

    loop {
        cursor.skip_blanks();
        let line = cursor.line;
        match cursor.peek() {
            None => break,
            Some('\n') => {
                cursor.bump();
            }
            Some('#') => cursor.skip_comment(),
            Some('}') => {
                cursor.bump();
                ns = outer
                    .pop()
                    .ok_or_else(|| fail(line, "'}' has no namespace to close"))?;
            }
            Some(_) => {
                let closes = !outer.is_empty();
                let name = cursor
                    .token(TokenKind::Name, closes)
                    .map_err(|message| fail(line, message))?;
                cursor.skip_blanks();
                match cursor.peek() {
                    Some('{') => {
                        cursor.bump();
                        let inner = ns.join(&name.text).map_err(|m| fail(line, &m))?;
                        outer.push(std::mem::replace(&mut ns, inner));
                    }
                    Some('=') if !name.text.is_empty() => {
                        cursor.bump();
                        let items = cursor
                            .list(TokenKind::Value, closes)
                            .map_err(|message| fail(line, message))?;
                        let key = ns.join(&name.text).map_err(|m| fail(line, &m))?;
                        assign(key.text, items, path, line, ctx);
                    }
                    _ if !name.literal && name.text == "include" => {
                        let items = cursor
                            .list(TokenKind::Value, closes)
                            .map_err(|message| fail(line, message))?;
                        // `list` only returns a blank item when it is the sole one.
                        match items.into_iter().next().filter(|item| !item.is_blank()) {
                            Some(target) => {
                                let namespace: Vec<String> =
                                    ns.text.split_terminator('.').map(String::from).collect();
                                include_file(&target.text, path, line, &namespace, ctx)?;
                            }
                            None => return Err(fail(line, "include does not name a file")),
                        }
                    }
                    _ if !name.literal && name.text == "del" => {
                        let items = cursor
                            .list(TokenKind::DelName, closes)
                            .map_err(|message| fail(line, message))?;
                        if items.iter().any(Token::is_blank) {
                            return Err(fail(line, "del does not name anything"));
                        }
                        for item in items {
                            let key = ns.join(&item.text).map_err(|m| fail(line, &m))?;
                            ctx.symbols.retain(|(existing, _, _)| *existing != key.text);
                        }
                    }
                    _ => {
                        return Err(fail(
                            line,
                            "expected 'name = value', 'name {', 'include' or 'del'",
                        ));
                    }
                }
            }
        }
    }

    if !outer.is_empty() {
        let last_line = content.lines().count().max(1);
        return Err(fail(last_line, "file ends inside an unclosed namespace"));
    }
    Ok(())
}

/// White space in this format is ASCII only.
fn is_space(c: char) -> bool {
    c.is_ascii_whitespace()
}

/// What a [`Token`] is read as; decides where it ends and what `\n` means.
#[derive(Clone, Copy, PartialEq)]
enum TokenKind {
    Name,
    Value,
    DelName,
}

/// One name or list item with surrounding white space removed.
struct Token {
    text: String,
    /// Some part was quoted or escaped, so it is never typed or taken as a directive.
    literal: bool,
}

impl Token {
    fn is_blank(&self) -> bool {
        self.text.is_empty() && !self.literal
    }
}

/// Position in a file; [`Cursor::peek`] joins continued lines transparently.
struct Cursor<'a> {
    rest: &'a str,
    line: usize,
}

impl<'a> Cursor<'a> {
    fn peek(&mut self) -> Option<char> {
        // A final `\` has no line to continue on; `token` reports it as dangling.
        while let Some(next) = self.after_line_end().filter(|next| !next.is_empty()) {
            self.line += 1;
            self.rest = next.trim_start_matches(|c| c != '\n' && is_space(c));
        }
        self.rest.chars().next()
    }

    /// If only a `\`, spaces and tabs are left on this line: the text after it.
    fn after_line_end(&self) -> Option<&'a str> {
        let tail = self.rest.strip_prefix('\\')?;
        tail.trim_start_matches([' ', '\t']).strip_prefix('\n')
    }

    /// Consume the next character as it stands, without joining lines.
    fn bump(&mut self) -> Option<char> {
        let mut chars = self.rest.chars();
        let c = chars.next()?;
        self.rest = chars.as_str();
        self.line += usize::from(c == '\n');
        Some(c)
    }

    fn skip_blanks(&mut self) {
        while self.peek().is_some_and(|c| c != '\n' && is_space(c)) {
            self.bump();
        }
    }

    fn skip_comment(&mut self) {
        while !self.rest.is_empty() && !self.rest.starts_with('\n') {
            self.bump();
        }
    }

    /// Comma-separated items. An empty item is an error unless it is the only one.
    fn list(&mut self, kind: TokenKind, closes: bool) -> Result<Vec<Token>, &'static str> {
        let mut items = vec![self.token(kind, closes)?];
        while self.peek() == Some(',') {
            self.bump();
            items.push(self.token(kind, closes)?);
        }
        if items.len() > 1 && items.iter().any(Token::is_blank) {
            return Err("list has an empty item");
        }
        Ok(items)
    }

    /// `closes`: this file has an open namespace, so a bare `}` ends a value.
    fn token(&mut self, kind: TokenKind, closes: bool) -> Result<Token, &'static str> {
        self.skip_blanks();
        let mut text = String::new();
        let mut literal = false;
        // Length of `text` without trailing unquoted white space.
        let mut keep = 0;
        let mut open_variables = 0usize;
        while let Some(c) = self.peek() {
            let ends = match c {
                '\n' | '#' => true,
                ',' => kind != TokenKind::Name,
                '}' => kind == TokenKind::Name || (open_variables == 0 && closes),
                '=' | '{' => kind == TokenKind::Name,
                _ => kind == TokenKind::Name && is_space(c),
            };
            if ends {
                break;
            }
            self.bump();
            match c {
                '"' if kind != TokenKind::Name => {
                    literal = true;
                    self.quoted(&mut text)?;
                }
                '\\' => {
                    literal = true;
                    // `peek` joined every continued line, so a line end here is the last.
                    let tail = self.rest.trim_start_matches([' ', '\t']);
                    if tail.is_empty() || tail.starts_with('\n') {
                        return Err("nothing follows the final '\\'");
                    }
                    let escaped = match self.bump() {
                        None => return Err("nothing follows the final '\\'"),
                        Some('n') if kind == TokenKind::Value => '\n',
                        Some('t') if kind == TokenKind::Value => '\t',
                        Some(other) => other,
                    };
                    text.push(escaped);
                }
                _ => {
                    text.push(c);
                    if c == '$' && self.peek() == Some('{') {
                        self.bump();
                        text.push('{');
                        open_variables += 1;
                    } else if c == '}' {
                        open_variables = open_variables.saturating_sub(1);
                    }
                    if is_space(c) {
                        continue;
                    }
                }
            }
            keep = text.len();
        }
        text.truncate(keep);
        Ok(Token { text, literal })
    }

    /// Append the rest of a quoted piece; the opening quote is already consumed.
    fn quoted(&mut self, text: &mut String) -> Result<(), &'static str> {
        loop {
            self.peek();
            match self.bump() {
                None | Some('\n') => return Err("quoted string is never closed"),
                Some('"') => return Ok(()),
                Some('\\') => match self.rest.chars().next() {
                    Some(c @ ('"' | '\\')) => {
                        self.bump();
                        text.push(c);
                    }
                    _ => text.push('\\'),
                },
                Some(c) => text.push(c),
            }
        }
    }
}

/// A normalised dotted name within the size limits: no empty segments.
struct Key {
    text: String,
    segments: usize,
}

impl Key {
    /// `name` under `self`. The cost of the prefix is bounded by [`MAX_KEY_BYTES`].
    fn join(&self, name: &str) -> Result<Key, String> {
        let mut text = self.text.clone();
        let mut segments = self.segments;
        for segment in name.split('.').filter(|s| !s.is_empty()) {
            segments += 1;
            if segments > MAX_KEY_SEGMENTS {
                return Err(format!("key exceeds {MAX_KEY_SEGMENTS} segments"));
            }
            if !text.is_empty() {
                text.push('.');
            }
            text.push_str(segment);
            if text.len() > MAX_KEY_BYTES {
                return Err(format!("key exceeds {MAX_KEY_BYTES} bytes"));
            }
        }
        if segments == self.segments {
            return Err("name has no non-empty segment".to_string());
        }
        Ok(Key { text, segments })
    }
}

fn assign(key: String, items: Vec<Token>, path: &Path, line: usize, ctx: &mut CfgParseCtx<'_>) {
    if items.iter().all(Token::is_blank) {
        ctx.warnings.push(ImportWarning {
            source: path.to_path_buf(),
            line: Some(line),
            key: Some(key),
            message: "empty value in assignment; skipped".to_string(),
        });
        return;
    }
    let mut values: Vec<toml::Value> = items.into_iter().map(typed_value).collect();
    let value = if values.len() == 1 {
        values.remove(0)
    } else {
        toml::Value::Array(values)
    };
    collect_legacy_warnings(path, line, &key, &value, ctx.warnings);
    match ctx.symbols.iter_mut().find(|(k, _, _)| *k == key) {
        Some(symbol) => (symbol.1, symbol.2) = (value, line),
        None => ctx.symbols.push((key, value, line)),
    }
}

fn typed_value(token: Token) -> toml::Value {
    let Token { text, literal } = token;
    if literal {
        return toml::Value::String(text);
    }
    if text.eq_ignore_ascii_case("true") {
        return toml::Value::Boolean(true);
    }
    if text.eq_ignore_ascii_case("false") {
        return toml::Value::Boolean(false);
    }
    let digits = text.strip_prefix(['+', '-']).unwrap_or(&text).as_bytes();
    let numeric_start = digits.first().is_some_and(u8::is_ascii_digit);
    let padded = matches!(digits, [b'0', second, ..] if second.is_ascii_digit());
    if numeric_start && !padded {
        if digits.iter().all(u8::is_ascii_digit) {
            if let Ok(int) = text.parse() {
                return toml::Value::Integer(int);
            }
        } else if let Ok(float) = text.parse::<f64>()
            && float.is_finite()
        {
            return toml::Value::Float(float);
        }
    }
    toml::Value::String(text)
}

fn is_nonexistent_path_outside_root(resolved: &Path, root: &Path) -> Result<bool, ImportError> {
    if let Ok(meta) = fs::symlink_metadata(resolved)
        && meta.file_type().is_symlink()
        && let Ok(link_target) = fs::read_link(resolved)
    {
        let target_path = if link_target.is_absolute() {
            link_target
        } else if let Some(parent) = resolved.parent() {
            parent.join(link_target)
        } else {
            link_target
        };
        return ancestor_escapes_root(&target_path, root);
    }

    ancestor_escapes_root(resolved, root)
}

fn ancestor_escapes_root(path: &Path, root: &Path) -> Result<bool, ImportError> {
    for ancestor in path.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        match fs::canonicalize(ancestor) {
            Ok(canonical_anc) => {
                if !canonical_anc.starts_with(root) {
                    return Ok(true);
                }
                if let Ok(rel) = path.strip_prefix(ancestor) {
                    return Ok(rel.components().any(|c| {
                        matches!(
                            c,
                            std::path::Component::ParentDir
                                | std::path::Component::RootDir
                                | std::path::Component::Prefix(_)
                        )
                    }));
                }
                return Ok(false);
            }
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(source) => {
                return Err(ImportError::Io {
                    path: ancestor.to_path_buf(),
                    source,
                });
            }
        }
    }

    Ok(path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir)))
}

/// Reserved TOML key used to preserve a SeisComP prefix's scalar/list value
/// when the same prefix also has nested dotted child keys (e.g. `sources = RPSR`
/// together with `sources.RPSR.address = ...`).
const PROMOTED_SCALAR_KEY: &str = "_value";

fn symbols_to_toml_table(
    path: &Path,
    symbols: Vec<(String, toml::Value, usize)>,
    warnings: &mut Vec<ImportWarning>,
) -> toml::Table {
    let mut root = toml::Table::new();
    let mut promoted_scalar_paths: BTreeSet<Vec<String>> = BTreeSet::new();
    for (key, value, line_no) in symbols {
        insert_dotted_symbol(
            &mut root,
            &key,
            value,
            line_no,
            path,
            warnings,
            &mut promoted_scalar_paths,
        );
    }
    root
}

fn insert_dotted_symbol(
    root: &mut toml::Table,
    key: &str,
    value: toml::Value,
    line_no: usize,
    path: &Path,
    warnings: &mut Vec<ImportWarning>,
    promoted_scalar_paths: &mut BTreeSet<Vec<String>>,
) {
    let segments: Vec<&str> = key.split('.').filter(|s| !s.is_empty()).collect();
    let Some((leaf, parents)) = segments.split_last() else {
        return;
    };

    let mut cursor = root;
    let mut current_path: Vec<String> = Vec::with_capacity(parents.len());
    for segment in parents {
        current_path.push((*segment).to_string());
        if cursor
            .get(*segment)
            .is_some_and(|existing| !existing.is_table())
        {
            let existing_val = cursor.remove(*segment);
            let mut promoted_tbl = toml::Table::new();
            if let Some(prev) = existing_val {
                promoted_tbl.insert(PROMOTED_SCALAR_KEY.to_string(), prev);
                promoted_scalar_paths.insert(current_path.clone());
            }
            cursor.insert((*segment).to_string(), toml::Value::Table(promoted_tbl));
        } else if !cursor.contains_key(*segment) {
            cursor.insert(
                (*segment).to_string(),
                toml::Value::Table(toml::Table::new()),
            );
        }
        let Some(toml::Value::Table(next)) = cursor.get_mut(*segment) else {
            return;
        };
        cursor = next;
    }

    if *leaf == PROMOTED_SCALAR_KEY && promoted_scalar_paths.contains(&current_path) {
        warnings.push(ImportWarning {
            source: path.to_path_buf(),
            line: Some(line_no),
            key: Some(key.to_string()),
            message: format!(
                "key '{key}' conflicts with promoted scalar value at '{}'; skipped",
                current_path.join(".")
            ),
        });
        return;
    }

    if cursor.get(*leaf).is_some_and(toml::Value::is_table) {
        let Some(toml::Value::Table(existing_tbl)) = cursor.get_mut(*leaf) else {
            return;
        };
        if existing_tbl.contains_key(PROMOTED_SCALAR_KEY) {
            warnings.push(ImportWarning {
                source: path.to_path_buf(),
                line: Some(line_no),
                key: Some(key.to_string()),
                message: format!(
                    "scalar key '{key}' conflicts with existing '{key}.{PROMOTED_SCALAR_KEY}'; skipped"
                ),
            });
            return;
        }
        existing_tbl.insert(PROMOTED_SCALAR_KEY.to_string(), value);
        let mut leaf_path = current_path;
        leaf_path.push((*leaf).to_string());
        promoted_scalar_paths.insert(leaf_path);
        return;
    }
    cursor.insert((*leaf).to_string(), value);
}

fn collect_legacy_warnings(
    path: &Path,
    line_no: usize,
    key: &str,
    value: &toml::Value,
    warnings: &mut Vec<ImportWarning>,
) {
    if key == "plugins" {
        warnings.push(ImportWarning {
            source: path.to_path_buf(),
            line: Some(line_no),
            key: Some(key.to_string()),
            message: format!(
                "legacy C++ .so 'plugins' setting ({value}) is not binary-compatible with CrustComP; review and install equivalent CrustComP Plugins/Drivers"
            ),
        });
    }

    if is_database_or_secret_key(key) {
        warnings.push(ImportWarning {
            source: path.to_path_buf(),
            line: Some(line_no),
            key: Some(key.to_string()),
            message: "legacy database/credential option imported; review and migrate secrets or DB URIs before production use".to_string(),
        });
    }

    let mut string_values = Vec::new();
    collect_strings(value, &mut string_values);

    for s in &string_values {
        let refs = find_variable_refs(s);
        if !refs.is_empty() {
            warnings.push(ImportWarning {
                source: path.to_path_buf(),
                line: Some(line_no),
                key: Some(key.to_string()),
                message: format!(
                    "contains unresolved SeisComP variable/macro reference(s) {} that need manual review",
                    refs.join(", ")
                ),
            });
        }

        if !is_database_or_secret_key(key) && has_uri_credentials_or_db_scheme(s) {
            warnings.push(ImportWarning {
                source: path.to_path_buf(),
                line: Some(line_no),
                key: Some(key.to_string()),
                message: "contains legacy database/messaging URI or embedded credentials; review before use".to_string(),
            });
        }
    }
}

fn is_database_or_secret_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower == "database"
        || lower.starts_with("database.")
        || lower.starts_with("db.")
        || lower.ends_with(".password")
        || lower.ends_with(".passwd")
        || lower.ends_with(".secret")
        || lower == "password"
        || lower == "passwd"
}

fn has_uri_credentials_or_db_scheme(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    const LEGACY_SCHEMES: &[&str] = &[
        "mysql://",
        "postgresql://",
        "postgres://",
        "sqlite3://",
        "scmp://",
        "scmps://",
    ];
    if LEGACY_SCHEMES.iter().any(|scheme| lower.contains(scheme)) {
        return true;
    }
    s.split_once('@')
        .is_some_and(|(before_at, _)| before_at.contains(':') && !before_at.contains(' '))
}

fn collect_strings<'a>(val: &'a toml::Value, out: &mut Vec<&'a str>) {
    match val {
        toml::Value::String(s) => out.push(s.as_str()),
        toml::Value::Array(arr) => {
            for item in arr {
                collect_strings(item, out);
            }
        }
        _ => {}
    }
}

fn find_variable_refs(s: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut i = 0usize;
    // Without this, every unclosed `${` would scan to the end of the value.
    let last_close = s.rfind('}');

    while i < s.len() {
        let rest = &s[i..];
        if let Some(rel_end) = rest
            .strip_prefix("${")
            .filter(|_| last_close > Some(i))
            .and_then(|inner| inner.find('}'))
        {
            let end = i + 2 + rel_end + 1;
            found.push(s[i..end].to_string());
            i = end;
            continue;
        }
        if let Some(rel_end) = rest.strip_prefix('@').and_then(|inner| inner.find('@')) {
            let candidate = &rest[1..1 + rel_end];
            if is_macro_name(candidate) {
                let end = i + 1 + rel_end + 1;
                found.push(s[i..end].to_string());
                i = end;
                continue;
            }
        }
        let step = rest.chars().next().map_or(1, char::len_utf8);
        i += step;
    }

    found
}

fn is_macro_name(candidate: &str) -> bool {
    !candidate.is_empty()
        && candidate
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && candidate
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cfg_syntax_comments_continuations_namespaces_lists_and_types() {
        let raw = r#"
# Full line comment
agencyID = GFZ # inline comment
quoted_hash = "A # B"
escaped_hash = A\#B
multi = "Hello "\
        "World"
ns {
    flag = true
    off = FALSE
    count = 42
    neg = -7
    ratio = 1.25
    locid = "00"
    locid_unquoted_zero_pad = 01
    items = 1, 2.5, true, "a, b", foo\,bar
}
single_ns { nested { k = "v" } }
"#;
        let path = Path::new("test.cfg");
        let (tbl, warnings) = parse_cfg_str(raw, path).expect("parse_cfg_str");
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");

        assert_eq!(tbl["agencyID"], toml::Value::String("GFZ".to_string()));
        assert_eq!(tbl["quoted_hash"], toml::Value::String("A # B".to_string()));
        assert_eq!(tbl["escaped_hash"], toml::Value::String("A#B".to_string()));
        assert_eq!(tbl["multi"], toml::Value::String("Hello World".to_string()));

        let ns = tbl["ns"].as_table().expect("ns table");
        assert_eq!(ns["flag"], toml::Value::Boolean(true));
        assert_eq!(ns["off"], toml::Value::Boolean(false));
        assert_eq!(ns["count"], toml::Value::Integer(42));
        assert_eq!(ns["neg"], toml::Value::Integer(-7));
        assert_eq!(ns["ratio"], toml::Value::Float(1.25));
        assert_eq!(ns["locid"], toml::Value::String("00".to_string()));
        assert_eq!(
            ns["locid_unquoted_zero_pad"],
            toml::Value::String("01".to_string())
        );
        assert_eq!(
            ns["items"],
            toml::Value::Array(vec![
                toml::Value::Integer(1),
                toml::Value::Float(2.5),
                toml::Value::Boolean(true),
                toml::Value::String("a, b".to_string()),
                toml::Value::String("foo,bar".to_string()),
            ])
        );

        assert_eq!(
            tbl["single_ns"]["nested"]["k"],
            toml::Value::String("v".to_string())
        );
    }

    #[test]
    fn collects_warnings_for_legacy_options_and_references() {
        let raw = r#"
plugins = ${extra_modules}, alpha_mod, beta_mod
database.type = sample_backend
database.parameters = sample_connection_value
sample.layoutFile = @SAMPLE_DIR@/sample/layout.conf
"#;
        let (tbl, warnings) = parse_cfg_str(raw, Path::new("global.cfg")).expect("parse");
        assert!(tbl.contains_key("plugins"));
        assert!(
            warnings
                .iter()
                .any(|w| w.key.as_deref() == Some("plugins") && w.message.contains(".so"))
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.message.contains("${extra_modules}"))
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.key.as_deref() == Some("database.parameters"))
        );
        assert!(warnings.iter().any(|w| w.message.contains("@SAMPLE_DIR@")));
    }

    #[test]
    fn supports_later_override_and_del_operator() {
        let raw = r#"
a = 1
a = 2
b = 3
del b
"#;
        let (tbl, _) = parse_cfg_str(raw, Path::new("override.cfg")).expect("parse");
        assert_eq!(tbl["a"], toml::Value::Integer(2));
        assert!(!tbl.contains_key("b"));
    }

    #[test]
    fn import_seiscomp_round_trips_through_resolve_config_and_copies_inventory() {
        use crate::resolve::{ResolveRequest, resolve_config};
        use tempfile::TempDir;

        let temp = TempDir::new().expect("tempdir");
        let sc_root = temp.path().join("seiscomp");
        let crust_dir = temp.path().join("crust");

        fs::create_dir_all(sc_root.join("etc/includes")).expect("mkdir includes");
        fs::create_dir_all(sc_root.join("etc/key/global")).expect("mkdir key global");
        fs::create_dir_all(sc_root.join("etc/key/scautopick")).expect("mkdir key scautopick");
        fs::create_dir_all(sc_root.join("etc/inventory")).expect("mkdir inventory");

        fs::write(
            sc_root.join("etc/includes/included.cfg"),
            "logging.level = debug\n",
        )
        .expect("write included.cfg");
        fs::write(
            sc_root.join("etc/global.cfg"),
            "include includes/included.cfg\nagencyID = GFZ\n",
        )
        .expect("write global.cfg");
        fs::write(
            sc_root.join("etc/scautopick.cfg"),
            "thresholds.minSNR = 4.0\n",
        )
        .expect("write scautopick.cfg");
        fs::write(
            sc_root.join("etc/key/station_GE_MORC"),
            "global:BH\nscautopick:default\n",
        )
        .expect("write station index");
        fs::write(
            sc_root.join("etc/key/global/profile_BH"),
            "detecStream = BH\ndetecLocid = \"00\"\n",
        )
        .expect("write global profile");
        fs::write(
            sc_root.join("etc/key/scautopick/profile_default"),
            "trigOn = 3\n",
        )
        .expect("write scautopick profile");
        fs::write(
            sc_root.join("etc/inventory/ge.xml"),
            "<seiscomp version=\"0.12\"/>",
        )
        .expect("write inventory");

        let crust_root = CrustRoot::from_path(&crust_dir).expect("crust root");
        let report = import_seiscomp(&sc_root, &crust_root).expect("import_seiscomp");
        assert!(report.global_config_imported);
        assert_eq!(report.plugin_configs, vec!["scautopick"]);
        assert_eq!(report.stations.len(), 1);
        assert_eq!(report.inventory_files, vec![PathBuf::from("ge.xml")]);
        assert!(crust_root.inventory_dir().join("ge.xml").is_file());

        let station = StationId::parse("GE.MORC").expect("station");
        let resolved = resolve_config(
            &crust_root,
            &ResolveRequest::new("scautopick").with_station(Some(station)),
        )
        .expect("resolve_config");
        let tbl = resolved.as_value().as_table().expect("table");
        assert_eq!(tbl["agencyID"], toml::Value::String("GFZ".to_string()));
        assert_eq!(
            tbl["logging"]["level"],
            toml::Value::String("debug".to_string())
        );
        assert_eq!(tbl["thresholds"]["minSNR"], toml::Value::Float(4.0));
        assert_eq!(tbl["detecStream"], toml::Value::String("BH".to_string()));
        assert_eq!(tbl["detecLocid"], toml::Value::String("00".to_string()));
        assert_eq!(tbl["trigOn"], toml::Value::Integer(3));
    }

    #[test]
    fn preserves_internal_spaces_in_unquoted_rvalues_and_comma_lists() {
        let raw = r#"
org =   German Research Centre   
multi_space = alpha   beta
list =   first item  ,  second  item , "  quoted  "  ,  true  
"#;
        let (tbl, warnings) = parse_cfg_str(raw, Path::new("spaces.cfg")).expect("parse_cfg_str");
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");

        assert_eq!(
            tbl["org"],
            toml::Value::String("German Research Centre".to_string())
        );
        assert_eq!(
            tbl["multi_space"],
            toml::Value::String("alpha   beta".to_string())
        );
        assert_eq!(
            tbl["list"],
            toml::Value::Array(vec![
                toml::Value::String("first item".to_string()),
                toml::Value::String("second  item".to_string()),
                toml::Value::String("  quoted  ".to_string()),
                toml::Value::Boolean(true),
            ])
        );
    }

    #[test]
    fn rejects_out_of_tree_includes_and_skips_symlinks_during_import() {
        use tempfile::TempDir;

        let temp = TempDir::new().expect("tempdir");
        let outside = temp.path().join("outside");
        fs::create_dir_all(&outside).expect("mkdir outside");
        let outside_cfg = outside.join("secret.cfg");
        fs::write(&outside_cfg, "secret = leaked\n").expect("write outside cfg");
        let outside_xml = outside.join("secret.xml");
        fs::write(&outside_xml, "<secret/>").expect("write outside xml");
        let outside_inv_dir = outside.join("inv_dir");
        fs::create_dir_all(&outside_inv_dir).expect("mkdir outside inv_dir");
        fs::write(outside_inv_dir.join("nested.xml"), "<nested/>").expect("write nested xml");

        // 1. Reject relative traversal `..` include escaping seiscomp_root
        let sc_rel = temp.path().join("sc_rel");
        fs::create_dir_all(sc_rel.join("etc")).expect("mkdir etc");
        fs::write(
            sc_rel.join("etc/global.cfg"),
            "include ../../outside/secret.cfg\n",
        )
        .expect("write global.cfg");
        let crust_rel = CrustRoot::from_path(temp.path().join("crust_rel")).expect("crust root");
        let err = import_seiscomp(&sc_rel, &crust_rel).expect_err("reject relative escape");
        assert!(matches!(err, ImportError::CfgParse { .. }));

        // 2. Reject nonexistent relative traversal `..` include escaping seiscomp_root
        let sc_missing_escape = temp.path().join("sc_missing_escape");
        fs::create_dir_all(sc_missing_escape.join("etc")).expect("mkdir etc");
        fs::write(
            sc_missing_escape.join("etc/global.cfg"),
            "include ../../outside/does_not_exist.cfg\n",
        )
        .expect("write global.cfg");
        let crust_missing =
            CrustRoot::from_path(temp.path().join("crust_missing")).expect("crust root");
        let err = import_seiscomp(&sc_missing_escape, &crust_missing)
            .expect_err("reject nonexistent relative escape");
        assert!(matches!(err, ImportError::CfgParse { .. }));

        // 3. Reject absolute include outside seiscomp_root
        let sc_abs = temp.path().join("sc_abs");
        fs::create_dir_all(sc_abs.join("etc")).expect("mkdir etc");
        fs::write(
            sc_abs.join("etc/global.cfg"),
            format!("include \"{}\"\n", outside_cfg.display()),
        )
        .expect("write global.cfg");
        let crust_abs = CrustRoot::from_path(temp.path().join("crust_abs")).expect("crust root");
        let err = import_seiscomp(&sc_abs, &crust_abs).expect_err("reject absolute escape");
        assert!(matches!(err, ImportError::CfgParse { .. }));

        // 4. Reject symlink include pointing outside seiscomp_root
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let sc_sym_inc = temp.path().join("sc_sym_inc");
            fs::create_dir_all(sc_sym_inc.join("etc/includes")).expect("mkdir includes");
            symlink(&outside_cfg, sc_sym_inc.join("etc/includes/escape.cfg"))
                .expect("symlink escape.cfg");
            fs::write(
                sc_sym_inc.join("etc/global.cfg"),
                "include includes/escape.cfg\n",
            )
            .expect("write global.cfg");
            let crust_sym_inc =
                CrustRoot::from_path(temp.path().join("crust_sym_inc")).expect("crust root");
            let err =
                import_seiscomp(&sc_sym_inc, &crust_sym_inc).expect_err("reject symlink escape");
            assert!(matches!(err, ImportError::CfgParse { .. }));

            // 5. Skip symlinks in etc/, etc/key/, and etc/inventory/ without traversal
            let sc_links = temp.path().join("sc_links");
            fs::create_dir_all(sc_links.join("etc/key/global")).expect("mkdir key/global");
            fs::create_dir_all(sc_links.join("etc/inventory")).expect("mkdir inventory");
            fs::write(sc_links.join("etc/global.cfg"), "agencyID = GFZ\n")
                .expect("write global.cfg");
            fs::write(sc_links.join("etc/inventory/valid.xml"), "<valid/>")
                .expect("write valid.xml");

            symlink(&outside_cfg, sc_links.join("etc/evil.cfg")).expect("symlink evil.cfg");
            symlink(&outside_inv_dir, sc_links.join("etc/key/evil_mod")).expect("symlink evil_mod");
            symlink(&outside_cfg, sc_links.join("etc/key/global/profile_evil"))
                .expect("symlink profile_evil");
            symlink(&outside_xml, sc_links.join("etc/inventory/evil.xml"))
                .expect("symlink evil.xml");
            symlink(&outside_inv_dir, sc_links.join("etc/inventory/evil_dir"))
                .expect("symlink evil_dir");

            let crust_links =
                CrustRoot::from_path(temp.path().join("crust_links")).expect("crust root");
            let report = import_seiscomp(&sc_links, &crust_links).expect("import with symlinks");
            assert!(report.plugin_configs.is_empty());
            assert!(report.profiles.is_empty());
            assert_eq!(report.inventory_files, vec![PathBuf::from("valid.xml")]);
            assert!(!crust_links.inventory_dir().join("evil.xml").exists());
            assert!(
                !crust_links
                    .inventory_dir()
                    .join("evil_dir/nested.xml")
                    .exists()
            );
            assert!(
                report
                    .warnings
                    .iter()
                    .any(|w| w.message.contains("skipped symlink"))
            );
        }
    }

    #[test]
    fn promotes_scalar_and_list_prefixes_with_dotted_children_without_data_loss() {
        // 1. Scalar prefix before dotted children
        let raw_scalar = r#"
sources = RPSR
sources.RPSR.address = 10.0.0.1
sources.RPSR.group = grp
plain = ok
"#;
        let (tbl, warnings) =
            parse_cfg_str(raw_scalar, Path::new("profile_BBJR")).expect("parse scalar prefix");
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        assert_eq!(tbl["plain"], toml::Value::String("ok".to_string()));
        assert_eq!(
            tbl["sources"]["_value"],
            toml::Value::String("RPSR".to_string())
        );
        assert_eq!(
            tbl["sources"]["RPSR"]["address"],
            toml::Value::String("10.0.0.1".to_string())
        );
        assert_eq!(
            tbl["sources"]["RPSR"]["group"],
            toml::Value::String("grp".to_string())
        );

        // 2. Comma list prefix before dotted children
        let raw_list = r#"
sources = RPSR, chain
sources.RPSR.address = 10.0.0.1
sources.chain.port = 18000
sources.chain.selectors = BHZ
"#;
        let (list_tbl, list_warnings) =
            parse_cfg_str(raw_list, Path::new("profile_list")).expect("parse list prefix");
        assert!(
            list_warnings.is_empty(),
            "unexpected warnings: {list_warnings:?}"
        );
        assert_eq!(
            list_tbl["sources"]["_value"],
            toml::Value::Array(vec![
                toml::Value::String("RPSR".to_string()),
                toml::Value::String("chain".to_string()),
            ])
        );
        assert_eq!(
            list_tbl["sources"]["RPSR"]["address"],
            toml::Value::String("10.0.0.1".to_string())
        );
        assert_eq!(
            list_tbl["sources"]["chain"]["port"],
            toml::Value::Integer(18000)
        );
        assert_eq!(
            list_tbl["sources"]["chain"]["selectors"],
            toml::Value::String("BHZ".to_string())
        );

        // 3. Dotted children before scalar prefix
        let raw_reverse = r#"
sources.RPSR.address = 10.0.0.1
sources = RPSR
"#;
        let (rev_tbl, rev_warnings) =
            parse_cfg_str(raw_reverse, Path::new("profile_reverse")).expect("parse reverse order");
        assert!(
            rev_warnings.is_empty(),
            "unexpected warnings: {rev_warnings:?}"
        );
        assert_eq!(
            rev_tbl["sources"]["_value"],
            toml::Value::String("RPSR".to_string())
        );
        assert_eq!(
            rev_tbl["sources"]["RPSR"]["address"],
            toml::Value::String("10.0.0.1".to_string())
        );

        // 4. Multi-level conflicts (routes -> consolidatedserver -> arclink.*)
        let raw_multi = r#"
routes = consolidatedserver
routes.consolidatedserver = arclink
routes.consolidatedserver.arclink.address = arclink.example:18001
routes.consolidatedserver.arclink.priority = 1
"#;
        let (multi_tbl, multi_warnings) =
            parse_cfg_str(raw_multi, Path::new("profile_arclink")).expect("parse multi-level");
        assert!(
            multi_warnings.is_empty(),
            "unexpected warnings: {multi_warnings:?}"
        );
        assert_eq!(
            multi_tbl["routes"]["_value"],
            toml::Value::String("consolidatedserver".to_string())
        );
        assert_eq!(
            multi_tbl["routes"]["consolidatedserver"]["_value"],
            toml::Value::String("arclink".to_string())
        );
        assert_eq!(
            multi_tbl["routes"]["consolidatedserver"]["arclink"]["address"],
            toml::Value::String("arclink.example:18001".to_string())
        );
        assert_eq!(
            multi_tbl["routes"]["consolidatedserver"]["arclink"]["priority"],
            toml::Value::Integer(1)
        );

        // 5. Explicit `_value` collision in both orders warns and preserves first entry
        let raw_col_a = r#"
foo = bar
foo._value = explicit
"#;
        let (col_a_tbl, col_a_warnings) =
            parse_cfg_str(raw_col_a, Path::new("col_a.cfg")).expect("parse collision A");
        assert_eq!(
            col_a_tbl["foo"]["_value"],
            toml::Value::String("bar".to_string())
        );
        assert_eq!(col_a_warnings.len(), 1);
        assert!(col_a_warnings[0].message.contains("promoted scalar value"));

        let raw_col_b = r#"
foo._value = explicit
foo = bar
"#;
        let (col_b_tbl, col_b_warnings) =
            parse_cfg_str(raw_col_b, Path::new("col_b.cfg")).expect("parse collision B");
        assert_eq!(
            col_b_tbl["foo"]["_value"],
            toml::Value::String("explicit".to_string())
        );
        assert_eq!(col_b_warnings.len(), 1);
        assert!(col_b_warnings[0].message.contains("foo._value"));
    }

    #[test]
    fn open_regular_nofollow_skips_symlink_and_fifo_and_opens_files() {
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("f");
        fs::write(&file, b"x").expect("write");
        assert!(open_regular_nofollow(&file).expect("file").is_some());

        let link = dir.path().join("l");
        std::os::unix::fs::symlink(&file, &link).expect("symlink");
        assert!(
            open_regular_nofollow(&link)
                .expect("symlink is not an error")
                .is_none()
        );

        let fifo = dir.path().join("p");
        let c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).expect("cstring");
        // SAFETY: `c` is a valid NUL-terminated path for the duration of the call.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let started = std::time::Instant::now();
        assert!(
            open_regular_nofollow(&fifo)
                .expect("fifo is not an error")
                .is_none()
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn open_regular_nofollow_returns_permission_errors() {
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: `geteuid()` has no failure mode.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipped: root ignores file permissions");
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("f");
        fs::write(&file, b"x").expect("write");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).expect("chmod");
        let err = open_regular_nofollow(&file).expect_err("EACCES must be returned");
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
    }

    fn parse(raw: &str) -> (toml::Table, Vec<ImportWarning>) {
        parse_cfg_str(raw, Path::new("t.cfg")).expect(raw)
    }

    fn string(raw: &str) -> String {
        let (tbl, _) = parse(raw);
        tbl["k"].as_str().expect(raw).to_string()
    }

    #[test]
    fn escapes_quotes_and_comments() {
        for (raw, want) in [
            (r"k = a\#b # note", "a#b"),
            (r"k = a\nb\tc\qd", "a\nb\tcqd"),
            (r#"k = "a\nb \" c\\ \q #""#, "a\\nb \" c\\ \\q #"),
            (r#"k = "a b"\n"c""#, "a b\nc"),
            (r#"k = pre" mid "post"#, "pre mid post"),
            (r"k = \ x\ # c", " x "),
            (r#"k = """#, ""),
            (r#"k = "  ""#, "  "),
            ("k = Ünï  çødé 地震 ", "Ünï  çødé 地震"),
            ("k = a b\r\n", "a b"),
        ] {
            assert_eq!(string(raw), want, "{raw}");
        }
        assert_eq!(parse(r"odd\=na\me = 1").0["odd=name"].as_integer(), Some(1));
        assert_eq!(parse(r"a\nb = 1").0["anb"].as_integer(), Some(1));
    }

    #[test]
    fn continuation_lines() {
        for (raw, want) in [
            ("k = one \\\n    two", "one two"),
            ("k = on\\\n    e", "one"),
            ("k = \"ab \\\n    cd\"", "ab cd"),
            ("k = \"ab\"\\\n  \"cd\"", "abcd"),
            ("k \\\n = \\\r\n v", "v"),
            ("k = end\\\\\nj = 1", "end\\"),
        ] {
            assert_eq!(string(raw), want, "{raw:?}");
        }
        // A comment is never continued.
        assert_eq!(string("# c \\\nk = v"), "v");
    }

    #[test]
    fn lists_and_types() {
        let (tbl, _) = parse(
            "l = a, \"b, c\", d\\,e\nb = TrUe, fAlSe, \"true\"\n\
             i = -3, +4, 0, 9223372036854775807\n\
             f = 0.5, -1.5e3, 2E2\n\
             s = 00, 01, -007, 00.5, 9223372036854775808, .5, 1.2.3, 1e999, inf, nan, +, 1\\0\n",
        );
        let list = |key: &str| tbl[key].as_array().expect("list").clone();
        let strings = |values: Vec<toml::Value>| {
            values
                .iter()
                .map(|v| v.as_str().expect("string").to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(strings(list("l")), ["a", "b, c", "d,e"]);
        assert_eq!(list("b"), [true.into(), false.into(), "true".into()]);
        assert_eq!(
            list("i"),
            [(-3).into(), 4.into(), 0.into(), i64::MAX.into()]
        );
        assert_eq!(list("f"), [0.5.into(), (-1500.0).into(), 200.0.into()]);
        assert_eq!(strings(list("s")).len(), 12);
    }

    #[test]
    fn namespaces_and_braces() {
        let (tbl, warnings) = parse(
            "a.b { c = 1 }\na { b { d = ${V}} }\nx { y { k = \"}\" } }\n\
             e { v = p\\}q\n} top = a}b\nz { } include = 3\n",
        );
        assert_eq!(tbl["a"]["b"]["c"].as_integer(), Some(1));
        assert_eq!(tbl["a"]["b"]["d"].as_str(), Some("${V}"));
        assert_eq!(tbl["x"]["y"]["k"].as_str(), Some("}"));
        assert_eq!(tbl["e"]["v"].as_str(), Some("p}q"));
        assert_eq!(tbl["top"].as_str(), Some("a}b"));
        assert_eq!(tbl["include"].as_integer(), Some(3));
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert_eq!(string("k = @NAME@"), "@NAME@");
    }

    #[test]
    fn last_assignment_wins_in_the_first_position() {
        let mut symbols = Vec::new();
        let mut ctx = CfgParseCtx {
            containment_root: None,
            visited: &mut BTreeSet::new(),
            include_depth: 0,
            symbols: &mut symbols,
            warnings: &mut Vec::new(),
        };
        parse_cfg_content("a = 1\nb = 2\na = 3", Path::new("t.cfg"), &[], &mut ctx).expect("parse");
        assert_eq!(
            symbols,
            [("a".into(), 3.into(), 3), ("b".into(), 2.into(), 2)]
        );
    }

    #[test]
    fn missing_values_warn_and_are_skipped() {
        let (tbl, warnings) = parse("ns {\n a =   # none\n b = }\n");
        assert!(tbl.is_empty(), "{tbl:?}");
        let got: Vec<_> = warnings
            .iter()
            .map(|w| (w.line, w.key.as_deref(), w.message.as_str()))
            .collect();
        let message = "empty value in assignment; skipped";
        assert_eq!(
            got,
            [
                (Some(2), Some("ns.a"), message),
                (Some(3), Some("ns.b"), message)
            ]
        );
    }

    #[test]
    fn syntax_errors_report_the_statement_line() {
        for (raw, want_line, want) in [
            ("\nk = \"open", 2, "never closed"),
            ("k = \"a\nb\"", 1, "never closed"),
            ("k = a, \\\n \"open", 1, "never closed"),
            ("k = x\\", 1, "final"),
            ("k = x\\\n", 1, "final"),
            ("k = x\\ ", 1, "final"),
            ("k = x\\ \t\n", 1, "final"),
            (". = 1", 1, "non-empty segment"),
            (".. {\n}", 1, "non-empty segment"),
            ("del .", 1, "non-empty segment"),
            ("del \"\"", 1, "non-empty segment"),
            ("\n}", 2, "no namespace"),
            ("a {\n\nk = 1\n", 3, "unclosed"),
            ("{ }", 1, "non-empty segment"),
            ("\njust words", 2, "expected"),
            ("= 1", 1, "expected"),
            ("two words = 1", 1, "expected"),
            ("include", 1, "include does not name"),
            ("del # x", 1, "del does not name"),
            ("k = a,,b", 1, "empty item"),
            ("k = a,", 1, "empty item"),
            ("del a,", 1, "empty item"),
        ] {
            match parse_cfg_str(raw, Path::new("t.cfg")) {
                Err(ImportError::CfgParse { line, message, .. }) => {
                    assert_eq!(line, want_line, "{raw:?}");
                    assert!(message.contains(want), "{raw:?}: {message}");
                }
                other => panic!("{raw:?}: {other:?}"),
            }
        }
    }

    #[test]
    fn included_file_cannot_close_the_including_namespace() {
        let dir = tempfile::tempdir().expect("tempdir");
        let main = dir.path().join("main.cfg");
        fs::write(&main, "ns { include sub.cfg\n}\n").expect("write");
        fs::write(dir.path().join("sub.cfg"), "a = x}\n}\n").expect("write");
        let err = parse_cfg_file(&main, &mut Vec::new()).expect_err("stray brace");
        assert!(
            matches!(err, ImportError::CfgParse { line: 2, .. }),
            "{err}"
        );
    }

    #[test]
    fn arbitrary_input_never_panics() {
        let alphabet = [
            'a', ' ', '\n', '\r', '\\', '"', '#', ',', '=', '{', '}', '$', '.', 'é', '0',
        ];
        let mut seed = 1u64;
        for _ in 0..20_000 {
            let raw: String = (0..24)
                .map(|_| {
                    seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                    alphabet[(seed >> 33) as usize % alphabet.len()]
                })
                .collect();
            // `include` is not in the alphabet, so nothing touches the filesystem.
            let _ = parse_cfg_str(&raw, Path::new("t.cfg"));
        }
    }

    #[test]
    fn continuation_allows_trailing_blanks() {
        for (raw, want) in [
            ("k = one \\ \t\n  two", "one two"),
            ("k = \"ab\\  \r\n  cd\"", "abcd"),
            ("k \\\t\n= v", "v"),
            ("k = a\\ b", "a b"),
        ] {
            assert_eq!(string(raw), want, "{raw:?}");
        }
    }

    #[test]
    fn only_ascii_is_white_space() {
        assert_eq!(string("k = \u{a0}v\u{3000}"), "\u{a0}v\u{3000}");
        assert_eq!(string("k = a \\\n\u{a0}b"), "a \u{a0}b");
        assert!(parse("n\u{a0}m = 1").0.contains_key("n\u{a0}m"));
    }

    #[test]
    fn quotes_in_names_are_ordinary_characters() {
        let (tbl, _) = parse("\"a\" = 1\n\"n { k = 2 }\n\"del\" { }\nx = 3\ndel \"x\"");
        assert_eq!(tbl["\"a\""].as_integer(), Some(1));
        assert_eq!(tbl["\"n"]["k"].as_integer(), Some(2));
        assert!(!tbl.contains_key("x"));
    }

    #[test]
    fn names_are_normalised() {
        let (tbl, _) = parse(".a..b. = 1\na.b = 2\n..n.. { m = 3\n n2 = 4 }\ndel n..m");
        assert_eq!(tbl["a"]["b"].as_integer(), Some(2));
        assert_eq!(tbl["n"].as_table().expect("n").len(), 1);
        assert_eq!(tbl["n"]["n2"].as_integer(), Some(4));
    }

    #[test]
    fn key_limits() {
        let segments = |n: usize| vec!["a"; n].join(".");
        let bytes = |n: usize| "a".repeat(n);
        parse(&format!("{} = 1", segments(64)));
        parse(&format!("{} = 1", bytes(4096)));
        parse(&format!("{} {{ b = 1 }}", bytes(4094)));
        for (raw, limit) in [
            (format!("{} = 1", segments(65)), "64 segments"),
            (format!("{} {{ b = 1 }}", segments(64)), "64 segments"),
            (format!("del {}", segments(65)), "64 segments"),
            ("a.".repeat(50_000) + "k=1", "64 segments"),
            ("n {".repeat(4_000) + &"}".repeat(4_000), "64 segments"),
            (format!("{} = 1", bytes(4097)), "4096 bytes"),
            (format!("{} {{ b = 1 }}", bytes(4095)), "4096 bytes"),
        ] {
            match parse_cfg_str(&raw, Path::new("t.cfg")) {
                Err(ImportError::CfgParse { line, message, .. }) => {
                    assert_eq!(line, 1);
                    assert!(message.contains(limit), "{message}");
                }
                other => panic!("{limit}: {other:?}"),
            }
        }
    }

    #[test]
    fn include_depth_is_limited() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = |i: usize| dir.path().join(format!("{i}.cfg"));
        for i in 0..32 {
            fs::write(file(i), format!("include {}.cfg\n", i + 1)).expect("write");
        }
        fs::write(file(32), "k = 1\n").expect("write");
        let table = parse_cfg_file(&file(0), &mut Vec::new()).expect("32 nested includes");
        assert_eq!(table["k"].as_integer(), Some(1));

        fs::write(file(32), "\ninclude 33.cfg\n").expect("write");
        fs::write(file(33), "k = 1\n").expect("write");
        match parse_cfg_file(&file(0), &mut Vec::new()) {
            Err(ImportError::CfgParse { line, message, .. }) => {
                assert_eq!(line, 2);
                assert!(message.contains("more than 32"), "{message}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn variable_refs_scan_is_linear_and_unchanged() {
        assert_eq!(find_variable_refs("${a} ${b ${c} ${"), ["${a}", "${b ${c}"]);
        assert_eq!(find_variable_refs("${} @M@ ${x"), ["${}", "@M@"]);
        let started = std::time::Instant::now();
        assert!(find_variable_refs(&"${".repeat(500_000)).is_empty());
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }
}

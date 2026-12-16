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

struct CfgParseCtx<'a> {
    containment_root: Option<&'a Path>,
    visited: &'a mut BTreeSet<PathBuf>,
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
        symbols: &mut symbols,
        warnings: &mut warnings,
    };
    parse_cfg_content(content, source_path, &[], &mut ctx)?;
    let table = symbols_to_toml_table(source_path, symbols, &mut warnings);
    Ok((table, warnings))
}

fn parse_cfg_recursive(
    path: &Path,
    initial_ns: &[String],
    ctx: &mut CfgParseCtx<'_>,
) -> Result<(), ImportError> {
    let canonical = fs::canonicalize(path).map_err(|source| ImportError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if let Some(root) = ctx.containment_root
        && !canonical.starts_with(root)
    {
        return Err(ImportError::CfgParse {
            path: path.to_path_buf(),
            line: 1,
            message: format!(
                "config path '{}' escapes root '{}'",
                path.display(),
                root.display()
            ),
        });
    }
    if !ctx.visited.insert(canonical) {
        return Ok(());
    }
    let content = read_lossy(path, ctx.warnings)?;
    parse_cfg_content(&content, path, initial_ns, ctx)
}

fn parse_cfg_content(
    content: &str,
    path: &Path,
    initial_ns: &[String],
    ctx: &mut CfgParseCtx<'_>,
) -> Result<(), ImportError> {
    let logical_lines = collect_logical_lines(content, path)?;
    let mut ns_stack: Vec<Vec<String>> = if initial_ns.is_empty() {
        Vec::new()
    } else {
        vec![initial_ns.to_vec()]
    };

    for (line_no, line) in logical_lines {
        parse_logical_line(&line, line_no, path, &mut ns_stack, ctx)?;
    }

    if !ns_stack.is_empty() && ns_stack.len() > usize::from(!initial_ns.is_empty()) {
        return Err(ImportError::CfgParse {
            path: path.to_path_buf(),
            line: content.lines().count().max(1),
            message: "unclosed namespace block '{'".to_string(),
        });
    }

    Ok(())
}

/// Strip `#` comments outside quotes/escapes and join `\` line continuations.
fn collect_logical_lines(content: &str, path: &Path) -> Result<Vec<(usize, String)>, ImportError> {
    let mut out = Vec::new();
    let mut acc = String::new();
    let mut start_line = 1usize;
    let mut in_quotes = false;
    let mut in_continuation = false;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();

        if !in_continuation {
            start_line = line_no;
        }

        if trimmed.is_empty() && !in_continuation {
            continue;
        }

        let mut continued = false;
        let mut chars = trimmed.chars().peekable();
        while let Some(ch) = chars.next() {
            if in_quotes {
                if ch == '\\' {
                    match chars.peek().copied() {
                        Some('"') => {
                            acc.push('\\');
                            acc.push('"');
                            chars.next();
                        }
                        Some('\\') => {
                            acc.push('\\');
                            acc.push('\\');
                            chars.next();
                        }
                        None => {
                            continued = true;
                        }
                        Some(_) => {
                            acc.push('\\');
                        }
                    }
                } else if ch == '"' {
                    in_quotes = false;
                    acc.push('"');
                } else {
                    acc.push(ch);
                }
            } else if ch == '\\' {
                match chars.next() {
                    Some(next) => {
                        acc.push('\\');
                        acc.push(next);
                    }
                    None => {
                        continued = true;
                    }
                }
            } else if ch == '"' {
                in_quotes = true;
                acc.push('"');
            } else if ch == '#' {
                break;
            } else {
                acc.push(ch);
            }
        }

        if continued {
            in_continuation = true;
            continue;
        }

        in_continuation = false;
        if in_quotes {
            return Err(ImportError::CfgParse {
                path: path.to_path_buf(),
                line: start_line,
                message: "unterminated '\"' string literal".to_string(),
            });
        }

        let final_line = acc.trim();
        if !final_line.is_empty() {
            out.push((start_line, final_line.to_string()));
        }
        acc.clear();
    }

    if in_quotes {
        return Err(ImportError::CfgParse {
            path: path.to_path_buf(),
            line: start_line,
            message: "unterminated '\"' string literal".to_string(),
        });
    }

    let final_line = acc.trim();
    if !final_line.is_empty() {
        out.push((start_line, final_line.to_string()));
    }

    Ok(out)
}

fn parse_logical_line(
    line: &str,
    line_no: usize,
    path: &Path,
    ns_stack: &mut Vec<Vec<String>>,
    ctx: &mut CfgParseCtx<'_>,
) -> Result<(), ImportError> {
    let bytes = line.as_bytes();
    let mut pos = 0usize;

    while pos < bytes.len() {
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }

        if bytes[pos] == b'}' {
            if ns_stack.pop().is_none() {
                return Err(ImportError::CfgParse {
                    path: path.to_path_buf(),
                    line: line_no,
                    message: "unexpected closing brace '}'".to_string(),
                });
            }
            pos += 1;
            continue;
        }

        let (lhs, after_lhs) = read_lhs_token(line, pos);
        if lhs.is_empty() {
            return Err(ImportError::CfgParse {
                path: path.to_path_buf(),
                line: line_no,
                message: format!("unexpected token near '{}'", &line[pos..]),
            });
        }
        pos = after_lhs;

        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }

        if lhs == "include" && !starts_with_op(&line[pos..]) {
            let (raw_rval, next_pos) = read_rvalue_slice(line, pos, !ns_stack.is_empty());
            pos = next_pos;
            let parsed = parse_rvalue(raw_rval, path, line_no)?;
            if let Some(first) = parsed.items.first() {
                handle_include(&first.text, path, line_no, ns_stack, ctx)?;
            }
            continue;
        }

        if lhs == "del" && !starts_with_op(&line[pos..]) {
            let (raw_rval, next_pos) = read_rvalue_slice(line, pos, !ns_stack.is_empty());
            pos = next_pos;
            let parsed = parse_rvalue(raw_rval, path, line_no)?;
            let prefix = flatten_ns_prefix(ns_stack);
            for item in parsed.items {
                let target = if prefix.is_empty() {
                    item.text
                } else {
                    format!("{prefix}.{}", item.text)
                };
                ctx.symbols.retain(|(k, _, _)| k != &target);
            }
            continue;
        }

        if pos < bytes.len() && bytes[pos] == b'{' {
            let segments: Vec<String> = lhs
                .split('.')
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            if segments.is_empty() {
                return Err(ImportError::CfgParse {
                    path: path.to_path_buf(),
                    line: line_no,
                    message: "empty namespace name before '{'".to_string(),
                });
            }
            ns_stack.push(segments);
            pos += 1;
            continue;
        }

        if pos < bytes.len() && bytes[pos] == b'=' {
            pos += 1;
            let (raw_rval, next_pos) = read_rvalue_slice(line, pos, !ns_stack.is_empty());
            pos = next_pos;

            let prefix = flatten_ns_prefix(ns_stack);
            let full_key = if prefix.is_empty() {
                lhs
            } else {
                format!("{prefix}.{lhs}")
            };

            if raw_rval.trim().is_empty() {
                ctx.warnings.push(ImportWarning {
                    source: path.to_path_buf(),
                    line: Some(line_no),
                    key: Some(full_key),
                    message: "empty value in assignment; skipped".to_string(),
                });
                continue;
            }

            let parsed = parse_rvalue(raw_rval, path, line_no)?;
            let value = parsed.into_toml_value();
            collect_legacy_warnings(path, line_no, &full_key, &value, ctx.warnings);
            upsert_symbol(ctx.symbols, full_key, value, line_no);
            continue;
        }

        return Err(ImportError::CfgParse {
            path: path.to_path_buf(),
            line: line_no,
            message: format!("expected '=' or '{{' after '{lhs}'"),
        });
    }

    Ok(())
}

fn starts_with_op(rest: &str) -> bool {
    rest.starts_with('=') || rest.starts_with('{')
}

fn flatten_ns_prefix(ns_stack: &[Vec<String>]) -> String {
    ns_stack
        .iter()
        .flat_map(|group| group.iter().map(String::as_str))
        .collect::<Vec<_>>()
        .join(".")
}

fn read_lhs_token(line: &str, start: usize) -> (String, usize) {
    let mut token = String::new();
    let mut escaped = false;
    let mut end = start;

    for (offset, ch) in line[start..].char_indices() {
        if escaped {
            token.push(ch);
            escaped = false;
            end = start + offset + ch.len_utf8();
            continue;
        }
        if ch == '\\' {
            escaped = true;
            end = start + offset + 1;
            continue;
        }
        if ch.is_ascii_whitespace() || ch == '=' || ch == '{' || ch == '}' {
            break;
        }
        token.push(ch);
        end = start + offset + ch.len_utf8();
    }

    (token, end)
}

fn read_rvalue_slice(line: &str, start: usize, inside_ns: bool) -> (&str, usize) {
    let mut in_quotes = false;
    let mut escaped = false;
    let mut var_brace_depth = 0usize;
    let mut iter = line[start..].char_indices().peekable();

    while let Some((offset, ch)) = iter.next() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            if ch == '\\' {
                if matches!(iter.peek(), Some((_, '"' | '\\'))) {
                    iter.next();
                }
            } else if ch == '"' {
                in_quotes = false;
            }
            continue;
        }

        match ch {
            '\\' => {
                escaped = true;
            }
            '"' => {
                in_quotes = true;
            }
            '$' => {
                if let Some((_, '{')) = iter.peek().copied() {
                    iter.next();
                    var_brace_depth += 1;
                }
            }
            '}' => {
                if var_brace_depth > 0 {
                    var_brace_depth -= 1;
                } else if inside_ns {
                    let end = start + offset;
                    return (&line[start..end], end);
                }
            }
            _ => {}
        }
    }

    (&line[start..], line.len())
}

fn handle_include(
    target: &str,
    current_path: &Path,
    line_no: usize,
    ns_stack: &[Vec<String>],
    ctx: &mut CfgParseCtx<'_>,
) -> Result<(), ImportError> {
    let resolved = if Path::new(target).is_absolute() {
        PathBuf::from(target)
    } else if let Some(parent) = current_path.parent() {
        parent.join(target)
    } else {
        PathBuf::from(target)
    };

    let canonical = match fs::canonicalize(&resolved) {
        Ok(canon) => canon,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if let Some(root) = ctx.containment_root
                && is_nonexistent_path_outside_root(&resolved, root)?
            {
                return Err(ImportError::CfgParse {
                    path: current_path.to_path_buf(),
                    line: line_no,
                    message: format!(
                        "include path '{}' escapes root '{}'",
                        resolved.display(),
                        root.display()
                    ),
                });
            }
            ctx.warnings.push(ImportWarning {
                source: current_path.to_path_buf(),
                line: Some(line_no),
                key: None,
                message: format!("included file '{}' not found; skipped", resolved.display()),
            });
            return Ok(());
        }
        Err(source) => {
            return Err(ImportError::Io {
                path: resolved,
                source,
            });
        }
    };

    if let Some(root) = ctx.containment_root
        && !canonical.starts_with(root)
    {
        return Err(ImportError::CfgParse {
            path: current_path.to_path_buf(),
            line: line_no,
            message: format!(
                "include path '{}' escapes root '{}'",
                resolved.display(),
                root.display()
            ),
        });
    }

    if !canonical.is_file() {
        ctx.warnings.push(ImportWarning {
            source: current_path.to_path_buf(),
            line: Some(line_no),
            key: None,
            message: format!("included file '{}' not found; skipped", resolved.display()),
        });
        return Ok(());
    }

    let inherited_ns: Vec<String> = ns_stack.iter().flat_map(|g| g.iter().cloned()).collect();
    parse_cfg_recursive(&canonical, &inherited_ns, ctx)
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

fn upsert_symbol(
    symbols: &mut Vec<(String, toml::Value, usize)>,
    key: String,
    value: toml::Value,
    line_no: usize,
) {
    if let Some(existing) = symbols.iter_mut().find(|(k, _, _)| k == &key) {
        existing.1 = value;
        existing.2 = line_no;
    } else {
        symbols.push((key, value, line_no));
    }
}

struct RValueItem {
    text: String,
    quoted_or_escaped: bool,
}

struct ParsedRValue {
    items: Vec<RValueItem>,
    is_list: bool,
}

impl ParsedRValue {
    fn into_toml_value(mut self) -> toml::Value {
        if self.is_list {
            toml::Value::Array(self.items.into_iter().map(item_to_toml_value).collect())
        } else if let Some(single) = self.items.pop() {
            item_to_toml_value(single)
        } else {
            toml::Value::String(String::new())
        }
    }
}

fn parse_rvalue(raw: &str, path: &Path, line_no: usize) -> Result<ParsedRValue, ImportError> {
    let mut items = Vec::new();
    let mut current = String::new();
    let mut pending_ws = String::new();
    let mut current_quoted_or_escaped = false;
    let mut in_quotes = false;
    let mut is_list = false;
    let mut has_content = false;
    let mut chars = raw.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '\\' {
                match chars.peek().copied() {
                    Some('"') => {
                        current.push('"');
                        chars.next();
                    }
                    Some('\\') => {
                        current.push('\\');
                        chars.next();
                    }
                    _ => current.push('\\'),
                }
            } else if ch == '"' {
                in_quotes = false;
            } else {
                current.push(ch);
            }
            continue;
        }

        match ch {
            '\\' => {
                if !pending_ws.is_empty() {
                    current.push_str(&pending_ws);
                    pending_ws.clear();
                }
                current_quoted_or_escaped = true;
                has_content = true;
                match chars.next() {
                    Some('n') => current.push('\n'),
                    Some('t') => current.push('\t'),
                    Some(other) => current.push(other),
                    None => {
                        return Err(ImportError::CfgParse {
                            path: path.to_path_buf(),
                            line: line_no,
                            message: "dangling escape '\\' in value".to_string(),
                        });
                    }
                }
            }
            '"' => {
                if !pending_ws.is_empty() {
                    current.push_str(&pending_ws);
                    pending_ws.clear();
                }
                in_quotes = true;
                current_quoted_or_escaped = true;
                has_content = true;
            }
            ',' => {
                if !has_content {
                    return Err(ImportError::CfgParse {
                        path: path.to_path_buf(),
                        line: line_no,
                        message: "empty element before ',' in list".to_string(),
                    });
                }
                pending_ws.clear();
                items.push(RValueItem {
                    text: std::mem::take(&mut current),
                    quoted_or_escaped: current_quoted_or_escaped,
                });
                current_quoted_or_escaped = false;
                has_content = false;
                is_list = true;
            }
            c if c.is_ascii_whitespace() => {
                if has_content {
                    pending_ws.push(c);
                }
            }
            other => {
                if !pending_ws.is_empty() {
                    current.push_str(&pending_ws);
                    pending_ws.clear();
                }
                current.push(other);
                has_content = true;
            }
        }
    }

    if in_quotes {
        return Err(ImportError::CfgParse {
            path: path.to_path_buf(),
            line: line_no,
            message: "unterminated '\"' in value".to_string(),
        });
    }

    if is_list && !has_content {
        return Err(ImportError::CfgParse {
            path: path.to_path_buf(),
            line: line_no,
            message: "trailing ',' in list".to_string(),
        });
    }

    pending_ws.clear();
    if has_content {
        items.push(RValueItem {
            text: current,
            quoted_or_escaped: current_quoted_or_escaped,
        });
    }

    Ok(ParsedRValue { items, is_list })
}

fn item_to_toml_value(item: RValueItem) -> toml::Value {
    if item.quoted_or_escaped {
        return toml::Value::String(item.text);
    }

    if item.text.eq_ignore_ascii_case("true") {
        return toml::Value::Boolean(true);
    }
    if item.text.eq_ignore_ascii_case("false") {
        return toml::Value::Boolean(false);
    }
    if let Some(int_val) = parse_clean_i64(&item.text) {
        return toml::Value::Integer(int_val);
    }
    if let Some(float_val) = parse_clean_f64(&item.text) {
        return toml::Value::Float(float_val);
    }

    toml::Value::String(item.text)
}

fn parse_clean_i64(s: &str) -> Option<i64> {
    let digits = s
        .strip_prefix('-')
        .or_else(|| s.strip_prefix('+'))
        .unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // Preserve leading-zero codes such as location code `00` or `01` as strings.
    if digits.len() > 1 && digits.starts_with('0') {
        return None;
    }
    s.parse::<i64>().ok()
}

fn parse_clean_f64(s: &str) -> Option<f64> {
    if !s.contains('.') && !s.contains('e') && !s.contains('E') {
        return None;
    }
    let unsigned = s
        .strip_prefix('-')
        .or_else(|| s.strip_prefix('+'))
        .unwrap_or(s);
    if !unsigned.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
        return None;
    }
    let int_part = unsigned.split(['.', 'e', 'E']).next().unwrap_or(unsigned);
    if int_part.len() > 1 && int_part.starts_with('0') {
        return None;
    }
    s.parse::<f64>().ok().filter(|v| v.is_finite())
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

    while i < s.len() {
        let rest = &s[i..];
        if let Some(rel_end) = rest.strip_prefix("${").and_then(|inner| inner.find('}')) {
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
plugins = ${plugins}, dbmysql, hypo71
database.type = mysql
database.parameters = sysop:pass@localhost/seiscomp
autoloc.stationConfig = @DATADIR@/autoloc/station.conf
"#;
        let (tbl, warnings) = parse_cfg_str(raw, Path::new("global.cfg")).expect("parse");
        assert!(tbl.contains_key("plugins"));
        assert!(
            warnings
                .iter()
                .any(|w| w.key.as_deref() == Some("plugins") && w.message.contains(".so"))
        );
        assert!(warnings.iter().any(|w| w.message.contains("${plugins}")));
        assert!(
            warnings
                .iter()
                .any(|w| w.key.as_deref() == Some("database.parameters"))
        );
        assert!(warnings.iter().any(|w| w.message.contains("@DATADIR@")));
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
}

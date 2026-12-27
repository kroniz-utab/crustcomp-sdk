use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use crate::error::ConfigError;

/// Default minimal `etc/global.toml` written by `init_root` when absent.
const DEFAULT_GLOBAL_TOML: &str = "\
[node]
id = \"default\"

[inventory]
source = \"files\"
read_mode = \"rkyv\"

[logging]
level = \"info\"
";

/// Standard directory tree under `$CRUSTCOMP_ROOT`.
const ROOT_SUBDIRS: &[&str] = &[
    "bin",
    "plugins",
    "etc/plugins",
    "etc/inventory",
    "etc/bindings/profiles",
    "etc/bindings/stations",
    "var/run",
    "var/data",
    "var/cache",
    "var/log",
];

/// Validate a single path-safe identifier (plugin name, profile name, network, or station code).
pub(crate) fn validate_segment(kind: &'static str, value: &str) -> Result<(), ConfigError> {
    if value.is_empty()
        || value == "."
        || value == ".."
        || value.contains('/')
        || value.contains('\\')
        || value.contains('\0')
    {
        return Err(ConfigError::InvalidIdentifier {
            kind,
            value: value.to_string(),
        });
    }
    Ok(())
}

/// Canonical seismic station identifier in `NET.STA` format.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StationId {
    network: String,
    station: String,
}

impl StationId {
    /// Parse a `NET.STA` station identifier (e.g. `"IU.ANMO"`).
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        let Some((network, station)) = raw.split_once('.') else {
            return Err(ConfigError::InvalidStationId(raw.to_string()));
        };
        if station.contains('.')
            || validate_segment("network", network).is_err()
            || validate_segment("station", station).is_err()
        {
            return Err(ConfigError::InvalidStationId(raw.to_string()));
        }
        Ok(Self {
            network: network.to_string(),
            station: station.to_string(),
        })
    }

    /// Network code (`NET`).
    pub fn network(&self) -> &str {
        &self.network
    }

    /// Station code (`STA`).
    pub fn station(&self) -> &str {
        &self.station
    }

    /// File stem (`<NET>_<STA>`) used in `etc/bindings/stations/<NET>_<STA>.toml`.
    pub fn file_stem(&self) -> String {
        format!("{}_{}", self.network, self.station)
    }
}

impl fmt::Display for StationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.network, self.station)
    }
}

/// Root of a system-wide install (`install.sh --system`), used when the caller has no own root.
const SYSTEM_ROOT: &str = "/var/lib/crustcomp";

/// Resolved `$CRUSTCOMP_ROOT` directory and its canonical layout paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrustRoot {
    root: PathBuf,
}

impl CrustRoot {
    /// Resolve `$CRUSTCOMP_ROOT` from an explicit path, the `CRUSTCOMP_ROOT` env var, an existing
    /// `$HOME/.crustcomp`, an existing `/var/lib/crustcomp`, or else `$HOME/.crustcomp`.
    pub fn resolve(explicit: Option<&Path>) -> Result<Self, ConfigError> {
        let env_root = std::env::var_os("CRUSTCOMP_ROOT");
        let home = std::env::var_os("HOME");
        Self::resolve_from(
            explicit,
            env_root.as_deref(),
            home.as_deref(),
            Path::new(SYSTEM_ROOT),
        )
    }

    /// Construct a `CrustRoot` directly from an explicit path.
    pub fn from_path(path: impl Into<PathBuf>) -> Result<Self, ConfigError> {
        let path = path.into();
        if path.as_os_str().is_empty() {
            return Err(ConfigError::InvalidRootPath);
        }
        Ok(Self { root: path })
    }

    fn resolve_from(
        explicit: Option<&Path>,
        env_root: Option<&OsStr>,
        home: Option<&OsStr>,
        system_root: &Path,
    ) -> Result<Self, ConfigError> {
        if let Some(path) = explicit {
            return Self::from_path(path);
        }
        if let Some(val) = env_root
            && !val.is_empty()
        {
            return Ok(Self {
                root: PathBuf::from(val),
            });
        }
        let home_root = home
            .filter(|val| !val.is_empty())
            .map(|val| Path::new(val).join(".crustcomp"));
        if !home_root.as_deref().is_some_and(Path::is_dir) && system_root.is_dir() {
            return Self::from_path(system_root);
        }
        home_root
            .map(|root| Self { root })
            .ok_or(ConfigError::MissingHomeDir)
    }

    /// Root directory path.
    pub fn path(&self) -> &Path {
        &self.root
    }

    /// `$CRUSTCOMP_ROOT/bin`.
    pub fn bin_dir(&self) -> PathBuf {
        self.root.join("bin")
    }

    /// `$CRUSTCOMP_ROOT/plugins`.
    pub fn plugins_dir(&self) -> PathBuf {
        self.root.join("plugins")
    }

    /// `$CRUSTCOMP_ROOT/plugins/<plugin>/defaults.toml`.
    pub fn plugin_defaults_path(&self, plugin: &str) -> PathBuf {
        self.plugins_dir().join(plugin).join("defaults.toml")
    }

    /// `$CRUSTCOMP_ROOT/etc`.
    pub fn etc_dir(&self) -> PathBuf {
        self.root.join("etc")
    }

    /// `$CRUSTCOMP_ROOT/etc/global.toml`.
    pub fn global_config_path(&self) -> PathBuf {
        self.etc_dir().join("global.toml")
    }

    /// `$CRUSTCOMP_ROOT/etc/plugins`.
    pub fn etc_plugins_dir(&self) -> PathBuf {
        self.etc_dir().join("plugins")
    }

    /// `$CRUSTCOMP_ROOT/etc/plugins/<plugin>.toml`.
    pub fn plugin_override_path(&self, plugin: &str) -> PathBuf {
        self.etc_plugins_dir().join(format!("{plugin}.toml"))
    }

    /// `$CRUSTCOMP_ROOT/etc/inventory`.
    pub fn inventory_dir(&self) -> PathBuf {
        self.etc_dir().join("inventory")
    }

    /// `$CRUSTCOMP_ROOT/etc/bindings/profiles`.
    pub fn profiles_dir(&self) -> PathBuf {
        self.etc_dir().join("bindings").join("profiles")
    }

    /// `$CRUSTCOMP_ROOT/etc/bindings/profiles/<profile>.toml`.
    pub fn profile_path(&self, profile: &str) -> PathBuf {
        self.profiles_dir().join(format!("{profile}.toml"))
    }

    /// `$CRUSTCOMP_ROOT/etc/bindings/stations`.
    pub fn stations_dir(&self) -> PathBuf {
        self.etc_dir().join("bindings").join("stations")
    }

    /// `$CRUSTCOMP_ROOT/etc/bindings/stations/<NET>_<STA>.toml`.
    pub fn station_binding_path(&self, station: &StationId) -> PathBuf {
        self.stations_dir()
            .join(format!("{}.toml", station.file_stem()))
    }

    /// `$CRUSTCOMP_ROOT/var/run`.
    pub fn var_run_dir(&self) -> PathBuf {
        self.root.join("var").join("run")
    }

    /// Resolve the preferred shared-memory ringbuffer directory without creating it.
    ///
    /// Precedence:
    /// 1. `CRUSTCOMP_SHM_DIR` environment variable (if set and non-empty).
    /// 2. `[ipc].shm_dir` in `$CRUSTCOMP_ROOT/etc/global.toml` (relative paths resolve against root).
    /// 3. Auto-detected `/dev/shm/crustcomp-<uid>-<fnv1a64_hex>` when `/dev/shm` is a writable `tmpfs`.
    /// 4. Fallback to `$CRUSTCOMP_ROOT/var/run`.
    pub fn shm_dir(&self) -> PathBuf {
        let env_shm_dir = std::env::var_os("CRUSTCOMP_SHM_DIR");
        self.resolve_shm_dir_from(env_shm_dir.as_deref(), Path::new("/dev/shm"), true)
            .into_path()
    }

    /// Resolve and create/validate the shared-memory ringbuffer directory.
    ///
    /// Explicit `CRUSTCOMP_SHM_DIR` / `[ipc].shm_dir` failures propagate as [`ConfigError::Io`].
    /// Auto-detected `/dev/shm` candidates are validated with `O_NOFOLLOW | O_DIRECTORY`,
    /// `fstat` (`S_ISDIR`, `st_uid == geteuid()`), `fstatfs` (`TMPFS_MAGIC`, writable), and
    /// `fchmod(..., 0o700)`; on creation or security validation failure, falls back safely to
    /// `$CRUSTCOMP_ROOT/var/run` (`0o700`).
    pub fn ensure_shm_dir(&self) -> Result<PathBuf, ConfigError> {
        let env_shm_dir = std::env::var_os("CRUSTCOMP_SHM_DIR");
        self.ensure_shm_dir_from(env_shm_dir.as_deref(), Path::new("/dev/shm"), true)
    }

    fn resolve_shm_dir_from(
        &self,
        env_shm_dir: Option<&OsStr>,
        shm_base: &Path,
        require_tmpfs: bool,
    ) -> ShmDirCandidate {
        if let Some(val) = env_shm_dir
            && !val.is_empty()
        {
            return ShmDirCandidate::Explicit(PathBuf::from(val));
        }

        if let Some(configured) = self.read_global_ipc_shm_dir() {
            return ShmDirCandidate::Explicit(configured);
        }

        #[cfg(target_os = "linux")]
        if is_writable_tmpfs_base(shm_base, require_tmpfs) {
            // SAFETY: `geteuid()` has no failure mode.
            let uid = unsafe { libc::geteuid() };
            let hash = root_path_hash_hex(&self.root);
            let dir = shm_base.join(format!("crustcomp-{uid}-{hash}"));
            if is_valid_existing_or_absent_auto_dir(&dir, require_tmpfs) {
                return ShmDirCandidate::AutoTmpfs { dir };
            }
        }

        #[cfg(not(target_os = "linux"))]
        let _ = (shm_base, require_tmpfs);

        ShmDirCandidate::VarRunFallback(self.var_run_dir())
    }

    fn ensure_shm_dir_from(
        &self,
        env_shm_dir: Option<&OsStr>,
        shm_base: &Path,
        require_tmpfs: bool,
    ) -> Result<PathBuf, ConfigError> {
        match self.resolve_shm_dir_from(env_shm_dir, shm_base, require_tmpfs) {
            ShmDirCandidate::Explicit(dir) => {
                create_dir_all_0700(&dir)?;
                secure_explicit_dir(&dir).map_err(|source| ConfigError::Io {
                    path: dir.clone(),
                    source,
                })?;
                Ok(dir)
            }
            #[cfg(target_os = "linux")]
            ShmDirCandidate::AutoTmpfs { dir } => {
                if ensure_auto_tmpfs_dir(&dir, require_tmpfs) {
                    Ok(dir)
                } else {
                    self.ensure_var_run_fallback()
                }
            }
            ShmDirCandidate::VarRunFallback(_) => self.ensure_var_run_fallback(),
        }
    }

    fn ensure_var_run_fallback(&self) -> Result<PathBuf, ConfigError> {
        let dir = self.var_run_dir();
        create_dir_all_0700(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(|source| {
                ConfigError::Io {
                    path: dir.clone(),
                    source,
                }
            })?;
        }
        Ok(dir)
    }

    fn read_global_ipc_shm_dir(&self) -> Option<PathBuf> {
        let raw = fs::read_to_string(self.global_config_path()).ok()?;
        let table: toml::Table = toml::from_str(&raw).ok()?;
        let val = table
            .get("ipc")
            .and_then(toml::Value::as_table)
            .and_then(|ipc| ipc.get("shm_dir"))
            .and_then(toml::Value::as_str)?;
        if val.is_empty() {
            return None;
        }
        let configured = Path::new(val);
        if configured.is_absolute() {
            Some(configured.to_path_buf())
        } else {
            Some(self.root.join(configured))
        }
    }

    /// `$CRUSTCOMP_ROOT/var/data`.
    pub fn var_data_dir(&self) -> PathBuf {
        self.root.join("var").join("data")
    }

    /// `$CRUSTCOMP_ROOT/var/cache`.
    pub fn var_cache_dir(&self) -> PathBuf {
        self.root.join("var").join("cache")
    }

    /// `$CRUSTCOMP_ROOT/var/log`.
    pub fn var_log_dir(&self) -> PathBuf {
        self.root.join("var").join("log")
    }
}

enum ShmDirCandidate {
    Explicit(PathBuf),
    #[cfg(target_os = "linux")]
    AutoTmpfs {
        dir: PathBuf,
    },
    VarRunFallback(PathBuf),
}

impl ShmDirCandidate {
    fn into_path(self) -> PathBuf {
        match self {
            Self::Explicit(p) | Self::VarRunFallback(p) => p,
            #[cfg(target_os = "linux")]
            Self::AutoTmpfs { dir } => dir,
        }
    }
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET_BASIS;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

/// Canonicalize the longest existing ancestor of `path` and re-append the missing tail, so the
/// result is identical before and after the directory is created.
// shortcut: `..` inside the nonexistent tail is kept verbatim, upgrade if roots with `..` tails matter.
pub(crate) fn canonicalize_lenient(path: &Path) -> PathBuf {
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut tail = Vec::new();
    let mut cur = abs.as_path();
    loop {
        if let Ok(canonical) = fs::canonicalize(cur) {
            return tail.iter().rev().fold(canonical, |acc, seg| acc.join(seg));
        }
        match (cur.parent(), cur.file_name()) {
            (Some(parent), Some(name)) => {
                tail.push(name);
                cur = parent;
            }
            _ => return abs,
        }
    }
}

fn normalize_root_for_hash(root: &Path) -> PathBuf {
    canonicalize_lenient(root)
}

fn root_path_hash_hex(root: &Path) -> String {
    let normalized = normalize_root_for_hash(root);
    let hash = fnv1a64(normalized.as_os_str().as_encoded_bytes());
    format!("{hash:016x}")
}

fn create_dir_all_0700(dir: &Path) -> Result<(), ConfigError> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir).map_err(|source| ConfigError::Io {
        path: dir.to_path_buf(),
        source,
    })
}

#[cfg(target_os = "linux")]
fn open_dir_fd(path: &Path, nofollow: bool) -> Result<std::os::fd::OwnedFd, std::io::Error> {
    use std::ffi::CString;
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from(ErrorKind::InvalidInput))?;
    let mut flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
    if nofollow {
        flags |= libc::O_NOFOLLOW;
    }
    // SAFETY: `c_path` is NUL-terminated; flags only open a directory read-only.
    let raw_fd = unsafe { libc::open(c_path.as_ptr(), flags) };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `raw_fd` is a newly opened valid file descriptor owned solely by this scope.
    Ok(unsafe { OwnedFd::from_raw_fd(raw_fd) })
}

#[cfg(target_os = "linux")]
fn is_writable_tmpfs_fd(fd_num: std::os::fd::RawFd, require_tmpfs: bool) -> bool {
    let mut sfs: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `fd_num` is an open directory fd and `sfs` is valid writable memory.
    if unsafe { libc::fstatfs(fd_num, &mut sfs) } != 0 {
        return false;
    }
    #[allow(clippy::unnecessary_cast)]
    let is_tmpfs = (sfs.f_type as u64) == (libc::TMPFS_MAGIC as u64);
    if require_tmpfs && !is_tmpfs {
        return false;
    }
    // Note: `libc::statfs` on x86_64-unknown-linux-gnu omits `f_flags` (kept in private `f_spare`),
    // so read-only mount detection uses portable POSIX `fstatvfs` (`f_flag & ST_RDONLY`).
    let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `fd_num` is an open directory fd and `vfs` is valid writable memory.
    if unsafe { libc::fstatvfs(fd_num, &mut vfs) } != 0 {
        return false;
    }
    #[allow(clippy::unnecessary_cast)]
    let is_ro = ((vfs.f_flag as u64) & (libc::ST_RDONLY as u64)) != 0;
    !is_ro
}

#[cfg(target_os = "linux")]
fn validate_owned_tmpfs_dir_fd(fd_num: std::os::fd::RawFd, require_tmpfs: bool) -> bool {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd_num` is an open directory fd and `st` is valid writable memory.
    if unsafe { libc::fstat(fd_num, &mut st) } != 0 {
        return false;
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return false;
    }
    // SAFETY: `geteuid()` has no failure mode.
    if verify_dir_owner(st.st_uid, unsafe { libc::geteuid() }).is_err() {
        return false;
    }
    is_writable_tmpfs_fd(fd_num, require_tmpfs)
}

#[cfg(target_os = "linux")]
fn verify_dir_owner(actual: u32, expected: u32) -> std::io::Result<()> {
    if actual == expected {
        Ok(())
    } else {
        Err(std::io::Error::new(
            ErrorKind::PermissionDenied,
            format!("directory is owned by uid {actual}, expected {expected}"),
        ))
    }
}

/// Fail-closed hardening for an explicit `shm_dir`: no symlink, own uid, not a shared sticky dir.
#[cfg(target_os = "linux")]
fn secure_explicit_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;

    let fd = open_dir_fd(dir, true)?;
    let fd_num = fd.as_raw_fd();
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd_num` is an open directory fd and `st` is valid writable memory.
    if unsafe { libc::fstat(fd_num, &mut st) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `geteuid()` has no failure mode.
    verify_dir_owner(st.st_uid, unsafe { libc::geteuid() })?;
    // A sticky dir (`/dev/shm`, `/tmp`) is shared; chmod 0700 would lock out other users.
    if st.st_mode & libc::S_ISVTX != 0 {
        return Err(std::io::Error::new(
            ErrorKind::PermissionDenied,
            "refusing to chmod a sticky (shared) directory; use a dedicated subdirectory",
        ));
    }
    // SAFETY: `fd_num` is a non-symlink directory owned by our euid.
    if unsafe { libc::fchmod(fd_num, 0o700) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn secure_explicit_dir(_dir: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(target_os = "linux")]
fn is_writable_tmpfs_base(base: &Path, require_tmpfs: bool) -> bool {
    use std::ffi::CString;
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;

    let Ok(fd) = open_dir_fd(base, false) else {
        return false;
    };
    if !is_writable_tmpfs_fd(fd.as_raw_fd(), require_tmpfs) {
        return false;
    }
    let Ok(c_path) = CString::new(base.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `c_path` is a valid NUL-terminated path.
    unsafe { libc::access(c_path.as_ptr(), libc::W_OK | libc::X_OK) == 0 }
}

#[cfg(target_os = "linux")]
fn is_valid_existing_or_absent_auto_dir(dir: &Path, require_tmpfs: bool) -> bool {
    use std::os::fd::AsRawFd;

    match open_dir_fd(dir, true) {
        Ok(fd) => validate_owned_tmpfs_dir_fd(fd.as_raw_fd(), require_tmpfs),
        Err(err) if err.kind() == ErrorKind::NotFound => true,
        Err(_) => false,
    }
}

#[cfg(target_os = "linux")]
fn ensure_auto_tmpfs_dir(dir: &Path, require_tmpfs: bool) -> bool {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::DirBuilderExt;

    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
        Err(_) => return false,
    }

    let Ok(fd) = open_dir_fd(dir, true) else {
        return false;
    };
    let fd_num = fd.as_raw_fd();
    if !validate_owned_tmpfs_dir_fd(fd_num, require_tmpfs) {
        return false;
    }

    // SAFETY: `fd_num` is validated as a non-symlink directory owned by our euid.
    unsafe { libc::fchmod(fd_num, 0o700) == 0 }
}

/// Summary returned by [`init_root`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitReport {
    /// Initialized `$CRUSTCOMP_ROOT` path.
    pub root: PathBuf,
    /// `true` if `etc/global.toml` was freshly created; `false` if it already existed.
    pub global_config_created: bool,
}

/// Idempotently initialize the standard `$CRUSTCOMP_ROOT` directory tree and default `etc/global.toml`.
///
/// Existing `etc/global.toml` contents are never overwritten.
pub fn init_root(root: &CrustRoot) -> Result<InitReport, ConfigError> {
    for rel in ROOT_SUBDIRS {
        let dir = root.path().join(rel);
        fs::create_dir_all(&dir).map_err(|source| ConfigError::Io {
            path: dir.clone(),
            source,
        })?;
        #[cfg(unix)]
        if *rel == "var/run" {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
                .map_err(|source| ConfigError::Io { path: dir, source })?;
        }
    }

    let global_path = root.global_config_path();
    let global_config_created = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&global_path)
    {
        Ok(mut file) => {
            file.write_all(DEFAULT_GLOBAL_TOML.as_bytes())
                .map_err(|source| ConfigError::Io {
                    path: global_path.clone(),
                    source,
                })?;
            true
        }
        Err(err) if err.kind() == ErrorKind::AlreadyExists => false,
        Err(source) => {
            return Err(ConfigError::Io {
                path: global_path,
                source,
            });
        }
    };

    Ok(InitReport {
        root: root.path().to_path_buf(),
        global_config_created,
    })
}

/// Atomically write `bytes` to `path` via a unique temp file in the parent directory,
/// `sync_all()`, and `persist()`.
pub fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), ConfigError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|source| ConfigError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(parent).map_err(|source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    tmp.write_all(bytes).map_err(|source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    tmp.as_file().sync_all().map_err(|source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    tmp.persist(path).map_err(|err| ConfigError::Io {
        path: path.to_path_buf(),
        source: err.error,
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_precedence_and_station_id_validation() {
        let none = Path::new("/nonexistent/system-root");
        let explicit = Path::new("/custom/root");
        let resolved = CrustRoot::resolve_from(
            Some(explicit),
            Some(OsStr::new("/env/root")),
            Some(OsStr::new("/home/user")),
            none,
        )
        .expect("explicit root");
        assert_eq!(resolved.path(), explicit);

        let from_env = CrustRoot::resolve_from(
            None,
            Some(OsStr::new("/env/root")),
            Some(OsStr::new("/home/u")),
            none,
        )
        .expect("env root");
        assert_eq!(from_env.path(), Path::new("/env/root"));

        let from_home = CrustRoot::resolve_from(
            None,
            Some(OsStr::new("")),
            Some(OsStr::new("/home/u")),
            none,
        )
        .expect("home fallback");
        assert_eq!(from_home.path(), Path::new("/home/u/.crustcomp"));

        assert!(CrustRoot::resolve_from(None, None, None, none).is_err());

        // An existing system root is used only while the caller has no own root.
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let system = tmp.path().join("system");
        fs::create_dir(&system).expect("system root");
        let home = tmp.path().join("home");
        let lookup = |home: Option<&Path>| {
            CrustRoot::resolve_from(None, None, home.map(Path::as_os_str), &system)
                .expect("root")
                .path()
                .to_path_buf()
        };
        assert_eq!(lookup(Some(&home)), system);
        assert_eq!(lookup(None), system);
        fs::create_dir_all(home.join(".crustcomp")).expect("own root");
        assert_eq!(lookup(Some(&home)), home.join(".crustcomp"));

        let sta = StationId::parse("IU.ANMO").expect("valid station");
        assert_eq!(sta.file_stem(), "IU_ANMO");
        assert!(StationId::parse("IUANMO").is_err());
        assert!(StationId::parse("IU.ANMO.00").is_err());
        assert!(StationId::parse("../IU.ANMO").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn init_root_sets_var_run_permissions_to_0700() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::TempDir::new().expect("tempdir");
        let root = CrustRoot::from_path(tmp.path()).expect("root");
        init_root(&root).expect("init_root");

        let mode = fs::metadata(root.var_run_dir())
            .expect("stat var/run")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700, "var/run must be 0o700, got {mode:o}");
    }

    #[test]
    fn shm_dir_fnv1a_hash_is_deterministic_across_trailing_slashes() {
        let h1 = root_path_hash_hex(Path::new("/nonexistent/crustcomp/node-a"));
        let h2 = root_path_hash_hex(Path::new("/nonexistent/crustcomp/node-a/"));
        let h3 = root_path_hash_hex(Path::new("/nonexistent/crustcomp/node-a///"));
        assert_eq!(h1.len(), 16);
        assert!(
            h1.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert_eq!(h1, h2);
        assert_eq!(h1, h3);

        // Root path "/" must stay distinct and preserve "/".
        assert_eq!(
            root_path_hash_hex(Path::new("/")),
            root_path_hash_hex(Path::new("///"))
        );
        assert_ne!(h1, root_path_hash_hex(Path::new("/")));

        // Existing path canonicalization agrees with trailing-slash variant.
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let with_slash = PathBuf::from(format!("{}/", tmp.path().display()));
        assert_eq!(
            root_path_hash_hex(tmp.path()),
            root_path_hash_hex(&with_slash)
        );
    }

    #[test]
    fn shm_dir_resolution_follows_strict_precedence() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let root = CrustRoot::from_path(tmp.path()).expect("root");
        let mock_shm_base = tempfile::TempDir::new().expect("mock shm base");
        let missing_shm_base = tmp.path().join("no-such-dev-shm");

        fs::create_dir_all(root.etc_dir()).expect("mkdir etc");
        fs::write(
            root.global_config_path(),
            "[ipc]\nshm_dir = \"custom/shm\"\n",
        )
        .expect("write global.toml");

        // 1. CRUSTCOMP_SHM_DIR overrides [ipc].shm_dir and auto-detect.
        assert_eq!(
            root.resolve_shm_dir_from(
                Some(OsStr::new("/override/shm")),
                mock_shm_base.path(),
                false,
            )
            .into_path(),
            PathBuf::from("/override/shm")
        );

        // 2a. Empty env var falls through to relative [ipc].shm_dir (resolved against root).
        assert_eq!(
            root.resolve_shm_dir_from(Some(OsStr::new("")), mock_shm_base.path(), false)
                .into_path(),
            root.path().join("custom/shm")
        );

        // 2b. Absolute [ipc].shm_dir is used as-is.
        fs::write(
            root.global_config_path(),
            "[ipc]\nshm_dir = \"/abs/configured/shm\"\n",
        )
        .expect("write abs global.toml");
        assert_eq!(
            root.resolve_shm_dir_from(None, mock_shm_base.path(), false)
                .into_path(),
            PathBuf::from("/abs/configured/shm")
        );

        // Malformed global.toml falls through cleanly without panicking.
        fs::write(root.global_config_path(), "[ipc\nnot valid toml =").expect("write malformed");

        // 3. Auto-detected <shm_base>/crustcomp-<uid>-<hash> when shm_base is available.
        #[cfg(target_os = "linux")]
        {
            let uid = unsafe { libc::geteuid() };
            let expected_auto = mock_shm_base.path().join(format!(
                "crustcomp-{uid}-{}",
                root_path_hash_hex(root.path())
            ));
            assert_eq!(
                root.resolve_shm_dir_from(None, mock_shm_base.path(), false)
                    .into_path(),
                expected_auto
            );
        }

        // 4. Fallback to var/run/ when shm_base is unavailable.
        assert_eq!(
            root.resolve_shm_dir_from(None, &missing_shm_base, true)
                .into_path(),
            root.var_run_dir()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verify_dir_owner_rejects_foreign_uid() {
        assert!(verify_dir_owner(1000, 0).is_err());
        assert!(verify_dir_owner(1000, 1000).is_ok());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn explicit_shm_dir_symlink_is_rejected() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let root = CrustRoot::from_path(tmp.path()).expect("root");
        let target = tmp.path().join("real");
        fs::create_dir(&target).expect("target");
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");

        let res = root.ensure_shm_dir_from(Some(link.as_os_str()), tmp.path(), false);
        assert!(res.is_err(), "symlinked explicit shm_dir must be refused");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn explicit_shm_dir_own_0755_becomes_0700() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::TempDir::new().expect("tempdir");
        let root = CrustRoot::from_path(tmp.path()).expect("root");
        let dir = tmp.path().join("shm");
        fs::create_dir(&dir).expect("dir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).expect("loosen");

        let got = root
            .ensure_shm_dir_from(Some(dir.as_os_str()), tmp.path(), false)
            .expect("own dir accepted");
        assert_eq!(got, dir);
        let mode = fs::metadata(&dir).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn explicit_shm_dir_sticky_is_refused_not_chmodded() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::TempDir::new().expect("tempdir");
        let root = CrustRoot::from_path(tmp.path()).expect("root");
        let dir = tmp.path().join("shared");
        fs::create_dir(&dir).expect("dir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o1777)).expect("sticky");

        let res = root.ensure_shm_dir_from(Some(dir.as_os_str()), tmp.path(), false);
        assert!(res.is_err(), "sticky shared dir must be refused");
        let mode = fs::metadata(&dir).expect("stat").permissions().mode() & 0o7777;
        assert_eq!(mode, 0o1777, "refused dir must not be chmodded");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ensure_shm_dir_enforces_0700_and_falls_back_on_symlink_squatting() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let tmp = tempfile::TempDir::new().expect("tempdir");
        let root = CrustRoot::from_path(tmp.path()).expect("root");
        let mock_shm_base = tempfile::TempDir::new().expect("mock shm base");

        // Auto-detected dir is created with 0o700 permissions.
        let created = root
            .ensure_shm_dir_from(None, mock_shm_base.path(), false)
            .expect("ensure auto shm dir");
        assert_eq!(created.parent(), Some(mock_shm_base.path()));
        let mode = fs::metadata(&created)
            .expect("stat created")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700, "auto shm dir must be 0o700, got {mode:o}");

        // Overly broad permissions on an existing owned subdir are tightened via fchmod.
        fs::set_permissions(&created, fs::Permissions::from_mode(0o755)).expect("loosen");
        let tightened = root
            .ensure_shm_dir_from(None, mock_shm_base.path(), false)
            .expect("re-ensure auto shm dir");
        assert_eq!(tightened, created);
        let tightened_mode = fs::metadata(&tightened)
            .expect("stat tightened")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            tightened_mode, 0o700,
            "re-ensured auto shm dir must be tightened to 0o700, got {tightened_mode:o}"
        );

        // Pre-created symlink at the target path triggers safe fallback to var/run/ (0o700)
        // in BOTH read-only `shm_dir()` resolution and `ensure_shm_dir()`.
        fs::remove_dir(&created).expect("remove dir");
        let decoy = tempfile::TempDir::new().expect("decoy");
        symlink(decoy.path(), &created).expect("create squatting symlink");

        assert_eq!(
            root.resolve_shm_dir_from(None, mock_shm_base.path(), false)
                .into_path(),
            root.var_run_dir(),
            "shm_dir() must fall back to var/run on squatting symlink"
        );
        let fallback = root
            .ensure_shm_dir_from(None, mock_shm_base.path(), false)
            .expect("fallback on symlink squatting");
        assert_eq!(fallback, root.var_run_dir());

        // Pre-created regular file at the target path also falls back in both paths.
        fs::remove_file(&created).expect("remove symlink");
        fs::write(&created, b"squat").expect("write squatting file");
        assert_eq!(
            root.resolve_shm_dir_from(None, mock_shm_base.path(), false)
                .into_path(),
            root.var_run_dir(),
            "shm_dir() must fall back to var/run on squatting file"
        );
        assert_eq!(
            root.ensure_shm_dir_from(None, mock_shm_base.path(), false)
                .expect("fallback on squatting file"),
            root.var_run_dir()
        );
        let fallback_mode = fs::metadata(&fallback)
            .expect("stat fallback")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            fallback_mode, 0o700,
            "var/run fallback must be 0o700, got {fallback_mode:o}"
        );

        // Explicit configuration errors must propagate (never silently ignored).
        let blocking_file = tmp.path().join("not-a-dir");
        fs::write(&blocking_file, b"x").expect("write file");
        let err = root
            .ensure_shm_dir_from(Some(blocking_file.as_os_str()), mock_shm_base.path(), false)
            .expect_err("explicit shm_dir pointing to file must fail");
        assert!(
            matches!(err, ConfigError::Io { .. }),
            "expected ConfigError::Io, got {err:?}"
        );
    }
}

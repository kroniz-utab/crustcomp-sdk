use std::cell::Cell;
use std::fs::{self, OpenOptions};
use std::io::{self, Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::error::MarketplaceError;
use crate::manifest::{
    PluginManifest, validate_identifier, validate_plugin_name, validate_relative_path,
};

/// Maximum total extracted file bytes permitted from a single `.tar.zst` Plugin archive (256 MiB).
pub const MAX_ARCHIVE_EXTRACTED_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum number of tar entries permitted in a single `.tar.zst` Plugin archive.
pub const MAX_ARCHIVE_ENTRIES: usize = 4096;

/// Inputs for building a `.tar.zst` Plugin archive.
pub struct PluginArchiveInput<'a> {
    /// `plugin.toml` manifest.
    pub manifest: &'a PluginManifest,
    /// Optional `defaults.toml` contents.
    pub defaults_toml: Option<&'a str>,
    /// Executable binary payload bytes written at `manifest.entrypoint`.
    pub binary_bytes: &'a [u8],
}

/// Compute lowercase hex-encoded SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Sign `data` with a 32-byte Ed25519 secret key, returning `(public_key_hex, signature_hex)`.
pub fn sign_ed25519_hex(secret_key: &[u8; 32], data: &[u8]) -> (String, String) {
    let signing_key = SigningKey::from_bytes(secret_key);
    let verifying_key = signing_key.verifying_key();
    let signature = signing_key.sign(data);
    (
        hex::encode(verifying_key.to_bytes()),
        hex::encode(signature.to_bytes()),
    )
}

/// Verify an Ed25519 hex signature against `public_key_hex` over `data`.
pub fn verify_ed25519_hex(
    plugin_name: &str,
    public_key_hex: &str,
    data: &[u8],
    signature_hex: &str,
) -> Result<(), MarketplaceError> {
    let pk_bytes =
        hex::decode(public_key_hex).map_err(|err| MarketplaceError::InvalidSignature {
            plugin: plugin_name.to_string(),
            reason: format!("invalid public_key hex: {err}"),
        })?;
    let pk_array: [u8; 32] =
        pk_bytes
            .try_into()
            .map_err(|_| MarketplaceError::InvalidSignature {
                plugin: plugin_name.to_string(),
                reason: "public_key must be 32 bytes".to_string(),
            })?;
    let verifying_key =
        VerifyingKey::from_bytes(&pk_array).map_err(|err| MarketplaceError::InvalidSignature {
            plugin: plugin_name.to_string(),
            reason: format!("invalid Ed25519 public key: {err}"),
        })?;

    let sig_bytes =
        hex::decode(signature_hex).map_err(|err| MarketplaceError::InvalidSignature {
            plugin: plugin_name.to_string(),
            reason: format!("invalid signature hex: {err}"),
        })?;
    let sig_array: [u8; 64] =
        sig_bytes
            .try_into()
            .map_err(|_| MarketplaceError::InvalidSignature {
                plugin: plugin_name.to_string(),
                reason: "signature must be 64 bytes".to_string(),
            })?;
    let signature = Signature::from_bytes(&sig_array);

    verifying_key
        .verify_strict(data, &signature)
        .map_err(|err| MarketplaceError::InvalidSignature {
            plugin: plugin_name.to_string(),
            reason: format!("signature verification failed: {err}"),
        })
}

/// Package `plugin.toml`, optional `defaults.toml`, and `entrypoint` binary into `.tar.zst` bytes.
pub fn build_plugin_archive_bytes(
    input: &PluginArchiveInput<'_>,
) -> Result<Vec<u8>, MarketplaceError> {
    build_plugin_archive_bytes_with_files(input, &[])
}

/// [`build_plugin_archive_bytes`] plus `extra_files`, given as `(relative path, bytes)` pairs.
///
/// Licence texts travel this way. The files are written after the entrypoint, in the order given.
/// A path that is unsafe, or that collides with `plugin.toml`, `defaults.toml`, the entrypoint or
/// another extra file, is refused. Collisions ignore ASCII case, so that nothing is overwritten on
/// a case-insensitive file system.
///
/// Input that [`extract_plugin_archive`] would refuse, by manifest or by size, is refused here too.
pub fn build_plugin_archive_bytes_with_files(
    input: &PluginArchiveInput<'_>,
    extra_files: &[(&str, &[u8])],
) -> Result<Vec<u8>, MarketplaceError> {
    let entrypoint = validate_manifest(input.manifest)?;
    let manifest_toml = input.manifest.to_toml_string()?;

    let entries = 2 + usize::from(input.defaults_toml.is_some()) + extra_files.len();
    if entries > MAX_ARCHIVE_ENTRIES {
        return Err(MarketplaceError::InvalidArchive {
            reason: format!("archive exceeds maximum entry count ({MAX_ARCHIVE_ENTRIES})"),
        });
    }
    let total_bytes = [
        manifest_toml.len(),
        input.defaults_toml.map_or(0, str::len),
        input.binary_bytes.len(),
    ]
    .into_iter()
    .chain(extra_files.iter().map(|(_, bytes)| bytes.len()))
    .fold(0_u64, |total, len| total.saturating_add(len as u64));
    if total_bytes > MAX_ARCHIVE_EXTRACTED_BYTES {
        return Err(MarketplaceError::InvalidArchive {
            reason: format!(
                "archive exceeds maximum extracted size limit ({MAX_ARCHIVE_EXTRACTED_BYTES} bytes)"
            ),
        });
    }

    let mut taken = vec![PathBuf::from("plugin.toml"), PathBuf::from("defaults.toml")];
    if collides(&taken, &entrypoint) {
        return Err(MarketplaceError::InvalidArchive {
            reason: format!(
                "entrypoint '{}' collides with plugin.toml or defaults.toml",
                input.manifest.entrypoint
            ),
        });
    }
    taken.push(folded(&entrypoint));
    let mut extras = Vec::with_capacity(extra_files.len());
    for &(raw, bytes) in extra_files {
        let path = validate_relative_path("extra file", raw)?;
        if collides(&taken, &path) {
            return Err(MarketplaceError::InvalidArchive {
                reason: format!("extra file '{raw}' collides with another file in the archive"),
            });
        }
        taken.push(folded(&path));
        extras.push((path, bytes));
    }

    let mut tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);

        append_tar_file(
            &mut builder,
            Path::new("plugin.toml"),
            manifest_toml.as_bytes(),
            0o644,
        )?;

        if let Some(defaults) = input.defaults_toml {
            append_tar_file(
                &mut builder,
                Path::new("defaults.toml"),
                defaults.as_bytes(),
                0o644,
            )?;
        }

        append_tar_file(&mut builder, &entrypoint, input.binary_bytes, 0o755)?;
        for (path, bytes) in extras {
            append_tar_file(&mut builder, &path, bytes, 0o644)?;
        }
        builder
            .finish()
            .map_err(|err| MarketplaceError::InvalidArchive {
                reason: format!("failed to finalize tar archive: {err}"),
            })?;
    }

    zstd::stream::encode_all(Cursor::new(tar_buf), 3).map_err(|err| {
        MarketplaceError::InvalidArchive {
            reason: format!("zstd compression failed: {err}"),
        }
    })
}

/// What a manifest must satisfy to be packed and installed. Returns the normalized entrypoint.
fn validate_manifest(manifest: &PluginManifest) -> Result<PathBuf, MarketplaceError> {
    validate_plugin_name(&manifest.name)?;
    validate_identifier("version", &manifest.version)?;
    validate_relative_path("entrypoint", &manifest.entrypoint)
}

fn folded(path: &Path) -> PathBuf {
    path.as_os_str().to_ascii_lowercase().into()
}

/// Whether `path` names one of the `taken` (folded) files, or uses one as a directory or the other
/// way round.
fn collides(taken: &[PathBuf], path: &Path) -> bool {
    let path = folded(path);
    taken
        .iter()
        .any(|other| path.starts_with(other) || other.starts_with(&path))
}

fn append_tar_file<W: Write>(
    builder: &mut tar::Builder<W>,
    rel_path: &Path,
    bytes: &[u8],
    mode: u32,
) -> Result<(), MarketplaceError> {
    let mut header = tar::Header::new_gnu();
    header.set_size(bytes.len() as u64);
    header.set_mode(mode);
    header.set_mtime(0);
    header.set_entry_type(tar::EntryType::Regular);
    header.set_cksum();
    builder
        .append_data(&mut header, rel_path, bytes)
        .map_err(|err| MarketplaceError::InvalidArchive {
            reason: format!("failed to append '{}' to tar: {err}", rel_path.display()),
        })
}

struct BoundedReader<R> {
    inner: R,
    bytes_read: u64,
    max_bytes: u64,
    limit_exceeded: Rc<Cell<bool>>,
}

impl<R> BoundedReader<R> {
    fn new(inner: R, max_bytes: u64, limit_exceeded: Rc<Cell<bool>>) -> Self {
        Self {
            inner,
            bytes_read: 0,
            max_bytes,
            limit_exceeded,
        }
    }
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.bytes_read >= self.max_bytes {
            let mut probe = [0_u8; 1];
            let n = self.inner.read(&mut probe)?;
            if n == 0 {
                return Ok(0);
            }
            self.limit_exceeded.set(true);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "decompressed archive stream exceeds limit of {} bytes",
                    self.max_bytes
                ),
            ));
        }
        let remaining = (self.max_bytes - self.bytes_read) as usize;
        let to_read = buf.len().min(remaining);
        let n = self.inner.read(&mut buf[..to_read])?;
        self.bytes_read = self.bytes_read.saturating_add(n as u64);
        Ok(n)
    }
}

/// Safely extract a `.tar.zst` Plugin archive into `dest_dir`, validating `plugin.toml` and `entrypoint`.
pub fn extract_plugin_archive(
    archive_bytes: &[u8],
    dest_dir: &Path,
) -> Result<PluginManifest, MarketplaceError> {
    extract_plugin_archive_with_limits(
        archive_bytes,
        dest_dir,
        MAX_ARCHIVE_EXTRACTED_BYTES,
        MAX_ARCHIVE_ENTRIES,
    )
}

/// Safely extract a `.tar.zst` Plugin archive into `dest_dir` with explicit byte and entry limits.
pub fn extract_plugin_archive_with_limits(
    archive_bytes: &[u8],
    dest_dir: &Path,
    max_extracted_bytes: u64,
    max_entries: usize,
) -> Result<PluginManifest, MarketplaceError> {
    let decoder = zstd::stream::read::Decoder::new(Cursor::new(archive_bytes)).map_err(|err| {
        MarketplaceError::InvalidArchive {
            reason: format!("invalid zstd stream: {err}"),
        }
    })?;
    // Bound the decompressed tar stream itself (extracted payload + generous per-entry header/padding budget)
    // so non-file entries or trailing garbage cannot exhaust RAM/CPU during zstd streaming.
    let max_stream_bytes = max_extracted_bytes
        .saturating_add((max_entries as u64).saturating_mul(4096))
        .saturating_add(64 * 1024);
    let stream_limit_exceeded = Rc::new(Cell::new(false));
    let bounded = BoundedReader::new(decoder, max_stream_bytes, Rc::clone(&stream_limit_exceeded));
    let mut archive = tar::Archive::new(bounded);

    let map_stream_err = |context: &str, err: io::Error| {
        let reason = if stream_limit_exceeded.get() {
            format!("archive exceeds maximum decompressed size limit ({max_extracted_bytes} bytes)")
        } else {
            format!("{context}: {err}")
        };
        MarketplaceError::InvalidArchive { reason }
    };

    let entries = archive
        .entries()
        .map_err(|err| map_stream_err("failed to read tar entries", err))?;

    let mut total_extracted_bytes: u64 = 0;
    let mut entry_count: usize = 0;
    let mut copy_buf = [0_u8; 64 * 1024];

    for entry_res in entries {
        let mut entry = entry_res.map_err(|err| map_stream_err("corrupt tar entry", err))?;

        entry_count += 1;
        if entry_count > max_entries {
            return Err(MarketplaceError::InvalidArchive {
                reason: format!("archive exceeds maximum entry count ({max_entries})"),
            });
        }

        let entry_type = entry.header().entry_type();
        if entry_type.is_symlink() || entry_type.is_hard_link() {
            return Err(MarketplaceError::InvalidArchive {
                reason: "symlinks and hard links are not allowed in plugin archives".to_string(),
            });
        }

        let raw_path = entry
            .path()
            .map_err(|err| MarketplaceError::InvalidArchive {
                reason: format!("invalid entry path: {err}"),
            })?;
        let rel_path = sanitize_tar_path(&raw_path)?;
        if rel_path.as_os_str().is_empty() {
            continue;
        }

        let out_path = dest_dir.join(&rel_path);
        if entry_type.is_dir() {
            fs::create_dir_all(&out_path).map_err(|source| MarketplaceError::Io {
                path: out_path,
                source,
            })?;
        } else if entry_type.is_file() {
            if let Ok(declared_size) = entry.header().size()
                && total_extracted_bytes.saturating_add(declared_size) > max_extracted_bytes
            {
                return Err(MarketplaceError::InvalidArchive {
                    reason: format!(
                        "archive exceeds maximum extracted size limit ({max_extracted_bytes} bytes)"
                    ),
                });
            }
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent).map_err(|source| MarketplaceError::Io {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&out_path)
                .map_err(|source| MarketplaceError::Io {
                    path: out_path.clone(),
                    source,
                })?;
            loop {
                let n = entry
                    .read(&mut copy_buf)
                    .map_err(|err| map_stream_err("corrupt tar entry payload", err))?;
                if n == 0 {
                    break;
                }
                total_extracted_bytes =
                    total_extracted_bytes.checked_add(n as u64).ok_or_else(|| {
                        MarketplaceError::InvalidArchive {
                            reason: "archive extracted size overflow".to_string(),
                        }
                    })?;
                if total_extracted_bytes > max_extracted_bytes {
                    return Err(MarketplaceError::InvalidArchive {
                        reason: format!(
                            "archive exceeds maximum extracted size limit ({max_extracted_bytes} bytes)"
                        ),
                    });
                }
                file.write_all(&copy_buf[..n])
                    .map_err(|source| MarketplaceError::Io {
                        path: out_path.clone(),
                        source,
                    })?;
            }
            file.flush().map_err(|source| MarketplaceError::Io {
                path: out_path.clone(),
                source,
            })?;
            #[cfg(unix)]
            if let Ok(mode) = entry.header().mode() {
                use std::os::unix::fs::PermissionsExt;
                let perms = fs::Permissions::from_mode(mode & 0o755);
                fs::set_permissions(&out_path, perms).map_err(|source| MarketplaceError::Io {
                    path: out_path,
                    source,
                })?;
            }
        }
    }

    unwrap_single_top_dir_if_needed(dest_dir)?;

    let manifest_path = dest_dir.join("plugin.toml");
    if !manifest_path.is_file() {
        return Err(MarketplaceError::InvalidArchive {
            reason: "archive is missing plugin.toml".to_string(),
        });
    }
    let manifest_raw =
        fs::read_to_string(&manifest_path).map_err(|source| MarketplaceError::Io {
            path: manifest_path.clone(),
            source,
        })?;
    let manifest = PluginManifest::from_toml_str(&manifest_path, &manifest_raw)?;

    let entrypoint_rel = validate_manifest(&manifest)?;
    let entrypoint_path = dest_dir.join(&entrypoint_rel);
    if !entrypoint_path.is_file() {
        return Err(MarketplaceError::MissingEntrypoint {
            plugin: manifest.name.clone(),
            entrypoint: manifest.entrypoint.clone(),
        });
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(&entrypoint_path).map_err(|source| MarketplaceError::Io {
            path: entrypoint_path.clone(),
            source,
        })?;
        let mut mode = meta.permissions().mode();
        if mode & 0o111 == 0 {
            mode |= 0o755;
            fs::set_permissions(&entrypoint_path, fs::Permissions::from_mode(mode)).map_err(
                |source| MarketplaceError::Io {
                    path: entrypoint_path,
                    source,
                },
            )?;
        }
    }

    Ok(manifest)
}

fn sanitize_tar_path(raw: &Path) -> Result<PathBuf, MarketplaceError> {
    if raw.is_absolute() {
        return Err(MarketplaceError::InvalidArchive {
            reason: format!("absolute path '{}' not allowed in archive", raw.display()),
        });
    }
    let mut clean = PathBuf::new();
    for comp in raw.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => clean.push(seg),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(MarketplaceError::InvalidArchive {
                    reason: format!("unsafe path traversal '{}' in archive", raw.display()),
                });
            }
        }
    }
    Ok(clean)
}

/// If `plugin.toml` is not at `dest_dir/plugin.toml` and `dest_dir` contains exactly one subdirectory
/// holding `plugin.toml`, lift its entries to `dest_dir`.
fn unwrap_single_top_dir_if_needed(dest_dir: &Path) -> Result<(), MarketplaceError> {
    if dest_dir.join("plugin.toml").is_file() {
        return Ok(());
    }
    let mut entries = Vec::new();
    for item in fs::read_dir(dest_dir).map_err(|source| MarketplaceError::Io {
        path: dest_dir.to_path_buf(),
        source,
    })? {
        let entry = item.map_err(|source| MarketplaceError::Io {
            path: dest_dir.to_path_buf(),
            source,
        })?;
        entries.push(entry.path());
    }
    if entries.len() != 1 || !entries[0].is_dir() {
        return Ok(());
    }
    let inner = &entries[0];
    if !inner.join("plugin.toml").is_file() {
        return Ok(());
    }
    let tmp_dir = dest_dir.join(".unwrap-single-top-dir");
    fs::rename(inner, &tmp_dir).map_err(|source| MarketplaceError::Io {
        path: tmp_dir.clone(),
        source,
    })?;
    for item in fs::read_dir(&tmp_dir).map_err(|source| MarketplaceError::Io {
        path: tmp_dir.clone(),
        source,
    })? {
        let entry = item.map_err(|source| MarketplaceError::Io {
            path: tmp_dir.clone(),
            source,
        })?;
        let target = dest_dir.join(entry.file_name());
        fs::rename(entry.path(), &target).map_err(|source| MarketplaceError::Io {
            path: target,
            source,
        })?;
    }
    fs::remove_dir(&tmp_dir).map_err(|source| MarketplaceError::Io {
        path: tmp_dir,
        source,
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn pack_refuses_the_reserved_name_crustcompd() {
        let manifest = PluginManifest {
            name: "crustcompd".to_string(),
            version: "0.1.0".to_string(),
            description: None,
            entrypoint: "crustcompd".to_string(),
            crustcomp_api: "^0.1.0".to_string(),
            ipc_proto: "1.0".to_string(),
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            dependencies: Vec::new(),
            provides: Vec::new(),
            consumes: Vec::new(),
        };
        let err = build_plugin_archive_bytes(&PluginArchiveInput {
            manifest: &manifest,
            defaults_toml: None,
            binary_bytes: b"x",
        })
        .expect_err("reserved name must be refused");
        assert!(err.to_string().contains("reserved"), "{err}");
    }

    #[test]
    fn extra_files_refuse_unsafe_and_colliding_paths() {
        let manifest = PluginManifest {
            name: "seedcrust".to_string(),
            version: "0.1.0".to_string(),
            description: None,
            entrypoint: "bin/seedcrust".to_string(),
            crustcomp_api: "^0.1.0".to_string(),
            ipc_proto: "1.0".to_string(),
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            dependencies: Vec::new(),
            provides: Vec::new(),
            consumes: Vec::new(),
        };
        let input = PluginArchiveInput {
            manifest: &manifest,
            defaults_toml: None,
            binary_bytes: b"x",
        };
        let build = |paths: &[&str]| {
            let files: Vec<(&str, &[u8])> = paths.iter().map(|p| (*p, &b"text"[..])).collect();
            build_plugin_archive_bytes_with_files(&input, &files)
        };

        for bad in [
            "",
            ".",
            "/etc/passwd",
            "../LICENSE",
            "a/../../b",
            "a\\b",
            "a\0b",
        ] {
            let err = build(&[bad]).expect_err(bad);
            assert!(
                matches!(err, MarketplaceError::InvalidIdentifier { .. }),
                "{bad:?}: {err}"
            );
        }
        for colliding in [
            &["plugin.toml"][..],
            &["./defaults.toml"],
            &["bin/seedcrust"],
            &["bin"],
            &["bin/seedcrust/LICENSE"],
            &["LICENSE", "./LICENSE"],
            &["texts", "texts/LICENSE"],
            &["PLUGIN.TOML"],
            &["Defaults.toml"],
            &["Bin/SeedCrust"],
            &["BIN"],
            &["LICENSE", "license"],
            &["Texts", "texts/LICENSE"],
        ] {
            let err = build(colliding).expect_err(colliding[0]);
            assert!(err.to_string().contains("collides"), "{colliding:?}: {err}");
        }

        let ok = ["LICENSE", "bin/NOTICE"];
        assert_eq!(build(&ok).expect("first"), build(&ok).expect("second"));
    }

    #[test]
    fn build_refuses_what_extraction_or_installation_would_not_survive() {
        let manifest = PluginManifest {
            name: "seedcrust".to_string(),
            version: "0.1.0".to_string(),
            description: None,
            entrypoint: "seedcrust".to_string(),
            crustcomp_api: "^0.1.0".to_string(),
            ipc_proto: "1.0".to_string(),
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            dependencies: Vec::new(),
            provides: Vec::new(),
            consumes: Vec::new(),
        };
        let build = |manifest: &PluginManifest, binary: &[u8], files: &[(&str, &[u8])]| {
            build_plugin_archive_bytes_with_files(
                &PluginArchiveInput {
                    manifest,
                    defaults_toml: None,
                    binary_bytes: binary,
                },
                files,
            )
        };

        for entrypoint in ["plugin.toml", "./Plugin.TOML", "defaults.toml/x"] {
            let mut bad = manifest.clone();
            bad.entrypoint = entrypoint.to_string();
            let err = build(&bad, b"x", &[]).expect_err(entrypoint);
            assert!(err.to_string().contains("collides"), "{err}");
        }

        let mut bad = manifest.clone();
        bad.version = "1.0 beta".to_string();
        let err = build(&bad, b"x", &[]).expect_err("version extraction refuses");
        assert!(
            matches!(
                err,
                MarketplaceError::InvalidIdentifier {
                    kind: "version",
                    ..
                }
            ),
            "{err}"
        );

        // Manifest and binary take two of the entries.
        let names: Vec<String> = (0..MAX_ARCHIVE_ENTRIES - 1)
            .map(|i| format!("f{i}"))
            .collect();
        let files: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &b""[..])).collect();
        let err = build(&manifest, b"x", &files).expect_err("one entry too many");
        assert!(err.to_string().contains("entry count"), "{err}");
        let full = build(&manifest, b"x", &files[1..]).expect("entry limit");
        let dest = TempDir::new().expect("tempdir");
        extract_plugin_archive(&full, dest.path()).expect("installable at the entry limit");

        // Zeroed pages stay untouched, because the size is checked before anything is packed.
        let limit = usize::try_from(MAX_ARCHIVE_EXTRACTED_BYTES).expect("usize");
        let huge = vec![0_u8; limit];
        for (binary, files) in [
            (&huge[..], &[][..]),
            (&b"x"[..], &[("LICENSE", &huge[..])][..]),
        ] {
            let err = build(&manifest, binary, files).expect_err("too many bytes");
            assert!(err.to_string().contains("size limit"), "{err}");
        }
    }

    /// The tar bytes are pinned, not the `.tar.zst` digest, which a new zstd may change.
    #[test]
    fn archive_without_extra_files_is_unchanged() {
        let manifest = PluginManifest {
            name: "seedcrust".to_string(),
            version: "0.1.0".to_string(),
            description: None,
            entrypoint: "bin/seedcrust".to_string(),
            crustcomp_api: "^0.1.0".to_string(),
            ipc_proto: "1.0".to_string(),
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            dependencies: Vec::new(),
            provides: Vec::new(),
            consumes: Vec::new(),
        };
        let archive = build_plugin_archive_bytes(&PluginArchiveInput {
            manifest: &manifest,
            defaults_toml: Some("port = 18000\n"),
            binary_bytes: b"binary",
        })
        .expect("archive");
        let tar = zstd::stream::decode_all(Cursor::new(archive)).expect("zstd");
        assert_eq!(
            sha256_hex(&tar),
            "4f5b00808dbfcaeb6eca6bff124e99e623991e137e3d7bd245a620d3c3ddbfed"
        );
    }

    #[test]
    fn extract_unwraps_single_top_dir_even_when_entrypoint_shares_dir_name() {
        let manifest = PluginManifest {
            name: "seedcrust".to_string(),
            version: "0.1.0".to_string(),
            description: None,
            entrypoint: "seedcrust".to_string(),
            crustcomp_api: "^0.1.0".to_string(),
            ipc_proto: "1.0".to_string(),
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            dependencies: Vec::new(),
            provides: Vec::new(),
            consumes: Vec::new(),
        };

        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            let toml_bytes = manifest.to_toml_string().expect("toml").into_bytes();
            append_tar_file(
                &mut builder,
                Path::new("seedcrust/plugin.toml"),
                &toml_bytes,
                0o644,
            )
            .expect("append manifest");
            append_tar_file(
                &mut builder,
                Path::new("seedcrust/seedcrust"),
                b"#!/bin/sh\necho ok\n",
                0o755,
            )
            .expect("append binary");
            builder.finish().expect("finish tar");
        }
        let zst_bytes = zstd::stream::encode_all(Cursor::new(tar_buf), 3).expect("zstd encode");

        let dest = TempDir::new().expect("tempdir");
        let extracted = extract_plugin_archive(&zst_bytes, dest.path()).expect("extract");
        assert_eq!(extracted.name, "seedcrust");
        assert!(dest.path().join("plugin.toml").is_file());
        assert!(dest.path().join("seedcrust").is_file());
    }

    #[test]
    fn extract_rejects_control_characters_in_manifest_version() {
        let manifest = PluginManifest {
            name: "seedcrust".to_string(),
            version: "1.0\u{1b}[2J".to_string(),
            description: None,
            entrypoint: "seedcrust".to_string(),
            crustcomp_api: "^0.1.0".to_string(),
            ipc_proto: "1.0".to_string(),
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            dependencies: Vec::new(),
            provides: Vec::new(),
            consumes: Vec::new(),
        };
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            let toml_bytes = manifest.to_toml_string().expect("toml").into_bytes();
            append_tar_file(&mut builder, Path::new("plugin.toml"), &toml_bytes, 0o644)
                .expect("append manifest");
            append_tar_file(&mut builder, Path::new("seedcrust"), b"x", 0o755)
                .expect("append binary");
            builder.finish().expect("finish tar");
        }
        let zst_bytes = zstd::stream::encode_all(Cursor::new(tar_buf), 3).expect("zstd encode");
        let dest = TempDir::new().expect("tempdir");
        let err = extract_plugin_archive(&zst_bytes, dest.path()).expect_err("hostile version");
        assert!(
            matches!(
                err,
                MarketplaceError::InvalidIdentifier {
                    kind: "version",
                    ..
                }
            ),
            "{err}"
        );
        assert!(!err.to_string().contains('\u{1b}'), "{err}");
    }

    #[test]
    fn extract_rejects_path_traversal_and_symlinks() {
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_mode(0o777);
            header.set_link_name("/etc/passwd").expect("link name");
            header.set_cksum();
            builder
                .append_data(&mut header, Path::new("evil"), &[][..])
                .expect("append symlink");
            builder.finish().expect("finish tar");
        }
        let zst_bytes = zstd::stream::encode_all(Cursor::new(tar_buf), 3).expect("zstd");
        let dest = TempDir::new().expect("tempdir");
        let err = extract_plugin_archive(&zst_bytes, dest.path()).expect_err("reject symlink");
        assert!(matches!(err, MarketplaceError::InvalidArchive { .. }));
    }

    #[test]
    fn extract_rejects_oversized_decompressed_stream() {
        let manifest = PluginManifest {
            name: "bomb".to_string(),
            version: "0.1.0".to_string(),
            description: None,
            entrypoint: "bomb".to_string(),
            crustcomp_api: "^0.1.0".to_string(),
            ipc_proto: "1.0".to_string(),
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            dependencies: Vec::new(),
            provides: Vec::new(),
            consumes: Vec::new(),
        };

        // 1. Streaming limit via extract_plugin_archive_with_limits on a compressed zero payload
        let big_payload = vec![0_u8; 256 * 1024];
        let zst_bytes = build_plugin_archive_bytes(&PluginArchiveInput {
            manifest: &manifest,
            defaults_toml: None,
            binary_bytes: &big_payload,
        })
        .expect("build zst");

        let dest = TempDir::new().expect("tempdir");
        let err = extract_plugin_archive_with_limits(&zst_bytes, dest.path(), 64 * 1024, 32)
            .expect_err("reject oversized extracted payload");
        assert!(matches!(err, MarketplaceError::InvalidArchive { .. }));

        // 2. Default extract_plugin_archive rejects a header declaring > MAX_ARCHIVE_EXTRACTED_BYTES
        let mut tar_buf = Vec::new();
        {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(MAX_ARCHIVE_EXTRACTED_BYTES + 1);
            header.set_mode(0o644);
            header.set_path("huge.bin").expect("path");
            header.set_cksum();
            tar_buf.extend_from_slice(header.as_bytes());
            tar_buf.extend_from_slice(&[0_u8; 1024]);
        }
        let forged_zst = zstd::stream::encode_all(Cursor::new(tar_buf), 3).expect("zstd");
        let dest2 = TempDir::new().expect("tempdir");
        let err =
            extract_plugin_archive(&forged_zst, dest2.path()).expect_err("reject over-limit size");
        assert!(matches!(err, MarketplaceError::InvalidArchive { .. }));
    }

    #[test]
    fn extract_rejects_excessive_entry_count() {
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            for i in 0..8 {
                append_tar_file(
                    &mut builder,
                    Path::new(&format!("file-{i}.txt")),
                    b"x",
                    0o644,
                )
                .expect("append file");
            }
            builder.finish().expect("finish tar");
        }
        let zst_bytes = zstd::stream::encode_all(Cursor::new(tar_buf), 3).expect("zstd");
        let dest = TempDir::new().expect("tempdir");
        let err = extract_plugin_archive_with_limits(&zst_bytes, dest.path(), 1024 * 1024, 5)
            .expect_err("reject too many entries");
        assert!(matches!(err, MarketplaceError::InvalidArchive { .. }));
    }

    #[cfg(unix)]
    #[test]
    fn extract_strips_group_and_world_write_bits() {
        use std::os::unix::fs::PermissionsExt;

        let manifest = PluginManifest {
            name: "permtest".to_string(),
            version: "0.1.0".to_string(),
            description: None,
            entrypoint: "permtest".to_string(),
            crustcomp_api: "^0.1.0".to_string(),
            ipc_proto: "1.0".to_string(),
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            dependencies: Vec::new(),
            provides: Vec::new(),
            consumes: Vec::new(),
        };

        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            let toml_bytes = manifest.to_toml_string().expect("toml").into_bytes();
            append_tar_file(&mut builder, Path::new("plugin.toml"), &toml_bytes, 0o666)
                .expect("append manifest");
            append_tar_file(
                &mut builder,
                Path::new("permtest"),
                b"#!/bin/sh\necho ok\n",
                0o777,
            )
            .expect("append binary");
            builder.finish().expect("finish tar");
        }
        let zst_bytes = zstd::stream::encode_all(Cursor::new(tar_buf), 3).expect("zstd encode");

        let dest = TempDir::new().expect("tempdir");
        extract_plugin_archive(&zst_bytes, dest.path()).expect("extract");

        for rel in ["plugin.toml", "permtest"] {
            let mode = fs::metadata(dest.path().join(rel))
                .expect("metadata")
                .permissions()
                .mode();
            assert_eq!(
                mode & 0o022,
                0,
                "{rel} retained group/world write bits: {mode:#o}"
            );
        }
    }
}

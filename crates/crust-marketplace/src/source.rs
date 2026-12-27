use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crust_config::{ConfigError, CrustRoot};

use crate::archive::MAX_ARCHIVE_EXTRACTED_BYTES;
use crate::error::MarketplaceError;
use crate::manifest::{
    MarketplaceCatalog, MarketplaceKind, RegisteredMarketplace, validate_relative_path,
};

/// Maximum HTTP response payload accepted by `fetch_http_bytes` (256 MiB).
const MAX_HTTP_DOWNLOAD_BYTES: u64 = MAX_ARCHIVE_EXTRACTED_BYTES;

/// Maximum HTTP catalog (`marketplace.toml`) payload accepted by `sync_marketplace_catalog` (16 MiB).
const MAX_CATALOG_DOWNLOAD_BYTES: u64 = 16 * 1024 * 1024;

/// Classify a Marketplace `<source>` string into directory, HTTP(S), or Git transport.
pub fn classify_source(raw: &str) -> Result<MarketplaceKind, MarketplaceError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(MarketplaceError::FetchFailed {
            origin: raw.to_string(),
            reason: "marketplace source cannot be empty".to_string(),
        });
    }

    if trimmed.starts_with("git+")
        || trimmed.starts_with("git://")
        || trimmed.starts_with("ssh://")
        || trimmed.ends_with(".git")
    {
        let _ = normalize_git_url(trimmed)?;
        return Ok(MarketplaceKind::Git);
    }

    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return Ok(MarketplaceKind::Http);
    }

    let local = strip_file_scheme(trimmed);
    let path = Path::new(local);
    if is_local_git_repo(path) {
        validate_git_url(trimmed)?;
        return Ok(MarketplaceKind::Git);
    }

    Ok(MarketplaceKind::Directory)
}

/// Refuse an unencrypted `url` unless it stays on this host, or `allow_insecure` is set for a
/// Marketplace whose archives are `signed`.
pub(crate) fn ensure_encrypted(
    url: &str,
    allow_insecure: bool,
    signed: bool,
) -> Result<(), MarketplaceError> {
    if !is_unencrypted_remote(url) || (allow_insecure && signed) {
        return Ok(());
    }
    Err(MarketplaceError::InsecureSource {
        origin: url.to_string(),
    })
}

fn is_unencrypted_remote(raw: &str) -> bool {
    let url = raw.trim().to_ascii_lowercase();
    let url = url.strip_prefix("git+").unwrap_or(&url).trim();
    // `<helper>::<address>` makes Git run any transport, whatever the scheme says.
    if url.split_once("::").is_some_and(|(helper, _)| {
        !helper.is_empty()
            && helper
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+-._".contains(&b))
    }) {
        return true;
    }
    let Some(rest) = ["http://", "git://", "ftp://"]
        .iter()
        .find_map(|scheme| url.strip_prefix(scheme))
    else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    // Userinfo and backslashes are read differently by different URL parsers: never exempt them.
    if authority.contains(['@', '\\']) {
        return true;
    }
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => authority.split(':').next().unwrap_or(""),
    };
    let loopback = host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    !loopback
}

fn normalize_git_url(raw: &str) -> Result<&str, MarketplaceError> {
    let trimmed = raw.trim();
    let git_url = trimmed.strip_prefix("git+").unwrap_or(trimmed).trim();
    validate_git_url(git_url)?;
    Ok(git_url)
}

fn validate_git_url(git_url: &str) -> Result<(), MarketplaceError> {
    if git_url.is_empty() {
        return Err(MarketplaceError::FetchFailed {
            origin: git_url.to_string(),
            reason: "git marketplace URL cannot be empty".to_string(),
        });
    }
    if git_url.starts_with('-') {
        return Err(MarketplaceError::FetchFailed {
            origin: git_url.to_string(),
            reason: "git marketplace URL cannot start with '-'".to_string(),
        });
    }
    Ok(())
}

fn strip_file_scheme(raw: &str) -> &str {
    raw.strip_prefix("file://").unwrap_or(raw)
}

fn is_local_git_repo(path: &Path) -> bool {
    path.join(".git").exists() || (path.join("HEAD").is_file() && path.join("objects").is_dir())
}

/// Directory under `$CRUSTCOMP_ROOT/var/cache/marketplaces/<name>` storing synced catalog data.
pub fn marketplace_cache_dir(root: &CrustRoot, name: &str) -> PathBuf {
    root.var_cache_dir().join("marketplaces").join(name)
}

/// Cached `marketplace.toml` path for a registered Marketplace.
pub fn cached_catalog_path(root: &CrustRoot, name: &str) -> PathBuf {
    marketplace_cache_dir(root, name).join("marketplace.toml")
}

/// Fetch and validate `marketplace.toml` from `source` and write it into the local cache.
///
/// With `pinned_public_key`, a catalog whose `public_key` differs or is missing is rejected
/// before the cache is touched, so a compromised source cannot re-sign archives with its own key.
/// An unencrypted `source` is refused before any network access, or, with `allow_insecure`, when
/// the catalog turns out to be unsigned.
pub fn sync_marketplace_catalog(
    root: &CrustRoot,
    name: &str,
    source: &str,
    kind: MarketplaceKind,
    pinned_public_key: Option<&str>,
    allow_insecure: bool,
) -> Result<MarketplaceCatalog, MarketplaceError> {
    ensure_encrypted(source, allow_insecure, true)?;
    let cache_dir = marketplace_cache_dir(root, name);
    fs::create_dir_all(&cache_dir).map_err(|source_err| MarketplaceError::Io {
        path: cache_dir.clone(),
        source: source_err,
    })?;

    let catalog = match kind {
        MarketplaceKind::Directory => {
            let dir = PathBuf::from(strip_file_scheme(source.trim()));
            let src_toml = resolve_contained_path(&dir, &dir.join("marketplace.toml"), source)?;
            let raw = fs::read_to_string(&src_toml).map_err(|err| MarketplaceError::Io {
                path: src_toml.clone(),
                source: err,
            })?;
            MarketplaceCatalog::from_toml_str(&src_toml, &raw)?
        }
        MarketplaceKind::Http => {
            let url = format!("{}/marketplace.toml", source.trim_end_matches('/'));
            let bytes = fetch_http_bytes_with_limit(&url, MAX_CATALOG_DOWNLOAD_BYTES)?;
            let raw = String::from_utf8(bytes).map_err(|err| MarketplaceError::FetchFailed {
                origin: url.clone(),
                reason: format!("marketplace.toml is not valid UTF-8: {err}"),
            })?;
            MarketplaceCatalog::from_toml_str(Path::new(&url), &raw)?
        }
        MarketplaceKind::Git => {
            let repo_dir = cache_dir.join("repo");
            let git_url = normalize_git_url(source)?;
            sync_git_repo(git_url, &repo_dir)?;
            let src_toml =
                resolve_contained_path(&repo_dir, &repo_dir.join("marketplace.toml"), source)?;
            let raw = fs::read_to_string(&src_toml).map_err(|err| MarketplaceError::Io {
                path: src_toml.clone(),
                source: err,
            })?;
            MarketplaceCatalog::from_toml_str(&src_toml, &raw)?
        }
    };

    ensure_encrypted(
        source,
        allow_insecure,
        catalog.marketplace.public_key.is_some(),
    )?;

    if let Some(key) = &catalog.marketplace.public_key
        && !(key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(MarketplaceError::InvalidPublicKey {
            marketplace: name.to_string(),
            found: key.clone(),
        });
    }

    if let Some(pinned) = pinned_public_key {
        let found = catalog.marketplace.public_key.as_deref();
        if !found.is_some_and(|key| key.eq_ignore_ascii_case(pinned)) {
            return Err(MarketplaceError::PublicKeyChanged {
                marketplace: name.to_string(),
                pinned: pinned.to_string(),
                found: found.unwrap_or("none").to_string(),
            });
        }
    }

    let cached_toml = cached_catalog_path(root, name);
    let serialized = catalog.to_toml_string()?;
    write_file_atomic(&cached_toml, serialized.as_bytes())?;
    Ok(catalog)
}

/// Load a previously synced Marketplace catalog from the local cache.
pub fn load_cached_catalog(
    root: &CrustRoot,
    name: &str,
) -> Result<MarketplaceCatalog, MarketplaceError> {
    let path = cached_catalog_path(root, name);
    if !path.is_file() {
        return Err(MarketplaceError::MarketplaceNotFound(name.to_string()));
    }
    let raw = fs::read_to_string(&path).map_err(|source| MarketplaceError::Io {
        path: path.clone(),
        source,
    })?;
    MarketplaceCatalog::from_toml_str(&path, &raw)
}

/// Resolve `candidate` canonically and verify it stays strictly within canonical `base_dir`.
fn resolve_contained_path(
    base_dir: &Path,
    candidate: &Path,
    origin: &str,
) -> Result<PathBuf, MarketplaceError> {
    let canonical_base =
        fs::canonicalize(base_dir).map_err(|err| MarketplaceError::FetchFailed {
            origin: origin.to_string(),
            reason: format!(
                "failed to resolve marketplace base directory {}: {err}",
                base_dir.display()
            ),
        })?;
    let canonical_target =
        fs::canonicalize(candidate).map_err(|err| MarketplaceError::FetchFailed {
            origin: origin.to_string(),
            reason: format!("failed to resolve {}: {err}", candidate.display()),
        })?;
    if !canonical_target.starts_with(&canonical_base) || canonical_target == canonical_base {
        return Err(MarketplaceError::FetchFailed {
            origin: origin.to_string(),
            reason: format!(
                "path {} escapes marketplace directory {}",
                canonical_target.display(),
                canonical_base.display()
            ),
        });
    }
    if !canonical_target.is_file() {
        return Err(MarketplaceError::FetchFailed {
            origin: origin.to_string(),
            reason: format!("{} is not a regular file", canonical_target.display()),
        });
    }
    Ok(canonical_target)
}

/// Fetch raw `.tar.zst` bytes for a catalog entry's `archive` field.
pub fn fetch_archive_bytes(
    root: &CrustRoot,
    mkt: &RegisteredMarketplace,
    archive_ref: &str,
) -> Result<Vec<u8>, MarketplaceError> {
    if archive_ref.starts_with("http://") || archive_ref.starts_with("https://") {
        return fetch_http_bytes(archive_ref);
    }

    if let Some(local) = archive_ref.strip_prefix("file://") {
        if mkt.kind != MarketplaceKind::Directory {
            return Err(MarketplaceError::FetchFailed {
                origin: archive_ref.to_string(),
                reason: format!(
                    "file:// archive URLs are not allowed for {} marketplaces",
                    mkt.kind.as_str()
                ),
            });
        }
        let base = PathBuf::from(strip_file_scheme(mkt.source.trim()));
        let path = resolve_contained_path(&base, Path::new(local), archive_ref)?;
        return fs::read(&path).map_err(|err| MarketplaceError::FetchFailed {
            origin: archive_ref.to_string(),
            reason: err.to_string(),
        });
    }

    let rel = validate_relative_path("archive", archive_ref)?;
    match mkt.kind {
        MarketplaceKind::Directory => {
            let base = PathBuf::from(strip_file_scheme(mkt.source.trim()));
            let path = resolve_contained_path(&base, &base.join(&rel), archive_ref)?;
            fs::read(&path).map_err(|err| MarketplaceError::FetchFailed {
                origin: path.display().to_string(),
                reason: err.to_string(),
            })
        }
        MarketplaceKind::Git => {
            let repo_dir = marketplace_cache_dir(root, &mkt.name).join("repo");
            let path = resolve_contained_path(&repo_dir, &repo_dir.join(&rel), archive_ref)?;
            fs::read(&path).map_err(|err| MarketplaceError::FetchFailed {
                origin: path.display().to_string(),
                reason: err.to_string(),
            })
        }
        MarketplaceKind::Http => {
            let rel_slash = rel.to_string_lossy().replace('\\', "/");
            let url = format!("{}/{}", mkt.source.trim_end_matches('/'), rel_slash);
            fetch_http_bytes(&url)
        }
    }
}

fn build_curl_args(url: &str, max_bytes: u64) -> Vec<String> {
    vec![
        "-fsSL".to_string(),
        "--globoff".to_string(),
        "--proto".to_string(),
        "=http,https".to_string(),
        // https-only: a redirect must not downgrade TLS to plaintext http.
        "--proto-redir".to_string(),
        "=https".to_string(),
        "--max-filesize".to_string(),
        max_bytes.to_string(),
        "--connect-timeout".to_string(),
        "10".to_string(),
        "--max-time".to_string(),
        "60".to_string(),
        "--".to_string(),
        url.to_string(),
    ]
}

fn read_bounded_bytes<R: Read>(
    reader: R,
    max_bytes: u64,
    origin: &str,
) -> Result<Vec<u8>, MarketplaceError> {
    let mut buf = Vec::new();
    reader
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| MarketplaceError::FetchFailed {
            origin: origin.to_string(),
            reason: format!("failed to read HTTP response body: {err}"),
        })?;
    if buf.len() as u64 > max_bytes {
        return Err(MarketplaceError::FetchFailed {
            origin: origin.to_string(),
            reason: format!("HTTP response exceeded maximum download size of {max_bytes} bytes"),
        });
    }
    Ok(buf)
}

fn fetch_http_bytes(url: &str) -> Result<Vec<u8>, MarketplaceError> {
    fetch_http_bytes_with_limit(url, MAX_HTTP_DOWNLOAD_BYTES)
}

fn fetch_http_bytes_with_limit(url: &str, max_bytes: u64) -> Result<Vec<u8>, MarketplaceError> {
    let args = build_curl_args(url, max_bytes);
    let mut child = Command::new("curl")
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| MarketplaceError::FetchFailed {
            origin: url.to_string(),
            reason: format!("failed to execute curl: {err}"),
        })?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| MarketplaceError::FetchFailed {
            origin: url.to_string(),
            reason: "failed to capture curl stdout".to_string(),
        })?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| MarketplaceError::FetchFailed {
            origin: url.to_string(),
            reason: "failed to capture curl stderr".to_string(),
        })?;

    let body_res = read_bounded_bytes(stdout, max_bytes, url);
    if body_res.is_err() {
        let _ = child.kill();
        let _ = child.wait();
        return body_res;
    }

    let mut stderr_buf = String::new();
    let _ = stderr.take(64 * 1024).read_to_string(&mut stderr_buf);
    let status = child.wait().map_err(|err| MarketplaceError::FetchFailed {
        origin: url.to_string(),
        reason: format!("failed to wait on curl: {err}"),
    })?;
    if !status.success() {
        let stderr_trimmed = stderr_buf.trim();
        return Err(MarketplaceError::FetchFailed {
            origin: url.to_string(),
            reason: if stderr_trimmed.is_empty() {
                format!("curl exited with status {status}")
            } else {
                stderr_trimmed.to_string()
            },
        });
    }

    body_res
}

/// Keep Git from following a redirect of an encrypted source to plain http.
fn git_transport_args(git_url: &str) -> &'static [&'static str] {
    if git_url.to_ascii_lowercase().starts_with("https://") {
        &["-c", "protocol.http.allow=never"]
    } else {
        &[]
    }
}

fn sync_git_repo(git_url: &str, repo_dir: &Path) -> Result<(), MarketplaceError> {
    validate_git_url(git_url)?;
    if repo_dir.join(".git").exists() {
        // Pull from the URL that was checked, not from whatever origin the cached clone has.
        // `-C` changes the directory, so a local path has to be absolute.
        let remote = fs::canonicalize(git_url).unwrap_or_else(|_| PathBuf::from(git_url));
        let output = Command::new("git")
            .args(git_transport_args(git_url))
            .arg("-C")
            .arg(repo_dir)
            .args(["pull", "--ff-only", "-q", "--"])
            .arg(&remote)
            .output()
            .map_err(|err| MarketplaceError::FetchFailed {
                origin: git_url.to_string(),
                reason: format!("failed to execute git pull: {err}"),
            })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(MarketplaceError::FetchFailed {
                origin: git_url.to_string(),
                reason: if stderr.is_empty() {
                    format!("git pull exited with status {}", output.status)
                } else {
                    stderr
                },
            });
        }
        return Ok(());
    }

    if repo_dir.exists() {
        fs::remove_dir_all(repo_dir).map_err(|source| MarketplaceError::Io {
            path: repo_dir.to_path_buf(),
            source,
        })?;
    }
    let output = Command::new("git")
        .args(git_transport_args(git_url))
        .args(["clone", "--depth", "1", "-q", "--", git_url])
        .arg(repo_dir)
        .output()
        .map_err(|err| MarketplaceError::FetchFailed {
            origin: git_url.to_string(),
            reason: format!("failed to execute git clone: {err}"),
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(MarketplaceError::FetchFailed {
            origin: git_url.to_string(),
            reason: if stderr.is_empty() {
                format!("git clone exited with status {}", output.status)
            } else {
                stderr
            },
        });
    }
    Ok(())
}

/// Atomically write `contents` to `dest` via [`crust_config::write_file_atomic`].
pub(crate) fn write_file_atomic(dest: &Path, contents: &[u8]) -> Result<(), MarketplaceError> {
    crust_config::write_file_atomic(dest, contents).map_err(|err| match err {
        ConfigError::Io { path, source } => MarketplaceError::Io { path, source },
        other => MarketplaceError::Io {
            path: dest.to_path_buf(),
            source: std::io::Error::other(other.to_string()),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn only_loopback_or_signed_opt_in_may_be_unencrypted() {
        for bad in [
            "http://example.com/mkt",
            "HTTP://example.com",
            "git://example.com/mkt.git",
            "git+http://example.com/mkt.git",
            "ftp://example.com/mkt.git",
            "http://localhost.example.com",
            "http://127.0.0.1@example.com",
            "http://example.com\\@127.0.0.1",
            "http://192.168.1.10:8000",
            "http://[2001:db8::1]:80",
            "git+http::http://example.com/mkt.git",
            "git+https::http://example.com/mkt.git",
        ] {
            assert!(ensure_encrypted(bad, false, true).is_err(), "{bad}");
            assert!(
                ensure_encrypted(bad, true, false).is_err(),
                "{bad} unsigned"
            );
            assert!(ensure_encrypted(bad, true, true).is_ok(), "{bad} opt-in");
        }
        for good in [
            "https://example.com",
            "git+https://example.com/mkt.git",
            "ssh://git@example.com/mkt.git",
            "http://127.0.0.1:8080/x",
            "http://localhost",
            "http://[::1]:9000",
            "/srv/mkt",
            "file:///srv/mkt",
        ] {
            assert!(ensure_encrypted(good, false, false).is_ok(), "{good}");
        }
    }

    fn git(dir: &Path, args: &[&str]) {
        let status = Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
            .arg("-C")
            .arg(dir)
            .args(args)
            .status()
            .expect("run git");
        assert!(status.success(), "git {args:?}");
    }

    #[test]
    fn git_sync_pulls_from_the_given_url_not_the_cloned_origin() {
        let temp = TempDir::new().expect("tempdir");
        let (old, new) = (temp.path().join("old"), temp.path().join("new"));
        fs::create_dir(&old).expect("mkdir");
        git(&old, &["init", "-q"]);
        git(&old, &["commit", "-q", "--allow-empty", "-m", "one"]);
        git(temp.path(), &["clone", "-q", "old", "new"]);
        fs::write(new.join("only-in-new"), "x").expect("write");
        git(&new, &["add", "."]);
        git(&new, &["commit", "-q", "-m", "two"]);

        let dest = temp.path().join("cache");
        sync_git_repo(&old.to_string_lossy(), &dest).expect("clone");
        sync_git_repo(&new.to_string_lossy(), &dest).expect("pull");
        assert!(dest.join("only-in-new").exists());
    }

    #[test]
    fn rejects_flag_injected_git_urls() {
        for bad in [
            "git+--upload-pack=touch /tmp/pwn",
            "git+ -u/tmp/evil",
            "--upload-pack=evil.git",
            "-ufoo.git",
            "git+",
        ] {
            let err = classify_source(bad).expect_err(&format!("expected rejection for {bad}"));
            assert!(
                matches!(err, MarketplaceError::FetchFailed { .. }),
                "unexpected error for {bad}: {err:?}"
            );
        }

        let temp = TempDir::new().expect("tempdir");
        let dest = temp.path().join("repo");
        for bad in ["--upload-pack=evil", "-ufoo", ""] {
            let err =
                sync_git_repo(bad, &dest).expect_err(&format!("expected rejection for {bad}"));
            assert!(matches!(err, MarketplaceError::FetchFailed { .. }));
        }
    }

    #[cfg(unix)]
    #[test]
    fn rejects_file_urls_for_non_directory_and_symlink_escapes() {
        use std::os::unix::fs::symlink;

        let temp = TempDir::new().expect("tempdir");
        let root = CrustRoot::from_path(temp.path().join("root")).expect("root");
        crust_config::init_root(&root).expect("init root");

        let outside = temp.path().join("outside-secret.txt");
        fs::write(&outside, b"top-secret").expect("write outside");

        let http_mkt = RegisteredMarketplace {
            name: "httpmkt".to_string(),
            source: "http://127.0.0.1:9999".to_string(),
            kind: MarketplaceKind::Http,
            public_key: None,
            key_pinned: true,
        };
        let err = fetch_archive_bytes(&root, &http_mkt, &format!("file://{}", outside.display()))
            .expect_err("reject file:// on http marketplace");
        assert!(matches!(err, MarketplaceError::FetchFailed { .. }));

        let git_mkt = RegisteredMarketplace {
            name: "gitmkt".to_string(),
            source: "git+https://example.invalid/repo.git".to_string(),
            kind: MarketplaceKind::Git,
            public_key: None,
            key_pinned: true,
        };
        let err = fetch_archive_bytes(&root, &git_mkt, &format!("file://{}", outside.display()))
            .expect_err("reject file:// on git marketplace");
        assert!(matches!(err, MarketplaceError::FetchFailed { .. }));

        // Git cache repo symlink escape
        let git_repo_dir = marketplace_cache_dir(&root, "gitmkt").join("repo");
        fs::create_dir_all(git_repo_dir.join("archives")).expect("git archives");
        symlink(&outside, git_repo_dir.join("archives/escape.tar.zst")).expect("git symlink");
        let err = fetch_archive_bytes(&root, &git_mkt, "archives/escape.tar.zst")
            .expect_err("reject git symlink escape");
        assert!(matches!(err, MarketplaceError::FetchFailed { .. }));

        // Directory marketplace canonical containment & symlink escape
        let dir_mkt_path = temp.path().join("dir-mkt");
        fs::create_dir_all(dir_mkt_path.join("archives")).expect("dir archives");
        let inside_file = dir_mkt_path.join("archives/valid.tar.zst");
        fs::write(&inside_file, b"ok-bytes").expect("write inside");
        symlink(&outside, dir_mkt_path.join("archives/escape.tar.zst")).expect("dir symlink");

        let dir_mkt = RegisteredMarketplace {
            name: "dirmkt".to_string(),
            source: dir_mkt_path.to_str().expect("utf8").to_string(),
            kind: MarketplaceKind::Directory,
            public_key: None,
            key_pinned: true,
        };

        // Allowed: file:// inside Directory marketplace
        let ok_bytes = fetch_archive_bytes(
            &root,
            &dir_mkt,
            &format!("file://{}", inside_file.display()),
        )
        .expect("allow contained file:// on directory marketplace");
        assert_eq!(ok_bytes, b"ok-bytes");

        // Rejected: file:// outside Directory marketplace
        let err = fetch_archive_bytes(&root, &dir_mkt, &format!("file://{}", outside.display()))
            .expect_err("reject uncontained file:// on directory marketplace");
        assert!(matches!(err, MarketplaceError::FetchFailed { .. }));

        // Rejected: relative path symlink escape inside Directory marketplace
        let err = fetch_archive_bytes(&root, &dir_mkt, "archives/escape.tar.zst")
            .expect_err("reject directory symlink escape");
        assert!(matches!(err, MarketplaceError::FetchFailed { .. }));

        // Rejected: marketplace.toml symlink escape during sync
        symlink(&outside, dir_mkt_path.join("marketplace.toml")).expect("toml symlink");
        let err = sync_marketplace_catalog(
            &root,
            "dirmkt",
            &dir_mkt.source,
            MarketplaceKind::Directory,
            None,
            false,
        )
        .expect_err("reject marketplace.toml symlink escape");
        assert!(matches!(err, MarketplaceError::FetchFailed { .. }));
    }

    #[test]
    fn curl_args_harden_protocols_redirects_globbing_and_filesize() {
        let url = "https://example.com/catalog/{1,2}/marketplace.toml";
        let args = build_curl_args(url, MAX_HTTP_DOWNLOAD_BYTES);
        assert!(args.contains(&"--globoff".to_string()));
        assert!(args.windows(2).any(|w| w == ["--proto", "=http,https"]));
        assert!(args.windows(2).any(|w| w == ["--proto-redir", "=https"]));
        let limit = MAX_HTTP_DOWNLOAD_BYTES.to_string();
        assert!(args.windows(2).any(|w| w == ["--max-filesize", &limit]));
        assert!(args.windows(2).any(|w| w == ["--", url]));
    }

    #[test]
    fn read_bounded_bytes_enforces_exact_limit() {
        use std::io::Cursor;

        let ok = read_bounded_bytes(Cursor::new(vec![b'a'; 16]), 16, "http://example.invalid")
            .expect("exact limit should succeed");
        assert_eq!(ok.len(), 16);

        let err = read_bounded_bytes(Cursor::new(vec![b'a'; 17]), 16, "http://example.invalid")
            .expect_err("over-limit payload should fail");
        assert!(matches!(err, MarketplaceError::FetchFailed { .. }));
    }

    #[test]
    fn fetch_http_bytes_rejects_oversized_and_unsafe_redirect_responses() {
        use std::io::Write;
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        listener.set_nonblocking(true).expect("set nonblocking");
        let addr = listener.local_addr().expect("local_addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut buf = [0_u8; 2048];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let path = req
                            .lines()
                            .next()
                            .and_then(|line| line.split_whitespace().nth(1))
                            .unwrap_or("/");

                        match path {
                            "/ok" => {
                                let _ = stream.write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                                );
                            }
                            "/oversized-cl" => {
                                let body = vec![b'x'; 2048];
                                let header = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    body.len()
                                );
                                let _ = stream.write_all(header.as_bytes());
                                let _ = stream.write_all(&body);
                            }
                            "/oversized-chunked" => {
                                let _ = stream.write_all(
                                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                                );
                                let chunk = vec![b'z'; 1024];
                                for _ in 0..4 {
                                    let _ = stream.write_all(b"400\r\n");
                                    let _ = stream.write_all(&chunk);
                                    let _ = stream.write_all(b"\r\n");
                                }
                                let _ = stream.write_all(b"0\r\n\r\n");
                            }
                            "/redirect-file" => {
                                let _ = stream.write_all(
                                    b"HTTP/1.1 302 Found\r\nLocation: file:///etc/passwd\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                );
                            }
                            _ => {
                                let _ = stream.write_all(
                                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                );
                            }
                        }
                        let _ = stream.flush();
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let base = format!("http://{addr}");
        let ok = fetch_http_bytes_with_limit(&format!("{base}/ok"), 1024).expect("valid response");
        assert_eq!(ok, b"hello");

        let err_cl = fetch_http_bytes_with_limit(&format!("{base}/oversized-cl"), 1024)
            .expect_err("reject oversized Content-Length");
        assert!(matches!(err_cl, MarketplaceError::FetchFailed { .. }));

        let err_chunked = fetch_http_bytes_with_limit(&format!("{base}/oversized-chunked"), 1024)
            .expect_err("reject oversized chunked response");
        assert!(matches!(err_chunked, MarketplaceError::FetchFailed { .. }));

        let err_redir = fetch_http_bytes_with_limit(&format!("{base}/redirect-file"), 1024)
            .expect_err("reject file:// redirect");
        assert!(matches!(err_redir, MarketplaceError::FetchFailed { .. }));

        stop.store(true, Ordering::Relaxed);
        let _ = handle.join();
    }
}

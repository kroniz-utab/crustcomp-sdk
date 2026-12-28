# Changelog

Each crate has its own version. Entries are grouped by release date.

## 2026-12-28

| Crate | Version | Before |
|---|---|---|
| `crustcomp-sdk` | 0.3.0 | 0.2.0 |
| `crust-plugin-sdk` | 0.2.0 | 0.1.2 |
| `crust-marketplace` | 0.2.1 | 0.2.0 |
| `crust-auth` | 0.2.1 | 0.2.0 |
| `crust-recordstream` | 0.1.4 | 0.1.3 |
| `crust-config` | 0.1.3 | 0.1.2 |
| `crust-inventory`, `crust-ipc`, `crust-logging` | 0.1.2 | 0.1.1 |

`crustcomp-sdk` and `crust-plugin-sdk` get a minor version only because of `expand_event_types` below; no signature changed.

- **All crates**: the packages contain `LICENSE` and `NOTICE`, which earlier versions lacked. They require `crust-mseed` 0.1.4 and `crust-slink-proto` 0.1.5 where they use them.

- **`crust-marketplace`**: `build_plugin_archive_bytes_with_files` puts extra files, such as licence texts, into a Plugin archive. Building now refuses input that could not be installed: colliding names (ignoring ASCII case), a version or size that extraction rejects. Valid input to `build_plugin_archive_bytes` produces the same bytes as before.
- **`crust-recordstream`**: `RecordStream::connect_with_status` reports into a `ConnectionStatus` the caller made, so failures before the first connection can be read.
- **`crust-config`**: the SeisComP `.cfg` parser is a new implementation. `include` or `del` without an argument and a `\` at the end of the file are now errors, an included file cannot close a namespace of the file that includes it, and names are limited to 64 segments and 4096 bytes, includes to 32 levels.
- **`crust-plugin-sdk`** (behaviour change): `expand_event_types` no longer adds the non-QuakeML names `induced earthquake`, `duplicate`, `not locatable` and `outside of network interest`.

## 2026-12-27

| Crate | Version | Before |
|---|---|---|
| `crustcomp-sdk` | 0.2.0 | 0.1.1 |
| `crust-auth` | 0.2.0 | 0.1.1 |
| `crust-marketplace` | 0.2.0 | 0.1.1 |
| `crust-recordstream` | 0.1.3 | 0.1.2 |
| `crust-config` | 0.1.2 | 0.1.1 |
| `crust-plugin-sdk` | 0.1.2 | 0.1.1 |

`crust-ipc`, `crust-inventory` and `crust-logging` stay at 0.1.1. `crustcomp-sdk` re-exports the other crates, so their changes apply there too.

### Breaking changes

**All crates in the table:** the minimum Rust version is 1.88. The 1.85 declared before never worked.

**`crust-auth`** now rejects:

- a JWT without `exp`
- a JWKS-verified token without `iss`
- a configuration with `jwt_jwks_urls` or `jwt_oidc_issuers` but no `jwt_audience`
- a Digest `Authorization` header whose nonce and nonce count were already used

Verify a Digest header once per request. When you rebuild an `Authenticator` on a config reload, call `with_nonce_uses_of(&previous)`; otherwise the record of used nonces is lost.

**`crust-marketplace`**:

- Unencrypted sources and archive URLs are refused, also for Marketplaces that are already registered. Loopback addresses are exempt, and so is a signed Marketplace with `allow_insecure`.
- `force` no longer skips the SHA-256, signature and catalog-to-manifest checks of a Marketplace archive. It still overwrites an existing install and skips the compatibility checks.
- Installing or upgrading from a Marketplace to a lower version, or one that cannot be compared, is refused without `allow_downgrade`. Local archives are exempt.
- `verify_catalog_archive_integrity` and `verify_catalog_matches_manifest` no longer take `force`.
- `MarketplaceError` has two new variants, `InsecureSource` and `DowngradeRefused`, and is now `#[non_exhaustive]`: a `match` on it needs a wildcard arm.

### Added

- `crust-marketplace`: `InstallOptions`, `add_marketplace_with`, `update_marketplaces_with`, `install_target_with`, `upgrade_target_with` and `validate_plugin_version`. The functions without `_with` use the safe defaults.
- `crust-recordstream`: `RecordStream::state_file()` returns the State File content without a disk write.
- `crust-recordstream`: `RecordStream::connection_status()` gives the reconnect count, the consecutive failed attempts and the last error. It can be read from another task, and is available after the first connection.
- `crust-plugin-sdk`: `PluginHooks::degraded()` lets a Plugin answer `Health` and `Status` with `status: "degraded"` and a message. `ok` stays `true`. The default is unchanged.

### Changed

- `crust-config`: without an explicit path or `CRUSTCOMP_ROOT`, `CrustRoot::resolve` uses `~/.crustcomp` if it exists, then `/var/lib/crustcomp` if it exists, and otherwise `~/.crustcomp`.
- `crust-recordstream`: a connection outage logs one warning at the start, at most one more every 10 minutes, and one message on recovery. Each attempt is logged at `debug`. Review log alerts that count the old warnings.

### Fixed

- `crust-recordstream`: one warning when credentials are configured but SeedLink v3 is used, because v3 never sends them. The connection stays anonymous, as before.
- `crust-recordstream`: a password or token echoed by the server no longer appears in the connection logs of this crate. Errors returned to the caller are unchanged.

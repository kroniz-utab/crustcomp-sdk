<div align="center">

<h1><img src="waveform.svg" alt="CrustComP SDK" width="100%"></h1>

**Build CrustComP plugins in Rust with shared memory, station inventory, waveform streams and lifecycle management.**

[![crates.io](https://img.shields.io/crates/v/crustcomp-sdk?style=flat-square)](https://crates.io/crates/crustcomp-sdk) · [API reference](https://docs.rs/crustcomp-sdk)

**[Quick start](#quick-start)** · **[Crates](#crates)** · **[Development](#development)**

</div>

## Quick start

Use `crustcomp_sdk::plugin` for host communication and `crustcomp_sdk::recordstream` to read waveforms. Run `crustcomp plugin new station-alerts` with the [CrustComP CLI](https://github.com/kroniz-utab/crustcomp) to generate a project.

Add the combined crate to your Cargo project.

```bash
cargo add crustcomp-sdk
```

For a smaller dependency set, choose an individual crate.

```bash
cargo add crust-ipc     # IPC only
cargo add crust-auth    # authentication only
```

## Crates

| Crate | Description |
| :--- | :--- |
| [`crust-config`](crates/crust-config) | Layered TOML/env configuration loader |
| [`crust-ipc`](crates/crust-ipc) | Shared-memory ring buffer and mmap IPC transport |
| [`crust-inventory`](crates/crust-inventory) | StationXML / SC3ML / dataless SEED response inventory |
| [`crust-logging`](crates/crust-logging) | Shared tracing subscriber and `[logging].level` setup |
| [`crust-marketplace`](crates/crust-marketplace) | Plugin marketplace manifest and archive verification |
| [`crust-plugin-sdk`](crates/crust-plugin-sdk) | Plugin lifecycle, scope, events and host communication |
| [`crust-recordstream`](crates/crust-recordstream) | Async waveform consumer for shm/SeedLink transports |
| [`crust-auth`](crates/crust-auth) | SHA-256 userpass, HTTP Digest, JWT/OIDC/JWKS, EIDA Auth Bridge |
| [`crustcomp-sdk`](crates/crustcomp-sdk) | Facade re-exporting all of the above |

## Development

```bash
cargo test --workspace
cargo package --workspace --no-verify   # check publish readiness
```

Path dependencies carry a `version` alongside `path`, so this checkout builds
locally while the crates resolve from crates.io once published.

## License

Apache-2.0. See [LICENSE](LICENSE), [NOTICE](NOTICE) and [PROVENANCE.md](PROVENANCE.md).

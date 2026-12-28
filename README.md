# crustcomp-sdk

Rust SDK crates for building CrustComP plugins, plus the `crustcomp-sdk`
facade crate.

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

## Quick start

```bash
cargo add crustcomp-sdk
```

Or add a single crate when that is all you need:

```bash
cargo add crust-ipc     # IPC only
cargo add crust-auth    # authentication only
```

## Development

```bash
cargo test --workspace
cargo package --workspace --no-verify   # check publish readiness
```

Path dependencies carry a `version` alongside `path`, so this checkout builds
locally while the crates resolve from crates.io once published.

## License

Apache-2.0. See [LICENSE](LICENSE), [NOTICE](NOTICE) and [PROVENANCE.md](PROVENANCE.md).

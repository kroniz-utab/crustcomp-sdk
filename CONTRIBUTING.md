# Contributing

This repository holds the Rust SDK crates for CrustComP: configuration, IPC, Inventory, logging, Marketplace, Plugin SDK, RecordStream, authentication and the `crustcomp-sdk` facade. The CLI and Supervisor live in [`crustcomp`](https://github.com/kroniz-utab/crustcomp).

The [CrustComP contributing guide](https://github.com/kroniz-utab/crustcomp/blob/development/CONTRIBUTING.md) and [Code of Conduct](https://github.com/kroniz-utab/crustcomp/blob/development/CODE_OF_CONDUCT.md) apply here. Report security problems privately: see [SECURITY.md](SECURITY.md).

Base your branch on `development` and run what CI runs:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --workspace --locked            # with Rust 1.88
cargo package --workspace --no-verify && scripts/check-packages.sh
cargo deny check licenses
```

## Provenance

Do not copy or translate SeisComP source. Adapting other third-party code needs prior approval, a compatible licence and its notices. List every source you or your AI tool consulted in the pull request, and update [PROVENANCE.md](PROVENANCE.md) when the origin of code changes.

Contributions are licensed under [Apache-2.0](LICENSE).

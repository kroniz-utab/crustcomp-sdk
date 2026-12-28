# Provenance

AI tools were used to write this project. Upstream source was read during development, including libslink and SeisComP. This is not a clean-room implementation. Licence notices are in [NOTICE](NOTICE). Much of the code came from the [seedcrust](https://github.com/kroniz-utab/seedcrust) and [crustcomp](https://github.com/kroniz-utab/crustcomp) repositories.

Relationship is one of: **own work**, **adapted** (includes copied or translated), **interface facts only** (names, formats, layouts), **reference read** (the source was read while the code was written).

| Area | Source and version | Source licence | Relationship | Status |
| :--- | :--- | :--- | :--- | :--- |
| `crust-recordstream/src/statefile.rs` | EarthScope libslink 4.4.0 `statefile.c` | Apache-2.0 | adapted | Attributed |
| `crust-recordstream/src/tls.rs`: CA bundle path list | libslink 4.4.0 `network.c` | Apache-2.0 | adapted (copied list) | Attributed |
| `crust-recordstream/tests/recordstream_tests.rs`: state file values | libslink 4.4.0 `statefile.c` and its tests | Apache-2.0 | adapted | Attributed |
| `crust-recordstream`: other files | this project | Apache-2.0 | own work | No adaptation recorded |
| `crust-config/src/import.rs`: `.cfg` parser | SeisComP public configuration documentation; the importer behaviour already tested in [#21](https://github.com/kroniz-utab/crustcomp-sdk/pull/21) for `include` and `del`, which that documentation does not fully describe | n/a | interface facts only | Rewritten from a specification by an implementer who did not see the earlier code. SeisComP source had been read for the earlier code |
| `crust-config`: other files | this project | Apache-2.0 | own work | No adaptation recorded |
| `crust-inventory`: SC3ML response handling | SeisComP schema and `fdsnxml2inv` | AGPL-3.0 | reference read | Compared with SeisComP 7.5.0 on 2026-12-28: the response chain follows the formats; rates, gains and stages are computed differently |
| `crust-inventory`: model and merge | SeisComP `common` and `main` inventory tools, cited in crustcomp research notes | AGPL-3.0 | reference read | No adaptation recorded |
| `crust-inventory`: StationXML and Dataless SEED parsers | FDSN StationXML and SEED formats | n/a | interface facts only | Compared with SeisComP 7.5.0 on 2026-12-28: stages are grouped and stored differently; no shared wording found |
| `crust-inventory/src/parsers/xml_util.rs`: date conversions | Howard Hinnant's date algorithms | public domain | adapted | Credited in the source |
| `crust-plugin-sdk/src/event.rs`: event types | QuakeML 1.2 | n/a | interface facts only | The synonyms taken from SeisComP `fdsnws` were removed |
| `crust-plugin-sdk`: other files | this project | Apache-2.0 | own work | No adaptation recorded |
| `crust-auth` | HTTP, JWT and OIDC standards; SeisComP `fdsnws` authentication was analysed during SeedCrust planning | AGPL-3.0 (SeisComP) | reference read | Compared with SeisComP 7.5.0 on 2026-12-28: credential derivation and validation differ |
| `crust-ipc` | this project | Apache-2.0 | own work | No adaptation recorded |
| `crust-marketplace` | this project | Apache-2.0 | own work | No adaptation recorded |
| `crust-logging`, `crustcomp-sdk` facade | this project | Apache-2.0 | own work | No adaptation recorded |

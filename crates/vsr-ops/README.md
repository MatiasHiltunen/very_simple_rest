# `vsr-ops`

Framework-neutral operational helpers for **Very Simple REST (VSR)**: local self-signed TLS certificate generation, `.env` template rendering, and cross-platform filesystem/permission utilities.

## Role in the VSR Architecture

`vsr-ops` separates reusable operational logic from CLI presentation (`clap`, `dialoguer`, `colored`) and HTTP/database runtime dependencies (`actix-web`, `axum`, `sqlx`, `tokio`).

## Key Modules

- `tls` — self-signed development certificate/key generation using `rcgen` with `.eon` TLS path resolution
- `env` — development and production-safe `.env` file generation derived from a `.eon` service contract
- `platform` — cross-platform (Unix/Windows) file permission and path helpers

See the [Architecture Roadmap](../../docs/src/architecture_roadmap.md) for the planned migration of additional operational subsystems (`backup`, `secrets`, `replication`, `audit verify`) into `vsr-ops`.

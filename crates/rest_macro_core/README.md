# `rest_macro_core`

Compatibility runtime facade for **Very Simple REST (VSR)** services and generated Actix/SQLx handlers.

## Role in the VSR Architecture

`rest_macro_core` re-exports foundational contracts from [`vsr-core`](../vsr-core) and [`vsr-runtime`](../vsr-runtime), optionally re-exports [`vsr-codegen`](../vsr-codegen) behind the `codegen` feature, and hosts the established Actix + SQLx authentication, authorization, and storage handler bridges while incremental migration to `vsr-runtime` continues.

## Feature Flags

- `codegen` — re-exports `vsr-codegen` as `compiler`
- `sqlite`, `postgres`, `mysql`, `turso-local` — database backends
- `auth-email` — SMTP/HTTP email delivery for built-in auth flows
- `storage-local` — local filesystem object storage mounts and uploads

See the [Architecture Roadmap](../../docs/src/architecture_roadmap.md) for the ongoing facade-to-runtime migration status.

# `vsr-codegen`

Build-time compiler crate for **Very Simple REST (VSR)**: `.eon` schema parsing, static semantic validation, SQL migration generation and diffing, OpenAPI 3.x rendering, and Rust handler/service code generation.

## Role in the VSR Architecture

`vsr-codegen` depends on `vsr-core`, `vsr-runtime` (neutral descriptor types only), and `vsr_schema_doc`. It never pulls in HTTP servers (`actix-web`, `axum`), SQL drivers (`sqlx`, `turso`), Tokio, or TLS/crypto runtime stacks, keeping proc-macro compilation fast and isolated.

## Key Modules

- `eon_parser` — `.eon` document parsing and normalization into `ServiceSpec`
- `derive_parser` & `source_loader` — `#[derive(RestApi)]` Rust source scanning
- `model` — normalized IR (`ServiceSpec`, `ResourceSpec`, policies, lifecycle hooks, read augmentations) and strict static validators
- `codegen` — `TokenStream` emitters for CRUD handlers, custom actions, row policies, transactional counter hooks, batched read augmentations, and service wiring
- `migrations` — backend-aware DDL generation and additive schema diffing
- `openapi` — OpenAPI 3.x JSON specification renderer
- `authorization` — compiled authorization model builder

See the [Architecture Roadmap](../../docs/src/architecture_roadmap.md) for compiler layering details.

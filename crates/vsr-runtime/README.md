# `vsr-runtime`

Framework-neutral runtime contracts and opt-in adapters for **Very Simple REST (VSR)** services: HTTP transports, built-in authentication, row-level authorization, transactional audit planning, batched read augmentations, storage, rate limiting, and TLS.

## Role in the VSR Architecture

`vsr-runtime` sits directly above `vsr-core` and has zero dependency on `vsr-codegen` or the `.eon` compiler. Default features are intentionally empty so library consumers only pull the adapters they enable.

The `application` feature runs native and generated EON servers with an Axum
listener by default. It includes the Actix handler compatibility layer.
Use `http-axum` alone for an Axum-only embedding with framework-neutral handlers.

## Key Capabilities & Feature Flags

- **HTTP transports:** `http-actix` (`ActixHttpServer`, `native_actix`), `http-axum` (`AxumHttpServer`, Actix-free), `actix-security`, `static-actix`
- **Authentication:** `auth-builtin` (JWT claims/state policy, account/session/recovery/provisioning services, bounded password pool), `auth-email`
- **Authorization & Queries:** `authz` (compiled RBAC + hybrid row-policy evaluation & simulation), `read_augment` (batched `aggregate`, `exists`, `embed`), `typed_read`
- **Database & Native CRUD:** `database-sqlx`, `native-validation`, `native-sqlx`, `sqlite`, `postgres`, `mysql`, `turso-local`
- **Security & Operations:** `tls` (Rustls PEM/config loading), `rate_limit` (bounded in-process sliding-window store), `storage-local` (`LocalFsStorage`), `storage-s3`, `audit`, `tracing`, `logging-env`

See [HTTP Backend Options](../../docs/src/http_backends.md) and the [Architecture Roadmap](../../docs/src/architecture_roadmap.md) for contract details.

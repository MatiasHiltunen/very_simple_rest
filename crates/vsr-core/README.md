# `vsr-core`

Foundational traits, error types, secret abstractions, clock/testing utilities, and dependency-light telemetry primitives for the **Very Simple REST (VSR)** workspace.

## Role in the VSR Architecture

`vsr-core` is the lowest layer of the VSR crate graph. Every higher layer (`vsr-runtime`, `vsr-codegen`, `vsr-ops`, `vsra`) builds on it, and it never depends on HTTP frameworks, SQL drivers, or the `.eon` compiler.

## Key Modules

- `error` — unified `VsrError` and `VsrResult`
- `secret` — secret references and redaction-safe formatting (`<secret:name>`)
- `db` — database dialect and driver-agnostic contract markers
- `clock` — injectable `Clock` trait for deterministic time in tests
- `telemetry` — zero-cost `HttpRequestTelemetry` hooks behind optional `tracing` and `metrics` features
- `testing` — lightweight shared test fixtures

## Feature Flags

- `chrono` — ISO-8601 clock formatting
- `tracing` — structured `tracing::info!` request hooks
- `metrics` — `metrics` counter/histogram hooks
- `telemetry` — enables both `tracing` and `metrics`
- `sqlite`, `postgres`, `mysql`, `turso-local` — database marker features

See the [Architecture Roadmap](../../docs/src/architecture_roadmap.md) for workspace boundaries and dependency rules.

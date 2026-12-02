# CLI Workflow

The `vsr` CLI is the main entry point for contract-first VSR projects.

## Core Local Loop

```bash
vsr init my-api
vsr serve api.eon
vsr stop --input api.eon
vsr gen docs --output docs/eon-reference.md
vsr gen openapi --input api.eon --output openapi.json
vsr gen client --input api.eon --output web/src/gen/client
```

## Generated Output And Build Flow

```bash
vsr gen expand --input api.eon --output api.expanded.rs
vsr gen server --input api.eon --output-dir generated-api
vsr gen env --production
vsr build api.eon --release
```

## Schema And Runtime Checks

```bash
vsr migrate generate --input api.eon --output migrations/0001_init.sql
vsr migrate check --input api.eon --output migrations/0001_init.sql
vsr check --input api.eon --strict
```

## Contract-Derived Ops Tooling

```bash
vsr admin setup
vsr admin create --email admin@example.com
vsr authz explain --input api.eon
vsr backup plan --input api.eon
vsr doctor db
vsr doctor tls --input api.eon
vsr doctor secrets --input api.eon
```

Top-level aliases such as `vsr kill`, `vsr setup`, `vsr create-admin`, `vsr check-db`, `vsr server emit`, `vsr client ts`, `vsr openapi`, `vsr docs`, and `vsr gen-env` remain supported for backwards compatibility.

The detailed command reference still lives in `crates/rest_api_cli/README.md`.
This chapter is intentionally short; the exact `.eon` config surface belongs in the generated
reference, not in duplicated prose.

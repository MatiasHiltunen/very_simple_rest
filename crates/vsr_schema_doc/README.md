# `vsr_schema_doc`

Shared serializable schema document model for **Very Simple REST (VSR)** `.eon` service contracts and generated TypeScript bindings (`@matiashiltunen/vsr`).

## Role in the VSR Architecture

`vsr_schema_doc` defines the canonical serde + `ts-rs` AST (`ServiceDocument`, `ResourceDocument`, `SecurityDocument`, `HeaderSecurityDocument`, read augmentation documents, lifecycle hook documents, etc.) shared by `vsr-codegen`, the `vsr` CLI, and the npm TypeScript authoring package.

## Regenerating TypeScript Bindings

```sh
cargo run -p vsr_schema_doc --bin export_ts_bindings
npm run check:vsr-package
```

See [packages/vsr](../../packages/vsr) for the generated TypeScript definitions and wrapper package.

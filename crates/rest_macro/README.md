# `rest_macro`

Procedural macro crate for **Very Simple REST (VSR)** exposing `#[derive(RestApi)]` and `rest_api_from_eon!`.

## Role in the VSR Architecture

`rest_macro` is a thin proc-macro facade over [`vsr-codegen`](../vsr-codegen). Because it depends directly on `vsr-codegen` rather than `rest_macro_core`, compiling proc-macros never builds Actix, SQLx, Tokio, or TLS runtime dependencies.

## Usage

Most users consume these macros through the top-level [`very_simple_rest`](../../README.md) crate or the [`vsr` CLI](../rest_api_cli/README.md) (`vsr serve`, `vsr gen server`, `vsr build`).

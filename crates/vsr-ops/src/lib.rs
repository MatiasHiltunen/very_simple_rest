//! # vsr-ops
//!
//! Framework-neutral and CLI-independent operational primitives for VSR services:
//!
//! - [`platform`] — OS-specific file permissions and path resolution helpers.
//! - [`tls`] — Self-signed TLS certificate generation matching `.eon` `tls` settings.
//! - [`env`] — `.env` / `.env.production` template rendering, merging, and parsing.
//!
//! This crate intentionally carries no CLI (`clap`, `colored`, `dialoguer`) and no
//! HTTP/database runtime dependencies (`actix-web`, `axum`, `sqlx`, `tokio`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![warn(clippy::pedantic)]
#![allow(
    clippy::module_name_repetitions,
    clippy::must_use_candidate,
    clippy::missing_errors_doc,
    clippy::missing_panics_doc
)]

pub mod env;
pub mod platform;
pub mod tls;

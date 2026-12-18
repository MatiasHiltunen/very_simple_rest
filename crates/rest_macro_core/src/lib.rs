// Turso's connection futures require a deeper auto-trait evaluation stack.
#![recursion_limit = "256"]

#[cfg(all(test, feature = "sqlite"))]
#[path = "../tests/support/sqlite.rs"]
mod sqlite_test_support;

pub mod auth;
pub mod authorization;
pub mod database;
pub mod db;
mod email;
pub mod errors;
pub mod logging;
pub mod runtime;
pub mod secret;
pub mod security;
pub mod static_files;
pub mod storage;
pub mod tls;
#[cfg(feature = "workflow")]
pub mod workflow;

#[cfg(feature = "codegen")]
pub use vsr_codegen as compiler;

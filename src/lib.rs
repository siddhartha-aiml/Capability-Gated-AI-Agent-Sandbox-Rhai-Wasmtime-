//! Capability-gated execution of untrusted, AI-generated programs.
//!
//! Two backends share one request and policy model:
//!
//! * **Rhai** runs short dynamic scripts (filters, branching, tool chaining).
//! * **Wasmtime** runs compiled WebAssembly with fuel, an epoch deadline, a
//!   linear-memory cap, and a WASI context that has no ambient authority.
//!
//! Host functions (`log`, `now_ms`, `random_i64`, `env`, `read_text`,
//! `write_text`, `http_get`) are registered for both engines and refuse the
//! call unless the policy grants the matching capability. Filesystem paths
//! cannot contain `.` or `..` components and cannot traverse symlinks.
//! `http_get` speaks HTTP only, requires an allowlisted host, and refuses
//! link-local, documentation, and (by default) private addresses.
//!
//! The policy author is trusted. The guest code is not. Hard ceilings in
//! [`limits`] apply even when a caller asks for more.

mod client;
mod engines;
mod error;
mod host_bridge;
pub mod limits;
mod server;
mod types;

pub use client::execute_remote;
pub use engines::Sandbox;
pub use error::{PolicyDenied, SandboxError};
pub use server::{router, serve, serve_listener};
pub use types::*;

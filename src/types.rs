use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Which execution backend should run the untrusted payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineKind {
    Rhai,
    Wasm,
}

/// Host capabilities. Everything not listed is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    /// `log` host call and the audit trail that records it.
    Log,
    /// Wall-clock reads (`now_ms`). Without this, Wasm guests see a frozen clock.
    Clock,
    /// Read files that resolve inside `fs_read_roots`.
    FsRead,
    /// Create or replace files that resolve inside `fs_write_roots`.
    FsWrite,
    /// `http_get` against `allowed_hosts`. WASI sockets stay disabled.
    Net,
    /// Read individual variables listed in `env_allow` from the request `env` map.
    Env,
    /// Non-deterministic random bytes. Without this, Wasm `random_get` is deterministic.
    Random,
}

/// How `source` is encoded on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SourceEncoding {
    /// Rhai source or WebAssembly text (WAT).
    #[default]
    Text,
    /// Standard base64 of a compiled `.wasm` module.
    Base64,
}

/// Resource limits and the capability set for one execution.
///
/// The process also enforces hard ceilings in [`crate::limits`]. A request that
/// asks for more than those ceilings is rejected before any guest code runs.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default = "defaults::fuel")]
    pub fuel: u64,
    #[serde(default = "defaults::memory_bytes")]
    pub memory_bytes: u64,
    #[serde(default = "defaults::timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "defaults::max_output_bytes")]
    pub max_output_bytes: u64,
    #[serde(default = "defaults::max_string_bytes")]
    pub max_string_bytes: u64,
    #[serde(default = "defaults::max_collection_entries")]
    pub max_collection_entries: u64,
    #[serde(default)]
    pub capabilities: Vec<Capability>,
    /// Host directories the guest may read. The policy author is trusted to choose these.
    #[serde(default)]
    pub fs_read_roots: Vec<String>,
    /// Host directories the guest may write. Symlinks and `..` are refused.
    #[serde(default)]
    pub fs_write_roots: Vec<String>,
    /// Exact hosts (or `host:port`) `http_get` may contact.
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    /// When false, loopback, private, and carrier-grade NAT addresses are refused.
    #[serde(default)]
    pub allow_private_network: bool,
    /// Environment names the guest may read from the request `env` map.
    #[serde(default)]
    pub env_allow: Vec<String>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            fuel: defaults::fuel(),
            memory_bytes: defaults::memory_bytes(),
            timeout_ms: defaults::timeout_ms(),
            max_output_bytes: defaults::max_output_bytes(),
            max_string_bytes: defaults::max_string_bytes(),
            max_collection_entries: defaults::max_collection_entries(),
            capabilities: Vec::new(),
            fs_read_roots: Vec::new(),
            fs_write_roots: Vec::new(),
            allowed_hosts: Vec::new(),
            allow_private_network: false,
            env_allow: Vec::new(),
        }
    }
}

impl Policy {
    pub fn allows(&self, capability: Capability) -> bool {
        self.capabilities.contains(&capability)
    }
}

pub mod defaults {
    pub fn fuel() -> u64 {
        1_000_000
    }
    pub fn memory_bytes() -> u64 {
        8 * 1024 * 1024
    }
    pub fn timeout_ms() -> u64 {
        1_000
    }
    pub fn max_output_bytes() -> u64 {
        64 * 1024
    }
    pub fn max_string_bytes() -> u64 {
        64 * 1024
    }
    pub fn max_collection_entries() -> u64 {
        10_000
    }
}

/// One execution request.
///
/// `input` is exposed to Rhai as the `input` variable. For Wasm it is not
/// injected into memory; pass numeric arguments through `wasm_args` and bytes
/// through `stdin`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecuteRequest {
    pub engine: EngineKind,
    pub source: String,
    #[serde(default)]
    pub encoding: SourceEncoding,
    /// Wasm export to call. Defaults to `_start` when present, otherwise `run`.
    #[serde(default)]
    pub entry: Option<String>,
    #[serde(default)]
    pub input: Value,
    #[serde(default)]
    pub wasm_args: Vec<i64>,
    #[serde(default)]
    pub stdin: Option<String>,
    /// Values readable via the `env` capability. The host process environment is never copied.
    #[serde(default)]
    pub env: Vec<EnvPair>,
    #[serde(default)]
    pub policy: Policy,
    #[serde(default)]
    pub request_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvPair {
    pub key: String,
    pub value: String,
}

/// Outcome of a guest that was actually submitted to an engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecStatus {
    Ok,
    FuelExhausted,
    TimedOut,
    Denied,
    Trapped,
    Rejected,
}

impl ExecStatus {
    pub fn is_ok(self) -> bool {
        matches!(self, ExecStatus::Ok)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Allowed,
    Denied,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEvent {
    pub ts_ms: u64,
    pub function: String,
    pub outcome: AuditOutcome,
    /// Short, truncated description of the call. Secrets are not copied here.
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Telemetry {
    pub engine: EngineKind,
    pub duration_us: u64,
    pub fuel_limit: u64,
    pub fuel_consumed: Option<u64>,
    pub memory_limit_bytes: u64,
    pub memory_peak_bytes: Option<u64>,
    pub stdout_bytes: usize,
    pub stdout_truncated: bool,
    pub timed_out: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecuteResponse {
    pub ok: bool,
    pub status: ExecStatus,
    pub value: Value,
    pub stdout: String,
    pub stderr: String,
    pub error: Option<String>,
    pub audit: Vec<AuditEvent>,
    pub telemetry: Telemetry,
    pub request_id: Option<String>,
}

impl ExecuteResponse {
    pub fn finished(
        status: ExecStatus,
        value: Value,
        stdout: String,
        stderr: String,
        error: Option<String>,
        audit: Vec<AuditEvent>,
        telemetry: Telemetry,
        request_id: Option<String>,
    ) -> Self {
        Self {
            ok: status.is_ok(),
            status,
            value,
            stdout,
            stderr,
            error,
            audit,
            telemetry,
            request_id,
        }
    }
}

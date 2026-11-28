use crate::error::SandboxError;
use crate::types::{EngineKind, ExecuteRequest};

pub const HARD_MAX_FUEL: u64 = 100_000_000;
pub const HARD_MAX_MEMORY_BYTES: u64 = 64 * 1024 * 1024;
pub const HARD_MIN_MEMORY_BYTES: u64 = 64 * 1024;
pub const HARD_MAX_TIMEOUT_MS: u64 = 10_000;
pub const HARD_MIN_TIMEOUT_MS: u64 = 1;
pub const HARD_MAX_OUTPUT_BYTES: u64 = 1024 * 1024;
pub const HARD_MAX_SOURCE_BYTES: usize = 1024 * 1024;
pub const HARD_MAX_STRING_BYTES: u64 = 1024 * 1024;
pub const HARD_MAX_COLLECTION: u64 = 100_000;
pub const HARD_MAX_ENV_PAIRS: usize = 32;
pub const HARD_MAX_ENV_VALUE: usize = 4_096;
pub const HARD_MAX_HOSTS: usize = 32;
pub const HARD_MAX_ROOTS: usize = 8;
pub const HARD_MAX_REQUEST_ID: usize = 64;
pub const HARD_MAX_WASM_ARGS: usize = 8;

pub fn validate_request(request: &ExecuteRequest) -> Result<(), SandboxError> {
    if request.source.len() > HARD_MAX_SOURCE_BYTES {
        return Err(SandboxError::Invalid(format!(
            "source exceeds {HARD_MAX_SOURCE_BYTES} bytes"
        )));
    }
    if request.source.is_empty() {
        return Err(SandboxError::Invalid("source is empty".to_string()));
    }
    if let Some(id) = &request.request_id {
        if id.len() > HARD_MAX_REQUEST_ID || id.chars().any(|c| c.is_control()) {
            return Err(SandboxError::Invalid(
                "request_id must be at most 64 characters and contain no control characters"
                    .to_string(),
            ));
        }
    }
    if request.wasm_args.len() > HARD_MAX_WASM_ARGS {
        return Err(SandboxError::Invalid(format!(
            "wasm_args accepts at most {HARD_MAX_WASM_ARGS} values"
        )));
    }
    if let Some(entry) = &request.entry {
        if entry.is_empty() || entry.len() > 128 || !entry.chars().all(|c| c.is_ascii_graphic()) {
            return Err(SandboxError::Invalid(
                "entry must be a short ASCII export name".to_string(),
            ));
        }
    }

    let policy = &request.policy;
    check_range("fuel", policy.fuel, 1, HARD_MAX_FUEL)?;
    check_range(
        "memory_bytes",
        policy.memory_bytes,
        HARD_MIN_MEMORY_BYTES,
        HARD_MAX_MEMORY_BYTES,
    )?;
    check_range(
        "timeout_ms",
        policy.timeout_ms,
        HARD_MIN_TIMEOUT_MS,
        HARD_MAX_TIMEOUT_MS,
    )?;
    check_range(
        "max_output_bytes",
        policy.max_output_bytes,
        1,
        HARD_MAX_OUTPUT_BYTES,
    )?;
    check_range(
        "max_string_bytes",
        policy.max_string_bytes,
        1,
        HARD_MAX_STRING_BYTES,
    )?;
    check_range(
        "max_collection_entries",
        policy.max_collection_entries,
        1,
        HARD_MAX_COLLECTION,
    )?;

    if policy.fs_read_roots.len() > HARD_MAX_ROOTS || policy.fs_write_roots.len() > HARD_MAX_ROOTS {
        return Err(SandboxError::Invalid(format!(
            "at most {HARD_MAX_ROOTS} filesystem roots are accepted"
        )));
    }
    if policy.allowed_hosts.len() > HARD_MAX_HOSTS {
        return Err(SandboxError::Invalid(format!(
            "at most {HARD_MAX_HOSTS} allowed hosts are accepted"
        )));
    }
    if policy.env_allow.len() > HARD_MAX_ENV_PAIRS || request.env.len() > HARD_MAX_ENV_PAIRS {
        return Err(SandboxError::Invalid(format!(
            "at most {HARD_MAX_ENV_PAIRS} environment entries are accepted"
        )));
    }
    for pair in &request.env {
        if pair.key.is_empty()
            || pair.key.len() > 128
            || pair.key.chars().any(|c| c.is_control() || c == '=')
            || pair.value.len() > HARD_MAX_ENV_VALUE
        {
            return Err(SandboxError::Invalid(
                "environment keys must be short and values must be at most 4096 bytes".to_string(),
            ));
        }
    }
    for host in &policy.allowed_hosts {
        if host.is_empty() || host.len() > 253 || host.chars().any(|c| c.is_control() || c == '/') {
            return Err(SandboxError::Invalid(
                "allowed_hosts entries must be host or host:port".to_string(),
            ));
        }
    }

    if request.engine == EngineKind::Wasm {
        if let Some(stdin) = &request.stdin {
            if stdin.len() > policy.max_output_bytes as usize {
                return Err(SandboxError::Invalid(
                    "stdin exceeds max_output_bytes".to_string(),
                ));
            }
        }
    }

    Ok(())
}

fn check_range(name: &str, value: u64, min: u64, max: u64) -> Result<(), SandboxError> {
    if value < min || value > max {
        return Err(SandboxError::Invalid(format!(
            "{name} must be between {min} and {max}"
        )));
    }
    Ok(())
}

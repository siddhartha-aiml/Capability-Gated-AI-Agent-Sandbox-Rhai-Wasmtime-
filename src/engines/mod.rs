mod rhai_engine;
mod wasm_engine;

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::error::SandboxError;
use crate::host_bridge::HostBridge;
use crate::limits;
use crate::types::{ExecuteRequest, ExecuteResponse};

/// Backend that runs one untrusted payload under an already-built [`HostBridge`].
pub trait SandboxEngine {
    fn run(
        &self,
        request: &ExecuteRequest,
        bridge: HostBridge,
        resources: &EngineResources<'_>,
    ) -> ExecuteResponse;
}

pub struct EngineResources<'a> {
    pub epoch_tick: Duration,
    pub wasm_engine: &'a wasmtime::Engine,
}

/// Process-wide Wasmtime engine. Fuel and epoch interruption are enabled for every store.
#[derive(Clone)]
pub struct Sandbox {
    jail: Option<PathBuf>,
    epoch_tick: Duration,
}

impl Sandbox {
    /// Builds a sandbox. `AGENT_SANDBOX_JAIL`, when set, is a directory that every
    /// filesystem root must live inside.
    pub fn new() -> Result<Self, SandboxError> {
        let jail = match std::env::var("AGENT_SANDBOX_JAIL") {
            Ok(value) if !value.trim().is_empty() => Some(value),
            _ => None,
        };
        Self::with_jail(jail)
    }

    pub fn with_jail(jail: Option<String>) -> Result<Self, SandboxError> {
        let jail = match jail {
            Some(value) => Some(canonicalize_jail(&value)?),
            None => None,
        };
        let _ = wasm_engine::shared_engine()?;
        Ok(Self {
            jail,
            epoch_tick: Duration::from_millis(10),
        })
    }

    pub fn jail(&self) -> Option<&Path> {
        self.jail.as_deref()
    }

    pub fn execute(&self, request: ExecuteRequest) -> Result<ExecuteResponse, SandboxError> {
        limits::validate_request(&request)?;
        let bridge = HostBridge::prepare(&request.policy, &request.env, self.jail.as_deref())?;
        let engine = wasm_engine::shared_engine()?;
        let resources = EngineResources {
            epoch_tick: self.epoch_tick,
            wasm_engine: engine,
        };
        let response = match request.engine {
            crate::types::EngineKind::Rhai => {
                rhai_engine::RhaiEngine.run(&request, bridge, &resources)
            }
            crate::types::EngineKind::Wasm => {
                wasm_engine::WasmEngine.run(&request, bridge, &resources)
            }
        };
        tracing::info!(
            engine = ?request.engine,
            status = ?response.status,
            duration_us = response.telemetry.duration_us,
            "sandbox execution finished"
        );
        Ok(response)
    }
}

fn canonicalize_jail(value: &str) -> Result<PathBuf, SandboxError> {
    let path = std::fs::canonicalize(value)
        .map_err(|err| SandboxError::Invalid(format!("jail {value}: {err}")))?;
    if !path.is_dir() || path == Path::new("/") {
        return Err(SandboxError::Invalid(
            "AGENT_SANDBOX_JAIL must be a directory other than /".to_string(),
        ));
    }
    Ok(path)
}

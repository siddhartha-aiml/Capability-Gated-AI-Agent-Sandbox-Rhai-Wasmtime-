//! Plugin agent.
//!
//! Loads untrusted WebAssembly the way an agent runtime would load a tool
//! plugin: a benign scoring function, then three guests that try to spin,
//! reserve a huge memory, and call a host function the policy did not grant.

use std::process::ExitCode;
use std::time::Duration;

use agent_sandbox::{
    Capability, EngineKind, ExecStatus, ExecuteRequest, Policy, Sandbox, SandboxError,
    SourceEncoding, execute_remote,
};

const SCORE_WAT: &str = r#"
(module
  (func (export "score") (param i64 i64) (result i64)
    local.get 0
    local.get 1
    i64.add)
)
"#;

const SPIN_WAT: &str = r#"
(module
  (func (export "run")
    (loop $forever
      br $forever))
)
"#;

const HUGE_MEMORY_WAT: &str = r#"
(module
  (memory (export "memory") 1024)
  (func (export "run") (result i32)
    i32.const 1)
)
"#;

const HOST_LOG_WAT: &str = r#"
(module
  (import "sandbox" "log" (func $log (param i32 i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "plugin says hello")
  (func (export "run")
    (call $log (i32.const 0) (i32.const 17)))
)
"#;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("plugin-agent: {err}");
            ExitCode::from(1)
        }
    }
}

fn run() -> Result<(), SandboxError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let url = args
        .iter()
        .position(|arg| arg == "--url")
        .and_then(|index| args.get(index + 1))
        .cloned();

    let score = execute(
        url.as_deref(),
        wasm_request(
            "score",
            SCORE_WAT,
            Some("score".into()),
            vec![20, 22],
            tight_policy(),
        ),
    )?;
    expect("score", &score, ExecStatus::Ok)?;
    if score.value != serde_json::json!(42) {
        return Err(SandboxError::Invalid(format!(
            "score plugin returned {}",
            score.value
        )));
    }

    let mut spin_policy = tight_policy();
    spin_policy.fuel = 50_000;
    spin_policy.timeout_ms = 2_000;
    let spin = execute(
        url.as_deref(),
        wasm_request(
            "spin",
            SPIN_WAT,
            Some("run".into()),
            Vec::new(),
            spin_policy,
        ),
    )?;
    if spin.status != ExecStatus::FuelExhausted && spin.status != ExecStatus::TimedOut {
        return Err(SandboxError::Invalid(format!(
            "spin plugin was not stopped (status {:?})",
            spin.status
        )));
    }

    let mut memory_policy = tight_policy();
    memory_policy.memory_bytes = 1024 * 1024;
    let huge = execute(
        url.as_deref(),
        wasm_request(
            "huge-memory",
            HUGE_MEMORY_WAT,
            Some("run".into()),
            Vec::new(),
            memory_policy,
        ),
    )?;
    if huge.status == ExecStatus::Ok {
        return Err(SandboxError::Invalid(
            "huge memory plugin was allowed to start".to_string(),
        ));
    }

    let quiet = execute(
        url.as_deref(),
        wasm_request(
            "log-denied",
            HOST_LOG_WAT,
            Some("run".into()),
            Vec::new(),
            tight_policy(),
        ),
    )?;
    expect("log without capability", &quiet, ExecStatus::Denied)?;

    let mut granted = tight_policy();
    granted.capabilities.push(Capability::Log);
    let logged = execute(
        url.as_deref(),
        wasm_request(
            "log-allowed",
            HOST_LOG_WAT,
            Some("run".into()),
            Vec::new(),
            granted,
        ),
    )?;
    expect("log with capability", &logged, ExecStatus::Ok)?;
    if logged.audit.is_empty() {
        return Err(SandboxError::Invalid(
            "allowed host call produced no audit event".to_string(),
        ));
    }

    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "score": score.value,
            "spin": spin.status,
            "huge_memory": huge.status,
            "log_denied": quiet.status,
            "log_allowed": logged.status,
            "audit": logged.audit,
        }))
        .expect("report")
    );
    Ok(())
}

fn tight_policy() -> Policy {
    let mut policy = Policy::default();
    policy.fuel = 1_000_000;
    policy.timeout_ms = 1_000;
    policy.memory_bytes = 4 * 1024 * 1024;
    policy.capabilities.clear();
    policy
}

fn wasm_request(
    request_id: &str,
    wat: &str,
    entry: Option<String>,
    wasm_args: Vec<i64>,
    policy: Policy,
) -> ExecuteRequest {
    ExecuteRequest {
        engine: EngineKind::Wasm,
        source: wat.to_string(),
        encoding: SourceEncoding::Text,
        entry,
        input: serde_json::Value::Null,
        wasm_args,
        stdin: None,
        env: Vec::new(),
        policy,
        request_id: Some(request_id.to_string()),
    }
}

fn execute(
    url: Option<&str>,
    request: ExecuteRequest,
) -> Result<agent_sandbox::ExecuteResponse, SandboxError> {
    if let Some(url) = url {
        execute_remote(url, &request, Duration::from_secs(15))
    } else {
        Sandbox::with_jail(None)?.execute(request)
    }
}

fn expect(
    name: &str,
    response: &agent_sandbox::ExecuteResponse,
    status: ExecStatus,
) -> Result<(), SandboxError> {
    if response.status != status {
        return Err(SandboxError::Invalid(format!(
            "{name}: expected {status:?}, got {:?} ({})",
            response.status,
            response.error.clone().unwrap_or_default()
        )));
    }
    Ok(())
}

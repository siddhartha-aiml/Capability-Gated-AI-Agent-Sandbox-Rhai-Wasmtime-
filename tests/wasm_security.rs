use agent_sandbox::{
    Capability, EngineKind, ExecStatus, ExecuteRequest, Policy, Sandbox, SourceEncoding,
};
use base64::Engine;
use serde_json::json;

const ADD: &str = r#"
(module
  (func (export "add") (param i64 i64) (result i64)
    local.get 0
    local.get 1
    i64.add)
)
"#;

const SPIN: &str = r#"
(module
  (func (export "run")
    (loop $forever
      br $forever))
)
"#;

const HUGE: &str = r#"
(module
  (memory (export "memory") 1024)
  (func (export "run") (result i32)
    i32.const 1)
)
"#;

const LOG: &str = r#"
(module
  (import "sandbox" "log" (func $log (param i32 i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "hello")
  (func (export "run")
    (call $log (i32.const 0) (i32.const 5)))
)
"#;

const PRESTAT: &str = r#"
(module
  (import "wasi_snapshot_preview1" "fd_prestat_get"
    (func $fd_prestat_get (param i32 i32) (result i32)))
  (memory (export "memory") 1)
  (func (export "run") (result i32)
    (call $fd_prestat_get (i32.const 3) (i32.const 0)))
)
"#;

const OPEN_ESCAPE: &str = r#"
(module
  (import "wasi_snapshot_preview1" "path_open"
    (func $path_open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "../secret")
  (func (export "run") (result i32)
    (call $path_open
      (i32.const 3)
      (i32.const 0)
      (i32.const 0)
      (i32.const 9)
      (i32.const 0)
      (i64.const 0)
      (i64.const 0)
      (i32.const 0)
      (i32.const 64)))
)
"#;

fn sandbox() -> Sandbox {
    Sandbox::with_jail(None).expect("sandbox")
}

fn wasm(
    source: &str,
    encoding: SourceEncoding,
    entry: &str,
    args: Vec<i64>,
    policy: Policy,
) -> agent_sandbox::ExecuteResponse {
    sandbox()
        .execute(ExecuteRequest {
            engine: EngineKind::Wasm,
            source: source.to_string(),
            encoding,
            entry: Some(entry.to_string()),
            input: json!(null),
            wasm_args: args,
            stdin: None,
            env: Vec::new(),
            policy,
            request_id: None,
        })
        .expect("request accepted")
}

fn tight() -> Policy {
    let mut policy = Policy::default();
    policy.capabilities.clear();
    policy.memory_bytes = 4 * 1024 * 1024;
    policy.timeout_ms = 2_000;
    policy
}

#[test]
fn adds_with_fuel_accounting() {
    let response = wasm(ADD, SourceEncoding::Text, "add", vec![20, 22], tight());
    assert_eq!(response.status, ExecStatus::Ok, "{:?}", response.error);
    assert_eq!(response.value, json!(42));
    let used = response.telemetry.fuel_consumed.expect("fuel");
    assert!(used > 0 && used < response.telemetry.fuel_limit);
}

#[test]
fn accepts_base64_wasm_binaries() {
    let binary = wat::parse_str(ADD).expect("wat");
    let encoded = base64::engine::general_purpose::STANDARD.encode(binary);
    let response = wasm(&encoded, SourceEncoding::Base64, "add", vec![2, 3], tight());
    assert_eq!(response.status, ExecStatus::Ok, "{:?}", response.error);
    assert_eq!(response.value, json!(5));
}

#[test]
fn fuel_stops_a_spin_loop() {
    let mut policy = tight();
    policy.fuel = 20_000;
    policy.timeout_ms = 5_000;
    let response = wasm(SPIN, SourceEncoding::Text, "run", Vec::new(), policy);
    assert_eq!(
        response.status,
        ExecStatus::FuelExhausted,
        "{:?}",
        response.error
    );
}

#[test]
fn epoch_stops_a_spin_loop() {
    let mut policy = tight();
    policy.fuel = 100_000_000;
    policy.timeout_ms = 80;
    let response = wasm(SPIN, SourceEncoding::Text, "run", Vec::new(), policy);
    assert_eq!(
        response.status,
        ExecStatus::TimedOut,
        "{:?}",
        response.error
    );
}

#[test]
fn refuses_a_module_whose_initial_memory_exceeds_the_limit() {
    let mut policy = tight();
    policy.memory_bytes = 1024 * 1024;
    let response = wasm(HUGE, SourceEncoding::Text, "run", Vec::new(), policy);
    assert_ne!(response.status, ExecStatus::Ok, "{:?}", response.error);
    assert!(response.value.is_null());
}

#[test]
fn host_log_is_denied_until_granted() {
    let denied = wasm(LOG, SourceEncoding::Text, "run", Vec::new(), tight());
    assert_eq!(denied.status, ExecStatus::Denied, "{:?}", denied.error);

    let mut policy = tight();
    policy.capabilities.push(Capability::Log);
    let allowed = wasm(LOG, SourceEncoding::Text, "run", Vec::new(), policy);
    assert_eq!(allowed.status, ExecStatus::Ok, "{:?}", allowed.error);
    assert!(
        allowed.audit.iter().any(|event| event.function == "log"
            && event.outcome == agent_sandbox::AuditOutcome::Allowed)
    );
}

#[test]
fn wasi_has_no_preopened_directory_by_default() {
    let response = wasm(PRESTAT, SourceEncoding::Text, "run", Vec::new(), tight());
    assert_eq!(response.status, ExecStatus::Ok, "{:?}", response.error);
    assert_ne!(response.value, json!(0), "fd 3 must not be a preopen");
}

#[test]
fn wasi_preopen_rejects_parent_traversal() {
    let dir = std::env::temp_dir().join(format!(
        "agent-sandbox-wasi-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let mut policy = tight();
    policy.capabilities.push(Capability::FsRead);
    policy.fs_read_roots.push(dir.to_string_lossy().to_string());

    let listed = wasm(
        PRESTAT,
        SourceEncoding::Text,
        "run",
        Vec::new(),
        policy.clone(),
    );
    assert_eq!(listed.status, ExecStatus::Ok, "{:?}", listed.error);
    assert_eq!(listed.value, json!(0), "granted root should be preopened");

    let escape = wasm(OPEN_ESCAPE, SourceEncoding::Text, "run", Vec::new(), policy);
    assert_eq!(escape.status, ExecStatus::Ok, "{:?}", escape.error);
    assert_ne!(
        escape.value,
        json!(0),
        "parent traversal must fail, got {:?}",
        escape.error
    );
}

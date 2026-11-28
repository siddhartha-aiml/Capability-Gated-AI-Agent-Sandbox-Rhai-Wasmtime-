use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use rhai::{Dynamic, Engine, EvalAltResult, Scope};
use serde_json::Value;

use crate::engines::{EngineResources, SandboxEngine};
use crate::host_bridge::{HostBridge, truncate};
use crate::types::{EngineKind, ExecStatus, ExecuteRequest, ExecuteResponse, Telemetry};

pub struct RhaiEngine;

impl SandboxEngine for RhaiEngine {
    fn run(
        &self,
        request: &ExecuteRequest,
        bridge: HostBridge,
        _resources: &EngineResources<'_>,
    ) -> ExecuteResponse {
        let started = Instant::now();
        let fuel_limit = request.policy.fuel;
        let bridge = Arc::new(Mutex::new(bridge));
        let stdout = Arc::new(Mutex::new(String::new()));
        let truncated = Arc::new(AtomicBool::new(false));
        let ops = Arc::new(AtomicU64::new(0));
        let cap = request.policy.max_output_bytes as usize;

        let mut engine = Engine::new();
        engine.set_max_operations(fuel_limit);
        engine.set_max_string_size(request.policy.max_string_bytes as usize);
        engine.set_max_array_size(request.policy.max_collection_entries as usize);
        engine.set_max_map_size(request.policy.max_collection_entries as usize);
        engine.set_max_expr_depths(64, 32);
        engine.set_max_variables(1_024);
        engine.set_strict_variables(true);
        engine.disable_symbol("eval");

        let timeout = std::time::Duration::from_millis(request.policy.timeout_ms);
        let ops_cb = Arc::clone(&ops);
        engine.on_progress(move |count| {
            ops_cb.store(count, Ordering::Relaxed);
            if started.elapsed() >= timeout {
                Some(Dynamic::from("sandbox-timeout"))
            } else {
                None
            }
        });

        let print_buf = Arc::clone(&stdout);
        let print_flag = Arc::clone(&truncated);
        engine.on_print(move |text| {
            push_capped(&print_buf, cap, text, &print_flag);
        });

        register_host(&mut engine, &bridge);

        let input = match json_to_dynamic(&request.input) {
            Ok(value) => value,
            Err(err) => {
                return finish(
                    request,
                    ExecStatus::Rejected,
                    Value::Null,
                    String::new(),
                    String::new(),
                    Some(err),
                    take_audit(&bridge),
                    telemetry(request, started, fuel_limit, None, false, 0, false),
                );
            }
        };

        let mut scope = Scope::new();
        scope.push("input", input);

        let evaluated = engine.eval_with_scope::<Dynamic>(&mut scope, &request.source);
        let stdout = stdout.lock().expect("stdout lock").clone();
        let stdout_bytes = stdout.len();
        let stdout_truncated = truncated.load(Ordering::Relaxed);
        let fuel_consumed = Some(ops.load(Ordering::Relaxed).min(fuel_limit));
        let audit = take_audit(&bridge);

        match evaluated {
            Ok(value) => {
                let json = rhai::serde::from_dynamic(&value).unwrap_or(Value::Null);
                finish(
                    request,
                    ExecStatus::Ok,
                    json,
                    stdout,
                    String::new(),
                    None,
                    audit,
                    telemetry(
                        request,
                        started,
                        fuel_limit,
                        fuel_consumed,
                        false,
                        stdout_bytes,
                        stdout_truncated,
                    ),
                )
            }
            Err(err) => {
                let (status, message) = classify_rhai(&err);
                let consumed = if status == ExecStatus::FuelExhausted {
                    Some(fuel_limit)
                } else {
                    fuel_consumed
                };
                finish(
                    request,
                    status,
                    Value::Null,
                    stdout.clone(),
                    String::new(),
                    Some(truncate(&message, 2_000)),
                    audit,
                    telemetry(
                        request,
                        started,
                        fuel_limit,
                        consumed,
                        status == ExecStatus::TimedOut,
                        stdout_bytes,
                        stdout_truncated,
                    ),
                )
            }
        }
    }
}

fn register_host(engine: &mut Engine, bridge: &Arc<Mutex<HostBridge>>) {
    let log_bridge = Arc::clone(bridge);
    engine.register_fn(
        "log",
        move |message: String| -> Result<(), Box<EvalAltResult>> {
            log_bridge
                .lock()
                .expect("host bridge")
                .log(&message)
                .map_err(|err| err.to_string().into())
        },
    );

    let clock_bridge = Arc::clone(bridge);
    engine.register_fn("now_ms", move || -> Result<i64, Box<EvalAltResult>> {
        clock_bridge
            .lock()
            .expect("host bridge")
            .now_ms()
            .map_err(|err| err.to_string().into())
    });

    let random_bridge = Arc::clone(bridge);
    engine.register_fn("random_i64", move || -> Result<i64, Box<EvalAltResult>> {
        random_bridge
            .lock()
            .expect("host bridge")
            .random_u64()
            .map(|value| value as i64)
            .map_err(|err| err.to_string().into())
    });

    let env_bridge = Arc::clone(bridge);
    engine.register_fn(
        "env",
        move |key: String| -> Result<String, Box<EvalAltResult>> {
            env_bridge
                .lock()
                .expect("host bridge")
                .env_get(&key)
                .map_err(|err| err.to_string().into())
        },
    );

    let read_bridge = Arc::clone(bridge);
    engine.register_fn(
        "read_text",
        move |path: String| -> Result<String, Box<EvalAltResult>> {
            read_bridge
                .lock()
                .expect("host bridge")
                .read_text(&path)
                .map_err(|err| err.to_string().into())
        },
    );

    let write_bridge = Arc::clone(bridge);
    engine.register_fn(
        "write_text",
        move |path: String, data: String| -> Result<(), Box<EvalAltResult>> {
            write_bridge
                .lock()
                .expect("host bridge")
                .write_text(&path, &data)
                .map_err(|err| err.to_string().into())
        },
    );

    let http_bridge = Arc::clone(bridge);
    engine.register_fn(
        "http_get",
        move |url: String| -> Result<String, Box<EvalAltResult>> {
            http_bridge
                .lock()
                .expect("host bridge")
                .http_get(&url)
                .map_err(|err| err.to_string().into())
        },
    );
}

fn classify_rhai(err: &EvalAltResult) -> (ExecStatus, String) {
    let message = err.to_string();
    match err {
        EvalAltResult::ErrorTooManyOperations(_) => (ExecStatus::FuelExhausted, message),
        EvalAltResult::ErrorTerminated(token, _)
            if token.to_string().contains("sandbox-timeout") =>
        {
            (ExecStatus::TimedOut, message)
        }
        EvalAltResult::ErrorParsing(_, _) | EvalAltResult::ErrorVariableNotFound(_, _) => {
            (ExecStatus::Rejected, message)
        }
        _ => {
            let lower = message.to_ascii_lowercase();
            if lower.contains("policy denied") {
                (ExecStatus::Denied, message)
            } else if lower.contains("syntax") || lower.contains("function not found") {
                (ExecStatus::Rejected, message)
            } else {
                (ExecStatus::Trapped, message)
            }
        }
    }
}

fn json_to_dynamic(value: &Value) -> Result<Dynamic, String> {
    match value {
        Value::Null => Ok(Dynamic::UNIT),
        Value::Number(number) => number.as_i64().map(Dynamic::from).ok_or_else(|| {
            "Rhai is configured for integers only; fractional JSON numbers are refused".to_string()
        }),
        _ => rhai::serde::to_dynamic(value).map_err(|err| err.to_string()),
    }
}

fn push_capped(buf: &Mutex<String>, cap: usize, text: &str, truncated: &AtomicBool) {
    let mut guard = buf.lock().expect("stdout lock");
    if guard.len() >= cap {
        truncated.store(true, Ordering::Relaxed);
        return;
    }
    let room = cap - guard.len();
    if text.len() <= room {
        guard.push_str(text);
        guard.push('\n');
        if guard.len() > cap {
            guard.truncate(cap);
            truncated.store(true, Ordering::Relaxed);
        }
    } else {
        let mut end = room;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        guard.push_str(&text[..end]);
        truncated.store(true, Ordering::Relaxed);
    }
}

fn take_audit(bridge: &Mutex<HostBridge>) -> Vec<crate::types::AuditEvent> {
    std::mem::take(&mut bridge.lock().expect("host bridge").audit_mut())
}

fn telemetry(
    request: &ExecuteRequest,
    started: Instant,
    fuel_limit: u64,
    fuel_consumed: Option<u64>,
    timed_out: bool,
    stdout_bytes: usize,
    stdout_truncated: bool,
) -> Telemetry {
    Telemetry {
        engine: EngineKind::Rhai,
        duration_us: started.elapsed().as_micros() as u64,
        fuel_limit,
        fuel_consumed,
        memory_limit_bytes: request.policy.memory_bytes,
        memory_peak_bytes: None,
        stdout_bytes,
        stdout_truncated,
        timed_out,
    }
}

fn finish(
    request: &ExecuteRequest,
    status: ExecStatus,
    value: Value,
    stdout: String,
    stderr: String,
    error: Option<String>,
    audit: Vec<crate::types::AuditEvent>,
    telemetry: Telemetry,
) -> ExecuteResponse {
    ExecuteResponse::finished(
        status,
        value,
        stdout,
        stderr,
        error,
        audit,
        telemetry,
        request.request_id.clone(),
    )
}
